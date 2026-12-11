//! Shared compile-time basepoint table generation, constant-time GLV multiplication,
//! variable-time 4-stream GLV + wNAF + Strauss multi-scalar multiplication, and
//! SEC1 / BIP-340 x-only point encoding macros instantiated for `secp384k1`, `secp512k1`,
//! and (with `--features finney`) `finney384` and `finney512`.
//!
//! GLV decomposition and interleaved multi-scalar structure adapted from RustCrypto's
//! `k256` crate (`Apache-2.0 OR MIT`), extended to 384-bit and 512-bit curves with
//! compile-time `const` basepoint tables and explicit width-5 wNAF Strauss interleaving.

macro_rules! impl_curve_ops {
    (
        curve: $curve:ident,
        uint: $uint:ident,
        field_bytes_len: $field_len:expr,
        compressed_len: $compressed_len:expr,
        half_nibbles: $half_nibbles:expr,
        wnaf_buf_len: $wnaf_buf_len:expr
    ) => {
        mod ops_impl {
            use super::{
                AffinePoint, BETA, EQUATION_B, FieldBytes, FieldElement, GENERATOR_X,
                GENERATOR_Y, ProjectivePoint, Scalar, endomorphism_affine,
                endomorphism_projective, glv::decompose_scalar, $curve, $uint,
            };
            use elliptic_curve::{
                ff::PrimeField,
                ops::Double,
                point::AffineCoordinates,
                scalar::IsHigh,
                subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
            };
            use zeroize::Zeroize;
            use primeorder::{LookupTable, MulBackend};

            /// Number of 8-nibble-spaced (32-bit) radix-16 windows in the compile-time
            /// basepoint table: `($field_len / 4) + 1`, i.e. 13 windows (104 affine points)
            /// for Finney-384 and 17 windows (136 affine points) for Finney-512. With the
            /// default `solinas` field that is 11.4 KiB / 19.1 KiB (9.75 KiB / 17.0 KiB with
            /// the Montgomery backends), small enough for a 32 KiB L1 data cache.
            const BASEPOINT_WINDOWS: usize = ($field_len / 4) + 1;
            const TOTAL_TABLE_POINTS: usize = BASEPOINT_WINDOWS * 8;

            /// Minimal `const fn` Jacobian point `(X : Y : Z)` representing `(X/Z^2, Y/Z^3)`,
            /// used solely at compile time to populate [`BASEPOINT_TABLE`] on known non-zero,
            /// distinct generator multiples (`1 <= m * G < n`).
            #[derive(Copy, Clone)]
            struct ConstJac {
                x: FieldElement,
                y: FieldElement,
                z: FieldElement,
            }

            impl ConstJac {
                /// `a = 0` Jacobian doubling (`dbl-2009-l`, 2M + 5S).
                const fn double_a0(self) -> Self {
                    let a = self.x.square();
                    let b = self.y.square();
                    let c = b.square();
                    let d = self.x.add(&b).square().sub(&a).sub(&c).double();
                    let e = a.double().add(&a);
                    let f = e.square();
                    let x3 = f.sub(&d.double());
                    let eight_c = c.double().double().double();
                    let y3 = e.multiply(&d.sub(&x3)).sub(&eight_c);
                    let z3 = self.y.multiply(&self.z).double();
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }

                /// Jacobian addition (`add-2007-bl`, 11M + 5S) for distinct finite multiples
                /// (`P != +/-Q`, guaranteed for `{2, 4, 6} * B + B` since prime order `n >> 8`).
                const fn add_distinct(self, rhs: Self) -> Self {
                    let z1z1 = self.z.square();
                    let z2z2 = rhs.z.square();
                    let u1 = self.x.multiply(&z2z2);
                    let u2 = rhs.x.multiply(&z1z1);
                    let s1 = self.y.multiply(&rhs.z).multiply(&z2z2);
                    let s2 = rhs.y.multiply(&self.z).multiply(&z1z1);
                    let h = u2.sub(&u1);
                    let i = h.double().square();
                    let j = h.multiply(&i);
                    let r = s2.sub(&s1).double();
                    let v = u1.multiply(&i);
                    let x3 = r.square().sub(&j).sub(&v.double());
                    let y3 = r.multiply(&v.sub(&x3)).sub(&s1.multiply(&j).double());
                    let z3 = self
                        .z
                        .add(&rhs.z)
                        .square()
                        .sub(&z1z1)
                        .sub(&z2z2)
                        .multiply(&h);
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }
            }

            /// Build `[[1..=8] * 2^(32*w) * G]` in affine coordinates `(x, y)` at compile time
            /// using a single `const_invert` via Montgomery's batch-inversion trick.
            const fn build_basepoint_table()
            -> [[(FieldElement, FieldElement); 8]; BASEPOINT_WINDOWS] {
                let zero_pt = ConstJac {
                    x: FieldElement::ZERO,
                    y: FieldElement::ONE,
                    z: FieldElement::ONE,
                };
                let mut pts = [zero_pt; TOTAL_TABLE_POINTS];
                let mut base = ConstJac {
                    x: GENERATOR_X,
                    y: GENERATOR_Y,
                    z: FieldElement::ONE,
                };

                let mut w = 0usize;
                while w < BASEPOINT_WINDOWS {
                    let b1 = base;
                    let b2 = b1.double_a0();
                    let b3 = b2.add_distinct(b1);
                    let b4 = b2.double_a0();
                    let b5 = b4.add_distinct(b1);
                    let b6 = b3.double_a0();
                    let b7 = b6.add_distinct(b1);
                    let b8 = b4.double_a0();

                    pts[w * 8] = b1;
                    pts[w * 8 + 1] = b2;
                    pts[w * 8 + 2] = b3;
                    pts[w * 8 + 3] = b4;
                    pts[w * 8 + 4] = b5;
                    pts[w * 8 + 5] = b6;
                    pts[w * 8 + 6] = b7;
                    pts[w * 8 + 7] = b8;

                    if w + 1 < BASEPOINT_WINDOWS {
                        // `b8 = 2^3 * B_w`; 29 more doublings reach `B_{w+1} = 2^32 * B_w`.
                        base = b8;
                        let mut d = 0usize;
                        while d < 29 {
                            base = base.double_a0();
                            d += 1;
                        }
                    }
                    w += 1;
                }

                // Simultaneous inversion of all `Z` coordinates in one `const_invert`.
                let mut prefix = [FieldElement::ONE; TOTAL_TABLE_POINTS];
                prefix[0] = pts[0].z;
                let mut idx = 1usize;
                while idx < TOTAL_TABLE_POINTS {
                    prefix[idx] = prefix[idx - 1].multiply(&pts[idx].z);
                    idx += 1;
                }

                let mut inv_acc = prefix[TOTAL_TABLE_POINTS - 1].const_invert();
                let mut table = [[(FieldElement::ZERO, FieldElement::ZERO); 8]; BASEPOINT_WINDOWS];
                let mut k = TOTAL_TABLE_POINTS;
                while k > 0 {
                    k -= 1;
                    let z_inv = if k > 0 {
                        let zi = inv_acc.multiply(&prefix[k - 1]);
                        inv_acc = inv_acc.multiply(&pts[k].z);
                        zi
                    } else {
                        inv_acc
                    };
                    let z_inv2 = z_inv.square();
                    let z_inv3 = z_inv2.multiply(&z_inv);
                    table[k / 8][k % 8] = (pts[k].x.multiply(&z_inv2), pts[k].y.multiply(&z_inv3));
                }
                table
            }

            #[allow(long_running_const_eval)]
            static BASEPOINT_TABLE: [[(FieldElement, FieldElement); 8]; BASEPOINT_WINDOWS] =
                build_basepoint_table();

            /// Build `[1G, 3G, 5G, 7G, 9G, 11G, 13G, 15G]` in affine coordinates at compile time
            /// for width-5 w-NAF Strauss verification (`0` runtime table setup for `G`).
            const fn build_odd_g_table() -> [(FieldElement, FieldElement); 8] {
                let g1 = ConstJac {
                    x: GENERATOR_X,
                    y: GENERATOR_Y,
                    z: FieldElement::ONE,
                };
                let g2 = g1.double_a0();
                let mut pts = [g1; 8];
                let mut i = 1usize;
                while i < 8 {
                    pts[i] = pts[i - 1].add_distinct(g2);
                    i += 1;
                }

                // `pts[0] = 1G` already has `Z = 1`; batch-invert `pts[1..8].z` in one `const_invert`.
                let mut prefix = [FieldElement::ONE; 7];
                prefix[0] = pts[1].z;
                let mut idx = 1usize;
                while idx < 7 {
                    prefix[idx] = prefix[idx - 1].multiply(&pts[idx + 1].z);
                    idx += 1;
                }

                let mut inv_acc = prefix[6].const_invert();
                let mut table = [(GENERATOR_X, GENERATOR_Y); 8];
                let mut k = 7usize;
                while k > 0 {
                    k -= 1;
                    let z_inv = if k > 0 {
                        let zi = inv_acc.multiply(&prefix[k - 1]);
                        inv_acc = inv_acc.multiply(&pts[k + 1].z);
                        zi
                    } else {
                        inv_acc
                    };
                    let z_inv2 = z_inv.square();
                    let z_inv3 = z_inv2.multiply(&z_inv);
                    table[k + 1] = (
                        pts[k + 1].x.multiply(&z_inv2),
                        pts[k + 1].y.multiply(&z_inv3),
                    );
                }
                table
            }

            /// Build `[1*phi(G), 3*phi(G), ..., 15*phi(G)]` in affine coordinates at compile time
            /// via `phi(x, y) = (BETA * x, y)`.
            const fn build_odd_phi_g_table() -> [(FieldElement, FieldElement); 8] {
                let odd_g = build_odd_g_table();
                let mut out = [(FieldElement::ZERO, FieldElement::ZERO); 8];
                let mut i = 0usize;
                while i < 8 {
                    out[i] = (odd_g[i].0.multiply(&BETA), odd_g[i].1);
                    i += 1;
                }
                out
            }

            static ODD_G_TABLE: [(FieldElement, FieldElement); 8] = build_odd_g_table();
            static ODD_PHI_G_TABLE: [(FieldElement, FieldElement); 8] = build_odd_phi_g_table();

            /// Convert one coordinate of an [`AffinePoint`] back into a [`FieldElement`].
            ///
            /// `AffinePoint::x()` / `y()` always serialize a canonical value (`< p`), so the
            /// reduction is the identity map here. Using the total `reduce_bytes` instead of
            /// the fallible `from_bytes` keeps every caller free of unreachable panic paths.
            #[inline]
            pub(crate) fn coord_fe(bytes: &FieldBytes) -> FieldElement {
                FieldElement::reduce_bytes(&(*bytes).into())
            }

            /// Constant-time signed lookup into an 8-entry affine window (`digit in -8..=8`).
            ///
            /// Returns the raw coordinates `(x, y)` of `digit * B_w` together with a flag that
            /// is set when `digit == 0` (in which case the coordinates are `(0, 0)` and must be
            /// ignored by the caller).
            ///
            /// Scans all 8 entries unconditionally using [`subtle::ConstantTimeEq`] and
            /// [`subtle::ConditionallySelectable`] — no secret-dependent branches or array
            /// indices. `core::hint::black_box` wraps the arithmetic sign mask so LLVM cannot
            /// convert two's-complement magnitude extraction into a branch, complementing
            /// `subtle::Choice`'s internal `black_box` optimization barrier.
            ///
            /// The table entries are compile-time constants that are known to be on the curve
            /// (checked by the unit tests of this module), so, like libsecp256k1's
            /// `ecmult_gen`, the lookup does not re-validate the selected point.
            #[allow(clippy::cast_sign_loss)]
            #[inline]
            fn select_window_ct(
                window: &[(FieldElement, FieldElement); 8],
                digit: i8,
            ) -> (FieldElement, FieldElement, Choice) {
                debug_assert!((-8..=8).contains(&digit));

                let sign_mask = core::hint::black_box(digit >> 7);
                let abs_digit = ((digit + sign_mask) ^ sign_mask) as u8;
                let is_neg = Choice::from((sign_mask & 1) as u8);

                let mut x = FieldElement::ZERO;
                let mut y = FieldElement::ZERO;
                let mut j = 1u8;
                while j <= 8 {
                    let eq = abs_digit.ct_eq(&j);
                    let (px, py) = &window[(j - 1) as usize];
                    x.conditional_assign(px, eq);
                    y.conditional_assign(py, eq);
                    j += 1;
                }

                let neg_y = -y;
                y.conditional_assign(&neg_y, is_neg);

                (x, y, abs_digit.ct_eq(&0))
            }

            /// `3 * b`, the curve constant of the complete `a = 0` formulas.
            const B3: FieldElement = EQUATION_B.double().add(&EQUATION_B);

            /// Homogeneous projective point `(X : Y : Z)` (affine `(X/Z, Y/Z)`, identity
            /// `(0 : 1 : 0)`) used by the constant-time fixed-base multiplication.
            ///
            /// The arithmetic is a line-by-line port of the complete, exception-free `a = 0`
            /// formulas of Renes-Costello-Batina 2015 (Algorithms 7-9) — the same formulas
            /// `primeorder` implements for [`ProjectivePoint`]. Having them here lets the
            /// accumulators take table entries straight from their coordinates: `primeorder`
            /// offers no way to build a point from coordinates without re-checking the curve
            /// equation, which used to cost two field decodings and an on-curve check per
            /// table lookup. The unit tests of this module compare every operation with
            /// `primeorder`.
            #[derive(Copy, Clone)]
            pub(crate) struct CtProj {
                x: FieldElement,
                y: FieldElement,
                z: FieldElement,
            }

            impl CtProj {
                const IDENTITY: Self = Self {
                    x: FieldElement::ZERO,
                    y: FieldElement::ONE,
                    z: FieldElement::ZERO,
                };

                /// Complete addition (Renes-Costello-Batina 2015, Algorithm 7).
                #[inline]
                fn add(&self, rhs: &Self) -> Self {
                    let t0 = self.x * rhs.x; // 1
                    let t1 = self.y * rhs.y; // 2
                    let t2 = self.z * rhs.z; // 3
                    let t3 = self.x + self.y; // 4
                    let t4 = rhs.x + rhs.y; // 5
                    let t3 = t3 * t4; // 6
                    let t4 = t0 + t1; // 7
                    let t3 = t3 - t4; // 8
                    let t4 = self.y + self.z; // 9
                    let x3 = rhs.y + rhs.z; // 10
                    let t4 = t4 * x3; // 11
                    let x3 = t1 + t2; // 12
                    let t4 = t4 - x3; // 13
                    let x3 = self.x + self.z; // 14
                    let y3 = rhs.x + rhs.z; // 15
                    let x3 = x3 * y3; // 16
                    let y3 = t0 + t2; // 17
                    let y3 = x3 - y3; // 18
                    let x3 = t0.double(); // 19
                    let t0 = x3 + t0; // 20
                    let t2 = B3 * t2; // 21
                    let z3 = t1 + t2; // 22
                    let t1 = t1 - t2; // 23
                    let y3 = B3 * y3; // 24
                    let x3 = t4 * y3; // 25
                    let t2 = t3 * t1; // 26
                    let x3 = t2 - x3; // 27
                    let y3 = y3 * t0; // 28
                    let t1 = t1 * z3; // 29
                    let y3 = t1 + y3; // 30
                    let t0 = t0 * t3; // 31
                    let z3 = z3 * t4; // 32
                    let z3 = z3 + t0; // 33
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }

                /// Complete mixed addition of the affine point `(qx, qy)`
                /// (Renes-Costello-Batina 2015, Algorithm 8).
                ///
                /// When `skip` is set the coordinates are ignored and `self` is returned
                /// unchanged, in constant time: the formula has no representation of the
                /// identity as an affine operand.
                #[inline]
                fn add_affine(&self, qx: &FieldElement, qy: &FieldElement, skip: Choice) -> Self {
                    let t0 = self.x * *qx; // 1
                    let t1 = self.y * *qy; // 2
                    let t3 = *qx + *qy; // 3
                    let t4 = self.x + self.y; // 4
                    let t3 = t3 * t4; // 5
                    let t4 = t0 + t1; // 6
                    let t3 = t3 - t4; // 7
                    let t4 = *qy * self.z; // 8
                    let t4 = t4 + self.y; // 9
                    let y3 = *qx * self.z; // 10
                    let y3 = y3 + self.x; // 11
                    let x3 = t0.double(); // 12
                    let t0 = x3 + t0; // 13
                    let t2 = B3 * self.z; // 14
                    let z3 = t1 + t2; // 15
                    let t1 = t1 - t2; // 16
                    let y3 = B3 * y3; // 17
                    let x3 = t4 * y3; // 18
                    let t2 = t3 * t1; // 19
                    let x3 = t2 - x3; // 20
                    let y3 = y3 * t0; // 21
                    let t1 = t1 * z3; // 22
                    let y3 = t1 + y3; // 23
                    let t0 = t0 * t3; // 24
                    let z3 = z3 * t4; // 25
                    let z3 = z3 + t0; // 26
                    Self {
                        x: FieldElement::conditional_select(&x3, &self.x, skip),
                        y: FieldElement::conditional_select(&y3, &self.y, skip),
                        z: FieldElement::conditional_select(&z3, &self.z, skip),
                    }
                }

                /// Exception-free doubling (Renes-Costello-Batina 2015, Algorithm 9).
                #[inline]
                fn double(&self) -> Self {
                    let t0 = self.y.square(); // 1
                    let z3 = t0.double(); // 2
                    let z3 = z3.double(); // 3
                    let z3 = z3.double(); // 4
                    let t1 = self.y * self.z; // 5
                    let t2 = self.z.square(); // 6
                    let t2 = B3 * t2; // 7
                    let x3 = t2 * z3; // 8
                    let y3 = t0 + t2; // 9
                    let z3 = t1 * z3; // 10
                    let t1 = t2.double(); // 11
                    let t2 = t1 + t2; // 12
                    let t0 = t0 - t2; // 13
                    let y3 = t0 * y3; // 14
                    let y3 = x3 + y3; // 15
                    let t1 = self.x * self.y; // 16
                    let x3 = t0 * t1; // 17
                    let x3 = x3.double(); // 18
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                    }
                }

                /// Normalize with one constant-time field inversion.
                ///
                /// The result goes through `AffinePoint::from_coordinates`, so the single point
                /// that leaves this type is checked against the curve equation. The identity
                /// (`Z == 0`) normalizes to `(0, 0)`, which is off the curve, and therefore maps
                /// to [`AffinePoint::IDENTITY`] without a branch.
                #[inline]
                #[allow(
                    clippy::wrong_self_convention,
                    reason = "by-value `self` would copy secret coordinates to an unwiped stack slot"
                )]
                fn to_affine(&self) -> AffinePoint {
                    let z_inv = self.z.invert().unwrap_or(FieldElement::ZERO);
                    let x = self.x * z_inv;
                    let y = self.y * z_inv;
                    AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
                        .unwrap_or(AffinePoint::IDENTITY)
                }
            }

            impl Zeroize for CtProj {
                fn zeroize(&mut self) {
                    self.x.zeroize();
                    self.y.zeroize();
                    self.z.zeroize();
                }
            }

            /// Variable-time `a = 0` Jacobian point `(X : Y : Z)` representing `(X/Z^2, Y/Z^3)`
            /// when `infinity == false` (with invariant `Z != 0`).
            ///
            /// Used strictly inside variable-time public-input operations (`mul_base_vartime`,
            /// `double_mul_affine_vartime`, `double_mul_vartime`), while all secret-handling paths
            /// remain on `primeorder`'s complete Renes-Costello-Batina formulas.
            #[derive(Copy, Clone)]
            pub(crate) struct VartimeJac {
                pub(crate) x: FieldElement,
                pub(crate) y: FieldElement,
                pub(crate) z: FieldElement,
                pub(crate) infinity: bool,
            }

            impl VartimeJac {
                pub(crate) const INFINITY: Self = Self {
                    x: FieldElement::ZERO,
                    y: FieldElement::ONE,
                    z: FieldElement::ZERO,
                    infinity: true,
                };

                #[inline]
                const fn from_affine_xy(x: FieldElement, y: FieldElement) -> Self {
                    Self {
                        x,
                        y,
                        z: FieldElement::ONE,
                        infinity: false,
                    }
                }

                /// `a = 0` Jacobian doubling (`dbl-2009-l`, `2M + 5S`), handling `O` and `Y == 0`.
                #[inline]
                fn double(&self) -> Self {
                    if self.infinity || bool::from(self.y.is_zero()) {
                        return Self::INFINITY;
                    }
                    let a = self.x.square();
                    let b = self.y.square();
                    let c = b.square();
                    let d = (self.x + b).square() - a - c;
                    let d = d.double();
                    let e = a.double() + a;
                    let f = e.square();
                    let x3 = f - d.double();
                    let eight_c = c.double().double().double();
                    let y3 = e * (d - x3) - eight_c;
                    let z3 = (self.y * self.z).double();
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                        infinity: false,
                    }
                }

                /// Mixed Jacobian + affine addition (`madd-2007-bl` variant, `8M + 3S`) for a
                /// finite valid affine point `(qx, qy)`, with exact fallback when `P == +/-Q`.
                #[inline]
                fn add_affine(&self, qx: &FieldElement, qy: &FieldElement) -> Self {
                    if self.infinity {
                        return Self::from_affine_xy(*qx, *qy);
                    }
                    let z1z1 = self.z.square();
                    let u2 = *qx * z1z1;
                    let s2 = *qy * self.z * z1z1;
                    let h = u2 - self.x;
                    let r = (s2 - self.y).double();
                    if bool::from(h.is_zero()) {
                        return if bool::from(r.is_zero()) {
                            self.double()
                        } else {
                            Self::INFINITY
                        };
                    }
                    let i = h.double().square();
                    let j = h * i;
                    let v = self.x * i;
                    let x3 = r.square() - j - v.double();
                    let y3 = r * (v - x3) - (self.y * j).double();
                    let z3 = (self.z * h).double();
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                        infinity: false,
                    }
                }

                /// Full Jacobian + Jacobian addition (`add-2007-bl`, `11M + 5S`), handling all
                /// identity, doubling (`P == Q`), and inverse (`P == -Q`) edge cases.
                #[inline]
                pub(crate) fn add_jac(&self, rhs: &Self) -> Self {
                    if self.infinity {
                        return *rhs;
                    }
                    if rhs.infinity {
                        return *self;
                    }
                    let z1z1 = self.z.square();
                    let z2z2 = rhs.z.square();
                    let u1 = self.x * z2z2;
                    let u2 = rhs.x * z1z1;
                    let s1 = self.y * rhs.z * z2z2;
                    let s2 = rhs.y * self.z * z1z1;
                    let h = u2 - u1;
                    let r = (s2 - s1).double();
                    if bool::from(h.is_zero()) {
                        return if bool::from(r.is_zero()) {
                            self.double()
                        } else {
                            Self::INFINITY
                        };
                    }
                    let i = h.double().square();
                    let j = h * i;
                    let v = u1 * i;
                    let x3 = r.square() - j - v.double();
                    let y3 = r * (v - x3) - (s1 * j).double();
                    let z3 = ((self.z + rhs.z).square() - z1z1 - z2z2) * h;
                    Self {
                        x: x3,
                        y: y3,
                        z: z3,
                        infinity: false,
                    }
                }

                /// Normalize public Jacobian coordinates with one variable-time inversion.
                #[inline]
                pub(crate) fn to_affine(self) -> AffinePoint {
                    if self.infinity {
                        return AffinePoint::IDENTITY;
                    }
                    let Some(z_inv) = self.z.invert_vartime_fast().into_option() else {
                        return AffinePoint::IDENTITY;
                    };
                    let z_inv2 = z_inv.square();
                    let z_inv3 = z_inv2 * z_inv;
                    let ax = self.x * z_inv2;
                    let ay = self.y * z_inv3;
                    AffinePoint::from_coordinates(&ax.to_bytes(), &ay.to_bytes())
                        .into_option()
                        .unwrap_or(AffinePoint::IDENTITY)
                }

                #[inline]
                pub(crate) fn to_projective(self) -> ProjectivePoint {
                    self.to_affine().into()
                }
            }

            #[inline]
            fn add_window_digit_vartime(
                acc: &mut VartimeJac,
                window: &[(FieldElement, FieldElement); 8],
                digit: i8,
            ) {
                debug_assert!((-8..=8).contains(&digit));
                let abs = digit.unsigned_abs();
                if abs == 0 {
                    return;
                }
                let (x, mut y) = window[(abs - 1) as usize];
                if digit < 0 {
                    y = -y;
                }
                *acc = acc.add_affine(&x, &y);
            }

            /// Number of signed radix-16 digits of a scalar: two per byte and one carry digit.
            const RADIX16_DIGITS: usize = 2 * $field_len + 1;

            /// Signed radix-16 recoding of `k`, least significant digit first: `d_i` in
            /// `[-8, 8]` with `k = sum(d_i * 16^i)`.
            ///
            /// This is the recoding of `primeorder::Radix16Decomposition`, written into a plain
            /// array so that the constant-time callers can wipe it: the digits are the scalar.
            /// (libsecp256k1's `ecmult_gen` clears its recoded scalar for the same reason.) The
            /// loops have public bounds and no data-dependent branch or index.
            #[allow(clippy::cast_possible_wrap)]
            fn radix16_digits(k: &Scalar) -> [i8; RADIX16_DIGITS] {
                let mut repr = k.to_repr();
                let mut digits = [0i8; RADIX16_DIGITS];
                for (i, byte) in repr.iter().rev().enumerate() {
                    digits[2 * i] = (byte & 0xf) as i8;
                    digits[2 * i + 1] = (byte >> 4) as i8;
                }
                repr.zeroize();

                // Re-centre every digit from `[0, 16)` to `[-8, 8)`, carrying into the next.
                for i in 0..RADIX16_DIGITS - 1 {
                    let carry = (digits[i] + 8) >> 4;
                    digits[i] -= carry << 4;
                    digits[i + 1] += carry;
                }
                digits
            }

            /// Constant-time fixed-base scalar multiplication `k * G` in the crate-local
            /// projective representation (shared core of [`mul_base_ct`] and friends).
            ///
            /// - Decomposes `k` into fixed-length signed radix-16 digits (`[-8, 8]`).
            /// - Scans every entry of each 8-point window in `BASEPOINT_TABLE` with
            ///   `subtle` conditional selection and an explicit `black_box` sign mask.
            /// - Routes the 8 nibbles of each 32-bit group into 8 projective accumulators
            ///   and combines them via 7 fixed 4-doubling Horner steps using the complete
            ///   `a = 0` formulas (`Renes-Costello-Batina 2015`, Algorithms 7–9).
            /// - Table entries are added from their coordinates without re-validation; the
            ///   result is validated once when it is normalized.
            fn mul_base_ct_proj(k: &Scalar) -> CtProj {
                let mut digits = radix16_digits(k);
                let mut acc = [CtProj::IDENTITY; 8];

                let (mut x, mut y, skip) =
                    select_window_ct(&BASEPOINT_TABLE[$field_len / 4], digits[$field_len * 2]);
                acc[0] = acc[0].add_affine(&x, &y, skip);

                for w in (0..($field_len / 4)).rev() {
                    let window = &BASEPOINT_TABLE[w];
                    for r in 0..8 {
                        let skip;
                        (x, y, skip) = select_window_ct(window, digits[w * 8 + r]);
                        acc[r] = acc[r].add_affine(&x, &y, skip);
                    }
                }

                let mut sum = acc[7];
                for r in (0..7).rev() {
                    for _ in 0..4 {
                        sum = sum.double();
                    }
                    sum = sum.add(&acc[r]);
                }

                // The digits are the scalar; the partial sums and the last selected entry
                // depend on it.
                digits.zeroize();
                acc.iter_mut().for_each(Zeroize::zeroize);
                x.zeroize();
                y.zeroize();
                sum
            }

            /// Constant-time fixed-base scalar multiplication `k * G`, normalized to an
            /// [`AffinePoint`] (`AffinePoint::IDENTITY` when `k == 0`).
            ///
            /// # Constant-Time Properties
            /// See [`mul_base_ct`]; this is the same computation without the conversion back
            /// to projective coordinates. Prefer it when the affine result is what is needed
            /// (public keys, nonce points).
            #[must_use]
            pub fn mul_base_ct_affine(k: &Scalar) -> AffinePoint {
                let mut sum = mul_base_ct_proj(k);
                let out = sum.to_affine();
                sum.zeroize();
                out
            }

            /// Constant-time `k * G + P` for an affine `P`, normalized with a single field
            /// inversion (`P` may be [`AffinePoint::IDENTITY`]).
            #[cfg(any(feature = "schnorr", test))]
            #[must_use]
            // Unused by the bk curves, which have no BIP-340 or MuSig2 module.
            #[cfg_attr(feature = "bk", allow(dead_code))]
            pub(crate) fn mul_base_ct_add_affine(k: &Scalar, p: &AffinePoint) -> AffinePoint {
                let mut sum = mul_base_ct_proj(k);
                let out = sum
                    .add_affine(&coord_fe(&p.x()), &coord_fe(&p.y()), p.is_identity())
                    .to_affine();
                sum.zeroize();
                out
            }

            /// Constant-time fixed-base scalar multiplication `k * G`.
            ///
            /// # Constant-Time Properties
            /// - Decomposes `k` into fixed-length signed radix-16 digits (`[-8, 8]`).
            /// - Scans every entry of each 8-point window in `BASEPOINT_TABLE` with
            ///   `subtle` conditional selection and an explicit `black_box` sign mask.
            /// - Routes the 8 nibbles of each 32-bit group into 8 projective accumulators
            ///   and combines them via 7 fixed 4-doubling Horner steps using the complete
            ///   `a = 0` formulas (`Renes-Costello-Batina 2015`, Algorithms 7–9).
            ///
            /// The result is normalized internally (one constant-time field inversion), so
            /// callers that want affine coordinates should call [`mul_base_ct_affine`] and
            /// skip the second inversion `to_affine()` would spend here.
            #[must_use]
            pub fn mul_base_ct(k: &Scalar) -> ProjectivePoint {
                ProjectivePoint::from(mul_base_ct_affine(k))
            }

            /// Variable-time fixed-base scalar multiplication `k * G` returning [`VartimeJac`].
            #[must_use]
            pub(crate) fn mul_base_vartime_jac(k: &Scalar) -> VartimeJac {
                let digits = radix16_digits(k);
                let mut acc = [VartimeJac::INFINITY; 8];
                add_window_digit_vartime(
                    &mut acc[0],
                    &BASEPOINT_TABLE[$field_len / 4],
                    digits[$field_len * 2],
                );

                for w in (0..($field_len / 4)).rev() {
                    let window = &BASEPOINT_TABLE[w];
                    for r in 0..8 {
                        let d = digits[w * 8 + r];
                        if d != 0 {
                            add_window_digit_vartime(&mut acc[r], window, d);
                        }
                    }
                }

                let mut sum = acc[7];
                for r in (0..7).rev() {
                    for _ in 0..4 {
                        sum = sum.double();
                    }
                    sum = sum.add_jac(&acc[r]);
                }
                sum
            }

            /// Variable-time fixed-base scalar multiplication `k * G` (public scalars only)
            /// using [`BASEPOINT_TABLE`] and Jacobian `2M + 5S` / `8M + 3S` accumulation.
            #[must_use]
            pub(crate) fn mul_base_vartime(k: &Scalar) -> ProjectivePoint {
                mul_base_vartime_jac(k).to_projective()
            }

            /// Constant-time variable-base scalar multiplication `k * P` using GLV
            /// half-width decomposition and two constant-time 8-point `LookupTable`s.
            ///
            /// # Constant-Time Properties
            /// - `decompose_scalar` performs fixed-width `widening_mul` and constant-bit
            ///   shifts, yielding `|r1|, |r2| < 2^(4 * HALF_NIBBLES)`.
            /// - Signs are folded into `P` and `phi(P)` via `subtle::ConditionallySelectable`.
            /// - Every iteration executes 4 complete doublings and 2 masked `LookupTable::select`
            ///   complete additions (`HALF_NIBBLES` rounds total, halving the doublings).
            ///
            /// The endomorphism image `phi(P) = (beta * x, y)` needs affine coordinates, so this
            /// projective entry point spends one field inversion normalizing `point` first.
            /// Callers that already hold an [`AffinePoint`] should use [`mul_ct_affine`].
            ///
            /// # Prefer This Over the `*` Operator
            /// `ProjectivePoint * Scalar` is constant-time as well, but it is implemented inside
            /// `primeorder`, whose `MulBackend` lets a curve replace multiplication by the
            /// generator only. The operator therefore uses neither the endomorphism (it does
            /// about twice the doublings of this function) nor, for
            /// `ProjectivePoint::GENERATOR * k`, the basepoint table. Use `mul_ct` /
            /// [`mul_ct_affine`] for `k * P`, and [`mul_base_ct`] / [`mul_base_ct_affine`] or
            /// `ProjectivePoint::mul_by_generator` for `k * G`.
            #[must_use]
            pub fn mul_ct(point: &ProjectivePoint, k: &Scalar) -> ProjectivePoint {
                mul_ct_with_phi(point, &endomorphism_projective(point), k)
            }

            /// Constant-time variable-base scalar multiplication `k * P` for an affine `P`.
            ///
            /// Identical to [`mul_ct`] except that `phi(P)` is formed directly from the affine
            /// coordinates, which saves the field inversion [`mul_ct`] needs for a projective
            /// input. `AffinePoint::IDENTITY` maps to `ProjectivePoint::IDENTITY`.
            #[must_use]
            pub fn mul_ct_affine(point: &AffinePoint, k: &Scalar) -> ProjectivePoint {
                mul_ct_with_phi(
                    &ProjectivePoint::from(*point),
                    &ProjectivePoint::from(endomorphism_affine(point)),
                    k,
                )
            }

            /// Shared GLV ladder for [`mul_ct`] / [`mul_ct_affine`]: `p_phi` must be `phi(point)`.
            fn mul_ct_with_phi(
                point: &ProjectivePoint,
                p_phi: &ProjectivePoint,
                k: &Scalar,
            ) -> ProjectivePoint {
                let (mut r1, mut r2) = decompose_scalar(k);
                let r1_neg = r1.is_high();
                let r2_neg = r2.is_high();

                let mut r1_abs = Scalar::conditional_select(&r1, &-r1, r1_neg);
                let mut r2_abs = Scalar::conditional_select(&r2, &-r2, r2_neg);

                let p1 = ProjectivePoint::conditional_select(point, &-(*point), r1_neg);
                let p2 = ProjectivePoint::conditional_select(p_phi, &-(*p_phi), r2_neg);

                let table1 = LookupTable::new(p1);
                let table2 = LookupTable::new(p2);

                let mut digits1 = radix16_digits(&r1_abs);
                let mut digits2 = radix16_digits(&r2_abs);
                // The two halves and their digits determine `k`. (`p1`, `p2` and the tables are
                // multiples of the public point whose sign carries one bit of each half;
                // `primeorder::LookupTable` cannot be wiped.)
                r1.zeroize();
                r2.zeroize();
                r1_abs.zeroize();
                r2_abs.zeroize();

                let mut acc =
                    table1.select(digits1[$half_nibbles]) + table2.select(digits2[$half_nibbles]);
                for i in (0..$half_nibbles).rev() {
                    for _ in 0..4 {
                        acc = Double::double(&acc);
                    }
                    acc += table1.select(digits1[i]);
                    acc += table2.select(digits2[i]);
                }
                digits1.zeroize();
                digits2.zeroize();
                acc
            }

            /// Width-5 w-NAF recoding (`w = 5`, odd digits in `{-15, -13, ..., -1, 1, ..., 15}`)
            /// of an unsigned half-width integer `u < 2^(4 * HALF_NIBBLES)`.
            fn encode_wnaf5(mut u: $uint) -> ([i8; $wnaf_buf_len], usize) {
                let mut out = [0i8; $wnaf_buf_len];
                let mut pos = 0usize;
                while !bool::from(u.is_zero()) {
                    let low = u.as_words()[0];
                    if (low & 1) == 1 {
                        #[allow(clippy::cast_possible_truncation)]
                        let mod32 = (low & 0x1f) as i8;
                        let d = if mod32 >= 16 { mod32 - 32 } else { mod32 };
                        out[pos] = d;
                        if d > 0 {
                            #[allow(clippy::cast_sign_loss)]
                            {
                                u = u.wrapping_sub(&<$uint>::from_u8(d as u8));
                            }
                        } else {
                            #[allow(clippy::cast_sign_loss)]
                            {
                                u = u.wrapping_add(&<$uint>::from_u8((-d) as u8));
                            }
                        }
                    }
                    u = u.shr_vartime(1);
                    pos += 1;
                }
                (out, pos)
            }

            /// Build the 8 affine odd multiples `[1P, 3P, 5P, 7P, 9P, 11P, 13P, 15P]` of a valid
            /// non-identity affine point `(px, py)` using Jacobian increments and a single
            /// 7-element Montgomery batch inversion (`invert_vartime_fast`).
            ///
            /// Returns `None` only if one of `3P, 5P, ..., 15P` is the identity, which cannot
            /// happen for a point on these prime-order curves; callers then take the exact
            /// complete-formula path ([`lincomb_complete`]) instead of panicking.
            fn build_odd_affine_table(
                px: FieldElement,
                py: FieldElement,
            ) -> Option<[(FieldElement, FieldElement); 8]> {
                let p1 = VartimeJac::from_affine_xy(px, py);
                let p2 = p1.double();

                let mut jac_odd = [VartimeJac::INFINITY; 7];
                jac_odd[0] = p2.add_affine(&px, &py);
                let mut i = 1usize;
                while i < 7 {
                    jac_odd[i] = jac_odd[i - 1].add_jac(&p2);
                    i += 1;
                }

                // On prime-order `Finney384`/`Finney512` (`n >> 16`), `{3, 5, ..., 15} * P` are
                // all finite for non-identity `P`, so every `jac_odd[k].z` is non-zero.
                let mut prefix = [FieldElement::ONE; 7];
                prefix[0] = jac_odd[0].z;
                let mut idx = 1usize;
                while idx < 7 {
                    prefix[idx] = prefix[idx - 1] * jac_odd[idx].z;
                    idx += 1;
                }

                let mut inv_acc = prefix[6].invert_vartime_fast().into_option()?;

                let mut tbl = [(px, py); 8];
                let mut k = 7usize;
                while k > 0 {
                    k -= 1;
                    let z_inv = if k > 0 {
                        let zi = inv_acc * prefix[k - 1];
                        inv_acc *= jac_odd[k].z;
                        zi
                    } else {
                        inv_acc
                    };
                    let z_inv2 = z_inv.square();
                    let z_inv3 = z_inv2 * z_inv;
                    tbl[k + 1] = (jac_odd[k].x * z_inv2, jac_odd[k].y * z_inv3);
                }
                Some(tbl)
            }

            /// Exact `sum(k_i * P_i)` on `primeorder`'s complete formulas (variable time in the
            /// scalars), returned as a [`VartimeJac`].
            ///
            /// This is the total fallback behind the fast w-NAF engines: it is only taken if
            /// [`build_odd_affine_table`] reports a degenerate table, which a valid
            /// [`AffinePoint`] on a prime-order curve never produces. It exists so that those
            /// engines have no panic path and never return a silently wrong point.
            #[cold]
            #[inline(never)]
            fn lincomb_complete(terms: &[(Scalar, AffinePoint)]) -> VartimeJac {
                let mut sum = ProjectivePoint::IDENTITY;
                for (k, p) in terms {
                    sum += ProjectivePoint::from(*p) * *k;
                }
                let sum = sum.to_affine();
                if bool::from(sum.is_identity()) {
                    VartimeJac::INFINITY
                } else {
                    VartimeJac::from_affine_xy(coord_fe(&sum.x()), coord_fe(&sum.y()))
                }
            }

            #[inline]
            fn add_wnaf_affine(
                acc: &mut VartimeJac,
                tbl: &[(FieldElement, FieldElement); 8],
                stream_neg: bool,
                d: i8,
            ) {
                if d == 0 {
                    return;
                }
                let idx = (d.unsigned_abs() as usize) >> 1;
                let (qx, mut qy) = tbl[idx];
                if (d < 0) ^ stream_neg {
                    qy = -qy;
                }
                *acc = acc.add_affine(&qx, &qy);
            }

            /// Same as [`add_wnaf_affine`] for the endomorphism image of the table:
            /// `phi(x, y) = (BETA * x, y)` is applied to the selected entry on the fly.
            #[cfg(feature = "schnorr")]
            #[inline]
            fn add_wnaf_phi_affine(
                acc: &mut VartimeJac,
                tbl: &[(FieldElement, FieldElement); 8],
                stream_neg: bool,
                d: i8,
            ) {
                if d == 0 {
                    return;
                }
                let idx = (d.unsigned_abs() as usize) >> 1;
                let (qx, mut qy) = tbl[idx];
                if (d < 0) ^ stream_neg {
                    qy = -qy;
                }
                *acc = acc.add_affine(&(qx * BETA), &qy);
            }

            /// Internal Jacobian computation of `a * P + b * G` (stopping before final `Z` inversion).
            #[must_use]
            pub(crate) fn double_mul_affine_vartime_jac(
                a: &Scalar,
                p: &AffinePoint,
                b: &Scalar,
            ) -> VartimeJac {
                if bool::from(a.is_zero()) || bool::from(p.is_identity()) {
                    return mul_base_vartime_jac(b);
                }

                let (a1_sc, a2_sc) = decompose_scalar(a);
                let a1_neg = bool::from(a1_sc.is_high());
                let a2_neg = bool::from(a2_sc.is_high());
                let a1_u = (if a1_neg { -a1_sc } else { a1_sc }).to_canonical();
                let a2_u = (if a2_neg { -a2_sc } else { a2_sc }).to_canonical();

                let (b1_sc, b2_sc) = decompose_scalar(b);
                let b1_neg = bool::from(b1_sc.is_high());
                let b2_neg = bool::from(b2_sc.is_high());
                let b1_u = (if b1_neg { -b1_sc } else { b1_sc }).to_canonical();
                let b2_u = (if b2_neg { -b2_sc } else { b2_sc }).to_canonical();

                let (w_a1, l_a1) = encode_wnaf5(a1_u);
                let (w_a2, l_a2) = encode_wnaf5(a2_u);
                let (w_b1, l_b1) = encode_wnaf5(b1_u);
                let (w_b2, l_b2) = encode_wnaf5(b2_u);

                let max_len = l_a1.max(l_a2).max(l_b1).max(l_b2);
                if max_len == 0 {
                    return VartimeJac::INFINITY;
                }

                let px = coord_fe(&p.x());
                let py = coord_fe(&p.y());

                let Some(tbl_p1) = build_odd_affine_table(px, py) else {
                    return lincomb_complete(&[(*a, *p), (*b, AffinePoint::GENERATOR)]);
                };
                let mut tbl_p2 = [(FieldElement::ZERO, FieldElement::ZERO); 8];
                if l_a2 > 0 {
                    let mut i = 0usize;
                    while i < 8 {
                        tbl_p2[i] = (tbl_p1[i].0 * BETA, tbl_p1[i].1);
                        i += 1;
                    }
                }

                let mut acc = VartimeJac::INFINITY;
                let mut started = false;
                for pos in (0..max_len).rev() {
                    if started {
                        acc = acc.double();
                    }
                    let d1 = w_a1[pos];
                    let d2 = w_a2[pos];
                    let d3 = w_b1[pos];
                    let d4 = w_b2[pos];
                    if (d1 | d2 | d3 | d4) != 0 {
                        add_wnaf_affine(&mut acc, &tbl_p1, a1_neg, d1);
                        add_wnaf_affine(&mut acc, &tbl_p2, a2_neg, d2);
                        add_wnaf_affine(&mut acc, &ODD_G_TABLE, b1_neg, d3);
                        add_wnaf_affine(&mut acc, &ODD_PHI_G_TABLE, b2_neg, d4);
                        started = true;
                    }
                }
                acc
            }

            /// Number of variable points one shared-doubling Strauss pass prepares on the stack.
            ///
            /// Each prepared point holds an 8-entry affine table and two w-NAF digit strings:
            /// about 1.3 KiB for Finney-384 and 1.7 KiB for Finney-512 with the default field
            /// backend, so one pass uses roughly 10 KiB / 14 KiB of stack. Batch verification
            /// feeds two points per signature (`R_i` and `P_i`): one pass covers four signatures.
            #[cfg(feature = "schnorr")]
            pub(crate) const STRAUSS_POINTS: usize = 8;

            /// One term `k * P` prepared for a Strauss pass.
            #[cfg(feature = "schnorr")]
            #[derive(Copy, Clone)]
            struct StraussTerm {
                /// `[1P, 3P, ..., 15P]` in affine coordinates.
                table: [(FieldElement, FieldElement); 8],
                /// Width-5 w-NAF digits of `|k1|` and `|k2|`, where `k = k1 + k2 * lambda`.
                naf1: [i8; $wnaf_buf_len],
                naf2: [i8; $wnaf_buf_len],
                len1: usize,
                len2: usize,
                neg1: bool,
                neg2: bool,
            }

            #[cfg(feature = "schnorr")]
            impl StraussTerm {
                /// A term that contributes nothing (`k == 0` or `P == O`).
                const INACTIVE: Self = Self {
                    table: [(FieldElement::ZERO, FieldElement::ZERO); 8],
                    naf1: [0i8; $wnaf_buf_len],
                    naf2: [0i8; $wnaf_buf_len],
                    len1: 0,
                    len2: 0,
                    neg1: false,
                    neg2: false,
                };

                /// Split `k` with the GLV endomorphism, recode both halves and build the odd
                /// multiples of `P`.
                ///
                /// Returns `None` only when the table is degenerate, which a valid point of a
                /// prime-order curve never produces (see [`build_odd_affine_table`]).
                fn new(k: &Scalar, p: &AffinePoint) -> Option<Self> {
                    if bool::from(k.is_zero()) || bool::from(p.is_identity()) {
                        return Some(Self::INACTIVE);
                    }
                    let (k1, k2) = decompose_scalar(k);
                    let neg1 = bool::from(k1.is_high());
                    let neg2 = bool::from(k2.is_high());
                    let (naf1, len1) = encode_wnaf5((if neg1 { -k1 } else { k1 }).to_canonical());
                    let (naf2, len2) = encode_wnaf5((if neg2 { -k2 } else { k2 }).to_canonical());
                    let table = build_odd_affine_table(coord_fe(&p.x()), coord_fe(&p.y()))?;
                    Some(Self {
                        table,
                        naf1,
                        naf2,
                        len1,
                        len2,
                        neg1,
                        neg2,
                    })
                }
            }

            /// One Strauss pass over at most [`STRAUSS_POINTS`] terms: every term contributes
            /// two GLV half-width w-NAF streams, and all streams share a single doubling chain.
            #[cfg(feature = "schnorr")]
            fn strauss_pass(terms: &[(Scalar, AffinePoint)]) -> VartimeJac {
                debug_assert!(terms.len() <= STRAUSS_POINTS);

                let mut prepared = [StraussTerm::INACTIVE; STRAUSS_POINTS];
                let mut max_len = 0usize;
                for (slot, (k, p)) in prepared.iter_mut().zip(terms) {
                    let Some(term) = StraussTerm::new(k, p) else {
                        return lincomb_complete(terms);
                    };
                    max_len = max_len.max(term.len1).max(term.len2);
                    *slot = term;
                }
                let prepared = &prepared[..terms.len().min(STRAUSS_POINTS)];

                let mut acc = VartimeJac::INFINITY;
                let mut started = false;
                for pos in (0..max_len).rev() {
                    if started {
                        acc = acc.double();
                    }
                    for term in prepared {
                        let d1 = term.naf1[pos];
                        let d2 = term.naf2[pos];
                        if (d1 | d2) != 0 {
                            add_wnaf_affine(&mut acc, &term.table, term.neg1, d1);
                            add_wnaf_phi_affine(&mut acc, &term.table, term.neg2, d2);
                            started = true;
                        }
                    }
                }
                acc
            }

            /// Variable-time multi-scalar multiplication `sum(k_i * P_i)` over affine points,
            /// returned in Jacobian coordinates.
            ///
            /// Strauss interleaving in the style of libsecp256k1's `ecmult_multi_var`: GLV
            /// decomposition and width-5 w-NAF per term, with the doublings shared by all terms
            /// of a pass. Terms are processed [`STRAUSS_POINTS`] at a time, so any number of
            /// terms is accepted without heap allocation.
            ///
            /// **Security Warning:** variable time; public inputs only.
            #[cfg(feature = "schnorr")]
            #[must_use]
            pub(crate) fn lincomb_multi_affine_vartime_jac(
                terms: &[(Scalar, AffinePoint)],
            ) -> VartimeJac {
                let mut total = VartimeJac::INFINITY;
                for group in terms.chunks(STRAUSS_POINTS) {
                    total = total.add_jac(&strauss_pass(group));
                }
                total
            }

            /// Variable-time two-variable-point linear combination `a * P + b * Q` in Jacobian
            /// coordinates (one Strauss pass over two terms).
            ///
            /// Used by MuSig2 nonce aggregation and partial-signature verification.
            #[cfg(any(feature = "musig2", all(test, feature = "schnorr")))]
            #[must_use]
            // Unused by the bk curves, which have no BIP-340 or MuSig2 module.
            #[cfg_attr(feature = "bk", allow(dead_code))]
            pub(crate) fn lincomb_two_affine_vartime_jac(
                a: &Scalar,
                p: &AffinePoint,
                b: &Scalar,
                q: &AffinePoint,
            ) -> VartimeJac {
                strauss_pass(&[(*a, *p), (*b, *q)])
            }

            /// Fast BIP-340-style Schnorr verification check on `R = minus_e * P + s * G`:
            /// checks `R != O` and `R.X == r * R.Z^2` directly in Jacobian coordinates *before*
            /// inverting `R.Z` to check even `y`. Infinity and x-coordinate mismatches skip the inversion.
            #[cfg(feature = "schnorr")]
            #[must_use]
            // Unused by the bk curves, which have no BIP-340 or MuSig2 module.
            #[cfg_attr(feature = "bk", allow(dead_code))]
            pub(crate) fn verify_schnorr_lincomb_vartime(
                minus_e: &Scalar,
                pk: &AffinePoint,
                s: &Scalar,
                r: &FieldElement,
            ) -> bool {
                let jac = double_mul_affine_vartime_jac(minus_e, pk, s);
                if jac.infinity {
                    return false;
                }
                let z2 = jac.z.square();
                if jac.x != *r * z2 {
                    return false;
                }
                let Some(z_inv) = jac.z.invert_vartime_fast().into_option() else {
                    return false;
                };
                let y_aff = jac.y * z_inv.square() * z_inv;
                !bool::from(y_aff.is_odd())
            }

            /// Variable-time double-base scalar multiplication `a * P + b * G` on an
            /// already-normalized [`AffinePoint`] `P` (saving an initial `to_affine` inversion
            /// when verifying against a parsed public key).
            ///
            /// Uses 4-stream GLV decomposition, width-5 w-NAF recoding, compile-time affine odd
            /// tables for `G` and `phi(G)`, single-inversion batch-normalized affine odd tables
            /// for `P` and `phi(P)`, and Jacobian (`2M + 5S` / `8M + 3S`) Strauss interleaving.
            ///
            /// **Security Warning:** Executes data-dependent branches on scalar digits and
            /// coordinates. Use **only** on public inputs (such as signature verification).
            #[must_use]
            pub fn double_mul_affine_vartime(
                a: &Scalar,
                p: &AffinePoint,
                b: &Scalar,
            ) -> ProjectivePoint {
                double_mul_affine_vartime_jac(a, p, b).to_projective()
            }

            /// Variable-time double-base scalar multiplication `a * P + b * G` using
            /// 4-stream GLV endomorphism decomposition, width-5 w-NAF recoding, and
            /// Jacobian (`2M + 5S` / `8M + 3S`) Strauss/Shamir interleaved doubling.
            ///
            /// **Security Warning:** Executes data-dependent branches on scalar digits and
            /// coordinates. Use **only** on public inputs (such as signature verification).
            #[must_use]
            pub fn double_mul_vartime(
                a: &Scalar,
                p: &ProjectivePoint,
                b: &Scalar,
            ) -> ProjectivePoint {
                if bool::from(a.is_zero()) {
                    return mul_base_vartime(b);
                }
                double_mul_affine_vartime(a, &p.to_affine(), b)
            }

            /// `primeorder::MulBackend` hooking our compile-time `BASEPOINT_TABLE` and
            /// 4-stream GLV + w-NAF + Strauss engine into `ProjectivePoint`.
            #[doc(hidden)]
            #[derive(Copy, Clone, Debug)]
            pub struct GlvBackend;

            impl MulBackend<$curve> for GlvBackend {
                #[inline]
                fn mul_by_generator(k: &Scalar) -> ProjectivePoint {
                    mul_base_ct(k)
                }

                #[inline]
                fn mul_by_generator_vartime(k: &Scalar) -> ProjectivePoint {
                    mul_base_vartime(k)
                }

                #[inline]
                fn mul_by_generator_and_mul_add_vartime(
                    a: &Scalar,
                    b_scalar: &Scalar,
                    b_point: &ProjectivePoint,
                ) -> ProjectivePoint {
                    // `primeorder` convention: `a * G + b_scalar * b_point`.
                    double_mul_vartime(b_scalar, b_point, a)
                }
            }

            /// Sum scalar multiples of points. Empty arrays and slices give the identity.
            /// For nonempty inputs this uses the RustCrypto constant-time implementation.
            #[must_use]
            pub fn lincomb<T>(terms: &T) -> ProjectivePoint
            where
                T: AsRef<[(ProjectivePoint, Scalar)]> + ?Sized,
                ProjectivePoint: elliptic_curve::ops::LinearCombination<T>,
            {
                if terms.as_ref().is_empty() {
                    ProjectivePoint::IDENTITY
                } else {
                    <ProjectivePoint as elliptic_curve::ops::LinearCombination<T>>::lincomb(terms)
                }
            }

            /// Encode a public finite point as SEC 1 compact (`0x05 || x`) if its y is the
            /// smaller root. The identity has only the SEC 1 infinity encoding (`0x00`).
            #[must_use]
            pub fn encode_compact(point: &AffinePoint) -> Option<super::Sec1Point> {
                use elliptic_curve::sec1::ToCompactSec1Point;
                if bool::from(point.is_identity()) {
                    None
                } else {
                    point.to_compact_encoded_point().into_option()
                }
            }

            /// Encode a finite [`AffinePoint`] as compressed SEC1 (`0x02`/`0x03` + big-endian `x`).
            ///
            /// Returns `None` (`is_some == 0`) if `point` is [`AffinePoint::IDENTITY`] (which
            /// in SEC 1 §2.3.3 is represented by the 1-byte string `[0x00]`, available via
            /// `point.to_sec1_point(true)`).
            #[must_use]
            pub fn encode_compressed(point: &AffinePoint) -> CtOption<[u8; $compressed_len]> {
                let mut out = [0u8; $compressed_len];
                out[0] = u8::conditional_select(&0x02, &0x03, point.y_is_odd());
                out[1..].copy_from_slice(point.x().as_slice());
                CtOption::new(out, !point.is_identity())
            }

            /// Decode a compressed SEC1 point (`0x02` for even `y`, `0x03` for odd `y`,
            /// followed by canonical big-endian `x < p`).
            ///
            /// **Mandatory Point Validation:** Rejects invalid prefix tags, non-canonical
            /// `x >= p`, and off-curve `x` values where `x^3 + b` is non-square in `F_p`
            /// (preventing invalid-curve / twist subgroup attacks).
            #[must_use]
            pub fn decode_compressed(bytes: &[u8; $compressed_len]) -> CtOption<AffinePoint> {
                let tag = bytes[0];
                let is_even = tag.ct_eq(&0x02);
                let is_odd = tag.ct_eq(&0x03);
                let tag_ok = is_even | is_odd;

                let mut x_arr = [0u8; $field_len];
                x_arr.copy_from_slice(&bytes[1..]);
                let x_fb: FieldBytes = x_arr.into();

                let decompressed = decompress(&x_fb, is_odd);
                let pt = decompressed.unwrap_or(AffinePoint::IDENTITY);
                CtOption::new(pt, tag_ok & decompressed.is_some())
            }

            /// Lift a canonical `x` to the curve point `(x, y)` on `y^2 = x^3 + b` whose `y`
            /// has the requested parity, in constant time.
            ///
            /// Uses the inherent [`FieldElement::sqrt`] (fixed addition chain) on every
            /// backend, and returns the point through the validating
            /// `AffinePoint::from_coordinates`.
            fn decompress(x_bytes: &FieldBytes, y_is_odd: Choice) -> CtOption<AffinePoint> {
                FieldElement::from_bytes(x_bytes).and_then(|x| {
                    let rhs = x.square() * x + EQUATION_B;
                    rhs.sqrt().and_then(|y| {
                        let y = FieldElement::conditional_select(&y, &-y, y.is_odd() ^ y_is_odd);
                        AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
                    })
                })
            }

            /// Encode a finite [`AffinePoint`] as BIP-340 x-only bytes (big-endian `x`).
            ///
            /// Returns `None` (`is_some == 0`) if `point` is [`AffinePoint::IDENTITY`].
            /// Note that under BIP-340 convention, x-only bytes identify the unique curve
            /// point `(x, y)` with **even** `y` (`decode_xonly(&encode_xonly(&P))` returns
            /// `P` when `P.y` is even and `-P` when `P.y` is odd).
            #[must_use]
            pub fn encode_xonly(point: &AffinePoint) -> CtOption<[u8; $field_len]> {
                let mut out = [0u8; $field_len];
                out.copy_from_slice(point.x().as_slice());
                CtOption::new(out, !point.is_identity())
            }

            /// Decode a BIP-340 x-only point (canonical big-endian `x < p`), lifting to the
            /// unique curve point `(x, y)` on `y^2 = x^3 + b` with **even** `y`.
            ///
            /// **Mandatory Point Validation:** Rejects non-canonical `x >= p` and any `x`
            /// for which `x^3 + b` has no square root in `F_p`.
            #[must_use]
            pub fn decode_xonly(bytes: &[u8; $field_len]) -> CtOption<AffinePoint> {
                let x_fb: FieldBytes = (*bytes).into();
                decompress(&x_fb, Choice::from(0))
            }

            #[cfg(test)]
            mod tests {
                extern crate std;

                use super::*;
                use elliptic_curve::{ops::Reduce, point::DecompressPoint};
                use proptest::prelude::*;

                fn scalar(bytes: &[u8; $field_len]) -> Scalar {
                    <Scalar as Reduce<FieldBytes>>::reduce(&(*bytes).into())
                }

                /// Reference `k * G` through `primeorder`'s generic variable-base ladder, which
                /// shares neither the basepoint table nor [`CtProj`] with the code under test.
                fn reference_mul_base(k: &Scalar) -> AffinePoint {
                    (ProjectivePoint::GENERATOR * *k).to_affine()
                }

                fn lift(p: &AffinePoint) -> CtProj {
                    if bool::from(p.is_identity()) {
                        CtProj::IDENTITY
                    } else {
                        CtProj {
                            x: coord_fe(&p.x()),
                            y: coord_fe(&p.y()),
                            z: FieldElement::ONE,
                        }
                    }
                }

                /// Another representative of the same projective point (`Z != 1`).
                fn rescale(p: &CtProj, f: &FieldElement) -> CtProj {
                    CtProj {
                        x: p.x * *f,
                        y: p.y * *f,
                        z: p.z * *f,
                    }
                }

                /// Raw coordinates as the table lookup hands them over: `(0, 0)` plus the skip
                /// flag for the identity.
                fn raw(p: &AffinePoint) -> (FieldElement, FieldElement, Choice) {
                    if bool::from(p.is_identity()) {
                        (FieldElement::ZERO, FieldElement::ZERO, Choice::from(1))
                    } else {
                        (coord_fe(&p.x()), coord_fe(&p.y()), Choice::from(0))
                    }
                }

                fn check_formulas(p: &AffinePoint, q: &AffinePoint, f1: &FieldElement, f2: &FieldElement) {
                    let pp = ProjectivePoint::from(*p);
                    let qq = ProjectivePoint::from(*q);
                    let lp = rescale(&lift(p), f1);
                    let lq = rescale(&lift(q), f2);

                    assert_eq!(lp.to_affine(), *p);
                    assert_eq!(lp.add(&lq).to_affine(), (pp + qq).to_affine());
                    assert_eq!(lq.add(&lp).to_affine(), (pp + qq).to_affine());
                    assert_eq!(lp.double().to_affine(), Double::double(&pp).to_affine());

                    let (qx, qy, skip) = raw(q);
                    assert_eq!(lp.add_affine(&qx, &qy, skip).to_affine(), (pp + qq).to_affine());
                    // A set skip flag leaves the accumulator untouched whatever the operand is.
                    let kept = lp.add_affine(&qx, &qy, Choice::from(1));
                    assert_eq!((kept.x, kept.y, kept.z), (lp.x, lp.y, lp.z));
                }

                #[test]
                fn precomputed_tables_hold_the_expected_curve_points() {
                    // `BASEPOINT_TABLE[w][j] == (j + 1) * 2^(32 * w) * G`.
                    let mut base = ProjectivePoint::GENERATOR;
                    for window in &BASEPOINT_TABLE {
                        let mut multiple = base;
                        for (x, y) in window {
                            let entry = AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
                                .expect("table entry is on the curve");
                            assert_eq!(entry, multiple.to_affine());
                            multiple += base;
                        }
                        for _ in 0..32 {
                            base = Double::double(&base);
                        }
                    }

                    // `ODD_G_TABLE[i] == (2 * i + 1) * G` and `ODD_PHI_G_TABLE[i] == phi(ODD_G_TABLE[i])`.
                    let two_g = Double::double(&ProjectivePoint::GENERATOR);
                    let mut odd = ProjectivePoint::GENERATOR;
                    for (i, (x, y)) in ODD_G_TABLE.iter().enumerate() {
                        let entry = AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
                            .expect("odd-multiple entry is on the curve");
                        assert_eq!(entry, odd.to_affine());
                        let (px, py) = &ODD_PHI_G_TABLE[i];
                        let phi = AffinePoint::from_coordinates(&px.to_bytes(), &py.to_bytes())
                            .expect("endomorphism image is on the curve");
                        assert_eq!(phi, endomorphism_affine(&entry));
                        odd += two_g;
                    }
                }

                #[test]
                fn complete_formulas_handle_every_special_case() {
                    let g = AffinePoint::GENERATOR;
                    let two_g = Double::double(&ProjectivePoint::GENERATOR).to_affine();
                    let id = AffinePoint::IDENTITY;
                    let points = [g, -g, two_g, -two_g, id];
                    let f1 = FieldElement::from_u64(0x1234_5678_9abc_def1);
                    let f2 = -FieldElement::from_u64(3);
                    for p in &points {
                        for q in &points {
                            check_formulas(p, q, &FieldElement::ONE, &FieldElement::ONE);
                            check_formulas(p, q, &f1, &f2);
                        }
                    }
                    assert_eq!(CtProj::IDENTITY.to_affine(), id);
                    assert_eq!(CtProj::IDENTITY.double().to_affine(), id);
                }

                #[test]
                fn fixed_base_edge_scalars() {
                    let edge = [Scalar::ZERO, Scalar::ONE, -Scalar::ONE, -Scalar::from(2u64)];
                    let mut scalars = [Scalar::ZERO; 4 + 2 * $field_len];
                    scalars[..4].copy_from_slice(&edge);
                    // One non-zero radix-16 digit at a time, with both digit signs.
                    let mut power = Scalar::ONE;
                    for i in 0..$field_len {
                        scalars[4 + 2 * i] = power * Scalar::from(7u64);
                        scalars[5 + 2 * i] = power * Scalar::from(9u64);
                        power *= Scalar::from(256u64);
                    }
                    for k in &scalars {
                        let expected = reference_mul_base(k);
                        assert_eq!(mul_base_ct_affine(k), expected);
                        assert_eq!(mul_base_ct(k).to_affine(), expected);
                        assert_eq!(mul_base_vartime(k).to_affine(), expected);
                        // `k * G + P` for `P` in `{O, k * G, -(k * G), G}`.
                        assert_eq!(mul_base_ct_add_affine(k, &AffinePoint::IDENTITY), expected);
                        assert_eq!(
                            mul_base_ct_add_affine(k, &expected),
                            reference_mul_base(&(*k + *k))
                        );
                        assert_eq!(mul_base_ct_add_affine(k, &-expected), AffinePoint::IDENTITY);
                        assert_eq!(
                            mul_base_ct_add_affine(k, &AffinePoint::GENERATOR),
                            reference_mul_base(&(*k + Scalar::ONE))
                        );
                    }
                }

                #[test]
                fn decoders_agree_with_primeorder_decompression() {
                    // Small `x` values cover both squares and non-squares of `x^3 + 7`.
                    let mut on_curve = 0;
                    for i in 0u64..64 {
                        let x_fb = FieldElement::from_u64(i).to_bytes();
                        let x_bytes: [u8; $field_len] = x_fb.into();
                        for odd in [0u8, 1] {
                            let expected =
                                AffinePoint::decompress(&x_fb, Choice::from(odd)).into_option();
                            let mut sec1 = [0u8; $compressed_len];
                            sec1[0] = 0x02 + odd;
                            sec1[1..].copy_from_slice(&x_bytes);
                            assert_eq!(decode_compressed(&sec1).into_option(), expected);
                            if odd == 0 {
                                assert_eq!(decode_xonly(&x_bytes).into_option(), expected);
                            }
                            on_curve += usize::from(expected.is_some());
                        }
                    }
                    assert!(on_curve > 0 && on_curve < 128);

                    // Non-canonical `x >= p` and unknown tags are rejected.
                    let p_bytes: [u8; $field_len] = (-FieldElement::ONE).to_bytes().into();
                    let mut x_ge_p = p_bytes;
                    x_ge_p[$field_len - 1] += 1; // p
                    assert!(bool::from(decode_xonly(&x_ge_p).is_none()));
                    let g_x: [u8; $field_len] = AffinePoint::GENERATOR.x().into();
                    for tag in [0x00u8, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff] {
                        let mut sec1 = [0u8; $compressed_len];
                        sec1[0] = tag;
                        sec1[1..].copy_from_slice(&g_x);
                        assert!(bool::from(decode_compressed(&sec1).is_none()));
                    }
                }

                /// Another Jacobian representative of the same point: `(X f^2 : Y f^3 : f)`.
                fn jac(p: &AffinePoint, f: &FieldElement) -> VartimeJac {
                    if bool::from(p.is_identity()) {
                        return VartimeJac::INFINITY;
                    }
                    let f2 = f.square();
                    VartimeJac {
                        x: coord_fe(&p.x()) * f2,
                        y: coord_fe(&p.y()) * f2 * *f,
                        z: *f,
                        infinity: false,
                    }
                }

                fn jac_affine(p: &VartimeJac) -> AffinePoint {
                    p.to_projective().to_affine()
                }

                /// The variable-time Jacobian formulas branch explicitly on the inputs the plain
                /// formulas cannot handle (`P == Q`, `P == -Q`, an identity operand). They are
                /// checked here with operands whose `Z` is not one, which is the state of a
                /// Strauss accumulator when it meets a table entry.
                #[test]
                fn vartime_jacobian_formulas_handle_every_special_case() {
                    let g = AffinePoint::GENERATOR;
                    let two_g = Double::double(&ProjectivePoint::GENERATOR).to_affine();
                    let id = AffinePoint::IDENTITY;
                    let points = [g, -g, two_g, -two_g, id];
                    let one = FieldElement::ONE;
                    let f1 = FieldElement::from_u64(0x1234_5678_9abc_def1);
                    let f2 = -FieldElement::from_u64(3);
                    let scales = [(one, one), (f1, one), (one, f2), (f1, f2), (f2, f1), (f1, f1)];

                    for p in &points {
                        let pp = ProjectivePoint::from(*p);
                        for f in [one, f1, f2] {
                            assert_eq!(jac_affine(&jac(p, &f)), *p);
                            assert_eq!(
                                jac_affine(&jac(p, &f).double()),
                                Double::double(&pp).to_affine()
                            );
                        }
                        for q in &points {
                            let expected = (pp + ProjectivePoint::from(*q)).to_affine();
                            for (fp, fq) in &scales {
                                let jp = jac(p, fp);
                                assert_eq!(jac_affine(&jp.add_jac(&jac(q, fq))), expected);
                                if !bool::from(q.is_identity()) {
                                    let (qx, qy) = (coord_fe(&q.x()), coord_fe(&q.y()));
                                    assert_eq!(jac_affine(&jp.add_affine(&qx, &qy)), expected);
                                }
                            }
                        }
                    }
                }

                /// `2 * P + b * G` with `P = (d / 2) * G` and `b = +/-d`: after its one doubling
                /// the accumulator `2 * P` is the very table entry `d * G` that the generator
                /// stream adds next (or its negative), and its `Z` is no longer one.
                #[test]
                fn lincomb_accumulator_meets_table_entry() {
                    let two = Scalar::from(2u64);
                    let half = two.invert().expect("2 is invertible modulo the group order");
                    for d in [1u64, 3, 5, 7, 9, 11, 13, 15] {
                        let d = Scalar::from(d);
                        let p = reference_mul_base(&(d * half));
                        for b in [d, -d] {
                            let expected = reference_mul_base(&(d + b));
                            assert_eq!(double_mul_affine_vartime(&two, &p, &b).to_affine(), expected);
                            assert_eq!(
                                double_mul_vartime(&two, &ProjectivePoint::from(p), &b).to_affine(),
                                expected
                            );
                            #[cfg(feature = "schnorr")]
                            {
                                let g = AffinePoint::GENERATOR;
                                assert_eq!(
                                    jac_affine(&lincomb_multi_affine_vartime_jac(&[(two, p), (b, g)])),
                                    expected
                                );
                                assert_eq!(
                                    jac_affine(&lincomb_two_affine_vartime_jac(&two, &p, &b, &g)),
                                    expected
                                );
                                // The verification equation `R = (-e) * P + s * G` with these
                                // inputs: accepted exactly when `R` is finite with even `y`.
                                let accepts = !bool::from(expected.is_identity())
                                    && !bool::from(expected.y_is_odd());
                                assert_eq!(
                                    verify_schnorr_lincomb_vartime(
                                        &two,
                                        &p,
                                        &b,
                                        &coord_fe(&expected.x())
                                    ),
                                    accepts
                                );
                            }
                        }
                    }
                }

                proptest! {
                    #![proptest_config(ProptestConfig::with_cases(48))]

                    #[test]
                    fn formulas_match_primeorder(
                        a in any::<[u8; $field_len]>(),
                        b in any::<[u8; $field_len]>(),
                        f in any::<[u8; $field_len]>(),
                    ) {
                        let p = reference_mul_base(&scalar(&a));
                        let q = reference_mul_base(&scalar(&b));
                        let mut f1 = FieldElement::reduce_bytes(&f);
                        f1.conditional_assign(&FieldElement::ONE, f1.is_zero());
                        let f2 = f1.square() + FieldElement::ONE;
                        let f2 = FieldElement::conditional_select(&f2, &FieldElement::ONE, f2.is_zero());
                        check_formulas(&p, &q, &f1, &f2);
                        check_formulas(&p, &p, &f1, &f2);
                        check_formulas(&p, &-p, &f2, &f1);
                        check_formulas(&AffinePoint::IDENTITY, &q, &f1, &f2);
                    }

                    #[test]
                    fn fixed_base_matches_primeorder(
                        k in any::<[u8; $field_len]>(),
                        t in any::<[u8; $field_len]>(),
                    ) {
                        let k = scalar(&k);
                        let expected = reference_mul_base(&k);
                        prop_assert_eq!(mul_base_ct_affine(&k), expected);
                        prop_assert_eq!(mul_base_ct(&k).to_affine(), expected);
                        prop_assert_eq!(mul_base_vartime(&k).to_affine(), expected);

                        let p = reference_mul_base(&scalar(&t));
                        prop_assert_eq!(
                            mul_base_ct_add_affine(&k, &p),
                            (ProjectivePoint::from(expected) + ProjectivePoint::from(p)).to_affine()
                        );
                    }

                    #[test]
                    fn variable_base_entry_points_agree(
                        k in any::<[u8; $field_len]>(),
                        t in any::<[u8; $field_len]>(),
                    ) {
                        let k = scalar(&k);
                        let p = reference_mul_base(&scalar(&t));
                        let expected = (ProjectivePoint::from(p) * k).to_affine();
                        prop_assert_eq!(mul_ct_affine(&p, &k).to_affine(), expected);
                        prop_assert_eq!(mul_ct(&ProjectivePoint::from(p), &k).to_affine(), expected);
                        prop_assert_eq!(
                            mul_ct_affine(&AffinePoint::IDENTITY, &k).to_affine(),
                            AffinePoint::IDENTITY
                        );
                    }

                    #[test]
                    fn exact_fallback_matches_fast_lincomb(
                        a in any::<[u8; $field_len]>(),
                        b in any::<[u8; $field_len]>(),
                        s in any::<[u8; $field_len]>(),
                        t in any::<[u8; $field_len]>(),
                    ) {
                        let (a, b) = (scalar(&a), scalar(&b));
                        let p = reference_mul_base(&scalar(&s));
                        let q = reference_mul_base(&scalar(&t));
                        let expected = (ProjectivePoint::from(p) * a + ProjectivePoint::from(q) * b)
                            .to_affine();
                        #[cfg(feature = "schnorr")]
                        prop_assert_eq!(
                            lincomb_two_affine_vartime_jac(&a, &p, &b, &q).to_projective().to_affine(),
                            expected
                        );
                        prop_assert_eq!(
                            lincomb_complete(&[(a, p), (b, q)]).to_projective().to_affine(),
                            expected
                        );
                    }

                    /// Shared-doubling Strauss passes against `primeorder`, across pass
                    /// boundaries and with repeated, negated, zero and identity terms.
                    #[cfg(feature = "schnorr")]
                    #[test]
                    fn multi_term_strauss_matches_primeorder(
                        seeds in proptest::collection::vec(
                            (any::<[u8; $field_len]>(), any::<[u8; $field_len]>(), 0u8..8),
                            0..(2 * STRAUSS_POINTS + 3),
                        ),
                    ) {
                        let mut terms = std::vec::Vec::new();
                        for (k, t, kind) in &seeds {
                            let k = scalar(k);
                            let p = reference_mul_base(&scalar(t));
                            match kind {
                                // `k * P - k * P`, a repeated term, and degenerate terms.
                                0 => {
                                    terms.push((k, p));
                                    terms.push((-k, p));
                                }
                                1 => {
                                    terms.push((k, p));
                                    terms.push((k, p));
                                }
                                2 => terms.push((Scalar::ZERO, p)),
                                3 => terms.push((k, AffinePoint::IDENTITY)),
                                4 => terms.push((k, -p)),
                                _ => terms.push((k, p)),
                            }
                        }
                        let mut expected = ProjectivePoint::IDENTITY;
                        for (k, p) in &terms {
                            expected += ProjectivePoint::from(*p) * *k;
                        }
                        prop_assert_eq!(
                            lincomb_multi_affine_vartime_jac(&terms).to_projective().to_affine(),
                            expected.to_affine()
                        );
                        prop_assert_eq!(
                            lincomb_complete(&terms).to_projective().to_affine(),
                            expected.to_affine()
                        );
                    }
                }
            }
        }

        pub use ops_impl::{
            GlvBackend, decode_compressed, decode_xonly, double_mul_affine_vartime,
            double_mul_vartime, encode_compact, encode_compressed, encode_xonly, lincomb,
            mul_base_ct, mul_base_ct_affine, mul_ct, mul_ct_affine,
        };
        #[allow(unused_imports)]
        pub(crate) use ops_impl::coord_fe;
        // Curves without a MuSig2 or BIP-340 module (`bk383`, `bk511`) leave some of these unused.
        #[cfg(feature = "musig2")]
        #[allow(unused_imports)]
        pub(crate) use ops_impl::lincomb_two_affine_vartime_jac;
        #[cfg(feature = "schnorr")]
        #[allow(unused_imports)]
        pub(crate) use ops_impl::{
            STRAUSS_POINTS, VartimeJac, lincomb_multi_affine_vartime_jac, mul_base_ct_add_affine,
            mul_base_vartime_jac, verify_schnorr_lincomb_vartime,
        };
        // `bip-bk-schnorr` verification (`bk383`, `bk511`) compares `R'` in Jacobian form itself.
        #[cfg(feature = "schnorr")]
        #[allow(unused_imports)]
        pub(crate) use ops_impl::double_mul_affine_vartime_jac;
    };
}

pub(crate) use impl_curve_ops;
