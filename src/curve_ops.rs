//! Shared compile-time basepoint table generation, constant-time GLV multiplication,
//! variable-time 4-stream GLV + wNAF + Strauss multi-scalar multiplication, and
//! SEC1 / BIP-340 x-only point encoding macros instantiated for `finney384` and `finney512`.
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
                AffinePoint, BETA, FieldBytes, FieldElement, GENERATOR_X, GENERATOR_Y,
                ProjectivePoint, Scalar, endomorphism_projective, glv::decompose_scalar, $curve,
                $uint,
            };
            use elliptic_curve::{
                ops::Double,
                point::{AffineCoordinates, DecompressPoint},
                scalar::IsHigh,
                subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
            };
            use primeorder::{LookupTable, MulBackend, Radix16Decomposition, Radix16Digits};

            /// Number of 8-nibble-spaced (32-bit) radix-16 windows in the compile-time
            /// basepoint table (`($field_len / 4) + 1`: 13 windows = 9.9 KiB for Finney-384,
            /// 17 windows = 17.4 KiB for Finney-512, fitting inside L1 data cache).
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

            /// Constant-time signed lookup into an 8-entry affine window (`digit in -8..=8`).
            ///
            /// Scans all 8 entries unconditionally using [`subtle::ConstantTimeEq`] and
            /// [`subtle::ConditionallySelectable`] — no secret-dependent branches or array
            /// indices. `core::hint::black_box` wraps the arithmetic sign mask so LLVM cannot
            /// convert two's-complement magnitude extraction into a branch, complementing
            /// `subtle::Choice`'s internal `black_box` optimization barrier.
            #[allow(clippy::cast_sign_loss)]
            #[inline]
            fn select_window_ct(
                window: &[(FieldElement, FieldElement); 8],
                digit: i8,
            ) -> AffinePoint {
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

                // When `digit == 0`, `(x, y) == (0, 0)` fails `y^2 == x^3 + 7`, so
                // `from_coordinates` yields `is_some = Choice(0)` and `unwrap_or` selects
                // `AffinePoint::IDENTITY` branchlessly via `ConditionallySelectable`.
                AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
                    .unwrap_or(AffinePoint::IDENTITY)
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

                /// Normalize to [`ProjectivePoint`] using a single variable-time field inversion.
                #[inline]
                pub(crate) fn to_projective(self) -> ProjectivePoint {
                    if self.infinity {
                        return ProjectivePoint::IDENTITY;
                    }
                    let Some(z_inv) = self.z.invert_vartime_fast().into_option() else {
                        return ProjectivePoint::IDENTITY;
                    };
                    let z_inv2 = z_inv.square();
                    let z_inv3 = z_inv2 * z_inv;
                    let ax = self.x * z_inv2;
                    let ay = self.y * z_inv3;
                    AffinePoint::from_coordinates(&ax.to_bytes(), &ay.to_bytes())
                        .into_option()
                        .map_or(ProjectivePoint::IDENTITY, ProjectivePoint::from)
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

            /// Constant-time fixed-base scalar multiplication `k * G`.
            ///
            /// # Constant-Time Properties
            /// - Decomposes `k` into fixed-length signed radix-16 digits (`[-8, 8]`).
            /// - Scans every entry of each 8-point window in `BASEPOINT_TABLE` with
            ///   `subtle` conditional selection and an explicit `black_box` sign mask.
            /// - Routes the 8 nibbles of each 32-bit group into 8 projective accumulators
            ///   and combines them via 7 fixed 4-doubling Horner steps using `primeorder`'s
            ///   complete `a = 0` formulas (`Renes-Costello-Batina 2015`, Algorithms 7–9).
            #[must_use]
            pub fn mul_base_ct(k: &Scalar) -> ProjectivePoint {
                let digits = Radix16Decomposition::<Radix16Digits<$curve>>::new(k);
                let mut acc = [ProjectivePoint::IDENTITY; 8];
                acc[0] = ProjectivePoint::from(select_window_ct(
                    &BASEPOINT_TABLE[$field_len / 4],
                    digits[$field_len * 2],
                ));

                for w in (0..($field_len / 4)).rev() {
                    let window = &BASEPOINT_TABLE[w];
                    for r in 0..8 {
                        acc[r] += select_window_ct(window, digits[w * 8 + r]);
                    }
                }

                let mut sum = acc[7];
                for r in (0..7).rev() {
                    for _ in 0..4 {
                        sum = Double::double(&sum);
                    }
                    sum += acc[r];
                }
                sum
            }

            /// Variable-time fixed-base scalar multiplication `k * G` returning [`VartimeJac`].
            #[must_use]
            pub(crate) fn mul_base_vartime_jac(k: &Scalar) -> VartimeJac {
                let digits = Radix16Decomposition::<Radix16Digits<$curve>>::new(k);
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
            #[must_use]
            pub fn mul_ct(point: &ProjectivePoint, k: &Scalar) -> ProjectivePoint {
                let (r1, r2) = decompose_scalar(k);
                let r1_neg = r1.is_high();
                let r2_neg = r2.is_high();

                let r1_abs = Scalar::conditional_select(&r1, &-r1, r1_neg);
                let r2_abs = Scalar::conditional_select(&r2, &-r2, r2_neg);

                let p1 = ProjectivePoint::conditional_select(point, &-(*point), r1_neg);
                let p_phi = endomorphism_projective(point);
                let p2 = ProjectivePoint::conditional_select(&p_phi, &-p_phi, r2_neg);

                let table1 = LookupTable::new(p1);
                let table2 = LookupTable::new(p2);

                let digits1 = Radix16Decomposition::<Radix16Digits<$curve>>::new(&r1_abs);
                let digits2 = Radix16Decomposition::<Radix16Digits<$curve>>::new(&r2_abs);

                let mut acc =
                    table1.select(digits1[$half_nibbles]) + table2.select(digits2[$half_nibbles]);
                for i in (0..$half_nibbles).rev() {
                    for _ in 0..4 {
                        acc = Double::double(&acc);
                    }
                    acc += table1.select(digits1[i]);
                    acc += table2.select(digits2[i]);
                }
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
            fn build_odd_affine_table(
                px: FieldElement,
                py: FieldElement,
            ) -> [(FieldElement, FieldElement); 8] {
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

                let mut inv_acc = prefix[6]
                    .invert_vartime_fast()
                    .into_option()
                    .expect("odd multiples 3P..=15P of prime-order point are finite");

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
                tbl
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

                let px = FieldElement::from_bytes(&p.x())
                    .into_option()
                    .expect("non-identity AffinePoint has canonical x");
                let py = FieldElement::from_bytes(&p.y())
                    .into_option()
                    .expect("non-identity AffinePoint has canonical y");

                let tbl_p1 = build_odd_affine_table(px, py);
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

            /// Variable-time two-variable-point linear combination `a * P + b * Q` in Jacobian
            /// coordinates using 4-stream GLV + width-5 w-NAF + Strauss interleaving.
            ///
            /// Used by zero-`alloc` Schnorr batch verification and MuSig2 nonce/partial-sig ops.
            #[cfg(feature = "schnorr")]
            #[must_use]
            pub(crate) fn lincomb_two_affine_vartime_jac(
                a: &Scalar,
                p: &AffinePoint,
                b: &Scalar,
                q: &AffinePoint,
            ) -> VartimeJac {
                let p_active = !bool::from(a.is_zero()) && !bool::from(p.is_identity());
                let q_active = !bool::from(b.is_zero()) && !bool::from(q.is_identity());
                if !p_active && !q_active {
                    return VartimeJac::INFINITY;
                }

                let (w_a1, w_a2, l_a1, l_a2, a1_neg, a2_neg, tbl_p1, tbl_p2) = if p_active {
                    let (a1_sc, a2_sc) = decompose_scalar(a);
                    let n1 = bool::from(a1_sc.is_high());
                    let n2 = bool::from(a2_sc.is_high());
                    let u1 = (if n1 { -a1_sc } else { a1_sc }).to_canonical();
                    let u2 = (if n2 { -a2_sc } else { a2_sc }).to_canonical();
                    let (wa1, la1) = encode_wnaf5(u1);
                    let (wa2, la2) = encode_wnaf5(u2);
                    let px = FieldElement::from_bytes(&p.x())
                        .into_option()
                        .expect("non-identity AffinePoint has canonical x");
                    let py = FieldElement::from_bytes(&p.y())
                        .into_option()
                        .expect("non-identity AffinePoint has canonical y");
                    let t1 = build_odd_affine_table(px, py);
                    let mut t2 = [(FieldElement::ZERO, FieldElement::ZERO); 8];
                    if la2 > 0 {
                        let mut i = 0usize;
                        while i < 8 {
                            t2[i] = (t1[i].0 * BETA, t1[i].1);
                            i += 1;
                        }
                    }
                    (wa1, wa2, la1, la2, n1, n2, t1, t2)
                } else {
                    (
                        [0i8; $wnaf_buf_len],
                        [0i8; $wnaf_buf_len],
                        0usize,
                        0usize,
                        false,
                        false,
                        [(FieldElement::ZERO, FieldElement::ZERO); 8],
                        [(FieldElement::ZERO, FieldElement::ZERO); 8],
                    )
                };

                let (w_b1, w_b2, l_b1, l_b2, b1_neg, b2_neg, tbl_q1, tbl_q2) = if q_active {
                    let (b1_sc, b2_sc) = decompose_scalar(b);
                    let n1 = bool::from(b1_sc.is_high());
                    let n2 = bool::from(b2_sc.is_high());
                    let u1 = (if n1 { -b1_sc } else { b1_sc }).to_canonical();
                    let u2 = (if n2 { -b2_sc } else { b2_sc }).to_canonical();
                    let (wb1, lb1) = encode_wnaf5(u1);
                    let (wb2, lb2) = encode_wnaf5(u2);
                    let qx = FieldElement::from_bytes(&q.x())
                        .into_option()
                        .expect("non-identity AffinePoint has canonical x");
                    let qy = FieldElement::from_bytes(&q.y())
                        .into_option()
                        .expect("non-identity AffinePoint has canonical y");
                    let t1 = build_odd_affine_table(qx, qy);
                    let mut t2 = [(FieldElement::ZERO, FieldElement::ZERO); 8];
                    if lb2 > 0 {
                        let mut i = 0usize;
                        while i < 8 {
                            t2[i] = (t1[i].0 * BETA, t1[i].1);
                            i += 1;
                        }
                    }
                    (wb1, wb2, lb1, lb2, n1, n2, t1, t2)
                } else {
                    (
                        [0i8; $wnaf_buf_len],
                        [0i8; $wnaf_buf_len],
                        0usize,
                        0usize,
                        false,
                        false,
                        [(FieldElement::ZERO, FieldElement::ZERO); 8],
                        [(FieldElement::ZERO, FieldElement::ZERO); 8],
                    )
                };

                let max_len = l_a1.max(l_a2).max(l_b1).max(l_b2);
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
                        add_wnaf_affine(&mut acc, &tbl_q1, b1_neg, d3);
                        add_wnaf_affine(&mut acc, &tbl_q2, b2_neg, d4);
                        started = true;
                    }
                }
                acc
            }

            /// Fast BIP-340-style Schnorr verification check on `R = minus_e * P + s * G`:
            /// checks `R != O` and `R.X == r * R.Z^2` directly in Jacobian coordinates *before*
            /// inverting `R.Z` to check even `y` (rejecting invalid signatures with zero final
            /// field inversions).
            #[cfg(feature = "schnorr")]
            #[must_use]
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
            /// `x >= p`, and off-curve `x` values where `x^3 + 7` is non-square in `F_p`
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

                let decompressed = AffinePoint::decompress(&x_fb, is_odd);
                let pt = decompressed.unwrap_or(AffinePoint::IDENTITY);
                CtOption::new(pt, tag_ok & decompressed.is_some())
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
            /// unique curve point `(x, y)` on `y^2 = x^3 + 7` with **even** `y`.
            ///
            /// **Mandatory Point Validation:** Rejects non-canonical `x >= p` and any `x`
            /// for which `x^3 + 7` has no square root in `F_p`.
            #[must_use]
            pub fn decode_xonly(bytes: &[u8; $field_len]) -> CtOption<AffinePoint> {
                let x_fb: FieldBytes = (*bytes).into();
                AffinePoint::decompress(&x_fb, Choice::from(0))
            }
        }

        pub use ops_impl::{
            GlvBackend, decode_compressed, decode_xonly, double_mul_affine_vartime,
            double_mul_vartime, encode_compressed, encode_xonly, mul_base_ct, mul_ct,
        };
        #[cfg(feature = "schnorr")]
        pub(crate) use ops_impl::{
            VartimeJac, lincomb_two_affine_vartime_jac, mul_base_vartime_jac,
            verify_schnorr_lincomb_vartime,
        };
    };
}

pub(crate) use impl_curve_ops;
