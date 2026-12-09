//! BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`) uniform curve-point encoding and
//! x-only v2 transport ECDH instantiated for [`crate::secp384k1::ellswift`] (`96`-byte pubkeys,
//! `SHA-384`) and [`crate::secp512k1::ellswift`] (`128`-byte pubkeys, `SHA-512`), plus
//! `finney384` / `finney512` under `--features finney`.
//!
//! # Mathematical Preconditions
//!
//! Shallue–van de Woestijne / SwiftEC encoding on `y^2 = x^3 + b` requires `a = 0`, `p == 1 (mod 3)`,
//! and `p == 3 (mod 4)` (`p == 7 mod 12`), with `MINUS_3_SQRT = (-3)^((p + 1) / 4) mod p`. Both
//! `secp384k1` (`b = 10`, `p = 2^384 - 25,454,517`) and `secp512k1` (`b = 3`, `p = 2^512 - 115,401,765`),
//! as well as `finney384` and `finney512` (`b = 7`), satisfy `p == 7 (mod 12)` out of the box.
//!
//! # Interoperability & Specification Status
//!
//! - **Core `XSwiftEC` decoding (`EllSwiftPubKey::decode_xonly`, `EllSwiftPubKey::decode_point`)
//!   and 8-case `XSwiftECInv` (`xswiftec_inv`):** **Tag-free pure `F_p` BIP-324 algebra**
//!   (`MINUS_3_SQRT = (-3)^((p+1)/4) mod p`), verified live against `callebtc/secp384k1` and
//!   `callebtc/libsecp512k1` on the default curves.
//! - **BIP-324 v2 XDH tag (`XDH_TAG`) and deterministic encoding PRNG tag (`CREATE_TAG_DRAFT`):**
//!   On `secp384k1` and `secp512k1`, `XDH_TAG` is the upstream C tag
//!   (`"bip324_ellswift_xonly_ecdh_384"` / `"bip324_ellswift_xonly_ecdh_512"`), while BIP-324 leaves
//!   rejection-sampling PRNG derivation implementation-defined (`CREATE_TAG_DRAFT`). On `finney384`
//!   and `finney512`, both tags are draft conventions (see each curve's `HASH_TAGS_STATUS`).

macro_rules! impl_ellswift {
    (
        hasher: $hasher:ty,
        field_bytes_len: $field_len:expr,
        ellswift_bytes_len: $ell_len:expr,
        hash_tags_status: $hash_tags_status:expr,
        create_tag: $create_tag:expr,
        xdh_tag: $xdh_tag:expr
    ) => {
        use super::{
            AffinePoint, EQUATION_B, FieldBytes, FieldElement, MINUS_3_SQRT, NonZeroScalar,
            coord_fe, mul_base_ct_affine, mul_ct_affine,
        };
        use elliptic_curve::{
            point::AffineCoordinates,
            rand_core::TryCryptoRng,
            subtle::{Choice, ConditionallySelectable},
            zeroize::Zeroize,
        };
        use sha2::Digest;

        /// Status of the core tag-free BIP-324 `XSwiftEC` / `XSwiftECInv` algebraic codec.
        pub const CODEC_SPEC_STATUS: &str =
            "pure-algebraic-bip324 (tag-free; MINUS_3_SQRT = (-3)^((p+1)/4) mod p)";

        /// Provenance and interoperability status of [`XDH_TAG`] and [`CREATE_TAG_DRAFT`].
        pub const HASH_TAGS_STATUS: &str = $hash_tags_status;

        /// Tagged-hash domain string used by this crate's deterministic ElligatorSwift encoding
        /// PRNG (BIP-324 leaves encoding randomness derivation implementation-defined).
        pub const CREATE_TAG_DRAFT: &str = $create_tag;

        /// Tagged-hash domain string used by directional BIP-324 v2 x-only ECDH (see [`HASH_TAGS_STATUS`]).
        pub const XDH_TAG: &str = $xdh_tag;

        /// Alias for [`XDH_TAG`].
        pub const XDH_TAG_DRAFT: &str = XDH_TAG;

        /// Serialized ElligatorSwift public-key length (`96` bytes for 384-bit; `128` bytes for 512-bit).
        pub const BYTE_SIZE: usize = $ell_len;

        const HALF: FieldElement = FieldElement::ONE.double().const_invert();
        const C1: FieldElement = FieldElement::ONE.sub(&MINUS_3_SQRT).multiply(&HALF);
        const C2: FieldElement = FieldElement::ONE.add(&MINUS_3_SQRT).multiply(&HALF);

        #[inline]
        fn tagged_hash(tag: &[u8]) -> $hasher {
            let h = <$hasher>::digest(tag);
            let mut st = <$hasher>::new();
            st.update(&h);
            st.update(&h);
            st
        }

        #[inline]
        fn is_valid_curve_x(x: &FieldElement) -> bool {
            let rhs = x.square() * (*x) + EQUATION_B;
            bool::from(rhs.sqrt().is_some())
        }

        #[inline]
        fn lift_even_ct(x: FieldElement) -> (Choice, FieldElement) {
            let y_opt = (x.square() * x + EQUATION_B).sqrt();
            let ok = y_opt.is_some();
            let y0 = y_opt.unwrap_or(FieldElement::ZERO);
            let y_even = FieldElement::conditional_select(&y0, &-y0, y0.is_odd());
            (ok, y_even)
        }

        /// BIP-324 `XSwiftEC(u, t)` executed in **constant time**, returning `(x, even_y)` on
        /// `y^2 = x^3 + b`.
        #[must_use]
        fn xswiftec_ct(mut u: FieldElement, mut t: FieldElement) -> (FieldElement, FieldElement) {
            u = FieldElement::conditional_select(&u, &FieldElement::ONE, u.is_zero());
            t = FieldElement::conditional_select(&t, &FieldElement::ONE, t.is_zero());

            let u3_plus_b = u.square() * u + EQUATION_B;
            let t2_init = t.square();
            let is_deg = (u3_plus_b + t2_init).is_zero();
            t = FieldElement::conditional_select(&t, &t.double(), is_deg);
            let t2 = t.square();

            // Simultaneous constant-time inversion of `2 * t` and `MINUS_3_SQRT * u` (both non-zero).
            let two_t = t.double();
            let c0_u = MINUS_3_SQRT * u;
            let prod_inv = (two_t * c0_u).invert().unwrap_or(FieldElement::ONE);
            let inv_2t = prod_inv * c0_u;
            let inv_c0u = prod_inv * two_t;

            let cap_x = (u3_plus_b - t2) * inv_2t;
            // `cap_x + t == (u^3 + b + t^2) / (2 * t) != 0` is guaranteed by the doubling check above.
            let cap_y = (cap_x + t) * inv_c0u;
            let inv_cap_y = cap_y.invert().unwrap_or(FieldElement::ONE);

            let x1 = u + cap_y.square().double().double();
            let x_over_y = cap_x * inv_cap_y;
            let x2 = (-x_over_y - u) * HALF;
            let x3 = (x_over_y - u) * HALF;

            let (ok1, y1) = lift_even_ct(x1);
            let (ok2, y2) = lift_even_ct(x2);
            let (_ok3, y3) = lift_even_ct(x3);

            // Reverse-priority branchless selection: `x1` wins if valid, else `x2`, else `x3`
            // (Shallue–van de Woestijne guarantees at least one of `{x1, x2, x3}` is valid).
            let mut sel_x = x3;
            let mut sel_y = y3;
            sel_x.conditional_assign(&x2, ok2);
            sel_y.conditional_assign(&y2, ok2);
            sel_x.conditional_assign(&x1, ok1);
            sel_y.conditional_assign(&y1, ok1);
            (sel_x, sel_y)
        }

        /// BIP-324 `XSwiftECInv(x, u, case)` (`case in 0..8`): given a valid curve x-coordinate
        /// `x` and non-zero `u in F_p`, returns `Some(t)` such that `XSwiftEC(u, t) == x` for the
        /// selected preimage branch, or `None` if that branch has no preimage for `(x, u)`.
        #[must_use]
        pub fn xswiftec_inv(x: &FieldElement, u: &FieldElement, case: u8) -> Option<FieldElement> {
            if case >= 8 || bool::from(u.is_zero()) {
                return None;
            }

            let (v, s) = if (case & 2) == 0 {
                let neg_x_minus_u = -(*x) - (*u);
                if is_valid_curve_x(&neg_x_minus_u) {
                    return None;
                }
                let v = *x;
                let denom = u.square() + (*u) * v + v.square();
                let denom_inv = denom.invert_vartime_fast().into_option()?;
                let u3_plus_b = u.square() * (*u) + EQUATION_B;
                let s = -(u3_plus_b * denom_inv);
                (v, s)
            } else {
                let s = *x - *u;
                if bool::from(s.is_zero()) {
                    return None;
                }
                let u2 = u.square();
                let u3_plus_b = u2 * (*u) + EQUATION_B;
                let four_u3_b = u3_plus_b.double().double();
                let three_s_u2 = (s.double() + s) * u2;
                let disc = -(s * (four_u3_b + three_s_u2));
                let r = disc.sqrt().into_option()?;
                if (case & 1) == 1 && bool::from(r.is_zero()) {
                    return None;
                }
                let s_inv = s.invert_vartime_fast().into_option()?;
                let v = (-(*u) + r * s_inv) * HALF;
                (v, s)
            };

            let w = s.sqrt().into_option()?;
            let t = match case & 5 {
                0 => -(w * ((*u) * C1 + v)),
                1 => w * ((*u) * C2 + v),
                4 => w * ((*u) * C1 + v),
                5 => -(w * ((*u) * C2 + v)),
                _ => return None,
            };
            Some(t)
        }

        /// Uniformly distributed `2 * FIELD_LEN`-byte ElligatorSwift public-key encoding (`u || t`).
        ///
        /// Every possible byte array of length [`BYTE_SIZE`] (`96` or `128` bytes) decodes to a
        /// valid on-curve point via [`Self::decode_point`].
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub struct EllSwiftPubKey([u8; $ell_len]);

        impl EllSwiftPubKey {
            /// Encoded byte length (`96` for 384-bit curves; `128` for 512-bit curves).
            pub const BYTE_SIZE: usize = $ell_len;

            /// Wrap an existing `u || t` byte array (all `2^(8 * BYTE_SIZE)` byte arrays are valid).
            #[inline]
            #[must_use]
            pub const fn from_bytes(bytes: [u8; $ell_len]) -> Self {
                Self(bytes)
            }

            /// Wrap a slice of length [`Self::BYTE_SIZE`].
            #[inline]
            #[must_use]
            pub fn from_slice(slice: &[u8]) -> Option<Self> {
                let arr = <[u8; $ell_len]>::try_from(slice).ok()?;
                Some(Self(arr))
            }

            /// Return the `u || t` byte array.
            #[inline]
            #[must_use]
            pub const fn to_bytes(&self) -> [u8; $ell_len] {
                self.0
            }

            /// Borrow the `u || t` byte array.
            #[inline]
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $ell_len] {
                &self.0
            }

            /// Decode `(u || t)` in **constant time** to the unique curve [`AffinePoint`] `(x, y)`
            /// with **even** `y` (`XSwiftEC(u mod p, t mod p)`).
            ///
            /// # Panics
            /// Never for a correct field implementation. `XSwiftEC` is complete: the product
            /// `g(x_1) * g(x_2) * g(x_3)` of the three candidates is a non-zero square, so an odd
            /// number of them (at least one) lies on the curve. This is the one `expect` in the
            /// crate: the alternatives would be to hand a key-agreement caller a substitute
            /// point, which fails open, or to make every infallible decoding API fallible for a
            /// case that cannot occur. Decoding is compared against an independent `num-bigint`
            /// oracle (including the degenerate `u`, `t` inputs) in `tests/suite/protocols.rs`.
            #[must_use]
            #[allow(clippy::expect_used)]
            pub fn decode_point(&self) -> AffinePoint {
                let mut u_bytes = [0u8; $field_len];
                let mut t_bytes = [0u8; $field_len];
                u_bytes.copy_from_slice(&self.0[..$field_len]);
                t_bytes.copy_from_slice(&self.0[$field_len..]);

                let u = FieldElement::reduce_bytes(&u_bytes);
                let t = FieldElement::reduce_bytes(&t_bytes);
                let (x, y_even) = xswiftec_ct(u, t);
                AffinePoint::from_coordinates(&x.to_bytes(), &y_even.to_bytes())
                    .into_option()
                    .expect("XSwiftEC always produces a valid on-curve coordinate")
            }

            /// Decode `(u || t)` in **constant time** to canonical big-endian x-only bytes (`48` or `64` bytes).
            #[must_use]
            pub fn decode_xonly(&self) -> [u8; $field_len] {
                let mut u_bytes = [0u8; $field_len];
                let mut t_bytes = [0u8; $field_len];
                u_bytes.copy_from_slice(&self.0[..$field_len]);
                t_bytes.copy_from_slice(&self.0[$field_len..]);

                let u = FieldElement::reduce_bytes(&u_bytes);
                let t = FieldElement::reduce_bytes(&t_bytes);
                let (x, _y_even) = xswiftec_ct(u, t);
                let mut out = [0u8; $field_len];
                out.copy_from_slice(x.to_bytes().as_slice());
                out
            }

            /// Deterministically encode a valid curve [`AffinePoint`] using `aux_rand` and
            /// [`CREATE_TAG_DRAFT`] (**draft `finneycurves-rs`** PRNG convention).
            ///
            /// Returns `None` only if `point` is [`AffinePoint::IDENTITY`].
            #[must_use]
            pub fn encode_point_with_aux(
                point: &AffinePoint,
                aux_rand: &[u8; $field_len],
            ) -> Option<Self> {
                if bool::from(point.is_identity()) {
                    return None;
                }
                let x = FieldElement::from_bytes(&point.x()).into_option()?;
                let mut h = tagged_hash(CREATE_TAG_DRAFT.as_bytes());
                h.update(&[0x00]); // domain byte: public-point encoding
                h.update(point.x().as_slice());
                h.update(aux_rand);
                let prng_seed = h.finalize();
                Some(encode_x_from_seed(&x, prng_seed.as_slice()))
            }

            /// Encode a finite [`AffinePoint`] using fresh randomness from `rng`.
            ///
            /// # Errors
            /// Returns `Err` if `rng` fails; returns `Ok(None)` if `point` is `IDENTITY`.
            pub fn try_encode_point_with_rng<R: TryCryptoRng + ?Sized>(
                point: &AffinePoint,
                rng: &mut R,
            ) -> Result<Option<Self>, R::Error> {
                let mut aux = [0u8; $field_len];
                rng.try_fill_bytes(&mut aux)?;
                let res = Self::encode_point_with_aux(point, &aux);
                aux.zeroize();
                Ok(res)
            }

            /// Deterministically create an [`EllSwiftPubKey`] from `secret` and `aux_rand` using
            /// [`CREATE_TAG_DRAFT`] (**draft `finneycurves-rs`** PRNG convention).
            ///
            /// **Constant-Time Note:** Computes `P = secret * G` on the constant-time fixed-base
            /// path and finalizes/wipes the secret-bearing hash state into a public-encoding PRNG
            /// seed *before* entering variable-time `xswiftec_inv` rejection sampling on public `P.x`.
            #[must_use]
            pub fn create_from_secret_with_aux(
                secret: &NonZeroScalar,
                aux_rand: &[u8; $field_len],
            ) -> Self {
                // `secret != 0`, so `pt` is finite and `coord_fe` returns its exact `x`.
                let pt = mul_base_ct_affine(secret);
                let x = coord_fe(&pt.x());

                let mut sk_bytes = secret.to_bytes();
                let mut h = tagged_hash(CREATE_TAG_DRAFT.as_bytes());
                h.update(&[0x01]); // domain byte: secret-key creation
                h.update(&sk_bytes);
                sk_bytes.zeroize();
                h.update(pt.x().as_slice());
                h.update(aux_rand);
                let mut prng_seed = h.finalize();
                let out = encode_x_from_seed(&x, prng_seed.as_slice());
                prng_seed.zeroize();
                out
            }

            /// Create an [`EllSwiftPubKey`] from `secret` and fresh randomness from `rng`.
            ///
            /// # Errors
            /// Returns `Err` if `rng` fails.
            pub fn try_create_from_secret_with_rng<R: TryCryptoRng + ?Sized>(
                secret: &NonZeroScalar,
                rng: &mut R,
            ) -> Result<Self, R::Error> {
                let mut aux = [0u8; $field_len];
                rng.try_fill_bytes(&mut aux)?;
                let out = Self::create_from_secret_with_aux(secret, &aux);
                aux.zeroize();
                Ok(out)
            }
        }

        fn encode_x_from_seed(x: &FieldElement, prng_seed: &[u8]) -> EllSwiftPubKey {
            let mut ctr = 0u32;
            loop {
                let ctr_bytes = ctr.to_be_bytes();
                ctr = ctr.wrapping_add(1);

                let mut hu = tagged_hash(CREATE_TAG_DRAFT.as_bytes());
                hu.update(prng_seed);
                hu.update(&ctr_bytes);
                hu.update(&[0x00]);
                let u_digest: FieldBytes = hu.finalize();
                let Some(u) = FieldElement::from_bytes(&u_digest).into_option() else {
                    continue;
                };
                if bool::from(u.is_zero()) {
                    continue;
                }

                let mut hc = tagged_hash(CREATE_TAG_DRAFT.as_bytes());
                hc.update(prng_seed);
                hc.update(&ctr_bytes);
                hc.update(&[0x01]);
                let c_digest = hc.finalize();
                let case = c_digest[0] & 7;

                if let Some(t) = xswiftec_inv(x, &u, case) {
                    let mut out = [0u8; $ell_len];
                    out[..$field_len].copy_from_slice(u.to_bytes().as_slice());
                    out[$field_len..].copy_from_slice(t.to_bytes().as_slice());
                    return EllSwiftPubKey(out);
                }
            }
        }

        /// Compute the raw x-only ECDH coordinate `(secret * lift_x(decode(theirs))).x` in
        /// constant time (**upstream-verified** curve point math).
        #[must_use]
        pub fn ecdh_xonly_raw(theirs: &EllSwiftPubKey, secret: &NonZeroScalar) -> [u8; $field_len] {
            let peer_pt = theirs.decode_point();
            let mut shared_proj = mul_ct_affine(&peer_pt, secret);
            let mut shared = shared_proj.to_affine();
            shared_proj.zeroize();
            let mut x_fb = shared.x();
            shared.zeroize();
            let mut out = [0u8; $field_len];
            out.copy_from_slice(x_fb.as_slice());
            x_fb.zeroize();
            out
        }

        /// Compute a directional BIP-324 v2 transport shared secret with a caller-specified
        /// tagged-hash domain string:
        /// - `initiating == true`:  `TaggedHash(tag, ours || theirs || shared_x)`
        /// - `initiating == false`: `TaggedHash(tag, theirs || ours || shared_x)`
        #[must_use]
        pub fn bip324_ecdh_xonly_with_tag(
            theirs: &EllSwiftPubKey,
            ours: &EllSwiftPubKey,
            secret: &NonZeroScalar,
            initiating: bool,
            tag: &[u8],
        ) -> [u8; $field_len] {
            let mut shared_x = ecdh_xonly_raw(theirs, secret);
            let (first, second) = if initiating {
                (ours.as_bytes(), theirs.as_bytes())
            } else {
                (theirs.as_bytes(), ours.as_bytes())
            };
            let mut h = tagged_hash(tag);
            h.update(first);
            h.update(second);
            h.update(&shared_x);
            shared_x.zeroize();
            let mut digest = h.finalize();
            let mut out = [0u8; $field_len];
            out.copy_from_slice(&digest);
            digest.zeroize();
            out
        }

        /// Compute the directional BIP-324 v2 transport shared secret using [`XDH_TAG`]
        /// (interoperability status: [`HASH_TAGS_STATUS`]).
        #[inline]
        #[must_use]
        pub fn bip324_ecdh_xonly(
            theirs: &EllSwiftPubKey,
            ours: &EllSwiftPubKey,
            secret: &NonZeroScalar,
            initiating: bool,
        ) -> [u8; $field_len] {
            bip324_ecdh_xonly_with_tag(theirs, ours, secret, initiating, XDH_TAG.as_bytes())
        }
    };
}

pub(crate) use impl_ellswift;
