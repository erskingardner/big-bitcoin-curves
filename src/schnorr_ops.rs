//! BIP-340-style Schnorr signatures, x-only Taproot key tweaking, and zero-`alloc` batch
//! verification instantiated for [`crate::secp384k1::schnorr`] (`SHA-384`, 48B keys, 96B sigs)
//! and [`crate::secp512k1::schnorr`] (`SHA-512`, 64B keys, 128B sigs), plus `finney384` /
//! `finney512` under `--features finney`.
//!
//! # Interoperability & Specification Status
//!
//! - **Core Schnorr signing & verification (`SigningKey`, `VerifyingKey`, `Signature`):**
//!   **Upstream-verified** against `callebtc/secp384k1` & `callebtc/libsecp512k1` on the default
//!   `secp384k1` / `secp512k1` curves (`"BIP0340-{384,512}/{aux,nonce,challenge}"`), and against
//!   `roasbeef/finneycurves` on `finney384` / `finney512` (`"secp{384,512}k1/{aux,nonce,challenge}"`),
//!   with arbitrary-length raw messages and zero-aux masking when `aux == None` (see each curve's
//!   `SPEC_STATUS` and `NIL_AUX_RULE`).
//! - **X-only key tweaking (`tweak_add`) & batch verification (`verify_batch`):**
//!   Algebraically determined by BIP-340 / BIP-341; batch verification's internal randomizer tag
//!   (`BATCH_TAG`) affects only internal verifier weights and has zero wire-format impact.

macro_rules! impl_schnorr {
    (
        hasher: $hasher:ty,
        field_bytes_len: $field_len:expr,
        sig_bytes_len: $sig_len:expr,
        spec_status: $spec_status:expr,
        nil_aux_rule: $nil_aux_rule:expr,
        aux_tag: $aux_tag:expr,
        nonce_tag: $nonce_tag:expr,
        challenge_tag: $challenge_tag:expr,
        batch_tag: $batch_tag:expr,
        aux_tag_digest: $aux_digest:expr,
        nonce_tag_digest: $nonce_digest:expr,
        challenge_tag_digest: $challenge_digest:expr
    ) => {
        use super::{
            AffinePoint, FieldBytes, FieldElement, NonZeroScalar, PublicKey, STRAUSS_POINTS,
            Scalar, SecretKey, VartimeJac, decode_xonly, lincomb_multi_affine_vartime_jac,
            mul_base_ct_add_affine, mul_base_ct_affine, mul_base_vartime_jac,
            verify_schnorr_lincomb_vartime,
        };
        use core::fmt;
        use elliptic_curve::{
            Generate,
            ff::PrimeField,
            ops::{Reduce, ReduceNonZero},
            point::AffineCoordinates,
            rand_core::TryCryptoRng,
            subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
            zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
        };
        use sha2::Digest;

        pub use signature::{
            self, Error, KeypairRef, MultipartSigner, MultipartVerifier, RandomizedMultipartSigner,
            RandomizedSigner, Result, Signer, Verifier,
        };

        /// Specification status of the core Schnorr wire format & tagged hashes.
        pub const SPEC_STATUS: &str = $spec_status;

        /// Specification of the deterministic (`aux == None`) auxiliary-randomness rule.
        pub const NIL_AUX_RULE: &str = $nil_aux_rule;

        /// Domain-separation tag for auxiliary signing randomness.
        pub const AUX_TAG: &str = $aux_tag;

        /// Domain-separation tag for deterministic/hedged nonce derivation.
        pub const NONCE_TAG: &str = $nonce_tag;

        /// Domain-separation tag for Fiat-Shamir challenge derivation.
        pub const CHALLENGE_TAG: &str = $challenge_tag;

        /// Internal batch-verification transcript PRNG tag (verifier-internal only).
        pub const BATCH_TAG: &str = $batch_tag;

        /// Alias for [`BATCH_TAG`].
        pub const BATCH_TAG_DRAFT: &str = BATCH_TAG;

        const AUX_TAG_DIGEST: [u8; $field_len] = $aux_digest;
        const NONCE_TAG_DIGEST: [u8; $field_len] = $nonce_digest;
        const CHALLENGE_TAG_DIGEST: [u8; $field_len] = $challenge_digest;

        /// Construct a BIP-340-style tagged hasher initialized with `H(tag) || H(tag)`.
        #[inline]
        #[must_use]
        pub fn tagged_hash_new(tag: &[u8]) -> $hasher {
            let h = <$hasher>::digest(tag);
            let mut st = <$hasher>::new();
            st.update(&h);
            st.update(&h);
            st
        }

        #[inline]
        fn precomputed_tagged_hash(tag_digest: &[u8; $field_len]) -> $hasher {
            let mut st = <$hasher>::new();
            st.update(tag_digest);
            st.update(tag_digest);
            st
        }

        /// Serialized Schnorr signature byte array (`96` bytes for 384-bit curves; `128` bytes for 512-bit curves).
        pub type SignatureBytes = [u8; $sig_len];

        /// BIP-340-style Schnorr signature `(r, s)` (`R_x || s`).
        ///
        /// Accepts any canonical `0 <= r < p` and `0 <= s < n` (unlike `k256::schnorr`, `s == 0`
        /// is permitted in accordance with BIP-340 and the upstream C/Go reference implementations).
        #[derive(Copy, Clone, Debug)]
        pub struct Signature {
            r: FieldElement,
            r_bytes: [u8; $field_len],
            s: Scalar,
        }

        impl Signature {
            /// Serialized signature length in bytes (`96` or `128`).
            pub const BYTE_SIZE: usize = $sig_len;

            /// Parse a fixed-size serialized signature `R_x || s`.
            ///
            /// # Errors
            /// Returns [`Error`] if `R_x >= p` or `s >= n`.
            pub fn from_bytes(bytes: &SignatureBytes) -> Result<Self> {
                let mut r_bytes = [0u8; $field_len];
                let mut s_bytes = [0u8; $field_len];
                r_bytes.copy_from_slice(&bytes[..$field_len]);
                s_bytes.copy_from_slice(&bytes[$field_len..]);

                let r_fb: FieldBytes = r_bytes.into();
                let r = FieldElement::from_bytes(&r_fb)
                    .into_option()
                    .ok_or_else(Error::new)?;

                let s_fb: FieldBytes = s_bytes.into();
                let s = Scalar::from_repr(s_fb)
                    .into_option()
                    .ok_or_else(Error::new)?;

                Ok(Self { r, r_bytes, s })
            }

            /// Parse a signature from an arbitrary byte slice.
            ///
            /// # Errors
            /// Returns [`Error`] if `bytes.len() != Self::BYTE_SIZE` or if `R_x >= p` or `s >= n`.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let arr = SignatureBytes::try_from(bytes).map_err(|_| Error::new())?;
                Self::from_bytes(&arr)
            }

            /// Construct directly from validated `(r, s)` components.
            #[cfg(feature = "musig2")]
            #[inline]
            #[must_use]
            pub(crate) fn from_parts(r: FieldElement, s: Scalar) -> Self {
                let mut r_bytes = [0u8; $field_len];
                r_bytes.copy_from_slice(r.to_bytes().as_slice());
                Self { r, r_bytes, s }
            }

            /// Serialize as `R_x || s` (`96` or `128` big-endian bytes).
            #[must_use]
            pub fn to_bytes(&self) -> SignatureBytes {
                let mut out = [0u8; $sig_len];
                out[..$field_len].copy_from_slice(&self.r_bytes);
                out[$field_len..].copy_from_slice(self.s.to_repr().as_slice());
                out
            }

            /// Nonce point x-coordinate `r` (`0 <= r < p`).
            #[inline]
            #[must_use]
            pub const fn r(&self) -> &FieldElement {
                &self.r
            }

            /// Big-endian bytes of `r`.
            #[inline]
            #[must_use]
            pub const fn r_bytes(&self) -> &[u8; $field_len] {
                &self.r_bytes
            }

            /// Response scalar `s` (`0 <= s < n`).
            #[inline]
            #[must_use]
            pub const fn s(&self) -> &Scalar {
                &self.s
            }
        }

        impl PartialEq for Signature {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                bool::from(self.r.ct_eq(&other.r) & self.s.ct_eq(&other.s))
            }
        }

        impl Eq for Signature {}

        impl From<Signature> for SignatureBytes {
            #[inline]
            fn from(sig: Signature) -> Self {
                sig.to_bytes()
            }
        }

        impl TryFrom<&[u8]> for Signature {
            type Error = Error;

            #[inline]
            fn try_from(bytes: &[u8]) -> Result<Self> {
                Self::from_slice(bytes)
            }
        }

        /// Validated BIP-340-style x-only Schnorr verifying key (non-identity curve point with
        /// implicit **even** `y`).
        ///
        /// Uninitialized or identity public keys cannot be constructed.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub struct VerifyingKey {
            point: AffinePoint,
            x_bytes: [u8; $field_len],
        }

        impl VerifyingKey {
            /// Byte width of an x-only public key (`48` or `64`).
            pub const BYTE_SIZE: usize = $field_len;

            /// Parse and lift a canonical x-only public key (`0 <= x < p`) to its unique curve
            /// point `(x, y)` with **even** `y`.
            ///
            /// # Errors
            /// Returns [`Error`] if `x >= p` or `x^3 + b` is non-square in `F_p` (rejecting
            /// points on the quadratic twist).
            pub fn from_bytes(x_bytes: &[u8; $field_len]) -> Result<Self> {
                let point = decode_xonly(x_bytes).into_option().ok_or_else(Error::new)?;
                Ok(Self {
                    point,
                    x_bytes: *x_bytes,
                })
            }

            /// Parse an x-only public key from a byte slice.
            ///
            /// # Errors
            /// Returns [`Error`] if `bytes.len() != Self::BYTE_SIZE`, `x >= p`, or `x` is off-curve.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let arr = <&[u8; $field_len]>::try_from(bytes).map_err(|_| Error::new())?;
                Self::from_bytes(arr)
            }

            /// Construct an x-only verifying key from any finite [`AffinePoint`], normalizing
            /// odd `y` to `-point` (even `y`) and rejecting [`AffinePoint::IDENTITY`].
            ///
            /// # Errors
            /// Returns [`Error`] if `point` is [`AffinePoint::IDENTITY`].
            pub fn from_affine(point: AffinePoint) -> Result<Self> {
                if bool::from(point.is_identity()) {
                    return Err(Error::new());
                }
                let odd = point.y_is_odd();
                let even_pt = AffinePoint::conditional_select(&point, &-point, odd);
                let mut x_bytes = [0u8; $field_len];
                x_bytes.copy_from_slice(even_pt.x().as_slice());
                Ok(Self {
                    point: even_pt,
                    x_bytes,
                })
            }

            /// Serialize as canonical big-endian x-only bytes (`48` or `64` bytes).
            #[inline]
            #[must_use]
            pub const fn to_bytes(&self) -> [u8; $field_len] {
                self.x_bytes
            }

            /// Borrow the cached canonical x-only byte array.
            #[inline]
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; $field_len] {
                &self.x_bytes
            }

            /// Borrow the underlying validated even-`y` [`AffinePoint`].
            #[inline]
            #[must_use]
            pub const fn as_affine(&self) -> &AffinePoint {
                &self.point
            }

            /// Verify a Schnorr signature over `msg` (interoperability status: [`SPEC_STATUS`]).
            ///
            /// # Errors
            /// Returns [`Error`] if the signature is invalid.
            #[inline]
            pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<()> {
                self.verify_multipart(&[msg], sig)
            }

            /// Verify a Schnorr signature over a multi-chunk message without copying or allocating.
            ///
            /// Uses zero-inversion Jacobian early rejection (`R.X == r * R.Z^2`) before performing
            /// the single field inversion required to check `R.y` parity.
            ///
            /// # Errors
            /// Returns [`Error`] if the signature is invalid.
            pub fn verify_multipart(&self, msg_parts: &[&[u8]], sig: &Signature) -> Result<()> {
                let mut h = precomputed_tagged_hash(&CHALLENGE_TAG_DIGEST);
                h.update(&sig.r_bytes);
                h.update(&self.x_bytes);
                for part in msg_parts {
                    h.update(part);
                }
                let digest: FieldBytes = h.finalize();
                let e = <Scalar as Reduce<FieldBytes>>::reduce(&digest);

                if verify_schnorr_lincomb_vartime(&(-e), &self.point, &sig.s, &sig.r) {
                    Ok(())
                } else {
                    Err(Error::new())
                }
            }

            /// Apply a BIP-341-style x-only additive tweak `Q = self.point + tweak * G`.
            ///
            /// Returns `(tweaked_verifying_key, y_was_odd)` where `y_was_odd` is `Choice(1)` iff
            /// the unnormalized sum `Q` had odd `y` before even-`y` normalization.
            ///
            /// # Errors
            /// Returns [`Error`] if `self.point + tweak * G == O`.
            pub fn tweak_add(&self, tweak: &Scalar) -> Result<(Self, Choice)> {
                let sum = mul_base_ct_add_affine(tweak, &self.point);
                if bool::from(sum.is_identity()) {
                    return Err(Error::new());
                }
                let y_odd = sum.y_is_odd();
                let vk = Self::from_affine(sum)?;
                Ok((vk, y_odd))
            }

            /// Verify that `self` equals `base` tweaked by `tweak` with expected pre-normalization
            /// `y` parity `expected_y_odd` (`secp256k1_xonly_pubkey_tweak_add_check` analog).
            #[must_use]
            pub fn check_tweaked(
                &self,
                base: &Self,
                tweak: &Scalar,
                expected_y_odd: Choice,
            ) -> bool {
                let Ok((tweaked, got_odd)) = base.tweak_add(tweak) else {
                    return false;
                };
                bool::from(self.x_bytes.ct_eq(&tweaked.x_bytes) & got_odd.ct_eq(&expected_y_odd))
            }
        }

        impl Verifier<Signature> for VerifyingKey {
            #[inline]
            fn verify(&self, msg: &[u8], signature: &Signature) -> Result<()> {
                self.verify_multipart(&[msg], signature)
            }
        }

        impl MultipartVerifier<Signature> for VerifyingKey {
            #[inline]
            fn multipart_verify(&self, msg: &[&[u8]], signature: &Signature) -> Result<()> {
                self.verify_multipart(msg, signature)
            }
        }

        impl TryFrom<&[u8]> for VerifyingKey {
            type Error = Error;

            #[inline]
            fn try_from(bytes: &[u8]) -> Result<Self> {
                Self::from_slice(bytes)
            }
        }

        impl TryFrom<AffinePoint> for VerifyingKey {
            type Error = Error;

            #[inline]
            fn try_from(point: AffinePoint) -> Result<Self> {
                Self::from_affine(point)
            }
        }

        impl TryFrom<PublicKey> for VerifyingKey {
            type Error = Error;

            #[inline]
            fn try_from(pk: PublicKey) -> Result<Self> {
                Self::from_affine(*pk.as_affine())
            }
        }

        /// BIP-340-style Schnorr signing key.
        ///
        /// Stores both the original input secret scalar `d` (so [`Self::to_bytes`] round-trips
        /// `d` losslessly even when `(d * G).y` is odd) and the
        /// even-`y`-adjusted signing scalar `d'` (`(d' * G).y` even). Both scalars are wiped on drop.
        #[derive(Clone)]
        pub struct SigningKey {
            raw_secret: NonZeroScalar,
            signing_scalar: NonZeroScalar,
            verifying_key: VerifyingKey,
        }

        impl SigningKey {
            /// Secret key byte length (`48` or `64`).
            pub const BYTE_SIZE: usize = $field_len;

            /// Parse a canonical secret key `1 <= d < n` in constant time and compute its even-`y`
            /// [`VerifyingKey`].
            ///
            /// # Errors
            /// Returns [`Error`] if `bytes` encodes `0` or `>= n`.
            pub fn from_bytes(bytes: &[u8; $field_len]) -> Result<Self> {
                let fb = Zeroizing::new(FieldBytes::from(*bytes));
                let raw = Zeroizing::new(NonZeroScalar::from_repr(*fb).into_option());
                (*raw).map(Self::from).ok_or_else(Error::new)
            }

            /// Parse a secret key from a byte slice.
            ///
            /// # Errors
            /// Returns [`Error`] if `bytes.len() != Self::BYTE_SIZE` or `d == 0` or `d >= n`.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let arr = <&[u8; $field_len]>::try_from(bytes).map_err(|_| Error::new())?;
                Self::from_bytes(arr)
            }

            /// Serialize the original input secret key scalar `d` (`1 <= d < n`).
            #[must_use]
            pub fn to_bytes(&self) -> [u8; $field_len] {
                let repr = Zeroizing::new(self.raw_secret.to_bytes());
                let mut out = [0u8; $field_len];
                out.copy_from_slice(repr.as_slice());
                out
            }

            /// Borrow the original unadjusted [`NonZeroScalar`] `d`.
            #[inline]
            #[must_use]
            pub const fn as_raw_nonzero_scalar(&self) -> &NonZeroScalar {
                &self.raw_secret
            }

            /// Borrow the parity-adjusted signing [`NonZeroScalar`] `d'` such that `(d' * G).y` is even.
            #[inline]
            #[must_use]
            pub const fn signing_scalar(&self) -> &NonZeroScalar {
                &self.signing_scalar
            }

            /// Borrow the corresponding x-only [`VerifyingKey`].
            #[inline]
            #[must_use]
            pub const fn verifying_key(&self) -> &VerifyingKey {
                &self.verifying_key
            }

            /// Sign a multi-chunk message with explicit auxiliary randomness `aux_rand`
            /// (interoperability status: [`SPEC_STATUS`]).
            ///
            /// Like `libsecp256k1`'s `secp256k1_schnorrsig_sign32`, this does **not** verify the
            /// signature before returning it, in any build profile. Callers that want the
            /// BIP-340 fault-injection countermeasure use [`Self::sign_with_aux_verified`].
            ///
            /// # Errors
            /// Returns [`Error`] only in the negligible `~2^-383` / `~2^-511` event that the
            /// derived nonce scalar reduces to `0 mod n`.
            pub fn sign_multipart_with_aux(
                &self,
                msg_parts: &[&[u8]],
                aux_rand: &[u8; $field_len],
            ) -> Result<Signature> {
                self.sign_multipart_with_aux_ct(msg_parts, aux_rand)
                    .into_option()
                    .ok_or_else(Error::new)
            }

            /// Branch-free core of every signing method: the signature, or `None` in the
            /// negligible event that the derived nonce is `0 mod n`.
            ///
            /// No instruction between the secret key and the returned [`CtOption`] branches on
            /// secret data. As in `libsecp256k1`'s `secp256k1_schnorrsig_sign_internal`, the
            /// BIP-340 "fail if `k' = 0`" rule is carried as a flag rather than an early
            /// return: a zero nonce is replaced by one so the rest runs on well-defined data,
            /// and the result is zeroed and flagged absent at the end. This is the entry point
            /// the Valgrind constant-time check (`scripts/ctgrind.sh`) exercises.
            #[must_use]
            pub fn sign_multipart_with_aux_ct(
                &self,
                msg_parts: &[&[u8]],
                aux_rand: &[u8; $field_len],
            ) -> CtOption<Signature> {
                let mut h_aux = precomputed_tagged_hash(&AUX_TAG_DIGEST);
                h_aux.update(aux_rand);
                let mut t: FieldBytes = h_aux.finalize();

                let mut d_bytes = self.signing_scalar.to_bytes();
                for (tb, db) in t.iter_mut().zip(d_bytes.iter()) {
                    *tb ^= *db;
                }
                d_bytes.zeroize();

                let mut h_nonce = precomputed_tagged_hash(&NONCE_TAG_DIGEST);
                h_nonce.update(&t);
                t.zeroize();
                h_nonce.update(&self.verifying_key.x_bytes);
                for part in msg_parts {
                    h_nonce.update(part);
                }
                let mut rand_bytes: FieldBytes = h_nonce.finalize();
                let mut k = <Scalar as Reduce<FieldBytes>>::reduce(&rand_bytes);
                rand_bytes.zeroize();

                let nonce_is_zero = k.is_zero();
                k.conditional_assign(&Scalar::ONE, nonce_is_zero);

                let r_pt = mul_base_ct_affine(&k);
                let r_odd = r_pt.y_is_odd();
                let mut neg_k = -k;
                k.conditional_assign(&neg_k, r_odd);
                neg_k.zeroize();

                // `R = k * G` with `k != 0` is finite, so its `x` is already canonical and the
                // reduction below is the identity map (no fallible decode on the signing path).
                let mut r_bytes = [0u8; $field_len];
                r_bytes.copy_from_slice(r_pt.x().as_slice());
                let mut r_fe = FieldElement::reduce_bytes(&r_bytes);

                let mut h_chal = precomputed_tagged_hash(&CHALLENGE_TAG_DIGEST);
                h_chal.update(&r_bytes);
                h_chal.update(&self.verifying_key.x_bytes);
                for part in msg_parts {
                    h_chal.update(part);
                }
                let e_digest: FieldBytes = h_chal.finalize();
                let e = <Scalar as Reduce<FieldBytes>>::reduce(&e_digest);

                let mut s = k + e * (*self.signing_scalar);
                k.zeroize();

                // On the zero-nonce path `(r, s)` was computed with the fixed nonce `1` and
                // would reveal the key, so it is wiped before it can leave this function.
                r_fe.conditional_assign(&FieldElement::ZERO, nonce_is_zero);
                s.conditional_assign(&Scalar::ZERO, nonce_is_zero);
                for byte in &mut r_bytes {
                    byte.conditional_assign(&0, nonce_is_zero);
                }

                CtOption::new(
                    Signature {
                        r: r_fe,
                        r_bytes,
                        s,
                    },
                    !nonce_is_zero,
                )
            }

            /// Sign `msg` with explicit auxiliary randomness `aux_rand`.
            ///
            /// # Errors
            /// Returns [`Error`] if the derived nonce is zero.
            #[inline]
            pub fn sign_with_aux(
                &self,
                msg: &[u8],
                aux_rand: &[u8; $field_len],
            ) -> Result<Signature> {
                self.sign_multipart_with_aux(&[msg], aux_rand)
            }

            /// Sign `msg` with `aux_rand` and unconditionally verify the resulting signature
            /// before returning it (BIP-340 differential fault-attack countermeasure).
            ///
            /// This is the only signing entry point that verifies: [`Self::sign_with_aux`],
            /// [`Self::sign_deterministic`] and the [`Signer`] / [`RandomizedSigner`] trait
            /// implementations return the signature unverified, as `libsecp256k1` does (Bitcoin
            /// Core adds the same check on top of `libsecp256k1` in `CKey::SignSchnorr`).
            ///
            /// # Errors
            /// Returns [`Error`] if nonce derivation or post-sign verification fails.
            pub fn sign_with_aux_verified(
                &self,
                msg: &[u8],
                aux_rand: &[u8; $field_len],
            ) -> Result<Signature> {
                let sig = self.sign_with_aux(msg, aux_rand)?;
                self.verifying_key.verify(msg, &sig)?;
                Ok(sig)
            }

            /// Deterministic Schnorr signature using all-zero `aux_rand = [0u8; BYTE_SIZE]`
            /// (see [`NIL_AUX_RULE`] and [`SPEC_STATUS`]).
            ///
            /// # Errors
            /// Returns [`Error`] if the derived nonce is zero.
            #[inline]
            pub fn sign_deterministic(&self, msg: &[u8]) -> Result<Signature> {
                self.sign_with_aux(msg, &[0u8; $field_len])
            }

            /// Apply a BIP-341-style x-only additive tweak `d_tweaked = self.signing_scalar + tweak`
            /// in constant time, returning the tweaked [`SigningKey`].
            ///
            /// # Errors
            /// Returns [`Error`] if `self.signing_scalar + tweak == 0 (mod n)`.
            pub fn tweak_add(&self, tweak: &Scalar) -> Result<Self> {
                let sum = Zeroizing::new(*self.signing_scalar + *tweak);
                let tweaked = Zeroizing::new(NonZeroScalar::new(*sum).into_option());
                (*tweaked).map(Self::from).ok_or_else(Error::new)
            }
        }

        impl From<NonZeroScalar> for SigningKey {
            fn from(mut raw_secret: NonZeroScalar) -> Self {
                let pt = mul_base_ct_affine(&raw_secret);
                let odd = pt.y_is_odd();
                let mut signing_scalar =
                    NonZeroScalar::conditional_select(&raw_secret, &-raw_secret, odd);
                let even_pt = AffinePoint::conditional_select(&pt, &-pt, odd);
                let mut x_bytes = [0u8; $field_len];
                x_bytes.copy_from_slice(even_pt.x().as_slice());
                let verifying_key = VerifyingKey {
                    point: even_pt,
                    x_bytes,
                };
                let key = Self {
                    raw_secret,
                    signing_scalar,
                    verifying_key,
                };
                // `key` holds its own copies and wipes them when dropped; these are the ones
                // left in this frame.
                raw_secret.zeroize();
                signing_scalar.zeroize();
                key
            }
        }

        impl From<SecretKey> for SigningKey {
            #[inline]
            fn from(sk: SecretKey) -> Self {
                Self::from(sk.to_nonzero_scalar())
            }
        }

        impl From<&SecretKey> for SigningKey {
            #[inline]
            fn from(sk: &SecretKey) -> Self {
                Self::from(sk.to_nonzero_scalar())
            }
        }

        impl Generate for SigningKey {
            fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(
                rng: &mut R,
            ) -> core::result::Result<Self, R::Error> {
                Ok(NonZeroScalar::try_generate_from_rng(rng)?.into())
            }
        }

        impl Signer<Signature> for SigningKey {
            #[inline]
            fn try_sign(&self, msg: &[u8]) -> Result<Signature> {
                self.sign_deterministic(msg)
            }
        }

        impl MultipartSigner<Signature> for SigningKey {
            #[inline]
            fn try_multipart_sign(&self, msg: &[&[u8]]) -> Result<Signature> {
                self.sign_multipart_with_aux(msg, &[0u8; $field_len])
            }
        }

        impl RandomizedSigner<Signature> for SigningKey {
            #[inline]
            fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
                &self,
                rng: &mut R,
                msg: &[u8],
            ) -> Result<Signature> {
                self.try_multipart_sign_with_rng(rng, &[msg])
            }
        }

        impl RandomizedMultipartSigner<Signature> for SigningKey {
            fn try_multipart_sign_with_rng<R: TryCryptoRng + ?Sized>(
                &self,
                rng: &mut R,
                msg: &[&[u8]],
            ) -> Result<Signature> {
                let mut aux = [0u8; $field_len];
                rng.try_fill_bytes(&mut aux).map_err(|_| Error::new())?;
                let res = self.sign_multipart_with_aux(msg, &aux);
                aux.zeroize();
                res
            }
        }

        impl AsRef<VerifyingKey> for SigningKey {
            #[inline]
            fn as_ref(&self) -> &VerifyingKey {
                &self.verifying_key
            }
        }

        impl KeypairRef for SigningKey {
            type VerifyingKey = VerifyingKey;
        }

        impl fmt::Debug for SigningKey {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("SigningKey")
                    .field("verifying_key", &self.verifying_key)
                    .finish_non_exhaustive()
            }
        }

        impl Drop for SigningKey {
            fn drop(&mut self) {
                self.raw_secret.zeroize();
                self.signing_scalar.zeroize();
            }
        }

        impl ZeroizeOnDrop for SigningKey {}

        /// One `(verifying_key, message, signature)` entry for [`verify_batch`].
        #[derive(Copy, Clone, Debug)]
        pub struct BatchItem<'a> {
            /// Signer's x-only verifying key.
            pub verifying_key: VerifyingKey,
            /// Signed message bytes.
            pub message: &'a [u8],
            /// Parsed Schnorr signature.
            pub signature: Signature,
        }

        impl<'a> BatchItem<'a> {
            /// Construct a batch-verification item.
            #[inline]
            #[must_use]
            pub const fn new(
                verifying_key: VerifyingKey,
                message: &'a [u8],
                signature: Signature,
            ) -> Self {
                Self {
                    verifying_key,
                    message,
                    signature,
                }
            }
        }

        /// Verify a slice of Schnorr signatures simultaneously in `#![no_std]` with **zero heap
        /// allocations** (`BIP-340` linear-combination batch verification).
        ///
        /// Checks `(-sum(u_i * s_i)) * G + sum(u_i * R_i + (u_i * e_i) * P_i) == O` with
        /// `u_0 = 1` and `u_i in [1, n - 1]` derived from `rand_seed` bound to the full batch
        /// transcript.
        ///
        /// The sum over the signatures is a Strauss multi-scalar multiplication in the style
        /// of libsecp256k1's `ecmult_multi_var` (GLV + width-5 w-NAF per point), taken four
        /// signatures at a time so that those eight points share one doubling chain; the
        /// generator term is a single fixed-base multiplication at the end. Working memory is
        /// a fixed stack buffer of about 10 KiB (384-bit) / 14 KiB (512-bit) regardless
        /// of the batch size.
        ///
        /// A failing batch only says that at least one signature is invalid; verify the
        /// signatures one by one to find it.
        ///
        /// Supplying fresh CSPRNG bytes for `rand_seed` is recommended against adversaries who
        /// can adaptively craft batch groupings; deterministic callers may pass `&[0u8; BYTE_SIZE]`.
        ///
        /// # Errors
        /// Returns [`Error`] if any `R_x` fails to lift to a valid curve point or if the combined
        /// verification equation fails.
        pub fn verify_batch(items: &[BatchItem<'_>], rand_seed: &[u8; $field_len]) -> Result<()> {
            /// Signatures per Strauss pass: each contributes the two points `R_i` and `P_i`.
            const SIGS_PER_PASS: usize = STRAUSS_POINTS / 2;

            if items.is_empty() {
                return Ok(());
            }
            if items.len() == 1 {
                return items[0]
                    .verifying_key
                    .verify(items[0].message, &items[0].signature);
            }

            // Bind transcript + caller `rand_seed` into a single `FIELD_LEN`-byte CSPRNG key.
            let mut tr = tagged_hash_new(BATCH_TAG.as_bytes());
            tr.update(rand_seed);
            for item in items {
                tr.update(&item.verifying_key.x_bytes);
                tr.update(&item.signature.to_bytes());
                tr.update(&(item.message.len() as u64).to_be_bytes());
                tr.update(item.message);
            }
            let batch_key = tr.finalize();

            let mut s_total = Scalar::ZERO;
            let mut rhs_acc = VartimeJac::INFINITY;

            for (pass, group) in items.chunks(SIGS_PER_PASS).enumerate() {
                let mut terms = [(Scalar::ZERO, AffinePoint::IDENTITY); STRAUSS_POINTS];

                for (slot, item) in group.iter().enumerate() {
                    let idx = pass * SIGS_PER_PASS + slot;

                    // Lift `sig.r` to its unique even-`y` point `R_i` (mandatory on-curve validation!).
                    let r_pt = decode_xonly(&item.signature.r_bytes)
                        .into_option()
                        .ok_or_else(Error::new)?;

                    let u_i = if idx == 0 {
                        Scalar::ONE
                    } else {
                        let mut hu = <$hasher>::new();
                        hu.update(&batch_key);
                        hu.update(&(idx as u64).to_be_bytes());
                        let u_bytes: FieldBytes = hu.finalize();
                        <Scalar as ReduceNonZero<FieldBytes>>::reduce_nonzero(&u_bytes)
                    };

                    let mut hc = precomputed_tagged_hash(&CHALLENGE_TAG_DIGEST);
                    hc.update(&item.signature.r_bytes);
                    hc.update(&item.verifying_key.x_bytes);
                    hc.update(item.message);
                    let e_bytes: FieldBytes = hc.finalize();
                    let e_i = <Scalar as Reduce<FieldBytes>>::reduce(&e_bytes);

                    s_total += u_i * item.signature.s;
                    terms[2 * slot] = (u_i, r_pt);
                    terms[2 * slot + 1] = (u_i * e_i, item.verifying_key.point);
                }

                rhs_acc =
                    rhs_acc.add_jac(&lincomb_multi_affine_vartime_jac(&terms[..2 * group.len()]));
            }

            let lhs_neg_jac = mul_base_vartime_jac(&(-s_total));
            let total = rhs_acc.add_jac(&lhs_neg_jac);
            if total.infinity {
                Ok(())
            } else {
                Err(Error::new())
            }
        }

        #[cfg(test)]
        mod tag_tests {
            use super::*;

            #[test]
            fn precomputed_tag_digests_match_live_sha2() {
                assert_eq!(
                    AUX_TAG_DIGEST.as_slice(),
                    <$hasher>::digest(AUX_TAG.as_bytes()).as_slice()
                );
                assert_eq!(
                    NONCE_TAG_DIGEST.as_slice(),
                    <$hasher>::digest(NONCE_TAG.as_bytes()).as_slice()
                );
                assert_eq!(
                    CHALLENGE_TAG_DIGEST.as_slice(),
                    <$hasher>::digest(CHALLENGE_TAG.as_bytes()).as_slice()
                );
            }
        }
    };
}

pub(crate) use impl_schnorr;
