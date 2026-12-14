//! BIP-327 MuSig2 two-nonce multi-signatures instantiated for [`crate::secp384k1::musig2`]
//! (`SHA-384`, 48B scalars, 49B compressed keys, 98B nonces, 96B final Schnorr signatures) and
//! [`crate::secp512k1::musig2`] (`SHA-512`, 64B scalars, 65B compressed keys, 130B nonces, 128B
//! final Schnorr signatures), plus `finney384` / `finney512` under `--features finney`.
//!
//! # Interoperability & Specification Status
//!
//! - **Final aggregate signature (`partial_sig_agg` -> `schnorr::Signature`):**
//!   **Upstream-verified wire format** — reuses each curve's `schnorr::CHALLENGE_TAG`, so every
//!   MuSig2 aggregate signature verifies directly under the corresponding upstream Schnorr verifier
//!   (`callebtc/secp384k1`, `callebtc/libsecp512k1`, or `roasbeef/finneycurves`; see `AGG_SIG_STATUS`).
//! - **MuSig2-internal domain-separation tags (`KEYAGG_LIST_TAG`, `KEYAGG_COEFF_TAG`, `AUX_TAG`,
//!   `NONCE_TAG`, `DET_NONCE_TAG`, `NONCECOEF_TAG`):**
//!   On `secp384k1` and `secp512k1`, these are the upstream C tags (`KeyAgg-{384,512}*`,
//!   `MuSig-{384,512}/*`) cross-checked end-to-end against `callebtc/secp384k1` and
//!   `callebtc/libsecp512k1`. On `finney384` and `finney512`, they are draft tags for future Go
//!   MuSig2 interoperability (see `INTERNAL_TAGS_STATUS`).
//!
//! # Compile-Time Nonce-Reuse Prevention
//!
//! [`SecNonce`] intentionally omits `Copy` and `Clone`, implements [`ZeroizeOnDrop`], and is
//! consumed **by value** in [`Session::sign`], making secret-nonce reuse across two signing calls
//! a compile-time error in safe Rust.
//!
//! # One Key List Per Context
//!
//! BIP-327 derives the aggregate key, every key-aggregation coefficient and the
//! "signer is a participant" check from a single ordered key list. [`KeyAggContext`] keeps only
//! a hash of that list (as `libsecp256k1`'s key-aggregation cache does), so the signing and
//! partial-verification entry points take the list again and **require it to hash to the
//! context's list** ([`MusigError::PubkeysMismatch`] otherwise). Without that binding a signer
//! could be made to sign under a context its key is not part of, which lets a malicious
//! coordinator recover the secret key from two [`deterministic_sign`] calls.
//!
//! # Partial-Signature Self-Verification
//!
//! [`Session::sign`] follows `libsecp256k1`'s `secp256k1_musig_partial_sign` and returns the
//! partial signature without verifying it. [`Session::sign_verified`] adds the BIP-327
//! fault-injection countermeasure (`PartialSigVerifyInternal` against the signer's own
//! [`PubNonce`]); [`deterministic_sign`] always performs it.

macro_rules! impl_musig2 {
    (
        hasher: $hasher:ty,
        field_bytes_len: $field_len:expr,
        compressed_len: $compressed_len:expr,
        pubnonce_len: $pubnonce_len:expr,
        agg_sig_status: $agg_sig_status:expr,
        internal_tags_status: $internal_tags_status:expr,
        keyagg_list_tag: $keyagg_list_tag:expr,
        keyagg_coeff_tag: $keyagg_coeff_tag:expr,
        aux_tag: $aux_tag:expr,
        nonce_tag: $nonce_tag:expr,
        det_nonce_tag: $det_nonce_tag:expr,
        noncecoef_tag: $noncecoef_tag:expr
    ) => {
        use super::{
            AffinePoint, FieldBytes, FieldElement, NonZeroScalar, ProjectivePoint, Scalar,
            decode_compressed, encode_compressed, lincomb_two_affine_vartime_jac,
            mul_base_ct_add_affine, mul_base_ct_affine, mul_ct_affine,
            schnorr::{CHALLENGE_TAG, Signature, VerifyingKey, tagged_hash_new},
        };
        use core::fmt;
        use elliptic_curve::{
            ff::PrimeField,
            ops::Reduce,
            point::AffineCoordinates,
            rand_core::TryCryptoRng,
            subtle::{ConditionallySelectable, ConstantTimeEq},
            zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
        };
        use sha2::Digest;

        /// Status of final MuSig2 aggregate signatures (`partial_sig_agg`).
        pub const AGG_SIG_STATUS: &str = $agg_sig_status;

        /// Provenance and interoperability status of the MuSig2 KeyAgg & nonce domain tags.
        pub const INTERNAL_TAGS_STATUS: &str = $internal_tags_status;

        /// BIP-327 KeyAgg list hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const KEYAGG_LIST_TAG: &str = $keyagg_list_tag;
        /// Alias for [`KEYAGG_LIST_TAG`].
        pub const KEYAGG_LIST_TAG_DRAFT: &str = KEYAGG_LIST_TAG;

        /// BIP-327 KeyAgg coefficient hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const KEYAGG_COEFF_TAG: &str = $keyagg_coeff_tag;
        /// Alias for [`KEYAGG_COEFF_TAG`].
        pub const KEYAGG_COEFF_TAG_DRAFT: &str = KEYAGG_COEFF_TAG;

        /// BIP-327 nonce auxiliary-mask hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const AUX_TAG: &str = $aux_tag;
        /// Alias for [`AUX_TAG`].
        pub const AUX_TAG_DRAFT: &str = AUX_TAG;

        /// BIP-327 nonce derivation hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const NONCE_TAG: &str = $nonce_tag;
        /// Alias for [`NONCE_TAG`].
        pub const NONCE_TAG_DRAFT: &str = NONCE_TAG;

        /// BIP-327 stateless deterministic nonce hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const DET_NONCE_TAG: &str = $det_nonce_tag;
        /// Alias for [`DET_NONCE_TAG`].
        pub const DET_NONCE_TAG_DRAFT: &str = DET_NONCE_TAG;

        /// BIP-327 nonce binding-coefficient hash tag (status: [`INTERNAL_TAGS_STATUS`]).
        pub const NONCECOEF_TAG: &str = $noncecoef_tag;
        /// Alias for [`NONCECOEF_TAG`].
        pub const NONCECOEF_TAG_DRAFT: &str = NONCECOEF_TAG;

        /// Compressed SEC 1 individual public-key size (`49` bytes for 384-bit; `65` bytes for 512-bit).
        pub const PLAIN_PK_SIZE: usize = $compressed_len;

        /// Serialized two-point public/aggregate nonce size (`98` bytes for 384-bit; `130` bytes for 512-bit).
        pub const PUBNONCE_SIZE: usize = $pubnonce_len;

        /// Errors returned by MuSig2 key aggregation, tweaking, nonce processing, or signing.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub enum MusigError {
            /// Empty participant list or empty nonce list.
            EmptyInputs,
            /// An individual compressed public key failed SEC 1 decoding.
            InvalidPublicKey(usize),
            /// A tweak scalar was non-canonical (`>= n`) or resulted in the point at infinity.
            InvalidTweak,
            /// The aggregated public key summed to the point at infinity.
            InfiniteAggregateKey,
            /// A secret key was zero or non-canonical (`>= n`), or did not match `SecNonce`'s pubkey.
            InvalidSecretKey,
            /// Signer's public key is not present in the session's `pubkeys` list.
            SignerNotInPubkeys,
            /// The supplied `pubkeys` list is not the ordered list the [`KeyAggContext`] was
            /// built from (different keys, a different order, or a different length).
            PubkeysMismatch,
            /// `extra_in` is longer than the `2^32 - 1` bytes BIP-327 `NonceGen` can frame.
            ExtraInputTooLong,
            /// A serialized public or aggregate nonce contained an invalid point encoding.
            InvalidNonce,
            /// Derived secret nonce scalar reduced to `0 mod n` (`~2^-383` / `~2^-511`).
            ZeroNonce,
            /// A partial signature scalar was `>= n`, or the signer's own partial signature
            /// failed verification in [`Session::sign_verified`] / [`deterministic_sign`].
            InvalidPartialSignature(usize),
            /// External RNG failed while generating nonce randomness.
            RngFailure,
        }

        impl fmt::Display for MusigError {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    Self::EmptyInputs => write!(f, "MuSig2 input list must not be empty"),
                    Self::InvalidPublicKey(i) => {
                        write!(f, "invalid MuSig2 public key at index {i}")
                    }
                    Self::InvalidTweak => write!(f, "invalid MuSig2 tweak"),
                    Self::InfiniteAggregateKey => write!(f, "MuSig2 aggregate key is infinity"),
                    Self::InvalidSecretKey => write!(f, "invalid or mismatched MuSig2 secret key"),
                    Self::SignerNotInPubkeys => {
                        write!(f, "signer public key not in MuSig2 key list")
                    }
                    Self::PubkeysMismatch => {
                        write!(
                            f,
                            "MuSig2 key list does not match the key-aggregation context"
                        )
                    }
                    Self::ExtraInputTooLong => {
                        write!(f, "MuSig2 nonce extra input exceeds 2^32 - 1 bytes")
                    }
                    Self::InvalidNonce => write!(f, "invalid MuSig2 public or aggregate nonce"),
                    Self::ZeroNonce => write!(f, "derived MuSig2 nonce scalar is zero"),
                    Self::InvalidPartialSignature(i) => {
                        write!(f, "invalid MuSig2 partial signature at index {i}")
                    }
                    Self::RngFailure => write!(f, "RNG failure during MuSig2 nonce generation"),
                }
            }
        }

        /// Sort compressed participant public keys lexicographically in place (`BIP-327` `KeySort`),
        /// with zero heap allocation.
        #[inline]
        pub fn key_sort(pubkeys: &mut [[u8; $compressed_len]]) {
            pubkeys.sort_unstable();
        }

        fn hash_keys(pubkeys: &[[u8; $compressed_len]]) -> [u8; $field_len] {
            let mut h = tagged_hash_new(KEYAGG_LIST_TAG_DRAFT.as_bytes());
            for pk in pubkeys {
                h.update(pk);
            }
            let digest = h.finalize();
            let mut out = [0u8; $field_len];
            out.copy_from_slice(&digest);
            out
        }

        fn find_second_key(pubkeys: &[[u8; $compressed_len]]) -> [u8; $compressed_len] {
            for pk in pubkeys.iter().skip(1) {
                if pk != &pubkeys[0] {
                    return *pk;
                }
            }
            [0u8; $compressed_len]
        }

        fn key_agg_coeff_internal(
            keys_hash: &[u8; $field_len],
            second_key: &[u8; $compressed_len],
            pk: &[u8; $compressed_len],
        ) -> Scalar {
            if bool::from(pk.ct_eq(second_key)) {
                return Scalar::ONE;
            }
            let mut h = tagged_hash_new(KEYAGG_COEFF_TAG_DRAFT.as_bytes());
            h.update(keys_hash);
            h.update(pk);
            let digest: FieldBytes = h.finalize();
            <Scalar as Reduce<FieldBytes>>::reduce(&digest)
        }

        /// BIP-327 key-aggregation context tracking `(Q, gacc, tacc)` across plain and x-only tweaks.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub struct KeyAggContext {
            q: AffinePoint,
            /// Even-`y` x-only form of `q`, fixed when the context is built so that no later
            /// accessor has to re-derive (and re-validate) it.
            xonly: VerifyingKey,
            gacc: Scalar,
            tacc: Scalar,
            keys_hash: [u8; $field_len],
            second_key: [u8; $compressed_len],
        }

        impl KeyAggContext {
            /// Aggregate an ordered slice of compressed SEC 1 participant public keys (`BIP-327` `KeyAgg`).
            ///
            /// # Errors
            /// Returns [`MusigError`] if `pubkeys` is empty, any key fails on-curve SEC 1 validation,
            /// or the weighted aggregate point sums to `IDENTITY`.
            pub fn new(pubkeys: &[[u8; $compressed_len]]) -> Result<Self, MusigError> {
                if pubkeys.is_empty() {
                    return Err(MusigError::EmptyInputs);
                }
                let keys_hash = hash_keys(pubkeys);
                let second_key = find_second_key(pubkeys);

                let mut acc = ProjectivePoint::IDENTITY;
                for (i, pk_bytes) in pubkeys.iter().enumerate() {
                    let pt = decode_compressed(pk_bytes)
                        .into_option()
                        .ok_or(MusigError::InvalidPublicKey(i))?;
                    let a_i = key_agg_coeff_internal(&keys_hash, &second_key, pk_bytes);
                    if a_i == Scalar::ONE {
                        acc += ProjectivePoint::from(pt);
                    } else {
                        acc += mul_ct_affine(&pt, &a_i);
                    }
                }

                let q = acc.to_affine();
                let xonly =
                    VerifyingKey::from_affine(q).map_err(|_| MusigError::InfiniteAggregateKey)?;

                Ok(Self {
                    q,
                    xonly,
                    gacc: Scalar::ONE,
                    tacc: Scalar::ZERO,
                    keys_hash,
                    second_key,
                })
            }

            /// Apply an additive plain (`is_xonly == false`, e.g. BIP-32 unhardened derivation) or
            /// x-only (`is_xonly == true`, e.g. Taproot script-tree commitment) tweak (`BIP-327`
            /// `ApplyTweak`).
            ///
            /// # Errors
            /// Returns [`MusigError::InvalidTweak`] if `tweak >= n` or if tweaking produces `IDENTITY`.
            pub fn apply_tweak(
                &self,
                tweak: &[u8; $field_len],
                is_xonly: bool,
            ) -> Result<Self, MusigError> {
                let t_fb: FieldBytes = (*tweak).into();
                let t = Scalar::from_repr(t_fb)
                    .into_option()
                    .ok_or(MusigError::InvalidTweak)?;

                let negate_q = is_xonly && bool::from(self.q.y_is_odd());
                let g = if negate_q { -Scalar::ONE } else { Scalar::ONE };
                let q_oriented = if negate_q { -self.q } else { self.q };

                let q_next = mul_base_ct_add_affine(&t, &q_oriented);
                let xonly =
                    VerifyingKey::from_affine(q_next).map_err(|_| MusigError::InvalidTweak)?;

                Ok(Self {
                    q: q_next,
                    xonly,
                    gacc: g * self.gacc,
                    tacc: t + g * self.tacc,
                    keys_hash: self.keys_hash,
                    second_key: self.second_key,
                })
            }

            /// Return the final x-only [`VerifyingKey`] corresponding to `Q` (with implicit even `y`).
            #[must_use]
            pub const fn xonly_pubkey(&self) -> VerifyingKey {
                self.xonly
            }

            /// Borrow the untweaked-parity aggregate [`AffinePoint`] `Q` (may have odd or even `y`).
            #[inline]
            #[must_use]
            pub const fn aggregated_point(&self) -> &AffinePoint {
                &self.q
            }

            /// Compute participant `pk`'s aggregation coefficient `a_i`, verifying that `pubkeys`
            /// is this context's key list and that `pk` is one of its entries.
            ///
            /// `pubkeys` must be the same ordered slice that was passed to [`Self::new`]. The
            /// context stores only the BIP-327 `HashKeys` digest of that list, so the list is
            /// re-hashed and compared here; this is what ties the membership check to the keys
            /// the coefficient and the aggregate key were actually derived from.
            ///
            /// # Errors
            /// Returns [`MusigError::PubkeysMismatch`] if `pubkeys` does not hash to this
            /// context's key list, and [`MusigError::SignerNotInPubkeys`] if `pk` is not in it.
            pub fn key_agg_coeff(
                &self,
                pk: &[u8; $compressed_len],
                pubkeys: &[[u8; $compressed_len]],
            ) -> Result<Scalar, MusigError> {
                if !bool::from(hash_keys(pubkeys).ct_eq(&self.keys_hash)) {
                    return Err(MusigError::PubkeysMismatch);
                }
                if !pubkeys.iter().any(|cand| bool::from(cand.ct_eq(pk))) {
                    return Err(MusigError::SignerNotInPubkeys);
                }
                Ok(key_agg_coeff_internal(
                    &self.keys_hash,
                    &self.second_key,
                    pk,
                ))
            }
        }

        /// Single-use secret MuSig2 nonce pair `(k_1, k_2, pk)`.
        ///
        /// **Intentionally neither `Copy` nor `Clone`:** [`Session::sign`] consumes `SecNonce` by
        /// value and [`Drop`] wipes `(k_1, k_2)` via [`Zeroize`], preventing catastrophic nonce reuse
        /// at compile time.
        pub struct SecNonce {
            k1: NonZeroScalar,
            k2: NonZeroScalar,
            pk: [u8; $compressed_len],
        }

        impl fmt::Debug for SecNonce {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct("SecNonce")
                    .field("pk", &&self.pk[..])
                    .finish_non_exhaustive()
            }
        }

        impl Drop for SecNonce {
            fn drop(&mut self) {
                self.k1.zeroize();
                self.k2.zeroize();
            }
        }

        impl ZeroizeOnDrop for SecNonce {}

        /// Validated two-point individual public nonce `R_{i,1} || R_{i,2}` (`98` or `130` bytes).
        ///
        /// Both `R_{i,1}` and `R_{i,2}` are guaranteed finite on-curve points (`[0u8; PLAIN_PK_SIZE]`
        /// infinity encoding is rejected for individual `PubNonce`s per BIP-327).
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub struct PubNonce {
            bytes: [u8; $pubnonce_len],
            r1: AffinePoint,
            r2: AffinePoint,
        }

        impl PubNonce {
            /// Parse and validate a `2 * PLAIN_PK_SIZE`-byte individual public nonce.
            ///
            /// # Errors
            /// Returns [`MusigError::InvalidNonce`] if either point is infinity or off-curve.
            pub fn from_bytes(bytes: &[u8; $pubnonce_len]) -> Result<Self, MusigError> {
                let mut b1 = [0u8; $compressed_len];
                let mut b2 = [0u8; $compressed_len];
                b1.copy_from_slice(&bytes[..$compressed_len]);
                b2.copy_from_slice(&bytes[$compressed_len..]);

                let r1 = decode_compressed(&b1)
                    .into_option()
                    .ok_or(MusigError::InvalidNonce)?;
                let r2 = decode_compressed(&b2)
                    .into_option()
                    .ok_or(MusigError::InvalidNonce)?;

                Ok(Self {
                    bytes: *bytes,
                    r1,
                    r2,
                })
            }

            /// Serialize as `cbytes(R_1) || cbytes(R_2)`.
            #[inline]
            #[must_use]
            pub const fn to_bytes(&self) -> [u8; $pubnonce_len] {
                self.bytes
            }
        }

        /// Validated aggregate public nonce `cbytes_ext(R_1) || cbytes_ext(R_2)` (`98` or `130` bytes).
        ///
        /// Unlike [`PubNonce`], `AggNonce` permits the all-zero `[0u8; PLAIN_PK_SIZE]` point-at-infinity
        /// encoding on `R_1` or `R_2` in accordance with BIP-327 `cbytes_ext` / `cpoint_ext`.
        #[derive(Copy, Clone, Debug, Eq, PartialEq)]
        pub struct AggNonce {
            bytes: [u8; $pubnonce_len],
            r1: AffinePoint,
            r2: AffinePoint,
        }

        impl AggNonce {
            /// Parse an aggregate nonce (`cpoint_ext(bytes[..L]) || cpoint_ext(bytes[L..])`).
            ///
            /// # Errors
            /// Returns [`MusigError::InvalidNonce`] if either half is neither all-zero nor a valid
            /// compressed SEC 1 point.
            pub fn from_bytes(bytes: &[u8; $pubnonce_len]) -> Result<Self, MusigError> {
                let mut b1 = [0u8; $compressed_len];
                let mut b2 = [0u8; $compressed_len];
                b1.copy_from_slice(&bytes[..$compressed_len]);
                b2.copy_from_slice(&bytes[$compressed_len..]);

                let r1 = decode_cpoint_ext(&b1)?;
                let r2 = decode_cpoint_ext(&b2)?;
                Ok(Self {
                    bytes: *bytes,
                    r1,
                    r2,
                })
            }

            /// Serialize as `cbytes_ext(R_1) || cbytes_ext(R_2)`.
            #[inline]
            #[must_use]
            pub const fn to_bytes(&self) -> [u8; $pubnonce_len] {
                self.bytes
            }
        }

        /// BIP-327 `cbytes_ext`: the compressed encoding, or all zero bytes for the identity
        /// (which is exactly the case in which `encode_compressed` returns `None`).
        fn encode_cbytes_ext(pt: &AffinePoint) -> [u8; $compressed_len] {
            encode_compressed(pt).unwrap_or([0u8; $compressed_len])
        }

        fn decode_cpoint_ext(bytes: &[u8; $compressed_len]) -> Result<AffinePoint, MusigError> {
            if bytes == &[0u8; $compressed_len] {
                return Ok(AffinePoint::IDENTITY);
            }
            decode_compressed(bytes)
                .into_option()
                .ok_or(MusigError::InvalidNonce)
        }

        #[allow(clippy::too_many_arguments)]
        fn nonce_hash(
            rand: &[u8; $field_len],
            pk: &[u8; $compressed_len],
            aggpk: Option<&[u8; $field_len]>,
            msg: Option<&[u8]>,
            extra: &[u8],
            extra_len: u32,
            index_byte: u8,
        ) -> Scalar {
            let mut h = tagged_hash_new(NONCE_TAG_DRAFT.as_bytes());
            h.update(rand);
            h.update(&[$compressed_len]);
            h.update(pk);
            if let Some(apk) = aggpk {
                h.update(&[$field_len]);
                h.update(apk);
            } else {
                h.update(&[0u8]);
            }
            if let Some(m) = msg {
                h.update(&[0x01]);
                h.update(&(m.len() as u64).to_be_bytes());
                h.update(m);
            } else {
                h.update(&[0x00]);
            }
            h.update(&extra_len.to_be_bytes());
            h.update(extra);
            h.update(&[index_byte]);

            let mut digest: FieldBytes = h.finalize();
            let k = <Scalar as Reduce<FieldBytes>>::reduce(&digest);
            digest.zeroize();
            k
        }

        /// Generate a MuSig2 `(SecNonce, PubNonce)` pair from explicit `session_rand` and optional
        /// hedging inputs (`secret_key`, `aggpk`, `msg`, `extra_in`) following `BIP-327` `NonceGen`.
        ///
        /// **Security Warning:** `session_rand` MUST be freshly sampled uniform random bytes
        /// (`[u8; FIELD_LEN]`) that are never reused across two `nonce_gen` calls! Prefer
        /// [`nonce_gen_with_rng`] whenever a `TryCryptoRng` is available.
        ///
        /// # Errors
        /// Returns [`MusigError`] if `pk` is invalid, if `extra_in` is longer than `2^32 - 1`
        /// bytes (the BIP-327 framing limit), or if `k_1 == 0` / `k_2 == 0`.
        pub fn nonce_gen_internal(
            session_rand: &[u8; $field_len],
            secret_key: Option<&[u8; $field_len]>,
            pk: &[u8; $compressed_len],
            aggpk: Option<&[u8; $field_len]>,
            msg: Option<&[u8]>,
            extra_in: Option<&[u8]>,
        ) -> Result<(SecNonce, PubNonce), MusigError> {
            // Validate `pk` up front so `SecNonce` binds a valid finite compressed key.
            let _ = decode_compressed(pk)
                .into_option()
                .ok_or(MusigError::InvalidPublicKey(0))?;

            // BIP-327 frames `extra_in` with a 4-byte length; refuse anything longer instead of
            // silently truncating the length prefix.
            let extra = extra_in.unwrap_or(&[]);
            let extra_len =
                u32::try_from(extra.len()).map_err(|_| MusigError::ExtraInputTooLong)?;

            let mut rand_masked = *session_rand;
            if let Some(sk) = secret_key {
                let mut h_aux = tagged_hash_new(AUX_TAG_DRAFT.as_bytes());
                h_aux.update(session_rand);
                let mut mask = h_aux.finalize();
                for i in 0..$field_len {
                    rand_masked[i] = sk[i] ^ mask[i];
                }
                mask.zeroize();
            }

            let mut s1 = nonce_hash(&rand_masked, pk, aggpk, msg, extra, extra_len, 0);
            let mut s2 = nonce_hash(&rand_masked, pk, aggpk, msg, extra, extra_len, 1);
            rand_masked.zeroize();

            let k1_opt = Zeroizing::new(NonZeroScalar::new(s1).into_option());
            let k2_opt = Zeroizing::new(NonZeroScalar::new(s2).into_option());
            s1.zeroize();
            s2.zeroize();
            let (Some(k1), Some(k2)) = (&*k1_opt, &*k2_opt) else {
                return Err(MusigError::ZeroNonce);
            };

            let r1 = mul_base_ct_affine(k1);
            let r2 = mul_base_ct_affine(k2);
            let b1 = encode_compressed(&r1)
                .into_option()
                .ok_or(MusigError::ZeroNonce)?;
            let b2 = encode_compressed(&r2)
                .into_option()
                .ok_or(MusigError::ZeroNonce)?;

            let mut pub_bytes = [0u8; $pubnonce_len];
            pub_bytes[..$compressed_len].copy_from_slice(&b1);
            pub_bytes[$compressed_len..].copy_from_slice(&b2);

            Ok((
                SecNonce {
                    k1: *k1,
                    k2: *k2,
                    pk: *pk,
                },
                PubNonce {
                    bytes: pub_bytes,
                    r1,
                    r2,
                },
            ))
        }

        /// Generate a fresh `(SecNonce, PubNonce)` pair using a [`TryCryptoRng`] (`BIP-327` `NonceGen`).
        ///
        /// # Errors
        /// Returns [`MusigError`] if `rng` fails or `pk` is invalid.
        pub fn nonce_gen_with_rng<R: TryCryptoRng + ?Sized>(
            rng: &mut R,
            secret_key: Option<&[u8; $field_len]>,
            pk: &[u8; $compressed_len],
            aggpk: Option<&[u8; $field_len]>,
            msg: Option<&[u8]>,
            extra_in: Option<&[u8]>,
        ) -> Result<(SecNonce, PubNonce), MusigError> {
            let mut session_rand = [0u8; $field_len];
            rng.try_fill_bytes(&mut session_rand)
                .map_err(|_| MusigError::RngFailure)?;
            let res = nonce_gen_internal(&session_rand, secret_key, pk, aggpk, msg, extra_in);
            session_rand.zeroize();
            res
        }

        /// Aggregate participant [`PubNonce`]s into an [`AggNonce`] (`BIP-327` `NonceAgg`).
        ///
        /// # Errors
        /// Returns [`MusigError::EmptyInputs`] if `pubnonces` is empty.
        pub fn nonce_agg(pubnonces: &[PubNonce]) -> Result<AggNonce, MusigError> {
            if pubnonces.is_empty() {
                return Err(MusigError::EmptyInputs);
            }
            let mut acc1 = ProjectivePoint::IDENTITY;
            let mut acc2 = ProjectivePoint::IDENTITY;
            for pn in pubnonces {
                acc1 += ProjectivePoint::from(pn.r1);
                acc2 += ProjectivePoint::from(pn.r2);
            }
            let r1 = acc1.to_affine();
            let r2 = acc2.to_affine();
            let mut bytes = [0u8; $pubnonce_len];
            bytes[..$compressed_len].copy_from_slice(&encode_cbytes_ext(&r1));
            bytes[$compressed_len..].copy_from_slice(&encode_cbytes_ext(&r2));
            Ok(AggNonce { bytes, r1, r2 })
        }

        /// Precomputed MuSig2 signing/verification session (`(Q, gacc, tacc, b, R.x, R.y parity, e)`).
        #[derive(Copy, Clone, Debug)]
        pub struct Session {
            keyagg: KeyAggContext,
            b: Scalar,
            r_xbytes: [u8; $field_len],
            r_has_even_y: bool,
            e: Scalar,
        }

        impl Session {
            /// Initialize a MuSig2 signing/verification session from `(keyagg, aggnonce, msg)`.
            #[must_use]
            pub fn new(keyagg: KeyAggContext, aggnonce: &AggNonce, msg: &[u8]) -> Self {
                let q_xbytes = keyagg.xonly_pubkey().to_bytes();

                let mut hb = tagged_hash_new(NONCECOEF_TAG_DRAFT.as_bytes());
                hb.update(&aggnonce.bytes);
                hb.update(&q_xbytes);
                hb.update(msg);
                let b_digest: FieldBytes = hb.finalize();
                let b = <Scalar as Reduce<FieldBytes>>::reduce(&b_digest);

                let r_sum =
                    lincomb_two_affine_vartime_jac(&Scalar::ONE, &aggnonce.r1, &b, &aggnonce.r2)
                        .to_affine();

                // BIP-327 fallback: if `R_1 + b * R_2 == O`, substitute `R = G`.
                let r = if bool::from(r_sum.is_identity()) {
                    AffinePoint::GENERATOR
                } else {
                    r_sum
                };
                // `r` is finite on both branches, so these are its canonical `x` bytes.
                let mut r_xbytes = [0u8; $field_len];
                r_xbytes.copy_from_slice(r.x().as_slice());
                let r_has_even_y = !bool::from(r.y_is_odd());

                // Challenge reuses `CHALLENGE_TAG` so final aggregate signatures verify as
                // standard single-key Schnorr signatures on the active curve.
                let mut he = tagged_hash_new(CHALLENGE_TAG.as_bytes());
                he.update(&r_xbytes);
                he.update(&q_xbytes);
                he.update(msg);
                let e_digest: FieldBytes = he.finalize();
                let e = <Scalar as Reduce<FieldBytes>>::reduce(&e_digest);

                Self {
                    keyagg,
                    b,
                    r_xbytes,
                    r_has_even_y,
                    e,
                }
            }

            /// Produce a `FIELD_LEN`-byte partial signature, consuming and zeroizing `secnonce`
            /// (`BIP-327` `Sign`).
            ///
            /// `pubkeys` must be the ordered key list this session's [`KeyAggContext`] was built
            /// from (see [`KeyAggContext::key_agg_coeff`]).
            ///
            /// Like `libsecp256k1`'s `secp256k1_musig_partial_sign`, this does **not** verify the
            /// partial signature before returning it; BIP-327 recommends that check as a
            /// fault-injection countermeasure and allows omitting it. Use
            /// [`Self::sign_verified`] to include it.
            ///
            /// # Errors
            /// Returns [`MusigError`] if `secret_key` is invalid or does not match `secnonce`'s
            /// bound public key, if `pubkeys` is not this context's key list, or if the signer's
            /// key is absent from it. `secnonce` is consumed and wiped in every case.
            pub fn sign(
                &self,
                secnonce: SecNonce,
                secret_key: &[u8; $field_len],
                pubkeys: &[[u8; $compressed_len]],
            ) -> Result<[u8; $field_len], MusigError> {
                let (d_raw, pk_bytes) = derive_signer(secret_key)?;
                self.sign_core(secnonce, &d_raw, &pk_bytes, pubkeys)
            }

            /// [`Self::sign`] followed by `BIP-327` `PartialSigVerifyInternal` of the result
            /// against the signer's own `pubnonce` (the [`PubNonce`] returned together with
            /// `secnonce` by nonce generation, i.e. the one the other participants hold).
            ///
            /// This is the BIP-327 countermeasure against random or provoked computation
            /// faults: a partial signature that would not verify is never released.
            ///
            /// # Errors
            /// As [`Self::sign`], plus [`MusigError::InvalidPartialSignature`] if the partial
            /// signature does not verify under `pubnonce` (a computation fault, or a `pubnonce`
            /// that does not belong to `secnonce`).
            pub fn sign_verified(
                &self,
                secnonce: SecNonce,
                secret_key: &[u8; $field_len],
                pubkeys: &[[u8; $compressed_len]],
                pubnonce: &PubNonce,
            ) -> Result<[u8; $field_len], MusigError> {
                let (d_raw, pk_bytes) = derive_signer(secret_key)?;
                let psig = self.sign_core(secnonce, &d_raw, &pk_bytes, pubkeys)?;
                if !self.partial_sig_verify(&psig, pubnonce, &pk_bytes, pubkeys) {
                    return Err(MusigError::InvalidPartialSignature(0));
                }
                Ok(psig)
            }

            /// `BIP-327` `Sign` without the trailing self-verification, for an already parsed
            /// secret scalar `d_raw` and its compressed public key `pk_bytes`.
            fn sign_core(
                &self,
                secnonce: SecNonce,
                d_raw: &NonZeroScalar,
                pk_bytes: &[u8; $compressed_len],
                pubkeys: &[[u8; $compressed_len]],
            ) -> Result<[u8; $field_len], MusigError> {
                if !bool::from(pk_bytes.ct_eq(&secnonce.pk)) {
                    return Err(MusigError::InvalidSecretKey);
                }

                let a = self.keyagg.key_agg_coeff(pk_bytes, pubkeys)?;

                let r_odd_choice = subtle::Choice::from(u8::from(!self.r_has_even_y));
                let mut k1 = Scalar::conditional_select(
                    secnonce.k1.as_ref(),
                    &-(*secnonce.k1),
                    r_odd_choice,
                );
                let mut k2 = Scalar::conditional_select(
                    secnonce.k2.as_ref(),
                    &-(*secnonce.k2),
                    r_odd_choice,
                );

                let q_odd_choice = self.keyagg.q.y_is_odd();
                let g = Scalar::conditional_select(&Scalar::ONE, &-Scalar::ONE, q_odd_choice);
                let mut d_eff = g * self.keyagg.gacc * (**d_raw);

                let s = k1 + self.b * k2 + self.e * a * d_eff;
                k1.zeroize();
                k2.zeroize();
                d_eff.zeroize();
                // `secnonce` was taken by value: dropping it here wipes `(k_1, k_2)`.
                drop(secnonce);

                let mut psig = [0u8; $field_len];
                psig.copy_from_slice(s.to_repr().as_slice());
                Ok(psig)
            }

            /// Verify a participant's partial signature (`BIP-327` `PartialSigVerify`).
            ///
            /// Returns `false` for a non-canonical `partial_sig`, an invalid `signer_pk`, a
            /// `pubkeys` list that is not this context's key list, a signer that is not in it,
            /// or a failing verification equation.
            #[must_use]
            pub fn partial_sig_verify(
                &self,
                partial_sig: &[u8; $field_len],
                pubnonce: &PubNonce,
                signer_pk: &[u8; $compressed_len],
                pubkeys: &[[u8; $compressed_len]],
            ) -> bool {
                let s_fb: FieldBytes = (*partial_sig).into();
                let Some(s) = Scalar::from_repr(s_fb).into_option() else {
                    return false;
                };
                let Some(p_pt) = decode_compressed(signer_pk).into_option() else {
                    return false;
                };
                let Ok(a) = self.keyagg.key_agg_coeff(signer_pk, pubkeys) else {
                    return false;
                };

                let mut re_s = lincomb_two_affine_vartime_jac(
                    &Scalar::ONE,
                    &pubnonce.r1,
                    &self.b,
                    &pubnonce.r2,
                )
                .to_affine();
                if !self.r_has_even_y {
                    re_s = -re_s;
                }

                let g = if bool::from(self.keyagg.q.y_is_odd()) {
                    -Scalar::ONE
                } else {
                    Scalar::ONE
                };
                let weight_p = self.e * a * g * self.keyagg.gacc;

                // Check `s * G == Re_s + weight_p * P` <=> `weight_p * P + (-s) * G + Re_s == O`.
                let diff = super::double_mul_affine_vartime(&weight_p, &p_pt, &(-s))
                    + ProjectivePoint::from(re_s);
                bool::from(diff.to_affine().is_identity())
            }

            /// Sum canonical partial signatures to produce a final [`Signature`] (BIP-327
            /// `PartialSigAgg`). Callers should verify each contribution with
            /// [`Self::partial_sig_verify`], or verify the final signature with [`VerifyingKey::verify`].
            ///
            /// # Errors
            /// Returns [`MusigError`] if `partial_sigs` is empty or any partial signature scalar
            /// is `>= n`.
            pub fn partial_sig_agg(
                &self,
                partial_sigs: &[[u8; $field_len]],
            ) -> Result<Signature, MusigError> {
                if partial_sigs.is_empty() {
                    return Err(MusigError::EmptyInputs);
                }
                let mut s = Scalar::ZERO;
                for (i, psig) in partial_sigs.iter().enumerate() {
                    let fb: FieldBytes = (*psig).into();
                    let s_i = Scalar::from_repr(fb)
                        .into_option()
                        .ok_or(MusigError::InvalidPartialSignature(i))?;
                    s += s_i;
                }
                let g = if bool::from(self.keyagg.q.y_is_odd()) {
                    -Scalar::ONE
                } else {
                    Scalar::ONE
                };
                s += self.e * g * self.keyagg.tacc;

                // `r_xbytes` is the canonical `x` of the finite session nonce `R`, so this
                // reduction is the identity map.
                let r_fe = FieldElement::reduce_bytes(&self.r_xbytes);
                Ok(Signature::from_parts(r_fe, s))
            }
        }

        /// Parse `secret_key` and derive its compressed public key (`BIP-327` `IndividualPubkey`).
        ///
        /// The scalar is returned in a [`Zeroizing`] wrapper so that it is wiped on every exit
        /// path of the caller, including early error returns.
        fn derive_signer(
            secret_key: &[u8; $field_len],
        ) -> Result<(Zeroizing<NonZeroScalar>, [u8; $compressed_len]), MusigError> {
            let sk_fb = Zeroizing::new(FieldBytes::from(*secret_key));
            let d_raw = Zeroizing::new(
                NonZeroScalar::from_repr(*sk_fb)
                    .into_option()
                    .ok_or(MusigError::InvalidSecretKey)?,
            );
            let pk_bytes = encode_compressed(&mul_base_ct_affine(&d_raw))
                .into_option()
                .ok_or(MusigError::InvalidSecretKey)?;
            Ok((d_raw, pk_bytes))
        }

        /// Stateless single-round deterministic signer (`BIP-327` `DeterministicSign`) for the
        /// final participant who already holds `agg_other_nonce` (the [`AggNonce`] of all *other*
        /// signers).
        ///
        /// `pubkeys` must be the ordered key list `keyagg` was built from. The partial signature
        /// is verified against the derived [`PubNonce`] before it is returned.
        ///
        /// # Errors
        /// Returns [`MusigError`] if either half of `agg_other_nonce` is the point at infinity
        /// (BIP-327 parses it with `cpoint`, which rejects that encoding), if `secret_key` is
        /// invalid, if `pubkeys` is not `keyagg`'s key list or does not contain the signer, if a
        /// derived nonce is zero, or if the partial signature fails self-verification.
        pub fn deterministic_sign(
            secret_key: &[u8; $field_len],
            agg_other_nonce: &AggNonce,
            keyagg: KeyAggContext,
            pubkeys: &[[u8; $compressed_len]],
            msg: &[u8],
            aux_rand: Option<&[u8; $field_len]>,
        ) -> Result<(PubNonce, [u8; $field_len]), MusigError> {
            // `AggNonce` admits the infinity encoding (a session aggregate may legitimately be
            // infinite), but `DeterministicSign` runs `NonceAgg((pubnonce, aggothernonce))`,
            // which does not.
            if bool::from(agg_other_nonce.r1.is_identity() | agg_other_nonce.r2.is_identity()) {
                return Err(MusigError::InvalidNonce);
            }

            let (d_raw, pk_bytes) = derive_signer(secret_key)?;

            // Refuse to derive a nonce at all unless the signer really is a participant of
            // `keyagg`: the deterministic nonce does not depend on the signer's coefficient, so
            // signing under a context that does not contain the signer's key would leak it.
            let _ = keyagg.key_agg_coeff(&pk_bytes, pubkeys)?;

            let mut sk_masked = Zeroizing::new(*secret_key);
            if let Some(rand) = aux_rand {
                let mut h_aux = tagged_hash_new(AUX_TAG_DRAFT.as_bytes());
                h_aux.update(rand);
                let mut mask = h_aux.finalize();
                for i in 0..$field_len {
                    sk_masked[i] ^= mask[i];
                }
                mask.zeroize();
            }

            let aggpk_bytes = keyagg.xonly_pubkey().to_bytes();
            let derive_k =
                |idx: u8, sk_m: &[u8; $field_len]| -> Result<NonZeroScalar, MusigError> {
                    let mut h = tagged_hash_new(DET_NONCE_TAG_DRAFT.as_bytes());
                    h.update(sk_m);
                    h.update(&agg_other_nonce.bytes);
                    h.update(&aggpk_bytes);
                    h.update(&(msg.len() as u64).to_be_bytes());
                    h.update(msg);
                    h.update(&[idx]);
                    let mut d: FieldBytes = h.finalize();
                    let mut sc = <Scalar as Reduce<FieldBytes>>::reduce(&d);
                    d.zeroize();
                    let nz = NonZeroScalar::new(sc).into_option();
                    sc.zeroize();
                    nz.ok_or(MusigError::ZeroNonce)
                };

            let k1 = Zeroizing::new(derive_k(0, &sk_masked)?);
            let k2 = Zeroizing::new(derive_k(1, &sk_masked)?);
            drop(sk_masked);

            let r1 = mul_base_ct_affine(&k1);
            let r2 = mul_base_ct_affine(&k2);
            let b1 = encode_compressed(&r1)
                .into_option()
                .ok_or(MusigError::ZeroNonce)?;
            let b2 = encode_compressed(&r2)
                .into_option()
                .ok_or(MusigError::ZeroNonce)?;
            let mut pub_bytes = [0u8; $pubnonce_len];
            pub_bytes[..$compressed_len].copy_from_slice(&b1);
            pub_bytes[$compressed_len..].copy_from_slice(&b2);

            let pubnonce = PubNonce {
                bytes: pub_bytes,
                r1,
                r2,
            };
            let secnonce = SecNonce {
                k1: *k1,
                k2: *k2,
                pk: pk_bytes,
            };

            let full_r1 =
                (ProjectivePoint::from(r1) + ProjectivePoint::from(agg_other_nonce.r1)).to_affine();
            let full_r2 =
                (ProjectivePoint::from(r2) + ProjectivePoint::from(agg_other_nonce.r2)).to_affine();
            let mut aggnonce_bytes = [0u8; $pubnonce_len];
            aggnonce_bytes[..$compressed_len].copy_from_slice(&encode_cbytes_ext(&full_r1));
            aggnonce_bytes[$compressed_len..].copy_from_slice(&encode_cbytes_ext(&full_r2));
            let aggnonce = AggNonce {
                bytes: aggnonce_bytes,
                r1: full_r1,
                r2: full_r2,
            };

            let session = Session::new(keyagg, &aggnonce, msg);
            let psig = session.sign_core(secnonce, &d_raw, &pk_bytes, pubkeys)?;
            if !session.partial_sig_verify(&psig, &pubnonce, &pk_bytes, pubkeys) {
                return Err(MusigError::InvalidPartialSignature(0));
            }
            Ok((pubnonce, psig))
        }
    };
}

pub(crate) use impl_musig2;
