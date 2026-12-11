//! `bip-bk-schnorr` signatures over [`crate::bk383`] and [`crate::bk511`].
//!
//! Specification: <https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-schnorr.md>.
//! The scheme follows BIP-340 with these differences:
//!
//! - **Full points with parity.** Public keys and nonce points use the curve's native
//!   `L`-byte encoding (`encode_point`): `x` with the parity of `y` in the spare top bit. There
//!   is no implicit-even-`y` convention and no negation of `d` or `k`.
//! - **Full-width hashing to scalars.** Challenges and nonces are `L` bytes of RFC 9380
//!   `expand_message_xmd` with SHA-256, top bit cleared, reduced mod `n`. DSTs are
//!   `"<NAME>/aux"`, `"<NAME>/nonce"`, `"<NAME>/challenge"` with `<NAME>` = `BK383` / `BK511`.
//! - **Arbitrary-length messages**, and 32 bytes of auxiliary randomness.
//!
//! Interoperability: the upstream test vectors (`bk/test-vectors.csv`, 16 per curve) are
//! replayed in `tests/suite/bk_vectors.rs`.
//!
//! Like `libsecp256k1` and this crate's BIP-340 module, signing does not verify the result
//! unless asked to (`SigningKey::sign_with_aux_verified`); the specification's "abort if
//! Verify fails" step is a fault-attack countermeasure that callers opt into.

/// SHA-256 `expand_message_xmd` (RFC 9380, section 5.3.1) over `prefix || parts`, into `N`
/// bytes, for a DST of at most 255 bytes.
///
/// Callers inside the crate pass fixed DSTs; [`expand_message_xmd`] is the checked public form.
pub(crate) fn xmd<const N: usize>(prefix: &[&[u8]], parts: &[&[u8]], dst: &[u8]) -> [u8; N] {
    use sha2::{Digest, Sha256};
    use zeroize::Zeroize;

    const { assert!(N > 0 && N <= 255 * 32, "expand_message_xmd output length") };
    debug_assert!(dst.len() <= 255);
    #[allow(clippy::cast_possible_truncation, reason = "DST length is at most 255")]
    let dst_len = [dst.len() as u8];
    #[allow(
        clippy::cast_possible_truncation,
        reason = "N <= 8160 by the const assertion"
    )]
    let len_be = (N as u16).to_be_bytes();

    let mut h = Sha256::new();
    h.update([0u8; 64]);
    for part in prefix.iter().chain(parts) {
        h.update(part);
    }
    h.update(len_be);
    h.update([0u8]);
    h.update(dst);
    h.update(dst_len);
    let mut b0: [u8; 32] = h.finalize().into();

    let mut out = [0u8; N];
    let mut bi = [0u8; 32];
    let mut i = 1usize;
    while (i - 1) * 32 < N {
        let mut input = [0u8; 32];
        for (j, byte) in input.iter_mut().enumerate() {
            *byte = b0[j] ^ if i == 1 { 0 } else { bi[j] };
        }
        let mut h = Sha256::new();
        h.update(input);
        input.zeroize();
        #[allow(
            clippy::cast_possible_truncation,
            reason = "i <= 255 by the const assertion"
        )]
        h.update([i as u8]);
        h.update(dst);
        h.update(dst_len);
        bi = h.finalize().into();
        let start = (i - 1) * 32;
        let end = (start + 32).min(N);
        out[start..end].copy_from_slice(&bi[..end - start]);
        i += 1;
    }
    b0.zeroize();
    bi.zeroize();
    out
}

/// RFC 9380 `expand_message_xmd` with SHA-256: `N` uniform bytes from `msg` under `dst`.
///
/// Returns `None` if `dst` is longer than 255 bytes. `N` must be between 1 and 8160 (a
/// compile-time check).
#[must_use]
pub fn expand_message_xmd<const N: usize>(msg: &[u8], dst: &[u8]) -> Option<[u8; N]> {
    (dst.len() <= 255).then(|| xmd::<N>(&[msg], &[], dst))
}

macro_rules! impl_bk_schnorr {
    (
        curve_name: $name:literal,
        field_bytes_len: $len:expr,
        sig_bytes_len: $sig_len:expr
    ) => {
        use super::{
            AffinePoint, FieldBytes, FieldElement, NonZeroScalar, STRAUSS_POINTS, Scalar,
            SecretKey, VartimeJac, decode_point, double_mul_affine_vartime_jac, encode_finite,
            encode_point, lincomb_multi_affine_vartime_jac, mul_base_ct_affine,
            mul_base_vartime_jac,
        };
        use core::fmt;
        use elliptic_curve::{
            Generate,
            ff::PrimeField,
            ops::{Reduce, ReduceNonZero},
            rand_core::TryCryptoRng,
            subtle::{ConditionallySelectable, CtOption},
            zeroize::{Zeroize, ZeroizeOnDrop},
        };
        use sha2::{Digest, Sha256};

        pub use crate::bk_schnorr_ops::expand_message_xmd;
        pub use signature::{self, Error, RandomizedSigner, Result, Signer, Verifier};

        /// Curve name used as the DST prefix (`bip-bk-schnorr`'s *name*).
        pub const CURVE_NAME: &str = $name;

        /// DST of the auxiliary-randomness mask.
        pub const AUX_DST: &str = concat!($name, "/aux");

        /// DST of the nonce derivation.
        pub const NONCE_DST: &str = concat!($name, "/nonce");

        /// DST of the challenge.
        pub const CHALLENGE_DST: &str = concat!($name, "/challenge");

        /// DST of this crate's batch-verification randomizers (internal to the verifier;
        /// no effect on the wire format).
        pub const BATCH_DST: &str = concat!($name, "/batch");

        /// Encoded length `L` of keys, points and scalars.
        const L: usize = $len;

        /// *hash_to_scalar*: `L` bytes of `expand_message_xmd`, top bit cleared, reduced mod `n`.
        fn hash_to_scalar(dst: &str, prefix: &[&[u8]], parts: &[&[u8]]) -> Scalar {
            let mut bytes: [u8; L] = crate::bk_schnorr_ops::xmd(prefix, parts, dst.as_bytes());
            bytes[0] &= 0x7f;
            let mut fb: FieldBytes = bytes.into();
            bytes.zeroize();
            let k = <Scalar as Reduce<FieldBytes>>::reduce(&fb);
            fb.zeroize();
            k
        }

        /// The challenge `e = hash_to_scalar("challenge", r || pk || m)`.
        fn challenge(r: &[u8; L], pk: &[u8; L], msg_parts: &[&[u8]]) -> Scalar {
            hash_to_scalar(CHALLENGE_DST, &[r, pk], msg_parts)
        }

        /// A `bip-bk-schnorr` signature `r || s`: the encoded nonce point and the scalar `s`.
        ///
        /// Parsing checks `s < n` only; whether `r` encodes a point is decided by verification,
        /// as the specification allows.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct Signature {
            r: [u8; L],
            s: Scalar,
        }

        impl Signature {
            /// Signature size in bytes (`2 * L`).
            pub const BYTE_SIZE: usize = $sig_len;

            /// Parse `r || s`, rejecting `s >= n`.
            ///
            /// # Errors
            /// If `s` is not a canonical scalar.
            pub fn from_bytes(bytes: &[u8; $sig_len]) -> Result<Self> {
                let mut r = [0u8; L];
                r.copy_from_slice(&bytes[..L]);
                let mut s_bytes = FieldBytes::default();
                s_bytes.copy_from_slice(&bytes[L..]);
                let s =
                    Option::<Scalar>::from(Scalar::from_repr(s_bytes)).ok_or_else(Error::new)?;
                Ok(Self { r, s })
            }

            /// Parse a slice of exactly [`Self::BYTE_SIZE`] bytes.
            ///
            /// # Errors
            /// On a wrong length or a non-canonical `s`.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let bytes: &[u8; $sig_len] = bytes.try_into().map_err(|_| Error::new())?;
                Self::from_bytes(bytes)
            }

            /// Serialize as `r || s`.
            #[must_use]
            pub fn to_bytes(&self) -> [u8; $sig_len] {
                let mut out = [0u8; $sig_len];
                out[..L].copy_from_slice(&self.r);
                out[L..].copy_from_slice(&self.s.to_repr());
                out
            }

            /// The encoded nonce point `r`.
            #[must_use]
            pub const fn r_bytes(&self) -> &[u8; L] {
                &self.r
            }

            /// The scalar `s`.
            #[must_use]
            pub const fn s(&self) -> &Scalar {
                &self.s
            }
        }

        impl TryFrom<&[u8]> for Signature {
            type Error = Error;

            fn try_from(bytes: &[u8]) -> Result<Self> {
                Self::from_slice(bytes)
            }
        }

        /// A public key: a full curve point in the native `L`-byte encoding.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub struct VerifyingKey {
            point: AffinePoint,
            bytes: [u8; L],
        }

        impl VerifyingKey {
            /// Encoded size in bytes (`L`).
            pub const BYTE_SIZE: usize = $len;

            /// Decode a public key with `decode_point` (full on-curve validation).
            ///
            /// # Errors
            /// If the bytes do not encode a curve point.
            pub fn from_bytes(bytes: &[u8; L]) -> Result<Self> {
                let point =
                    Option::<AffinePoint>::from(decode_point(bytes)).ok_or_else(Error::new)?;
                Ok(Self {
                    point,
                    bytes: *bytes,
                })
            }

            /// Decode a slice of exactly `L` bytes.
            ///
            /// # Errors
            /// On a wrong length or an invalid point.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let bytes: &[u8; L] = bytes.try_into().map_err(|_| Error::new())?;
                Self::from_bytes(bytes)
            }

            /// Wrap a finite point.
            ///
            /// # Errors
            /// If `point` is the identity.
            pub fn from_affine(point: AffinePoint) -> Result<Self> {
                let bytes = Option::<[u8; L]>::from(encode_point(&point)).ok_or_else(Error::new)?;
                Ok(Self { point, bytes })
            }

            /// The `L`-byte encoding.
            #[must_use]
            pub const fn to_bytes(&self) -> [u8; L] {
                self.bytes
            }

            /// The `L`-byte encoding, by reference.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; L] {
                &self.bytes
            }

            /// The public point.
            #[must_use]
            pub const fn as_affine(&self) -> &AffinePoint {
                &self.point
            }

            /// Verify `sig` on `msg` (`bip-bk-schnorr` *Verification*).
            ///
            /// # Errors
            /// If the signature is invalid.
            pub fn verify(&self, msg: &[u8], sig: &Signature) -> Result<()> {
                self.verify_multipart(&[msg], sig)
            }

            /// Verify `sig` on the concatenation of `msg_parts`.
            ///
            /// Skips the square root that decoding `r` would cost (the specification's
            /// optional step 3) and keeps the infinity check: `R' = s * G - e * P` is computed
            /// in Jacobian coordinates, its `x` compared with `r`'s as `X == x_r * Z^2`, and
            /// only then is `Z` inverted to compare the parity of `y`.
            ///
            /// # Errors
            /// If the signature is invalid.
            pub fn verify_multipart(&self, msg_parts: &[&[u8]], sig: &Signature) -> Result<()> {
                let y_odd = sig.r[0] >> 7 == 1;
                let mut x_bytes: FieldBytes = sig.r.into();
                x_bytes[0] &= 0x7f;
                let r_x = Option::<FieldElement>::from(FieldElement::from_bytes(&x_bytes))
                    .ok_or_else(Error::new)?;
                let e = challenge(&sig.r, &self.bytes, msg_parts);
                let jac = double_mul_affine_vartime_jac(&-e, &self.point, &sig.s);
                if jac.infinity || jac.x != r_x * jac.z.square() {
                    return Err(Error::new());
                }
                let z_inv = Option::<FieldElement>::from(jac.z.invert_vartime_fast())
                    .ok_or_else(Error::new)?;
                let y = jac.y * z_inv.square() * z_inv;
                if bool::from(y.is_odd()) == y_odd {
                    Ok(())
                } else {
                    Err(Error::new())
                }
            }
        }

        impl Verifier<Signature> for VerifyingKey {
            fn verify(&self, msg: &[u8], signature: &Signature) -> Result<()> {
                VerifyingKey::verify(self, msg, signature)
            }
        }

        impl TryFrom<&[u8]> for VerifyingKey {
            type Error = Error;

            fn try_from(bytes: &[u8]) -> Result<Self> {
                Self::from_slice(bytes)
            }
        }

        /// A secret key `d` in `[1, n - 1]` with its public key.
        #[derive(Clone)]
        pub struct SigningKey {
            secret: NonZeroScalar,
            verifying_key: VerifyingKey,
        }

        impl SigningKey {
            /// Encoded size in bytes (`L`).
            pub const BYTE_SIZE: usize = $len;

            /// Parse a secret key, rejecting `0` and values `>= n`.
            ///
            /// # Errors
            /// If the bytes are not a scalar in `[1, n - 1]`.
            pub fn from_bytes(bytes: &[u8; L]) -> Result<Self> {
                let fb: FieldBytes = (*bytes).into();
                let secret = Option::<NonZeroScalar>::from(NonZeroScalar::from_repr(fb))
                    .ok_or_else(Error::new)?;
                Ok(Self::from(secret))
            }

            /// Parse a slice of exactly `L` bytes.
            ///
            /// # Errors
            /// On a wrong length or an out-of-range scalar.
            pub fn from_slice(bytes: &[u8]) -> Result<Self> {
                let bytes: &[u8; L] = bytes.try_into().map_err(|_| Error::new())?;
                Self::from_bytes(bytes)
            }

            /// The secret key bytes.
            #[must_use]
            pub fn to_bytes(&self) -> [u8; L] {
                self.secret.to_repr().into()
            }

            /// The public key `d * G`.
            #[must_use]
            pub const fn verifying_key(&self) -> &VerifyingKey {
                &self.verifying_key
            }

            /// Sign with 32 bytes of auxiliary randomness (`bip-bk-schnorr` *Default signing*,
            /// without the final self-verification).
            ///
            /// # Errors
            /// Only in the negligible event that the derived nonce is `0 mod n`.
            pub fn sign_with_aux(&self, msg: &[u8], aux_rand: &[u8; 32]) -> Result<Signature> {
                self.sign_multipart_with_aux(&[msg], aux_rand)
            }

            /// [`Self::sign_with_aux`] on the concatenation of `msg_parts`.
            ///
            /// # Errors
            /// Only in the negligible event that the derived nonce is `0 mod n`.
            pub fn sign_multipart_with_aux(
                &self,
                msg_parts: &[&[u8]],
                aux_rand: &[u8; 32],
            ) -> Result<Signature> {
                self.sign_multipart_with_aux_ct(msg_parts, aux_rand)
                    .into_option()
                    .ok_or_else(Error::new)
            }

            /// Sign, then verify the signature before returning it (the specification's step 8,
            /// a countermeasure against fault attacks).
            ///
            /// # Errors
            /// If the nonce is zero or the computed signature does not verify.
            pub fn sign_with_aux_verified(
                &self,
                msg: &[u8],
                aux_rand: &[u8; 32],
            ) -> Result<Signature> {
                let sig = self.sign_with_aux(msg, aux_rand)?;
                self.verifying_key.verify(msg, &sig)?;
                Ok(sig)
            }

            /// Branch-free core of signing: the signature, or `None` when the derived nonce is
            /// `0 mod n`. As in this crate's BIP-340 module, a zero nonce is replaced by one so
            /// that the computation runs on defined data, and the result is wiped and flagged.
            #[must_use]
            pub fn sign_multipart_with_aux_ct(
                &self,
                msg_parts: &[&[u8]],
                aux_rand: &[u8; 32],
            ) -> CtOption<Signature> {
                let pk = &self.verifying_key.bytes;
                let mut mask: [u8; L] =
                    crate::bk_schnorr_ops::xmd(&[aux_rand], &[], AUX_DST.as_bytes());
                let mut t: [u8; L] = self.secret.to_repr().into();
                for (tb, mb) in t.iter_mut().zip(mask.iter()) {
                    *tb ^= *mb;
                }
                mask.zeroize();

                let mut k = hash_to_scalar(NONCE_DST, &[&t, pk], msg_parts);
                t.zeroize();
                let nonce_is_zero = k.is_zero();
                k.conditional_assign(&Scalar::ONE, nonce_is_zero);

                // `k != 0`, so `R` is finite and always has an encoding.
                let mut r = encode_finite(&mul_base_ct_affine(&k));
                let e = challenge(&r, pk, msg_parts);
                let mut s = k + e * *self.secret;
                k.zeroize();

                s.conditional_assign(&Scalar::ZERO, nonce_is_zero);
                for byte in &mut r {
                    byte.conditional_assign(&0, nonce_is_zero);
                }
                CtOption::new(Signature { r, s }, !nonce_is_zero)
            }
        }

        impl From<NonZeroScalar> for SigningKey {
            fn from(secret: NonZeroScalar) -> Self {
                let point = mul_base_ct_affine(&secret);
                // `d != 0` and `n` is prime, so `d * G` is finite and has an encoding.
                let bytes = encode_finite(&point);
                Self {
                    secret,
                    verifying_key: VerifyingKey { point, bytes },
                }
            }
        }

        impl From<&SecretKey> for SigningKey {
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
            /// Signs with all-zero auxiliary data, which the specification permits when no
            /// randomness is available.
            fn try_sign(&self, msg: &[u8]) -> Result<Signature> {
                self.sign_with_aux(msg, &[0u8; 32])
            }
        }

        impl RandomizedSigner<Signature> for SigningKey {
            fn try_sign_with_rng<R: TryCryptoRng + ?Sized>(
                &self,
                rng: &mut R,
                msg: &[u8],
            ) -> Result<Signature> {
                let mut aux = [0u8; 32];
                rng.try_fill_bytes(&mut aux).map_err(|_| Error::new())?;
                self.sign_with_aux(msg, &aux)
            }
        }

        impl AsRef<VerifyingKey> for SigningKey {
            fn as_ref(&self) -> &VerifyingKey {
                &self.verifying_key
            }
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
                self.secret.zeroize();
            }
        }

        impl ZeroizeOnDrop for SigningKey {}

        /// One `(verifying_key, message, signature)` entry for [`verify_batch`].
        #[derive(Copy, Clone, Debug)]
        pub struct BatchItem<'a> {
            /// Signer's public key.
            pub verifying_key: VerifyingKey,
            /// Signed message bytes.
            pub message: &'a [u8],
            /// Parsed signature.
            pub signature: Signature,
        }

        /// Batch verification (`bip-bk-schnorr` *Batch verification*) without heap allocation.
        ///
        /// Checks `(sum a_i * s_i) * G == sum a_i * R_i + sum (a_i * e_i) * P_i` with `a_1 = 1`
        /// and the other `a_i` in `[1, n - 1]` derived from `rand_seed` and a SHA-256 hash of
        /// the whole batch. Every `r_i` must decode to a point. The sum is a Strauss
        /// multi-scalar multiplication, a few signatures at a time, as in the BIP-340 module.
        ///
        /// # Errors
        /// If any `r_i` does not decode or the combined equation fails.
        pub fn verify_batch(items: &[BatchItem<'_>], rand_seed: &[u8; 32]) -> Result<()> {
            const SIGS_PER_PASS: usize = STRAUSS_POINTS / 2;

            match items {
                [] => return Ok(()),
                [one] => return one.verifying_key.verify(one.message, &one.signature),
                _ => {}
            }

            let mut tr = Sha256::new();
            tr.update(BATCH_DST.as_bytes());
            tr.update(rand_seed);
            for item in items {
                tr.update(item.verifying_key.bytes);
                tr.update(item.signature.to_bytes());
                tr.update((item.message.len() as u64).to_be_bytes());
                tr.update(item.message);
            }
            let batch_key: [u8; 32] = tr.finalize().into();

            let mut s_total = Scalar::ZERO;
            let mut rhs = VartimeJac::INFINITY;
            for (pass, group) in items.chunks(SIGS_PER_PASS).enumerate() {
                let mut terms = [(Scalar::ZERO, AffinePoint::IDENTITY); STRAUSS_POINTS];
                for (slot, item) in group.iter().enumerate() {
                    let idx = pass * SIGS_PER_PASS + slot;
                    let r_pt = Option::<AffinePoint>::from(decode_point(&item.signature.r))
                        .ok_or_else(Error::new)?;
                    let a_i = if idx == 0 {
                        Scalar::ONE
                    } else {
                        let mut bytes: [u8; L] = crate::bk_schnorr_ops::xmd(
                            &[&batch_key, &(idx as u64).to_be_bytes()],
                            &[],
                            BATCH_DST.as_bytes(),
                        );
                        bytes[0] &= 0x7f;
                        <Scalar as ReduceNonZero<FieldBytes>>::reduce_nonzero(&bytes.into())
                    };
                    let e_i = challenge(
                        &item.signature.r,
                        &item.verifying_key.bytes,
                        &[item.message],
                    );
                    s_total += a_i * item.signature.s;
                    terms[2 * slot] = (a_i, r_pt);
                    terms[2 * slot + 1] = (a_i * e_i, item.verifying_key.point);
                }
                rhs = rhs.add_jac(&lincomb_multi_affine_vartime_jac(&terms[..2 * group.len()]));
            }

            if rhs.add_jac(&mul_base_vartime_jac(&-s_total)).infinity {
                Ok(())
            } else {
                Err(Error::new())
            }
        }

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn sign_verify_roundtrip_and_tamper() {
                let sk =
                    SigningKey::from(NonZeroScalar::new(Scalar::from(0x1234_5678u64)).unwrap());
                let aux = [7u8; 32];
                let sig = sk.sign_with_aux_verified(b"msg", &aux).unwrap();
                let vk = *sk.verifying_key();
                assert!(vk.verify(b"msg", &sig).is_ok());
                assert!(vk.verify(b"msh", &sig).is_err());
                let mut bytes = sig.to_bytes();
                bytes[0] ^= 0x80; // flip the parity bit of R
                assert!(
                    vk.verify(b"msg", &Signature::from_bytes(&bytes).unwrap())
                        .is_err()
                );
                let reparsed = VerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
                assert_eq!(reparsed, vk);
            }

            #[test]
            fn batch_accepts_valid_and_rejects_one_bad() {
                let msgs: [&[u8]; 9] = [b"", b"a", b"bb", b"ccc", b"d", b"e", b"f", b"g", b"h"];
                let mut items = [None; 9];
                for (i, msg) in msgs.iter().enumerate() {
                    let sk =
                        SigningKey::from(NonZeroScalar::new(Scalar::from(3 + i as u64)).unwrap());
                    let sig = sk.sign_with_aux(msg, &[i as u8; 32]).unwrap();
                    items[i] = Some(BatchItem {
                        verifying_key: *sk.verifying_key(),
                        message: msg,
                        signature: sig,
                    });
                }
                let mut items = items.map(Option::unwrap);
                assert!(verify_batch(&items, &[1u8; 32]).is_ok());
                items[5].message = b"tampered";
                assert!(verify_batch(&items, &[1u8; 32]).is_err());
            }
        }
    };
}

pub(crate) use impl_bk_schnorr;

#[cfg(test)]
mod tests {
    extern crate std;

    /// RFC 9380 Appendix K.1 (`expand_message_xmd`, SHA-256), the vectors `bk/reference.py`
    /// also checks.
    #[test]
    fn expand_message_xmd_rfc9380_k1() {
        const DST: &[u8] = b"QUUX-V01-CS02-with-expander-SHA256-128";
        let hex = |s: &str| -> std::vec::Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        let short: [u8; 0x20] = super::xmd(&[b"abc"], &[], DST);
        assert_eq!(
            short.as_slice(),
            hex("d8ccab23b5985ccea865c6c97b6e5b8350e794e603b4b97902f53a8a0d605615")
        );
        let long: [u8; 0x80] = super::xmd(&[b"a", b"bc"], &[], DST);
        assert_eq!(
            long.as_slice(),
            hex(
                "abba86a6129e366fc877aab32fc4ffc70120d8996c88aee2fe4b32d6c7b6437a647e6c3163d40b76a73cf6a5674ef1d890f95b664ee0afa5359a5c4e07985635bbecbac65d747d3d2da7ec2b8221b17b0ca9dc8a1ac1c07ea6a1e60583e2cb00058e77b7b72a298425cd1b941ad4ec65e8afc50303a22c0f99b0509b4c895f40"
            )
        );
    }
}
