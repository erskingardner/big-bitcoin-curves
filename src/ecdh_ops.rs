//! Constant-time Elliptic Curve Diffie-Hellman (ECDH) shared-secret derivation macro
//! instantiated for [`crate::finney384::ecdh`] and [`crate::finney512::ecdh`].
//!
//! # Interoperability & Specification Status
//!
//! - **Raw shared point `S = d * P` (`diffie_hellman_point`):** **Upstream-verified** — exact
//!   group arithmetic matches `github.com/roasbeef/finneycurves` (`ScalarMult(&d, &P)`).
//! - **Default hashed shared secret (`diffie_hellman`):** **Draft (`finneycurves-rs`)** — hashes
//!   the compressed SEC 1 encoding `(0x02 | y_is_odd) || S.x` (`49` bytes on Finney-384, `65`
//!   bytes on Finney-512) using `SHA-384` / `SHA-512` to produce a `48`-byte / `64`-byte uniform
//!   shared secret, mirroring `libsecp256k1`'s default ECDH hash function (`ecdh_hash_function_sha256`).
//!   A Go implementation adopting this default KDF must hash the `49`/`65`-byte compressed point
//!   with `SHA-384`/`SHA-512`.

macro_rules! impl_ecdh {
    (
        hasher: $hasher:ty,
        field_bytes_len: $field_len:expr,
        compressed_len: $compressed_len:expr
    ) => {
        /// Specification status of the default hashed ECDH KDF (`SHA-384`/`SHA-512` over compressed SEC 1 point).
        pub const KDF_SPEC_STATUS: &str = "draft-finneycurves-rs";

        /// `S = secret * public` plus its validity flag, with every intermediate that depends
        /// on the secret wiped before returning.
        ///
        /// Substitutes `GENERATOR` when `public` is `IDENTITY` so the multiplication runs on a
        /// valid finite point with a constant-time execution trace; the flag then reports the
        /// input as invalid.
        fn shared_point(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
        ) -> (super::AffinePoint, subtle::Choice) {
            use elliptic_curve::zeroize::Zeroize;
            use subtle::ConditionallySelectable;

            let is_valid_in = !public.is_identity();
            let safe_pub =
                super::AffinePoint::conditional_select(&super::GENERATOR, public, is_valid_in);
            // `mul_ct_affine` forms `phi(P)` straight from the affine coordinates, avoiding the
            // field inversion the projective entry point would spend on re-normalizing `P`.
            let mut shared_proj = super::mul_ct_affine(&safe_pub, secret);
            let shared = shared_proj.to_affine();
            shared_proj.zeroize();
            let ok = is_valid_in & !shared.is_identity();
            (shared, ok)
        }

        /// Compute the raw shared curve point `S = secret * public` in constant time.
        ///
        /// Rejects [`super::AffinePoint::IDENTITY`] as input (and returns `None` if the shared
        /// point is the group identity).
        ///
        /// The returned point is the raw shared secret: callers are responsible for wiping it
        /// (it implements `Zeroize`) once they have derived what they need from it.
        #[must_use]
        pub fn diffie_hellman_point(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
        ) -> subtle::CtOption<super::AffinePoint> {
            let (shared, ok) = shared_point(secret, public);
            subtle::CtOption::new(shared, ok)
        }

        /// Compute the hashed ECDH shared secret `H(encode_compressed(secret * public))` in
        /// constant time (`SHA-384` -> `48` bytes on Finney-384; `SHA-512` -> `64` bytes on Finney-512).
        ///
        /// **Draft Convention (`finneycurves-rs`):** Hashes the full compressed SEC 1 point
        /// `(0x02 | y_is_odd) || x` (`49` or `65` bytes), matching `libsecp256k1`'s default ECDH
        /// hash convention widened to curve size.
        ///
        /// The shared point, its compressed encoding and the hasher state are wiped before
        /// returning; only the digest leaves this function.
        #[must_use]
        pub fn diffie_hellman(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
        ) -> subtle::CtOption<[u8; $field_len]> {
            use elliptic_curve::zeroize::Zeroize;
            use sha2::Digest;

            let (mut pt, ok) = shared_point(secret, public);
            // On the invalid-input path `pt` is a well-defined finite point, so the hash below
            // still runs on real data and the result is masked by `ok`.
            let mut compressed = super::encode_compressed(&pt).unwrap_or([0u8; $compressed_len]);
            pt.zeroize();
            let mut digest = <$hasher>::digest(&compressed);
            compressed.zeroize();
            let mut out = [0u8; $field_len];
            out.copy_from_slice(&digest);
            digest.zeroize();
            subtle::CtOption::new(out, ok)
        }

        /// Compute ECDH with a caller-supplied KDF callback receiving `(x_bytes, y_bytes)` of
        /// `S = secret * public` (matching `libsecp256k1`'s custom ECDH hash hook).
        ///
        /// The coordinate buffers handed to `kdf` are wiped after it returns.
        pub fn diffie_hellman_custom<T, F>(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
            kdf: F,
        ) -> Option<T>
        where
            F: FnOnce(&[u8; $field_len], &[u8; $field_len]) -> T,
        {
            use elliptic_curve::{point::AffineCoordinates, zeroize::Zeroize};

            let (mut pt, ok) = shared_point(secret, public);
            if !bool::from(ok) {
                pt.zeroize();
                return None;
            }
            let mut x_fb = pt.x();
            let mut y_fb = pt.y();
            pt.zeroize();
            let mut x = [0u8; $field_len];
            let mut y = [0u8; $field_len];
            x.copy_from_slice(x_fb.as_slice());
            y.copy_from_slice(y_fb.as_slice());
            x_fb.zeroize();
            y_fb.zeroize();
            let out = kdf(&x, &y);
            x.zeroize();
            y.zeroize();
            Some(out)
        }
    };
}

pub(crate) use impl_ecdh;
