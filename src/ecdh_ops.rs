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

        /// Compute the raw shared curve point `S = secret * public` in constant time.
        ///
        /// Rejects [`super::AffinePoint::IDENTITY`] as input (and returns `None` if the shared
        /// point is the group identity).
        #[must_use]
        pub fn diffie_hellman_point(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
        ) -> subtle::CtOption<super::AffinePoint> {
            use subtle::ConditionallySelectable;

            let is_valid_in = !public.is_identity();
            // Substitute `GENERATOR` when `public` is `IDENTITY` so `mul_ct` executes on a valid
            // finite point with a constant-time execution trace, then mask the result with `CtOption`.
            let safe_pub =
                super::AffinePoint::conditional_select(&super::GENERATOR, public, is_valid_in);
            let shared = super::mul_ct(&super::ProjectivePoint::from(safe_pub), secret).to_affine();
            let ok = is_valid_in & !shared.is_identity();
            subtle::CtOption::new(shared, ok)
        }

        /// Compute the hashed ECDH shared secret `H(encode_compressed(secret * public))` in
        /// constant time (`SHA-384` -> `48` bytes on Finney-384; `SHA-512` -> `64` bytes on Finney-512).
        ///
        /// **Draft Convention (`finneycurves-rs`):** Hashes the full compressed SEC 1 point
        /// `(0x02 | y_is_odd) || x` (`49` or `65` bytes), matching `libsecp256k1`'s default ECDH
        /// hash convention widened to curve size.
        #[must_use]
        pub fn diffie_hellman(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
        ) -> subtle::CtOption<[u8; $field_len]> {
            use sha2::Digest;

            let shared_opt = diffie_hellman_point(secret, public);
            let ok = shared_opt.is_some();
            let pt = shared_opt.unwrap_or(super::GENERATOR);
            let compressed = super::encode_compressed(&pt).unwrap_or([0u8; $compressed_len]);
            let digest = <$hasher>::digest(compressed);
            let mut out = [0u8; $field_len];
            out.copy_from_slice(&digest);
            subtle::CtOption::new(out, ok)
        }

        /// Compute ECDH with a caller-supplied KDF callback receiving `(x_bytes, y_bytes)` of
        /// `S = secret * public` (matching `libsecp256k1`'s custom ECDH hash hook).
        pub fn diffie_hellman_custom<T, F>(
            secret: &super::NonZeroScalar,
            public: &super::AffinePoint,
            kdf: F,
        ) -> Option<T>
        where
            F: FnOnce(&[u8; $field_len], &[u8; $field_len]) -> T,
        {
            use elliptic_curve::point::AffineCoordinates;

            let pt = diffie_hellman_point(secret, public).into_option()?;
            let mut x = [0u8; $field_len];
            let mut y = [0u8; $field_len];
            x.copy_from_slice(pt.x().as_slice());
            y.copy_from_slice(pt.y().as_slice());
            Some(kdf(&x, &y))
        }
    };
}

pub(crate) use impl_ecdh;
