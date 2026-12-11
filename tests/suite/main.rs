//! Integration, parameter, differential, and exhaustive test suite for `finneycurves`.

#[cfg(all(feature = "bk", feature = "schnorr"))]
mod bk_vectors;
mod exhaustive;
mod field_scalar;
mod parameters;
#[cfg(all(
    feature = "schnorr",
    feature = "ecdh",
    feature = "ellswift",
    feature = "musig2"
))]
mod protocols;
mod ref_math;
mod scalar_mul_encoding;
mod vectors;
