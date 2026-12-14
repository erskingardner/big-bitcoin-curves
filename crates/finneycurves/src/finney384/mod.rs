//! Finney-384 (`roasbeef/finneycurves`): `y^2 = x^3 + 7` over `p = 2^384 - 225,114,369`.
//!
//! Enabled via the opt-in `finney` Cargo feature (`--features finney`). See
//! `docs/SAFECURVES_AND_ECOSYSTEM.md` for how Finney-384 compares with [`crate::secp384k1`].
//!
//! # Point Validation Warning
//!
//! Curves of `j`-invariant `0` (`y^2 = x^3 + b`) over `p == 1 (mod 3)` admit six
//! twist classes, several of which have small prime factors. Because `b` does
//! not appear in short-Weierstrass doubling formulas, **every untrusted point
//! must be validated on-curve** via [`AffinePoint`]/[`ProjectivePoint`] decoding.

pub(crate) mod field;
pub(crate) mod glv;
pub(crate) mod scalar;

pub use self::{
    field::{BETA, EQUATION_B, FieldElement, MINUS_3_SQRT, MODULUS_HEX},
    glv::{GlvDecomposition, split_scalar_glv},
    scalar::{LAMBDA, Scalar},
};
pub use elliptic_curve::{
    bigint::{Odd, U384},
    consts::U48,
};

use elliptic_curve::{
    CurveArithmetic, PrimeCurveArithmetic,
    array::Array,
    consts::U49,
    hazmat::FieldArithmetic,
    point::AffineCoordinates,
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
};
use primeorder::{PrimeCurveParams, point_arithmetic};

/// Group order `n` of Finney-384 in hexadecimal (big-endian).
pub const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71";

/// Base-field prime `p = 2^384 - 225114369` as an [`Odd<U384>`].
pub const MODULUS: Odd<U384> = Odd::<U384>::from_be_hex(MODULUS_HEX);

/// Group order `n` as an [`Odd<U384>`].
pub const ORDER: Odd<U384> = Odd::<U384>::from_be_hex(ORDER_HEX);

/// Generator x-coordinate `Gx = 1`.
pub const GENERATOR_X: FieldElement = FieldElement::ONE;

/// Generator y-coordinate `Gy`.
pub const GENERATOR_Y: FieldElement = FieldElement::from_hex_vartime(
    "74ca6fba6612e219b7e2e1100ca93b9ca808c90a692df81d671c842fceeaed9422614bee9aece32569bd9f8e6eef0065",
);

/// Finney-384 (`roasbeef/finneycurves`) curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Finney384;

impl elliptic_curve::Curve for Finney384 {
    /// 48-byte serialized field elements and scalars.
    type FieldBytesSize = U48;

    /// 384-bit integer type backing field elements and scalars.
    type Uint = U384;

    /// Prime group order `n`.
    const ORDER: Odd<U384> = ORDER;
}

impl elliptic_curve::PrimeCurve for Finney384 {}

impl elliptic_curve::point::PointCompression for Finney384 {
    /// Compressed SEC1 points (`0x02`/`0x03` + 48-byte `x`) are the default encoding.
    const COMPRESS_POINTS: bool = true;
}

impl elliptic_curve::point::PointCompaction for Finney384 {
    const COMPACT_POINTS: bool = false;
}

/// Finney-384 point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<Finney384>;

/// Finney-384 point in homogeneous projective coordinates (`Renes-Costello-Batina` complete formulas).
pub type ProjectivePoint = primeorder::ProjectivePoint<Finney384>;

/// Base generator point `G = (1, Gy)` in affine coordinates.
pub const GENERATOR: AffinePoint = AffinePoint::GENERATOR;

/// 48-byte serialized Finney-384 field element or scalar.
pub type FieldBytes = elliptic_curve::FieldBytes<Finney384>;

/// 49-byte compressed SEC1-encoded Finney-384 curve point.
pub type CompressedPoint = Array<u8, U49>;

/// SEC1-encoded Finney-384 curve point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<Finney384>;

/// Non-zero Finney-384 scalar.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<Finney384>;

/// Finney-384 public key wrapper.
pub type PublicKey = elliptic_curve::PublicKey<Finney384>;

/// Finney-384 secret key wrapper.
pub type SecretKey = elliptic_curve::SecretKey<Finney384>;

impl CurveArithmetic for Finney384 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for Finney384 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for Finney384 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for Finney384 {
    type PointArithmetic = point_arithmetic::EquationAIsZero;
    type Backend = GlvBackend;

    const EQUATION_A: FieldElement = FieldElement::ZERO;
    const EQUATION_B: FieldElement = EQUATION_B;
    const GENERATOR: (FieldElement, FieldElement) = (GENERATOR_X, GENERATOR_Y);
}

crate::curve_ops::impl_curve_ops!(
    curve: Finney384,
    uint: U384,
    field_bytes_len: 48,
    compressed_len: 49,
    half_nibbles: 48,
    wnaf_buf_len: 196
);

/// Constant-time check that `(x, y)` satisfies `y^2 == x^3 + 7 (mod p)`.
#[inline]
#[must_use]
pub fn is_on_curve(x: &FieldElement, y: &FieldElement) -> Choice {
    let lhs = y.square();
    let rhs = x.square() * x + EQUATION_B;
    lhs.ct_eq(&rhs)
}

/// Apply the efficiently computable GLV endomorphism `phi(x, y) = (beta * x, y)`
/// (`== lambda * P`) to an [`AffinePoint`] in constant time.
#[inline]
#[must_use]
pub fn endomorphism_affine(pt: &AffinePoint) -> AffinePoint {
    let is_id = pt.is_identity();
    let beta_x_bytes = (coord_fe(&pt.x()) * BETA).to_bytes();
    // `(beta * x, y)` is on the curve whenever `(x, y)` is (`beta^3 == 1`), so the validating
    // constructor only yields `None` for the identity input `(0, 0)`, which maps to itself.
    let mapped =
        AffinePoint::from_coordinates(&beta_x_bytes, &pt.y()).unwrap_or(AffinePoint::IDENTITY);
    AffinePoint::conditional_select(&mapped, &AffinePoint::IDENTITY, is_id)
}

/// Apply the GLV endomorphism `phi(P) = lambda * P` to a [`ProjectivePoint`].
#[inline]
#[must_use]
pub fn endomorphism_projective(pt: &ProjectivePoint) -> ProjectivePoint {
    ProjectivePoint::from(endomorphism_affine(&pt.to_affine()))
}

/// Constant-time Elliptic Curve Diffie-Hellman (ECDH) over Finney-384 (`SHA-384`).
#[cfg(feature = "ecdh")]
pub mod ecdh {
    crate::ecdh_ops::impl_ecdh!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        compressed_len: 49,
        kdf_spec_status: "draft-finneycurves-rs (SHA-384(encode_compressed(d * P)))"
    );
}

/// BIP-340-style Schnorr signatures, Taproot x-only key tweaking, and zero-`alloc` batch
/// verification over Finney-384 (`SHA-384`, 48B keys, 96B signatures).
#[cfg(feature = "schnorr")]
pub mod schnorr {
    crate::schnorr_ops::impl_schnorr!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        sig_bytes_len: 96,
        spec_status: "upstream-verified (github.com/roasbeef/finneycurves)",
        nil_aux_rule: "zero-masked (aux_rand = 0x00^field_bytes, matching Go Sign(msg, nil))",
        aux_tag: "secp384k1/aux",
        nonce_tag: "secp384k1/nonce",
        challenge_tag: "secp384k1/challenge",
        batch_tag: "secp384k1/schnorr/batch",
        aux_tag_digest: [
            0xe3, 0x78, 0x05, 0x57, 0x12, 0x1e, 0x84, 0x1d, 0xc9, 0xa2, 0xa8, 0xdc,
            0xf8, 0x83, 0x09, 0xff, 0xf2, 0xcb, 0xfa, 0xec, 0x06, 0xa0, 0x50, 0xa4,
            0x1d, 0xee, 0xec, 0xd9, 0x7a, 0x8f, 0xd3, 0x77, 0xcc, 0x4a, 0xb5, 0x16,
            0xe6, 0xdc, 0xaf, 0x53, 0x25, 0x13, 0xb8, 0x73, 0x76, 0x51, 0xc6, 0x1d
        ],
        nonce_tag_digest: [
            0x85, 0xfc, 0x19, 0x9b, 0x32, 0xe4, 0xd3, 0xb2, 0x06, 0xff, 0xcd, 0x54,
            0x2b, 0x9f, 0xc8, 0x7c, 0x87, 0xdf, 0x49, 0x26, 0x8f, 0x06, 0xef, 0x76,
            0x70, 0x03, 0x94, 0x2c, 0x12, 0x91, 0x5b, 0xc5, 0x4b, 0x15, 0xed, 0x2a,
            0x99, 0xfe, 0x81, 0x6c, 0x29, 0x49, 0xee, 0xf5, 0xcf, 0x75, 0xd1, 0xeb
        ],
        challenge_tag_digest: [
            0x69, 0x18, 0x68, 0xa2, 0x24, 0xcd, 0x6e, 0xf6, 0x47, 0xd9, 0xc8, 0x2e,
            0x81, 0xbd, 0x4e, 0xce, 0x34, 0xdb, 0x7b, 0x2d, 0xbd, 0xa9, 0x25, 0x13,
            0xc6, 0x11, 0xc2, 0xc0, 0xa4, 0xe1, 0xaf, 0xe6, 0x8d, 0x69, 0xc1, 0x2d,
            0xca, 0x51, 0x86, 0xee, 0xbb, 0x6f, 0x19, 0xdd, 0xe3, 0xfe, 0x07, 0x5c
        ]
    );
}

/// BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`) uniform 96-byte public-key encoding and
/// directional x-only v2 ECDH over Finney-384 (`SHA-384`).
#[cfg(feature = "ellswift")]
pub mod ellswift {
    crate::ellswift_ops::impl_ellswift!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        ellswift_bytes_len: 96,
        hash_tags_status: "draft-finneycurves-rs (must match on Go side for deterministic create & BIP-324 XDH)",
        create_tag: "secp384k1/ellswift/create",
        xdh_tag: "secp384k1/ellswift/xdh"
    );
}

/// BIP-327 MuSig2 two-nonce multi-signatures over Finney-384 (`SHA-384`, 49B compressed keys,
/// 98B nonces, 96B standard Finney-384 Schnorr aggregate signatures).
#[cfg(feature = "musig2")]
pub mod musig2 {
    crate::musig2_ops::impl_musig2!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        compressed_len: 49,
        pubnonce_len: 98,
        agg_sig_status: "upstream-verified (reuses schnorr_challenge_tag; verifies under Go PublicKey.Verify)",
        internal_tags_status: "draft-finneycurves-rs (must match on Go side for KeyAgg, NonceGen, and Session)",
        keyagg_list_tag: "secp384k1/MuSig2/KeyAgg list",
        keyagg_coeff_tag: "secp384k1/MuSig2/KeyAgg coefficient",
        aux_tag: "secp384k1/MuSig2/aux",
        nonce_tag: "secp384k1/MuSig2/nonce",
        det_nonce_tag: "secp384k1/MuSig2/deterministic/nonce",
        noncecoef_tag: "secp384k1/MuSig2/noncecoef"
    );
}
