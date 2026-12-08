//! Finney-512 (`secp512k1` candidate): `y^2 = x^3 + 7` over `p = 2^512 - 314,258,493`.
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
    field::{BETA, EQUATION_B, FieldElement, MODULUS_HEX},
    glv::{GlvDecomposition, split_scalar_glv},
    scalar::{LAMBDA, Scalar},
};
pub use elliptic_curve::{
    bigint::{Odd, U512},
    consts::U64,
};

use elliptic_curve::{
    CurveArithmetic, PrimeCurveArithmetic,
    array::Array,
    consts::U65,
    hazmat::FieldArithmetic,
    point::AffineCoordinates,
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
};
use primeorder::{PrimeCurveParams, point_arithmetic};

/// Group order `n` of Finney-512 in hexadecimal (big-endian).
pub const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077";

/// Base-field prime `p = 2^512 - 314258493` as an [`Odd<U512>`].
pub const MODULUS: Odd<U512> = Odd::<U512>::from_be_hex(MODULUS_HEX);

/// Group order `n` as an [`Odd<U512>`].
pub const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER_HEX);

/// Generator x-coordinate `Gx = 2` (`x = 1` is not on the curve since `p == 3 mod 8`).
pub const GENERATOR_X: FieldElement = FieldElement::from_u64(2);

/// Generator y-coordinate `Gy`.
pub const GENERATOR_Y: FieldElement = FieldElement::from_hex_vartime(
    "53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2",
);

/// Finney-512 (`secp512k1` candidate) curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Finney512;

/// Systematic curve alias.
pub type Secp512k1 = Finney512;

impl elliptic_curve::Curve for Finney512 {
    /// 64-byte serialized field elements and scalars.
    type FieldBytesSize = U64;

    /// 512-bit integer type backing field elements and scalars.
    type Uint = U512;

    /// Prime group order `n`.
    const ORDER: Odd<U512> = ORDER;
}

impl elliptic_curve::PrimeCurve for Finney512 {}

impl elliptic_curve::point::PointCompression for Finney512 {
    /// Compressed SEC1 points (`0x02`/`0x03` + 64-byte `x`) are the default encoding.
    const COMPRESS_POINTS: bool = true;
}

impl elliptic_curve::point::PointCompaction for Finney512 {
    const COMPACT_POINTS: bool = false;
}

/// Finney-512 point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<Finney512>;

/// Finney-512 point in homogeneous projective coordinates (`Renes-Costello-Batina` complete formulas).
pub type ProjectivePoint = primeorder::ProjectivePoint<Finney512>;

/// Base generator point `G = (2, Gy)` in affine coordinates.
pub const GENERATOR: AffinePoint = AffinePoint::GENERATOR;

/// 64-byte serialized Finney-512 field element or scalar.
pub type FieldBytes = elliptic_curve::FieldBytes<Finney512>;

/// 65-byte compressed SEC1-encoded Finney-512 curve point.
pub type CompressedPoint = Array<u8, U65>;

/// SEC1-encoded Finney-512 curve point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<Finney512>;

/// Non-zero Finney-512 scalar.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<Finney512>;

/// Finney-512 public key wrapper.
pub type PublicKey = elliptic_curve::PublicKey<Finney512>;

/// Finney-512 secret key wrapper.
pub type SecretKey = elliptic_curve::SecretKey<Finney512>;

impl CurveArithmetic for Finney512 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for Finney512 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for Finney512 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for Finney512 {
    type PointArithmetic = point_arithmetic::EquationAIsZero;
    type Backend = GlvBackend;

    const EQUATION_A: FieldElement = FieldElement::ZERO;
    const EQUATION_B: FieldElement = EQUATION_B;
    const GENERATOR: (FieldElement, FieldElement) = (GENERATOR_X, GENERATOR_Y);
}

crate::curve_ops::impl_curve_ops!(
    curve: Finney512,
    uint: U512,
    field_bytes_len: 64,
    compressed_len: 65,
    half_nibbles: 64,
    wnaf_buf_len: 260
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
    let x = FieldElement::from_bytes(&pt.x()).unwrap_or(FieldElement::ZERO);
    let beta_x_bytes = (x * BETA).to_bytes();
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
