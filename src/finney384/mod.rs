//! Finney-384 (`secp384k1`): `y^2 = x^3 + 7` over `p = 2^384 - 225,114,369`.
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

/// Finney-384 (`secp384k1`) curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Finney384;

/// Systematic curve alias.
pub type Secp384k1 = Finney384;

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
