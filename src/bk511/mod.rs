//! `bk511` (`bip-bk-curves`, Brandon Black): `y^2 = x^3 + 3` over `p = 2^511 - 66,464,101`.
//!
//! Enabled via the opt-in `bk` Cargo feature (`--features bk`). Specification:
//! <https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-curves.md>. See
//! `docs/CURVE_COMPARISON.md` for how it compares with the other curves in this crate.
//!
//! Unlike the other curves here, `p` and `n` are 511-bit numbers in 64-byte encodings. The spare
//! top bit carries the parity of `y` in the curve's native point encoding ([`encode_point`],
//! [`decode_point`]): 64 bytes for a full point, with no implicit-even-`y` convention. The
//! SEC 1 helpers inherited from the shared curve code (`encode_compressed`,
//! `decode_compressed`, the `primeorder` parsers) still work and use 65 bytes. The x-only
//! helpers (`encode_xonly`, `decode_xonly`) are BIP-340 conventions with no role in
//! `bip-bk-schnorr`.
//!
//! # Point Validation Warning
//!
//! Curves of `j`-invariant `0` (`y^2 = x^3 + b`) over `p == 1 (mod 3)` admit six
//! twist classes, several of which have small prime factors. Because `b` does
//! not appear in short-Weierstrass doubling formulas, **every untrusted point
//! must be validated on-curve** via [`decode_point`] or the other decoders.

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
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
};
use primeorder::{PrimeCurveParams, point_arithmetic};

/// Group order `n` of `bk511` in hexadecimal (big-endian).
pub const ORDER_HEX: &str = "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69";

/// Base-field prime `p = 2^511 - 66464101` as an [`Odd<U512>`].
pub const MODULUS: Odd<U512> = Odd::<U512>::from_be_hex(MODULUS_HEX);

/// Group order `n` as an [`Odd<U512>`].
pub const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER_HEX);

/// Generator x-coordinate `Gx = 1`: the smallest positive `x` with `x^3 + 3` square mod `p`.
pub const GENERATOR_X: FieldElement = FieldElement::ONE;

/// Generator y-coordinate `Gy`: the even square root of `Gx^3 + 3`.
pub const GENERATOR_Y: FieldElement = FieldElement::from_u64(2);

/// `bk511` curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Bk511;

impl elliptic_curve::Curve for Bk511 {
    /// 64-byte serialized field elements and scalars (511 value bits and one spare top bit).
    type FieldBytesSize = U64;

    /// Integer type backing field elements and scalars.
    type Uint = U512;

    /// Prime group order `n`.
    const ORDER: Odd<U512> = ORDER;
}

impl elliptic_curve::PrimeCurve for Bk511 {}

impl elliptic_curve::point::PointCompression for Bk511 {
    /// Compressed SEC1 points (`0x02`/`0x03` + 64-byte `x`) are the default SEC1 encoding.
    const COMPRESS_POINTS: bool = true;
}

impl elliptic_curve::point::PointCompaction for Bk511 {
    const COMPACT_POINTS: bool = false;
}

/// `bk511` point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<Bk511>;

/// `bk511` point in homogeneous projective coordinates (`Renes-Costello-Batina` complete formulas).
pub type ProjectivePoint = primeorder::ProjectivePoint<Bk511>;

/// Base generator point `G = (Gx, Gy)` in affine coordinates.
pub const GENERATOR: AffinePoint = AffinePoint::GENERATOR;

/// 64-byte serialized `bk511` field element or scalar.
pub type FieldBytes = elliptic_curve::FieldBytes<Bk511>;

/// 65-byte compressed SEC1-encoded `bk511` curve point.
pub type CompressedPoint = Array<u8, U65>;

/// SEC1-encoded `bk511` curve point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<Bk511>;

/// Non-zero `bk511` scalar.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<Bk511>;

/// `bk511` public key wrapper.
pub type PublicKey = elliptic_curve::PublicKey<Bk511>;

/// `bk511` secret key wrapper.
pub type SecretKey = elliptic_curve::SecretKey<Bk511>;

impl CurveArithmetic for Bk511 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for Bk511 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for Bk511 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for Bk511 {
    type PointArithmetic = point_arithmetic::EquationAIsZero;
    type Backend = GlvBackend;

    const EQUATION_A: FieldElement = FieldElement::ZERO;
    const EQUATION_B: FieldElement = EQUATION_B;
    const GENERATOR: (FieldElement, FieldElement) = (GENERATOR_X, GENERATOR_Y);
}

crate::curve_ops::impl_curve_ops!(
    curve: Bk511,
    uint: U512,
    field_bytes_len: 64,
    compressed_len: 65,
    half_nibbles: 64,
    wnaf_buf_len: 260
);

/// Encoded length `L` of a `bk511` point, field element or scalar.
pub const ENCODED_LEN: usize = 64;

/// Encode a finite point in the `bip-bk-curves` format: `bytes(x + (y mod 2) * 2^511)`, the
/// big-endian `x` with the parity of `y` in the top bit of the first byte.
///
/// Returns `None` (`is_some == 0`) for the identity, which has no encoding. Constant time.
#[must_use]
pub fn encode_point(point: &AffinePoint) -> CtOption<[u8; 64]> {
    CtOption::new(encode_finite(point), !point.is_identity())
}

/// [`encode_point`] for a point known to be finite (the identity would encode as zeros).
#[cfg_attr(not(feature = "schnorr"), allow(dead_code))]
pub(crate) fn encode_finite(point: &AffinePoint) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(point.x().as_slice());
    out[0] |= point.y_is_odd().unwrap_u8() << 7;
    out
}

/// Decode a `bip-bk-curves` point encoding (`decode_point` of the specification).
///
/// Fails unless the 511 low bits are a canonical `x < p` with `x^3 + 3` a square mod `p`;
/// the top bit then selects the parity of `y`. Every finite point has exactly one encoding,
/// and the all-zero string never decodes (`x = 0` is not on the curve). Constant time.
#[must_use]
pub fn decode_point(bytes: &[u8; 64]) -> CtOption<AffinePoint> {
    let y_is_odd = Choice::from(bytes[0] >> 7);
    let mut x_bytes: FieldBytes = (*bytes).into();
    x_bytes[0] &= 0x7f;
    FieldElement::from_bytes(&x_bytes).and_then(|x| {
        let rhs = x.square() * x + EQUATION_B;
        rhs.sqrt().and_then(|y| {
            let y = FieldElement::conditional_select(&y, &-y, y.is_odd() ^ y_is_odd);
            AffinePoint::from_coordinates(&x.to_bytes(), &y.to_bytes())
        })
    })
}

/// Constant-time check that `(x, y)` satisfies `y^2 == x^3 + 3 (mod p)`.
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

/// `bip-bk-schnorr` signatures over `bk511`: 64-byte keys with the `y` parity bit,
/// 128-byte signatures, `expand_message_xmd` with SHA-256 and `BK511/*` DSTs.
#[cfg(feature = "schnorr")]
pub mod schnorr {
    crate::bk_schnorr_ops::impl_bk_schnorr!(
        curve_name: "BK511",
        field_bytes_len: 64,
        sig_bytes_len: 128
    );
}
