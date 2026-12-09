//! Finney-512 (`roasbeef/finneycurves`): `y^2 = x^3 + 7` over `p = 2^512 - 314,258,493`.
//!
//! Enabled via the opt-in `finney` Cargo feature (`--features finney`). See
//! `docs/SAFECURVES_AND_ECOSYSTEM.md` for how Finney-512 compares with [`crate::secp512k1`].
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

/// Finney-512 (`roasbeef/finneycurves`) curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Finney512;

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

/// Constant-time Elliptic Curve Diffie-Hellman (ECDH) over Finney-512 (`SHA-512`).
#[cfg(feature = "ecdh")]
pub mod ecdh {
    crate::ecdh_ops::impl_ecdh!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        compressed_len: 65,
        kdf_spec_status: "draft-finneycurves-rs (SHA-512(encode_compressed(d * P)))"
    );
}

/// BIP-340-style Schnorr signatures, Taproot x-only key tweaking, and zero-`alloc` batch
/// verification over Finney-512 (`SHA-512`, 64B keys, 128B signatures).
#[cfg(feature = "schnorr")]
pub mod schnorr {
    crate::schnorr_ops::impl_schnorr!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        sig_bytes_len: 128,
        spec_status: "upstream-verified (github.com/roasbeef/finneycurves)",
        nil_aux_rule: "zero-masked (aux_rand = 0x00^field_bytes, matching Go Sign(msg, nil))",
        aux_tag: "secp512k1/aux",
        nonce_tag: "secp512k1/nonce",
        challenge_tag: "secp512k1/challenge",
        batch_tag: "secp512k1/schnorr/batch",
        aux_tag_digest: [
            0xcf, 0x36, 0x0c, 0xbe, 0xe9, 0xe0, 0x65, 0x05, 0xdf, 0x42, 0x5d, 0x96, 0x55, 0xd0, 0x2c, 0x60,
            0x89, 0x03, 0x28, 0xf7, 0x55, 0x96, 0xeb, 0xfa, 0x98, 0xca, 0xcc, 0x0b, 0xdc, 0x42, 0xd8, 0xca,
            0x17, 0xed, 0xd6, 0xf4, 0xa8, 0x82, 0xd0, 0xa6, 0x9d, 0x6e, 0xb9, 0x4e, 0x15, 0x7e, 0x7d, 0xa2,
            0xc2, 0x9c, 0x6c, 0x4f, 0x2d, 0x2c, 0x5e, 0x01, 0x8e, 0x0f, 0xab, 0x1b, 0xaa, 0x6b, 0xf8, 0x7e
        ],
        nonce_tag_digest: [
            0x73, 0x32, 0xc1, 0x50, 0xe3, 0x23, 0x08, 0x19, 0xf1, 0xfc, 0x62, 0x82, 0xd9, 0x45, 0xcd, 0x25,
            0x56, 0x45, 0x24, 0x5d, 0xbc, 0x91, 0xce, 0xa0, 0x5d, 0x30, 0x13, 0x1a, 0x41, 0xc3, 0x15, 0xeb,
            0xa6, 0x3f, 0xf0, 0xb2, 0xcb, 0x84, 0xbf, 0x59, 0x52, 0x01, 0xd5, 0x6c, 0x26, 0xbd, 0x4c, 0xf9,
            0x98, 0xc2, 0xae, 0x5e, 0x5e, 0xf8, 0xf9, 0xf4, 0x9e, 0x16, 0x80, 0x31, 0x8f, 0xe3, 0xd7, 0xad
        ],
        challenge_tag_digest: [
            0x42, 0x65, 0xbf, 0x20, 0x7f, 0x05, 0x16, 0xf1, 0x3a, 0xaa, 0xe3, 0xe4, 0xbc, 0xd8, 0xc1, 0x03,
            0xc1, 0xa7, 0x48, 0x1d, 0x68, 0x72, 0x5d, 0xef, 0xef, 0x5e, 0x1d, 0x99, 0x3f, 0xd2, 0xe7, 0xff,
            0xe4, 0x83, 0xef, 0xde, 0x88, 0x3c, 0x91, 0x4c, 0x4d, 0xed, 0xe1, 0x05, 0x71, 0xf7, 0xfe, 0x6a,
            0x11, 0x2b, 0xa4, 0xb9, 0x81, 0xe8, 0x08, 0x53, 0x21, 0xa2, 0xd3, 0x1c, 0x23, 0x37, 0xfe, 0xde
        ]
    );
}

/// BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`) uniform 128-byte public-key encoding and
/// directional x-only v2 ECDH over Finney-512 (`SHA-512`).
#[cfg(feature = "ellswift")]
pub mod ellswift {
    crate::ellswift_ops::impl_ellswift!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        ellswift_bytes_len: 128,
        hash_tags_status: "draft-finneycurves-rs (must match on Go side for deterministic create & BIP-324 XDH)",
        create_tag: "secp512k1/ellswift/create",
        xdh_tag: "secp512k1/ellswift/xdh"
    );
}

/// BIP-327 MuSig2 two-nonce multi-signatures over Finney-512 (`SHA-512`, 65B compressed keys,
/// 130B nonces, 128B standard Finney-512 Schnorr aggregate signatures).
#[cfg(feature = "musig2")]
pub mod musig2 {
    crate::musig2_ops::impl_musig2!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        compressed_len: 65,
        pubnonce_len: 130,
        agg_sig_status: "upstream-verified (reuses schnorr_challenge_tag; verifies under Go PublicKey.Verify)",
        internal_tags_status: "draft-finneycurves-rs (must match on Go side for KeyAgg, NonceGen, and Session)",
        keyagg_list_tag: "secp512k1/MuSig2/KeyAgg list",
        keyagg_coeff_tag: "secp512k1/MuSig2/KeyAgg coefficient",
        aux_tag: "secp512k1/MuSig2/aux",
        nonce_tag: "secp512k1/MuSig2/nonce",
        det_nonce_tag: "secp512k1/MuSig2/deterministic/nonce",
        noncecoef_tag: "secp512k1/MuSig2/noncecoef"
    );
}
