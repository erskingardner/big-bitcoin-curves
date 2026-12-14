//! `secp384k1` (`callebtc/secp384k1`): `y^2 = x^3 + 10` over `p = 2^384 - 25,454,517`.
//!
//! Default 384-bit curve of this crate. See `docs/SAFECURVES_AND_ECOSYSTEM.md` for parameter
//! verification and comparison with `finney384` (available via `--features finney`).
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

/// Group order `n` of `secp384k1` in hexadecimal (big-endian).
pub const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467";

/// Base-field prime `p = 2^384 - 25454517` as an [`Odd<U384>`].
pub const MODULUS: Odd<U384> = Odd::<U384>::from_be_hex(MODULUS_HEX);

/// Group order `n` as an [`Odd<U384>`].
pub const ORDER: Odd<U384> = Odd::<U384>::from_be_hex(ORDER_HEX);

/// Generator x-coordinate `Gx = int(SHA-384("secp384k1 generator:2")) mod p`.
pub const GENERATOR_X: FieldElement = FieldElement::from_hex_vartime(
    "a7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7",
);

/// Generator y-coordinate `Gy` (even parity).
pub const GENERATOR_Y: FieldElement = FieldElement::from_hex_vartime(
    "b0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc",
);

/// `secp384k1` curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Secp384k1;

impl elliptic_curve::Curve for Secp384k1 {
    /// 48-byte serialized field elements and scalars.
    type FieldBytesSize = U48;

    /// 384-bit integer type backing field elements and scalars.
    type Uint = U384;

    /// Prime group order `n`.
    const ORDER: Odd<U384> = ORDER;
}

impl elliptic_curve::PrimeCurve for Secp384k1 {}

impl elliptic_curve::point::PointCompression for Secp384k1 {
    /// Compressed SEC1 points (`0x02`/`0x03` + 48-byte `x`) are the default encoding.
    const COMPRESS_POINTS: bool = true;
}

impl elliptic_curve::point::PointCompaction for Secp384k1 {
    const COMPACT_POINTS: bool = false;
}

/// `secp384k1` point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<Secp384k1>;

/// `secp384k1` point in homogeneous projective coordinates (`Renes-Costello-Batina` complete formulas).
pub type ProjectivePoint = primeorder::ProjectivePoint<Secp384k1>;

/// Base generator point `G = (Gx, Gy)` in affine coordinates.
pub const GENERATOR: AffinePoint = AffinePoint::GENERATOR;

/// 48-byte serialized `secp384k1` field element or scalar.
pub type FieldBytes = elliptic_curve::FieldBytes<Secp384k1>;

/// 49-byte compressed SEC1-encoded `secp384k1` curve point.
pub type CompressedPoint = Array<u8, U49>;

/// SEC1-encoded `secp384k1` curve point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<Secp384k1>;

/// Non-zero `secp384k1` scalar.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<Secp384k1>;

/// `secp384k1` public key wrapper.
pub type PublicKey = elliptic_curve::PublicKey<Secp384k1>;

/// `secp384k1` secret key wrapper.
pub type SecretKey = elliptic_curve::SecretKey<Secp384k1>;

impl CurveArithmetic for Secp384k1 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for Secp384k1 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for Secp384k1 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for Secp384k1 {
    type PointArithmetic = point_arithmetic::EquationAIsZero;
    type Backend = GlvBackend;

    const EQUATION_A: FieldElement = FieldElement::ZERO;
    const EQUATION_B: FieldElement = EQUATION_B;
    const GENERATOR: (FieldElement, FieldElement) = (GENERATOR_X, GENERATOR_Y);
}

crate::curve_ops::impl_curve_ops!(
    curve: Secp384k1,
    uint: U384,
    field_bytes_len: 48,
    compressed_len: 49,
    half_nibbles: 48,
    wnaf_buf_len: 196
);

/// Constant-time check that `(x, y)` satisfies `y^2 == x^3 + 10 (mod p)`.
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

/// Constant-time Elliptic Curve Diffie-Hellman (ECDH) over `secp384k1` (`SHA-384`).
#[cfg(feature = "ecdh")]
pub mod ecdh {
    crate::ecdh_ops::impl_ecdh!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        compressed_len: 49,
        kdf_spec_status: "upstream-verified-c (SHA-384(encode_compressed(d * P)))"
    );
}

/// BIP-340-style Schnorr signatures, Taproot x-only key tweaking, and zero-`alloc` batch
/// verification over `secp384k1` (`SHA-384`, 48B keys, 96B signatures, `BIP0340-384/*` tags).
#[cfg(feature = "schnorr")]
pub mod schnorr {
    crate::schnorr_ops::impl_schnorr!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        sig_bytes_len: 96,
        spec_status: "upstream-verified (github.com/callebtc/secp384k1)",
        nil_aux_rule: "zero-masked (aux_rand = 0x00^48 when aux == None/NULL, matching secp384k1_nonce_function_bip340)",
        aux_tag: "BIP0340-384/aux",
        nonce_tag: "BIP0340-384/nonce",
        challenge_tag: "BIP0340-384/challenge",
        batch_tag: "BIP0340-384/batch",
        aux_tag_digest: [
            0x29, 0x33, 0x7c, 0x36, 0x63, 0xe5, 0xf5, 0x31, 0x20, 0x68, 0xef, 0x0d,
            0xda, 0x94, 0xa4, 0xe9, 0xbd, 0x67, 0x14, 0xde, 0x9e, 0xaf, 0xbc, 0xf0,
            0x77, 0x42, 0x25, 0xa0, 0x32, 0xcd, 0x03, 0xc5, 0xad, 0xc0, 0x24, 0xed,
            0x5d, 0x0f, 0xc1, 0xc9, 0x73, 0x05, 0x29, 0xb2, 0x98, 0xf3, 0x9a, 0xd9
        ],
        nonce_tag_digest: [
            0x81, 0x1c, 0x96, 0x2a, 0x9d, 0x00, 0x1d, 0x18, 0xea, 0x70, 0x6c, 0x61,
            0x5a, 0xd1, 0xc9, 0xcd, 0x17, 0x5d, 0x60, 0xf6, 0xa7, 0xdc, 0x9f, 0x26,
            0xdd, 0xa4, 0x5a, 0x08, 0x90, 0xef, 0x54, 0xf8, 0x20, 0xcc, 0x3a, 0x0a,
            0xc6, 0x7c, 0x99, 0x00, 0x84, 0x2e, 0xd5, 0x67, 0xd0, 0x7b, 0xbb, 0x69
        ],
        challenge_tag_digest: [
            0xbe, 0x00, 0x97, 0xab, 0xa5, 0xf8, 0x0b, 0xed, 0xe4, 0x05, 0x30, 0xe4,
            0x17, 0xa7, 0x4e, 0x71, 0xab, 0x06, 0x52, 0x3e, 0x17, 0x0f, 0x54, 0xef,
            0x21, 0x10, 0x28, 0x32, 0xa4, 0xec, 0x39, 0xa4, 0x8a, 0x4a, 0x39, 0xe7,
            0xde, 0x2a, 0x05, 0x94, 0xfa, 0xa5, 0xc2, 0x14, 0xfb, 0x55, 0xa6, 0x3d
        ]
    );
}

/// BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`) uniform 96-byte public-key encoding and
/// directional x-only v2 ECDH over `secp384k1` (`SHA-384`).
#[cfg(feature = "ellswift")]
pub mod ellswift {
    crate::ellswift_ops::impl_ellswift!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        ellswift_bytes_len: 96,
        hash_tags_status: "upstream-verified XDH tag (bip324_ellswift_xonly_ecdh_384 in callebtc/secp384k1); create PRNG implementation-defined per BIP-324",
        create_tag: "secp384k1_ellswift_create",
        xdh_tag: "bip324_ellswift_xonly_ecdh_384"
    );
}

/// BIP-327 MuSig2 two-nonce multi-signatures over `secp384k1` (`SHA-384`, 49B compressed keys,
/// 98B nonces, 96B standard `secp384k1` Schnorr aggregate signatures).
#[cfg(feature = "musig2")]
pub mod musig2 {
    crate::musig2_ops::impl_musig2!(
        hasher: sha2::Sha384,
        field_bytes_len: 48,
        compressed_len: 49,
        pubnonce_len: 98,
        agg_sig_status: "upstream-verified (verifies under callebtc/secp384k1 secp384k1_schnorrsig_verify)",
        internal_tags_status: "upstream-verified (KeyAgg-384 / MuSig-384 tags in callebtc/secp384k1)",
        keyagg_list_tag: "KeyAgg-384 list",
        keyagg_coeff_tag: "KeyAgg-384 coefficient",
        aux_tag: "MuSig-384/aux",
        nonce_tag: "MuSig-384/nonce",
        det_nonce_tag: "MuSig-384/deterministic/nonce",
        noncecoef_tag: "MuSig-384/noncecoef"
    );
}
