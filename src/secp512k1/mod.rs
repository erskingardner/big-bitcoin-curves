//! `secp512k1` (`callebtc/libsecp512k1`): `y^2 = x^3 + 3` over `p = 2^512 - 115,401,765`.
//!
//! Default 512-bit curve of this crate. See `docs/SAFECURVES_AND_ECOSYSTEM.md` for parameter
//! verification and comparison with `finney512` (available via `--features finney`).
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

/// Group order `n` of `secp512k1` in hexadecimal (big-endian).
pub const ORDER_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909";

/// Base-field prime `p = 2^512 - 115401765` as an [`Odd<U512>`].
pub const MODULUS: Odd<U512> = Odd::<U512>::from_be_hex(MODULUS_HEX);

/// Group order `n` as an [`Odd<U512>`].
pub const ORDER: Odd<U512> = Odd::<U512>::from_be_hex(ORDER_HEX);

/// Generator x-coordinate `Gx = int(SHA-512("secp512k1 generator:0")) mod p`.
pub const GENERATOR_X: FieldElement = FieldElement::from_hex_vartime(
    "5c09747717fd1ccbc3aca3c3ef3c6d6ab648bfe2744a58dc60683c883961072cb21bc16ccc727fa042ac65dda7549f812720c1a3a5718f1918141759f7c58c5a",
);

/// Generator y-coordinate `Gy` (even parity).
pub const GENERATOR_Y: FieldElement = FieldElement::from_hex_vartime(
    "83f6bb3a9c287ffe6bab91dbfd2043c96840a8ee39079e51f6e56541520205ff365040ded04278ba63ad360a50dc7be78b8c0a330be59b0bceae671e6f3ebbbc",
);

/// `secp512k1` curve marker type.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
pub struct Secp512k1;

impl elliptic_curve::Curve for Secp512k1 {
    /// 64-byte serialized field elements and scalars.
    type FieldBytesSize = U64;

    /// 512-bit integer type backing field elements and scalars.
    type Uint = U512;

    /// Prime group order `n`.
    const ORDER: Odd<U512> = ORDER;
}

impl elliptic_curve::PrimeCurve for Secp512k1 {}

impl elliptic_curve::point::PointCompression for Secp512k1 {
    /// Compressed SEC1 points (`0x02`/`0x03` + 64-byte `x`) are the default encoding.
    const COMPRESS_POINTS: bool = true;
}

impl elliptic_curve::point::PointCompaction for Secp512k1 {
    const COMPACT_POINTS: bool = false;
}

/// `secp512k1` point in affine coordinates.
pub type AffinePoint = primeorder::AffinePoint<Secp512k1>;

/// `secp512k1` point in homogeneous projective coordinates (`Renes-Costello-Batina` complete formulas).
pub type ProjectivePoint = primeorder::ProjectivePoint<Secp512k1>;

/// Base generator point `G = (Gx, Gy)` in affine coordinates.
pub const GENERATOR: AffinePoint = AffinePoint::GENERATOR;

/// 64-byte serialized `secp512k1` field element or scalar.
pub type FieldBytes = elliptic_curve::FieldBytes<Secp512k1>;

/// 65-byte compressed SEC1-encoded `secp512k1` curve point.
pub type CompressedPoint = Array<u8, U65>;

/// SEC1-encoded `secp512k1` curve point.
pub type Sec1Point = elliptic_curve::sec1::Sec1Point<Secp512k1>;

/// Non-zero `secp512k1` scalar.
pub type NonZeroScalar = elliptic_curve::NonZeroScalar<Secp512k1>;

/// `secp512k1` public key wrapper.
pub type PublicKey = elliptic_curve::PublicKey<Secp512k1>;

/// `secp512k1` secret key wrapper.
pub type SecretKey = elliptic_curve::SecretKey<Secp512k1>;

impl CurveArithmetic for Secp512k1 {
    type AffinePoint = AffinePoint;
    type ProjectivePoint = ProjectivePoint;
    type Scalar = Scalar;
}

impl FieldArithmetic for Secp512k1 {
    type FieldElement = FieldElement;
}

impl PrimeCurveArithmetic for Secp512k1 {
    type CurveGroup = ProjectivePoint;
}

impl PrimeCurveParams for Secp512k1 {
    type PointArithmetic = point_arithmetic::EquationAIsZero;
    type Backend = GlvBackend;

    const EQUATION_A: FieldElement = FieldElement::ZERO;
    const EQUATION_B: FieldElement = EQUATION_B;
    const GENERATOR: (FieldElement, FieldElement) = (GENERATOR_X, GENERATOR_Y);
}

crate::curve_ops::impl_curve_ops!(
    curve: Secp512k1,
    uint: U512,
    field_bytes_len: 64,
    compressed_len: 65,
    half_nibbles: 64,
    wnaf_buf_len: 260
);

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

/// Constant-time Elliptic Curve Diffie-Hellman (ECDH) over `secp512k1` (`SHA-512`).
#[cfg(feature = "ecdh")]
pub mod ecdh {
    crate::ecdh_ops::impl_ecdh!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        compressed_len: 65,
        kdf_spec_status: "upstream-verified-c (SHA-512(encode_compressed(d * P)))"
    );
}

/// BIP-340-style Schnorr signatures, Taproot x-only key tweaking, and zero-`alloc` batch
/// verification over `secp512k1` (`SHA-512`, 64B keys, 128B signatures, `BIP0340-512/*` tags).
#[cfg(feature = "schnorr")]
pub mod schnorr {
    crate::schnorr_ops::impl_schnorr!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        sig_bytes_len: 128,
        spec_status: "upstream-verified (github.com/callebtc/libsecp512k1)",
        nil_aux_rule: "zero-masked (aux_rand = 0x00^64 when aux == None/NULL, matching secp512k1_nonce_function_bip340)",
        aux_tag: "BIP0340-512/aux",
        nonce_tag: "BIP0340-512/nonce",
        challenge_tag: "BIP0340-512/challenge",
        batch_tag: "BIP0340-512/batch",
        aux_tag_digest: [
            0xde, 0x15, 0x50, 0x9b, 0x0c, 0xfe, 0xf8, 0xe8, 0xa4, 0x5a, 0x42, 0xe6, 0x6e, 0x03, 0x86, 0x82,
            0x11, 0x2c, 0x86, 0x3b, 0xac, 0x88, 0x58, 0x9e, 0x7f, 0xaf, 0x43, 0x0f, 0x69, 0x3e, 0x96, 0x67,
            0xc9, 0x12, 0xa9, 0x75, 0x0d, 0xb7, 0x49, 0x7f, 0x74, 0xf2, 0x76, 0x92, 0x70, 0x20, 0xdf, 0x05,
            0x92, 0x4c, 0x73, 0xf2, 0xb3, 0x68, 0xf6, 0x79, 0x4c, 0xea, 0xf4, 0x1c, 0x2e, 0xc8, 0x39, 0x52
        ],
        nonce_tag_digest: [
            0xdf, 0x04, 0x08, 0x8a, 0xfc, 0x05, 0xef, 0x1c, 0xf2, 0x2b, 0x1b, 0xaf, 0xad, 0xf8, 0xb6, 0x0b,
            0xaf, 0x28, 0x6f, 0xaa, 0x11, 0x58, 0xd7, 0x3a, 0xbc, 0xff, 0x0f, 0x33, 0xca, 0x3e, 0x61, 0xdc,
            0xb1, 0x2c, 0xed, 0x66, 0xd8, 0x59, 0xa2, 0x13, 0xce, 0x6c, 0x85, 0xb6, 0x69, 0xc4, 0x7d, 0xda,
            0xf9, 0x23, 0x16, 0x6d, 0xb6, 0x8f, 0x35, 0xae, 0x3b, 0xe4, 0xf8, 0x6e, 0x56, 0xa0, 0xa8, 0xc3
        ],
        challenge_tag_digest: [
            0x31, 0x90, 0x0a, 0x7d, 0xb0, 0x4e, 0xef, 0xf8, 0x8a, 0x23, 0xd5, 0x27, 0x04, 0x36, 0x14, 0x19,
            0xc2, 0xef, 0xb7, 0xa6, 0x30, 0x65, 0xdf, 0xb3, 0xe9, 0x1c, 0x79, 0x62, 0x80, 0x38, 0x79, 0xf9,
            0xcd, 0x8d, 0x7b, 0x46, 0xb5, 0xb5, 0x3a, 0xf2, 0x1b, 0xda, 0xc6, 0x22, 0xc1, 0xd3, 0xbc, 0xbf,
            0x4b, 0x8d, 0x00, 0x8f, 0x60, 0xa2, 0x07, 0x66, 0x22, 0xe5, 0xf0, 0x30, 0x0b, 0x92, 0x0a, 0x5c
        ]
    );
}

/// BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`) uniform 128-byte public-key encoding and
/// directional x-only v2 ECDH over `secp512k1` (`SHA-512`).
#[cfg(feature = "ellswift")]
pub mod ellswift {
    crate::ellswift_ops::impl_ellswift!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        ellswift_bytes_len: 128,
        hash_tags_status: "upstream-verified XDH tag (bip324_ellswift_xonly_ecdh_512 in callebtc/libsecp512k1); create PRNG implementation-defined per BIP-324",
        create_tag: "secp512k1_ellswift_create",
        xdh_tag: "bip324_ellswift_xonly_ecdh_512"
    );
}

/// BIP-327 MuSig2 two-nonce multi-signatures over `secp512k1` (`SHA-512`, 65B compressed keys,
/// 130B nonces, 128B standard `secp512k1` Schnorr aggregate signatures).
#[cfg(feature = "musig2")]
pub mod musig2 {
    crate::musig2_ops::impl_musig2!(
        hasher: sha2::Sha512,
        field_bytes_len: 64,
        compressed_len: 65,
        pubnonce_len: 130,
        agg_sig_status: "upstream-verified (verifies under callebtc/libsecp512k1 secp512k1_schnorrsig_verify)",
        internal_tags_status: "upstream-verified (KeyAgg-512 / MuSig-512 tags in callebtc/libsecp512k1)",
        keyagg_list_tag: "KeyAgg-512 list",
        keyagg_coeff_tag: "KeyAgg-512 coefficient",
        aux_tag: "MuSig-512/aux",
        nonce_tag: "MuSig-512/nonce",
        det_nonce_tag: "MuSig-512/deterministic/nonce",
        noncecoef_tag: "MuSig-512/noncecoef"
    );
}
