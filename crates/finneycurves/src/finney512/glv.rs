//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for Finney-512.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n_512, lambda_512)`.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (10757606985822126192405284167086173927302884955418743714704769684702403157390, -110037890918671095771560191137923857021716177644500890246470457478209675288623)`
//!   (`|a1|` = 253 bits, `|b1|` = 256 bits)
//! - `v2 = (a2, b2) = (120795497904493221963965475305010030949019062599919633961175227162912078446013, 10757606985822126192405284167086173927302884955418743714704769684702403157390)`
//!   (`|a2|` = 257 bits, `|b2|` = 253 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`.
//!
//! # Shifted Reciprocal Approximation & Strict `2^256` Bound Proof
//!
//! At shift `S = 768 = 512 + 256`, both rounded multipliers fit inside [`U512`]:
//! - `G1 = round(2^768 * b2 / n)` (509 bits)
//! - `G2 = round(2^768 * (-b1) / n)` (512 bits)
//!
//! For any `0 <= k < n < 2^512`, let `c1 = round(k * G1 / 2^768)` and
//! `c2 = round(k * G2 / 2^768)`. Then:
//! - `epsilon_1 = 2^512 * |G1 / 2^768 - b2 / n| < 1.86e-78`
//! - `epsilon_2 = 2^512 * |G2 / 2^768 - (-b1) / n| < 4.24e-78`
//! - `|c1 - k * b2 / n| < 1/2 + epsilon_1`
//! - `|c2 - k * (-b1) / n| < 1/2 + epsilon_2`
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2`:
//! - `|k1| <= a1 * (1/2 + epsilon_1) + a2 * (1/2 + epsilon_2) < 2^256 - 5.00e76 < 2^256`
//! - `|k2| <= (-b1) * (1/2 + epsilon_1) + b2 * (1/2 + epsilon_2) < 2^256 - 5.53e76 < 2^256`
//!
//! And setting `r2 = (c1 * (-b1) + c2 * (-b2)) mod n`, `r1 = (k - r2 * lambda) mod n`
//! guarantees `r1 + r2 * lambda == k (mod n)` identically, with `r1 == k1 (mod n)` and
//! `r2 == k2 (mod n)`.

use super::{Scalar, U512};
use elliptic_curve::{
    scalar::IsHigh,
    subtle::{Choice, ConditionallySelectable},
};

/// `-lambda mod n`.
const MINUS_LAMBDA: Scalar = Scalar::from_hex_vartime(
    "8300faedfa6b088212202686c2632b5cec4771d5d8b5bc2597500b002dadde270d0579ab323173a4d4e8dbf92312e12cc1b024f54c0a441fdcd3122f52d69db8",
);

/// `-b1 mod n` (positive 256-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "0000000000000000000000000000000000000000000000000000000000000000f3473d3a0ac4b1137b327c17ce7f6805f0103fbde22f06ec1db02d851d85602f",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec55efdd200d54399bd6db3c0206c38c0a90c61aeef94a51c5917d98d8f9ed2e9",
);

/// `G1 = round(2^768 * b2 / n)` (fits in 509 bits).
const G1: U512 = U512::from_be_hex(
    "17c896fbfc2203c642754562b05c1fbdccf674dbba141bfd2dbd52f9c00add8e1b05563e54cc3dc3f283fa3a298a14815da2b918bb2c77401ee012cac82895e8",
);

/// `G2 = round(2^768 * (-b1) / n)` (fits in 512 bits).
const G2: U512 = U512::from_be_hex(
    "f3473d3a0ac4b1137b327c17ce7f6805f0103fbde22f06ec1db02d851d85603014645d55b68f3dc8a301134c7f60446bdecd7ff2f4ceae3f97c28beaed5d3380",
);

/// Compute `round((k * g) / 2^768)` in constant time.
///
/// Since `768 = 512 + 256`, the quotient and rounding bit (`2^767`, bit `255` of the
/// upper 512-bit half `hi`) lie completely inside `hi` of `k.widening_mul(g)`.
/// Because `hi < 2^512`, `(hi >> 256) + round <= 2^256 < n`, so `from_uint_unchecked`
/// is guaranteed canonical.
#[inline]
fn mul_shift_768_round(k: &U512, g: &U512) -> Scalar {
    let (_lo, hi) = k.widening_mul(g);
    let q = hi.shr_vartime(256);
    #[allow(clippy::cast_possible_truncation)]
    let round_bit = (hi.shr_vartime(255).as_words()[0] & 1) as u8;
    Scalar::from_uint_unchecked(q.wrapping_add(&U512::from_u8(round_bit)))
}

/// Decompose `k` into `(r1, r2)` in `F_n` such that `r1 + r2 * lambda == k (mod n)`
/// and signed magnitudes satisfy `|r1| < 2^256`, `|r2| < 2^256` in constant time.
#[inline]
pub(super) fn decompose_scalar(k: &Scalar) -> (Scalar, Scalar) {
    let k_uint = k.to_canonical();
    let c1 = mul_shift_768_round(&k_uint, &G1) * MINUS_B1;
    let c2 = mul_shift_768_round(&k_uint, &G2) * MINUS_B2;
    let r2 = c1 + c2;
    let r1 = *k + r2 * MINUS_LAMBDA;
    (r1, r2)
}

/// Signed half-width GLV decomposition `k == ((-1)^k1_neg * k1) + ((-1)^k2_neg * k2) * lambda (mod n)`
/// with `k1 < 2^256` and `k2 < 2^256`.
#[derive(Copy, Clone, Debug)]
pub struct GlvDecomposition {
    /// Absolute value `|k1| < 2^256`.
    pub k1: U512,
    /// `Choice(1)` iff `k1` was negated (`r1 > n / 2`).
    pub k1_neg: Choice,
    /// Absolute value `|k2| < 2^256`.
    pub k2: U512,
    /// `Choice(1)` iff `k2` was negated (`r2 > n / 2`).
    pub k2_neg: Choice,
}

/// Decompose `k` in constant time into signed half-width components `(|k1|, k1_neg, |k2|, k2_neg)`
/// strictly below `2^256`.
#[must_use]
pub fn split_scalar_glv(k: &Scalar) -> GlvDecomposition {
    let (r1, r2) = decompose_scalar(k);
    let k1_neg = r1.is_high();
    let k2_neg = r2.is_high();
    let r1_abs = Scalar::conditional_select(&r1, &-r1, k1_neg);
    let r2_abs = Scalar::conditional_select(&r2, &-r2, k2_neg);
    GlvDecomposition {
        k1: r1_abs.to_canonical(),
        k1_neg,
        k2: r2_abs.to_canonical(),
        k2_neg,
    }
}
