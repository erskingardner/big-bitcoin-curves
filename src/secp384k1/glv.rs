//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for `secp384k1`.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n_secp384k1, lambda_secp384k1)`.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (2171794170581041870231784361256477346844305047591305053861, -4902799664158989512819200323035281017727987012065482471065)`
//!   (`|a1|` = 191 bits, `|b1|` = 192 bits)
//! - `v2 = (a2, b2) = (7074593834740031383050984684291758364572292059656787524926, 2171794170581041870231784361256477346844305047591305053861)`
//!   (`|a2|` = 193 bits, `|b2|` = 191 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`.
//!
//! # Shifted Reciprocal Approximation & Strict `2^192` Bound Proof
//!
//! Because `b2` is 191 bits and `|b1| < n / 2^192`, at word-aligned shift `S = 576 = 384 + 192`
//! both rounded multipliers fit cleanly inside [`U384`] (`g1` is 383 bits, `g2` is 384 bits):
//! - `G1 = round(2^576 * b2 / n)` (383 bits)
//! - `G2 = round(2^576 * (-b1) / n)` (384 bits)
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2` for `0 <= k < n < 2^384`:
//! - `|k1| < 2^192` (with `1.65e57` safety margin)
//! - `|k2| < 2^192` (with `2.74e57` safety margin)
//!
//! And setting `r2 = (c1 * (-b1) + c2 * (-b2)) mod n`, `r1 = (k - r2 * lambda) mod n`
//! guarantees `r1 + r2 * lambda == k (mod n)` identically, with `r1 == k1 (mod n)` and
//! `r2 == k2 (mod n)`.

use super::{Scalar, U384};
use elliptic_curve::{
    scalar::IsHigh,
    subtle::{Choice, ConditionallySelectable},
};

/// `-lambda mod n`.
const MINUS_LAMBDA: Scalar = Scalar::from_hex_vartime(
    "9be8188dad3436d74956f329ad0c944f49b112c6432d62d77f98f61e215654ba19124379e9b489c46438bf2eb0950c9f",
);

/// `-b1 mod n` (positive 192-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "000000000000000000000000000000000000000000000000c7f39dec4ac71177d943d2b00d532c63d045304ad6b77699",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "fffffffffffffffffffffffffffffffffffffffffffffffe2e549da078ebc4ccc23c836a658ba517c15f64d014f98dc2",
);

/// `G1 = round(2^576 * b2 / n)` (fits in 383 bits).
const G1: U384 = U384::from_be_hex(
    "589296d11419b893cc2a8df72f0b0f817a1e78f7064386a58278744590e329a67f37ef7adc72ed42055b165f78a37a92",
);

/// `G2 = round(2^576 * (-b1) / n)` (fits in 384 bits).
const G2: U384 = U384::from_be_hex(
    "c7f39dec4ac71177d943d2b00d532c63d045304ad6b7769a2689216539704a0228bfb509907ec54bb387d2ceaa0b4a23",
);

/// Compute `round((k * g) / 2^576)` in constant time.
///
/// Since `576 = 384 + 192`, the quotient is a pure word shift `hi >> 192` of the upper
/// 384-bit half `hi` of `k.widening_mul(g)`, and the rounding bit (`2^575`) is bit `191` of `hi`.
/// Because `hi < 2^384`, `(hi >> 192) + round <= 2^192 < n`, so `from_uint_unchecked`
/// is guaranteed canonical.
#[inline]
fn mul_shift_576_round(k: &U384, g: &U384) -> Scalar {
    let (_lo, hi) = k.widening_mul(g);
    let q = hi.shr_vartime(192);
    #[allow(clippy::cast_possible_truncation)]
    let round_bit = (hi.shr_vartime(191).as_words()[0] & 1) as u8;
    Scalar::from_uint_unchecked(q.wrapping_add(&U384::from_u8(round_bit)))
}

/// Decompose `k` into `(r1, r2)` in `F_n` such that `r1 + r2 * lambda == k (mod n)`
/// and signed magnitudes satisfy `|r1| < 2^192`, `|r2| < 2^192` in constant time.
#[inline]
pub(super) fn decompose_scalar(k: &Scalar) -> (Scalar, Scalar) {
    let k_uint = k.to_canonical();
    let c1 = mul_shift_576_round(&k_uint, &G1) * MINUS_B1;
    let c2 = mul_shift_576_round(&k_uint, &G2) * MINUS_B2;
    let r2 = c1 + c2;
    let r1 = *k + r2 * MINUS_LAMBDA;
    (r1, r2)
}

/// Signed half-width GLV decomposition `k == ((-1)^k1_neg * k1) + ((-1)^k2_neg * k2) * lambda (mod n)`
/// with `k1 < 2^192` and `k2 < 2^192`.
#[derive(Copy, Clone, Debug)]
pub struct GlvDecomposition {
    /// Absolute value `|k1| < 2^192`.
    pub k1: U384,
    /// `Choice(1)` iff `k1` was negated (`r1 > n / 2`).
    pub k1_neg: Choice,
    /// Absolute value `|k2| < 2^192`.
    pub k2: U384,
    /// `Choice(1)` iff `k2` was negated (`r2 > n / 2`).
    pub k2_neg: Choice,
}

/// Decompose `k` in constant time into signed half-width components `(|k1|, k1_neg, |k2|, k2_neg)`
/// strictly below `2^192`.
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
