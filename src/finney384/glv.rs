//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for Finney-384.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n_384, lambda_384)`.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (4426931732782146525873756167996138179436508151861783272776, -2756817100539413827891894226366311444892308428587373936637)`
//!   (`|a1|` = 192 bits, `|b1|` = 191 bits)
//! - `v2 = (a2, b2) = (2756817100539413827891894226366311444892308428587373936637, 7183748833321560353765650394362449624328816580449157209413)`
//!   (`|a2|` = 191 bits, `|b2|` = 193 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`.
//!
//! # Shifted Reciprocal Approximation & Strict `2^192` Bound Proof
//!
//! At shift `S = 575 = 384 + 191`, both rounded multipliers fit inside [`U384`]:
//! - `G1 = round(2^575 * b2 / n)` (384 bits)
//! - `G2 = round(2^575 * (-b1) / n)` (382 bits)
//!
//! For any `0 <= k < n < 2^384`, let `c1 = round(k * G1 / 2^575)` and
//! `c2 = round(k * G2 / 2^575)`. Then:
//! - `epsilon_1 = 2^384 * |G1 / 2^575 - b2 / n| < 8.68e-59`
//! - `epsilon_2 = 2^384 * |G2 / 2^575 - (-b1) / n| < 2.17e-59`
//! - `|c1 - k * b2 / n| < 1/2 + epsilon_1`
//! - `|c2 - k * (-b1) / n| < 1/2 + epsilon_2`
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2`:
//! - `|k1| <= a1 * (1/2 + epsilon_1) + a2 * (1/2 + epsilon_2) < 2^192 - 2.68e57 < 2^192`
//! - `|k2| <= (-b1) * (1/2 + epsilon_1) + b2 * (1/2 + epsilon_2) < 2^192 - 1.30e57 < 2^192`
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
    "e127361c11ba47b78afdf115ef454b857977dce00ec99d7a937ddabaa410bee166289cdb74435b7c707b38359fd30669",
);

/// `-b1 mod n` (positive 191-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "000000000000000000000000000000000000000000000000706e83756048d046513ee92df4188392689ec0fea9efbffd",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "fffffffffffffffffffffffffffffffffffffffffffffffd0181005ada85baa95c74eabbf90f6a309d15625ab782af2c",
);

/// `G1 = round(2^575 * b2 / n)` (fits in 384 bits).
const G1: U384 = U384::from_be_hex(
    "927ceb2f164b2e44d376ffbda9d6d9904c96e51b50d5aea38ef5010ecde5c4cf0104f1d474d9710cebf817666915693f",
);

/// `G2 = round(2^575 * (-b1) / n)` (fits in 382 bits).
const G2: U384 = U384::from_be_hex(
    "383741bab0246823289f7496fa0c41c9344f607f54f7dffee7fb563784bb3a604934bd509d6fce89819db301f3be9dec",
);

/// Compute `round((k * g) / 2^575)` in constant time.
///
/// Since `575 = 384 + 191`, the quotient and rounding bit (`2^574`, bit `190` of the
/// upper 384-bit half `hi`) lie completely inside `hi` of `k.widening_mul(g)`.
/// Because `hi < 2^384`, `(hi >> 191) + round <= 2^193 < n`, so `from_uint_unchecked`
/// is guaranteed canonical.
#[inline]
fn mul_shift_575_round(k: &U384, g: &U384) -> Scalar {
    let (_lo, hi) = k.widening_mul(g);
    // Shift amounts 191 and 190 are compile-time constants -> branchless word/bit shifts.
    let q = hi.shr_vartime(191);
    #[allow(clippy::cast_possible_truncation)]
    let round_bit = (hi.shr_vartime(190).as_words()[0] & 1) as u8;
    Scalar::from_uint_unchecked(q.wrapping_add(&U384::from_u8(round_bit)))
}

/// Decompose `k` into `(r1, r2)` in `F_n` such that `r1 + r2 * lambda == k (mod n)`
/// and signed magnitudes satisfy `|r1| < 2^192`, `|r2| < 2^192` in constant time.
#[inline]
pub(super) fn decompose_scalar(k: &Scalar) -> (Scalar, Scalar) {
    let k_uint = k.to_canonical();
    let c1 = mul_shift_575_round(&k_uint, &G1) * MINUS_B1;
    let c2 = mul_shift_575_round(&k_uint, &G2) * MINUS_B2;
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
