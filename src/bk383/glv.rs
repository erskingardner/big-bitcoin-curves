//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for bk383.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n, lambda)` of bk383.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (3838267696835419015597418257785654886219720228097397198549, -1022256794419371315182272546400754716292832048409927539541)`
//!   (`|a1|` = 192 bits, `|b1|` = 190 bits)
//! - `v2 = (a2, b2) = (1022256794419371315182272546400754716292832048409927539541, 4860524491254790330779690804186409602512552276507324738090)`
//!   (`|a2|` = 190 bits, `|b2|` = 192 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`. This is the basis that `bip-bk-curves`'
//! `curves-spec.md` publishes (`glv_a1`, `glv_b1`, `glv_a2`, `glv_b2`).
//!
//! # Shifted Reciprocal Approximation & Strict `2^192` Bound Proof
//!
//! `curves-spec.md` rounds at `2^576`, where `G1` needs 385 bits. One bit less keeps both
//! multipliers inside [`U384`], as for Finney-384. At shift `S = 575 = 384 + 191`:
//! - `G1 = round(2^575 * b2 / n)` (384 bits)
//! - `G2 = round(2^575 * (-b1) / n)` (382 bits)
//!
//! The split is not part of the specification (only `k1 + k2 * lambda == k` matters), so the
//! different shift changes no result.
//!
//! For any `0 <= k < n < 2^383`, let `c1 = round(k * G1 / 2^575)` and
//! `c2 = round(k * G2 / 2^575)`. Then:
//! - `epsilon_1 = 2^383 * |G1 / 2^575 - b2 / n| < 6.16e-59`
//! - `epsilon_2 = 2^383 * |G2 / 2^575 - (-b1) / n| < 2.22e-59`
//! - `|c1 - k * b2 / n| < 1/2 + epsilon_1`
//! - `|c2 - k * (-b1) / n| < 1/2 + epsilon_2`
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2`:
//! - `|k1| <= a1 * (1/2 + epsilon_1) + a2 * (1/2 + epsilon_2) < 2^190.64 < 2^191`
//! - `|k2| <= (-b1) * (1/2 + epsilon_1) + b2 * (1/2 + epsilon_2) < 2^190.91 < 2^191`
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
    "200d5b95a6e090660a9922ac039b6001904e5649c6dc55f301e06b2df90646ad75c5514051e49c162530ee6e41c2fc7a",
);

/// `-b1 mod n` (positive 190-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "00000000000000000000000000000000000000000000000029b0dbe280af3546d7118618f95d03f77aa25e1f9d38db55",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "7ffffffffffffffffffffffffffffffffffffffffffffffdd70220e2f07f2a2dd50386fb42e946b86ea6eaeb56b7c101",
);

/// `G1 = round(2^575 * b2 / n)` (fits in 384 bits).
const G1: U384 = U384::from_be_hex(
    "c63a3e55301003b300af5509e77be9bfaea92666c2226a2c25680a1ce533181c3444d698028e719913c98f8d58d8b278",
);

/// `G2 = round(2^575 * (-b1) / n)` (fits in 382 bits).
const G2: U384 = U384::from_be_hex(
    "29b0dbe280af3546d7118618f95d03f77aa25e1f9d38db55738cd7eb938c7387797358e4eeadb2e662d9cb1ada26d554",
);

/// Compute `round((k * g) / 2^575)` in constant time.
///
/// Since `575 = 384 + 191`, the quotient and rounding bit (`2^574`, bit `190` of the
/// upper 384-bit half `hi`) lie completely inside `hi` of `k.widening_mul(g)`.
/// Because `k < 2^383` and `g < 2^384`, `hi < 2^383`, so `(hi >> 191) + round <= 2^192 < n`,
/// and `from_uint_unchecked` is guaranteed canonical.
#[inline]
fn mul_shift_round(k: &U384, g: &U384) -> Scalar {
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
    let c1 = mul_shift_round(&k_uint, &G1) * MINUS_B1;
    let c2 = mul_shift_round(&k_uint, &G2) * MINUS_B2;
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
