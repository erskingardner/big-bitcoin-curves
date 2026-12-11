//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for bk511.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n, lambda)` of bk511.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (76852237230760763478776282929177068364079732788928851998346810908047665888713, -9262498364371195368429090371084106755600064545029055902162151858803358634904)`
//!   (`|a1|` = 256 bits, `|b1|` = 253 bits)
//! - `v2 = (a2, b2) = (9262498364371195368429090371084106755600064545029055902162151858803358634904, 86114735595131958847205373300261175119679797333957907900508962766851024523617)`
//!   (`|a2|` = 253 bits, `|b2|` = 256 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`. This is the basis that `bip-bk-curves`'
//! `curves-spec.md` publishes (`glv_a1`, `glv_b1`, `glv_a2`, `glv_b2`).
//!
//! # Shifted Reciprocal Approximation & Strict `2^256` Bound Proof
//!
//! `curves-spec.md` rounds at `2^768`, where `G1` needs 513 bits. One bit less keeps both
//! multipliers inside [`U512`], as for Finney-384. At shift `S = 767 = 512 + 255`:
//! - `G1 = round(2^767 * b2 / n)` (512 bits)
//! - `G2 = round(2^767 * (-b1) / n)` (509 bits)
//!
//! The split is not part of the specification (only `k1 + k2 * lambda == k` matters), so the
//! different shift changes no result.
//!
//! For any `0 <= k < n < 2^511`, let `c1 = round(k * G1 / 2^767)` and
//! `c2 = round(k * G2 / 2^767)`. Then:
//! - `epsilon_1 = 2^511 * |G1 / 2^767 - b2 / n| < 3.14e-78`
//! - `epsilon_2 = 2^511 * |G2 / 2^767 - (-b1) / n| < 5.10e-79`
//! - `|c1 - k * b2 / n| < 1/2 + epsilon_1`
//! - `|c2 - k * (-b1) / n| < 1/2 + epsilon_2`
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2`:
//! - `|k1| <= a1 * (1/2 + epsilon_1) + a2 * (1/2 + epsilon_2) < 2^254.58 < 2^255`
//! - `|k2| <= (-b1) * (1/2 + epsilon_1) + b2 * (1/2 + epsilon_2) < 2^254.73 < 2^255`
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
    "21307ed1dd6092ed966459ed8006b448987118b622decd7f87ed9cdefa386a816ee82b73c2faf2c4506922f386c70fc2695ca52dc234ec30fb2198b270ebb3d9",
);

/// `-b1 mod n` (positive 253-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "0000000000000000000000000000000000000000000000000000000000000000147a636709e0427e37dde16b4d0618896b3c4193394fd6d7e6ee08cb623d1398",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeac2e59b36437298df5b9aedb5ccdcf87d196fe04df0c6db8941965ddf6f6db08",
);

/// `G1 = round(2^767 * b2 / n)` (fits in 512 bits).
const G1: U512 = U512::from_be_hex(
    "be63368d57c4adb73d0109fd9e9f30c58270c290c9c99ffb9ce155dc64c69161de43c0f9f0273cebc2305cc85d15b16f9565510cdf365cdc505eb528fe254d25",
);

/// `G2 = round(2^767 * (-b1) / n)` (fits in 509 bits).
const G2: U512 = U512::from_be_hex(
    "147a636709e0427e37dde16b4d0618896b3c4193394fd6d7e6ee08cb623d139817e822c419c0e79742042792b33daa223cbb8e5cd8bd640160b96886d7f0d7a6",
);

/// Compute `round((k * g) / 2^767)` in constant time.
///
/// Since `767 = 512 + 255`, the quotient and rounding bit (`2^766`, bit `254` of the
/// upper 512-bit half `hi`) lie completely inside `hi` of `k.widening_mul(g)`.
/// Because `k < 2^511` and `g < 2^512`, `hi < 2^511`, so `(hi >> 255) + round <= 2^256 < n`,
/// and `from_uint_unchecked` is guaranteed canonical.
#[inline]
fn mul_shift_round(k: &U512, g: &U512) -> Scalar {
    let (_lo, hi) = k.widening_mul(g);
    // Shift amounts 255 and 254 are compile-time constants -> branchless word/bit shifts.
    let q = hi.shr_vartime(255);
    #[allow(clippy::cast_possible_truncation)]
    let round_bit = (hi.shr_vartime(254).as_words()[0] & 1) as u8;
    Scalar::from_uint_unchecked(q.wrapping_add(&U512::from_u8(round_bit)))
}

/// Decompose `k` into `(r1, r2)` in `F_n` such that `r1 + r2 * lambda == k (mod n)`
/// and signed magnitudes satisfy `|r1| < 2^256`, `|r2| < 2^256` in constant time.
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
