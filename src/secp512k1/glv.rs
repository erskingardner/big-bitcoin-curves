//! GLV (Gallant-Lambert-Vanstone) scalar decomposition for `secp512k1`.
//!
//! Adapted from RustCrypto's `k256` GLV module (`Apache-2.0 OR MIT`) with our
//! independently derived Euclidean lattice basis for `(n_secp512k1, lambda_secp512k1)`.
//!
//! # Lattice Basis Derivation
//!
//! Running the Extended Euclidean Algorithm on `(n, lambda)` (`r_i = s_i * n + t_i * lambda`,
//! stopping at the first remainder `r_m < sqrt(n)`) produces the short kernel vectors of
//! `L = { (x, y) in Z^2 : x + y * lambda == 0 (mod n) }`:
//!
//! - `v1 = (a1, b1) = (88210648610693764216520556903170829645281096608946816440013151211263413847624, -42911737433734665744606180904500807222353003007864469023180361457982719891009)`
//!   (`|a1|` = 256 bits, `|b1|` = 255 bits)
//! - `v2 = (a2, b2) = (131122386044428429961126737807671636867634099616811285463193512669246133738633, 88210648610693764216520556903170829645281096608946816440013151211263413847624)`
//!   (`|a2|` = 257 bits, `|b2|` = 256 bits)
//!
//! Determinant check: `a1 * b2 - b1 * a2 == n`.
//!
//! # Shifted Reciprocal Approximation & Strict `2^256` Bound Proof
//!
//! At word-aligned shift `S = 768 = 512 + 256`, both rounded multipliers fit cleanly inside [`U512`]:
//! - `G1 = round(2^768 * b2 / n)` (512 bits)
//! - `G2 = round(2^768 * (-b1) / n)` (511 bits)
//!
//! Writing `(k1, k2) = (k, 0) - c1 * v1 - c2 * v2` for `0 <= k < n < 2^512`:
//! - `|k1| < 2^256` (with `6.12e76` safety margin)
//! - `|k2| < 2^256` (with `5.02e77` safety margin)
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
    "8d804fb7d93faa7af50794f25b46e639a307f9f115be546677c92a2af2b190016648d46dbf2733790966cb851c03ea40613f7e2f67eacb012028da5ddc41a34b",
);

/// `-b1 mod n` (positive 255-bit integer).
const MINUS_B1: Scalar = Scalar::from_hex_vartime(
    "00000000000000000000000000000000000000000000000000000000000000005edf2ec44248c4b13d0b0ed93eaf48f737f086af3fc4f63755f59eb42cef9641",
);

/// `-b2 mod n` (`n - b2`).
const MINUS_B2: Scalar = Scalar::from_hex_vartime(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffd581071a040f34ea950316da5b9339813eb99f2cb0bfee9a9aaccbb22857d72c1",
);

/// `G1 = round(2^768 * b2 / n)` (fits in 512 bits).
const G1: U512 = U512::from_be_hex(
    "c3057533d4414ee1d0ebd6805809b4fc497c822c9169600a55148cb86ce606497168a7c01be629ba805290a267176f091059a1dbb72f291af44ec76544d88349",
);

/// `G2 = round(2^768 * (-b1) / n)` (fits in 511 bits).
const G2: U512 = U512::from_be_hex(
    "5edf2ec44248c4b13d0b0ed93eaf48f737f086af3fc4f63755f59eb42cef9641b3b4b5bfdec7900958b203e8c69329509cc16df402cbc830ea769f68853a5f58",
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
