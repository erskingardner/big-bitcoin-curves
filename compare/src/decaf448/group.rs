//! The two decaf448 backends behind one trait, and the scalar multiplications written once
//! against it.
//!
//! - [`Fiat`]: this module's own point code ([`super::point`]) on fiat-crypto's `p448_solinas_64`,
//!   the same kind of verified special-form field the `finneycurves` curves use by default.
//! - [`Goldilocks`]: RustCrypto `ed448-goldilocks`'s `DecafPoint`, whose field is crypto-bigint's
//!   generic Montgomery type: the like-for-like comparison for `finneycurves`'s `bigint` backend.
//!
//! Algorithms (the same for both backends):
//!
//! - [`mul_base`], constant time: the same layout as `finneycurves`'s `mul_base_ct`. The 113
//!   signed radix-16 digits are routed into 8 accumulators from a table of 15 windows of 8
//!   multiples of `16^(8w) * G`, one constant-time scan and one addition per digit, then
//!   combined with 7 steps of 4 doublings. The table is 120 points (30 KiB; finneycurves's is
//!   104 points for 384-bit curves and 136 for 512-bit curves).
//! - [`double_mul_vartime`], `a*G + b*P`: interleaved w-NAF, width 5 for both, with `G`'s 8 odd
//!   multiples precomputed and `P`'s built per call. That is the table size `finneycurves`
//!   verifies with. [`double_mul_vartime_wide_g`] uses width 8 for `G` (64 precomputed odd
//!   multiples, 16 KiB) to show what a larger table buys.
//! - [`multi_mul_vartime`], `sum k_i * P_i`, for batch verification: Strauss in passes of 8 points
//!   (4 signatures) sharing one doubling chain, width-5 w-NAF per point. This mirrors
//!   `finneycurves`'s `verify_batch` (libsecp256k1's `ecmult_multi_var` shape), minus GLV,
//!   which decaf448 does not have.

use super::point::{self, Point};
use ed448_goldilocks::{
    DecafPoint, DecafScalar,
    elliptic_curve::{
        Group,
        ff::PrimeField,
        subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
    },
};
use std::sync::OnceLock;

/// Signed radix-16 digits of a 448-bit scalar.
const DIGITS: usize = 113;
/// Base-table windows: 14 full windows of 8 digits, plus one for the top digit.
const WINDOWS: usize = DIGITS / 8 + 1;
/// Width of the generator's w-NAF in verification (8 odd multiples, as finneycurves).
const G_WIDTH: u32 = 5;
/// The wider alternative (64 odd multiples); the table always holds this many.
const G_WIDTH_WIDE: u32 = 8;
/// Width of a variable point's w-NAF (8 odd multiples).
const P_WIDTH: u32 = 5;
/// Points per Strauss pass in [`multi_mul_vartime`].
pub const STRAUSS_POINTS: usize = 8;
/// w-NAF length for a scalar below `2^448`.
const NAF_LEN: usize = 450;

/// What the algorithms need from a decaf448 implementation.
pub trait Backend: Sized + Send + Sync + 'static {
    /// An internal representation of a group element.
    type Point: Copy + Send + Sync + 'static;
    /// A point prepared for repeated addition.
    type Cached: Copy;
    /// A normalized point, for precomputed tables of `G`.
    type Affine: Copy + Send + Sync + ConditionallySelectable + 'static;

    fn identity() -> Self::Point;
    fn generator() -> Self::Point;
    fn encode(p: &Self::Point) -> [u8; 56];
    fn decode(b: &[u8; 56]) -> Option<Self::Point>;
    fn ct_eq(a: &Self::Point, b: &Self::Point) -> Choice;
    fn is_identity(p: &Self::Point) -> Choice;
    fn add(a: &Self::Point, b: &Self::Point) -> Self::Point;
    fn double(p: &Self::Point) -> Self::Point;
    fn double_n(p: &Self::Point, n: u32) -> Self::Point;
    fn to_cached(p: &Self::Point) -> Self::Cached;
    fn add_cached(p: &Self::Point, q: &Self::Cached) -> Self::Point;
    fn sub_cached(p: &Self::Point, q: &Self::Cached) -> Self::Point;
    fn to_affine(p: &Self::Point) -> Self::Affine;
    fn affine_identity() -> Self::Affine;
    fn neg_affine(q: &Self::Affine) -> Self::Affine;
    fn add_affine(p: &Self::Point, q: &Self::Affine) -> Self::Point;
    fn sub_affine(p: &Self::Point, q: &Self::Affine) -> Self::Point;
    /// The precomputed tables of `G`, built on first use.
    fn tables() -> &'static Tables<Self>;
}

/// Precomputed multiples of the generator.
pub struct Tables<B: Backend> {
    /// `comb[w][j] = (j + 1) * 16^(8w) * G`.
    comb: Vec<[B::Affine; 8]>,
    /// `g_odd[j] = (2j + 1) * G`.
    g_odd: Vec<B::Affine>,
}

impl<B: Backend> Tables<B> {
    fn build() -> Self {
        let mut comb = Vec::with_capacity(WINDOWS);
        let mut g = B::generator();
        for _ in 0..WINDOWS {
            let mut row = [B::affine_identity(); 8];
            let mut m = g;
            for entry in &mut row {
                *entry = B::to_affine(&m);
                m = B::add(&m, &g);
            }
            comb.push(row);
            g = B::double_n(&g, 32);
        }
        let g = B::generator();
        let g2 = B::double(&g);
        let mut m = g;
        let mut g_odd = Vec::with_capacity(1 << (G_WIDTH_WIDE - 2));
        for _ in 0..1 << (G_WIDTH_WIDE - 2) {
            g_odd.push(B::to_affine(&m));
            m = B::add(&m, &g2);
        }
        Self { comb, g_odd }
    }
}

/// This module's fiat-crypto backend.
pub struct Fiat;

impl Backend for Fiat {
    type Point = Point;
    type Cached = point::Cached;
    type Affine = point::Affine;

    fn identity() -> Point {
        Point::IDENTITY
    }
    fn generator() -> Point {
        static G: OnceLock<Point> = OnceLock::new();
        *G.get_or_init(|| Point::decode(&point::GENERATOR_BYTES).expect("generator decodes"))
    }
    fn encode(p: &Point) -> [u8; 56] {
        p.encode()
    }
    fn decode(b: &[u8; 56]) -> Option<Point> {
        Point::decode(b)
    }
    fn ct_eq(a: &Point, b: &Point) -> Choice {
        a.ct_eq(b)
    }
    fn is_identity(p: &Point) -> Choice {
        p.is_identity()
    }
    fn add(a: &Point, b: &Point) -> Point {
        a.add(b)
    }
    fn double(p: &Point) -> Point {
        p.double()
    }
    fn double_n(p: &Point, n: u32) -> Point {
        p.double_n(n)
    }
    fn to_cached(p: &Point) -> point::Cached {
        p.to_cached()
    }
    fn add_cached(p: &Point, q: &point::Cached) -> Point {
        p.add_cached(q)
    }
    fn sub_cached(p: &Point, q: &point::Cached) -> Point {
        p.sub_cached(q)
    }
    fn to_affine(p: &Point) -> point::Affine {
        p.to_affine()
    }
    fn affine_identity() -> point::Affine {
        point::Affine::IDENTITY
    }
    fn neg_affine(q: &point::Affine) -> point::Affine {
        q.neg()
    }
    fn add_affine(p: &Point, q: &point::Affine) -> Point {
        p.add_affine(q)
    }
    fn sub_affine(p: &Point, q: &point::Affine) -> Point {
        p.sub_affine(q)
    }
    fn tables() -> &'static Tables<Self> {
        static T: OnceLock<Tables<Fiat>> = OnceLock::new();
        T.get_or_init(Tables::build)
    }
}

/// RustCrypto `ed448-goldilocks`'s `DecafPoint`, used through its public group operations only.
pub struct Goldilocks;

impl Backend for Goldilocks {
    type Point = DecafPoint;
    type Cached = DecafPoint;
    type Affine = DecafPoint;

    fn identity() -> DecafPoint {
        DecafPoint::IDENTITY
    }
    fn generator() -> DecafPoint {
        DecafPoint::GENERATOR
    }
    fn encode(p: &DecafPoint) -> [u8; 56] {
        p.compress().0
    }
    fn decode(b: &[u8; 56]) -> Option<DecafPoint> {
        ed448_goldilocks::CompressedDecaf(*b).decompress().into()
    }
    fn ct_eq(a: &DecafPoint, b: &DecafPoint) -> Choice {
        a.ct_eq(b)
    }
    fn is_identity(p: &DecafPoint) -> Choice {
        DecafPoint::is_identity(p)
    }
    fn add(a: &DecafPoint, b: &DecafPoint) -> DecafPoint {
        a + b
    }
    fn double(p: &DecafPoint) -> DecafPoint {
        Group::double(p)
    }
    fn double_n(p: &DecafPoint, n: u32) -> DecafPoint {
        let mut p = *p;
        for _ in 0..n {
            p = Group::double(&p);
        }
        p
    }
    fn to_cached(p: &DecafPoint) -> DecafPoint {
        *p
    }
    fn add_cached(p: &DecafPoint, q: &DecafPoint) -> DecafPoint {
        p + q
    }
    fn sub_cached(p: &DecafPoint, q: &DecafPoint) -> DecafPoint {
        p - q
    }
    fn to_affine(p: &DecafPoint) -> DecafPoint {
        *p
    }
    fn affine_identity() -> DecafPoint {
        DecafPoint::IDENTITY
    }
    fn neg_affine(q: &DecafPoint) -> DecafPoint {
        -q
    }
    fn add_affine(p: &DecafPoint, q: &DecafPoint) -> DecafPoint {
        p + q
    }
    fn sub_affine(p: &DecafPoint, q: &DecafPoint) -> DecafPoint {
        p - q
    }
    fn tables() -> &'static Tables<Self> {
        static T: OnceLock<Tables<Goldilocks>> = OnceLock::new();
        T.get_or_init(Tables::build)
    }
}

/// The scalar's canonical 56 little-endian bytes.
pub fn scalar_bytes(k: &DecafScalar) -> [u8; 56] {
    let mut out = [0u8; 56];
    out.copy_from_slice(&k.to_repr());
    out
}

/// Signed radix-16 recoding: `k = sum(d_i * 16^i)`, `d_i` in `[-8, 8]`.
fn radix16(k: &DecafScalar) -> [i8; DIGITS] {
    let bytes = scalar_bytes(k);
    let mut d = [0i8; DIGITS];
    for (i, b) in bytes.iter().enumerate() {
        d[2 * i] = (b & 0xf) as i8;
        d[2 * i + 1] = (b >> 4) as i8;
    }
    for i in 0..DIGITS - 1 {
        let carry = (d[i] + 8) >> 4;
        d[i] -= carry << 4;
        d[i + 1] += carry;
    }
    d
}

/// Constant-time `digit * 16^(8w) * G` from one table row, `digit` in `[-8, 8]`.
fn select<B: Backend>(row: &[B::Affine; 8], digit: i8) -> B::Affine {
    let neg = Choice::from(((digit as u8) >> 7) & 1);
    let abs = (digit as i16).unsigned_abs() as u8;
    let mut out = B::affine_identity();
    for (j, entry) in row.iter().enumerate() {
        out.conditional_assign(entry, abs.ct_eq(&((j + 1) as u8)));
    }
    B::Affine::conditional_select(&out, &B::neg_affine(&out), neg)
}

/// Constant-time `k * G`. Digit `8w + r` goes to accumulator `r` from row `w`; then
/// `k * G = sum(16^r * acc[r])`, evaluated by Horner's rule.
#[inline(never)]
pub fn mul_base<B: Backend>(k: &DecafScalar) -> B::Point {
    let digits = radix16(k);
    let table = &B::tables().comb;
    let mut acc = [B::identity(); 8];
    for (i, d) in digits.iter().enumerate() {
        acc[i % 8] = B::add_affine(&acc[i % 8], &select::<B>(&table[i / 8], *d));
    }
    let mut sum = acc[7];
    for r in (0..7).rev() {
        sum = B::add(&B::double_n(&sum, 4), &acc[r]);
    }
    sum
}

/// Width-`w` NAF of a scalar, least significant digit first.
fn wnaf(k: &DecafScalar, w: u32) -> [i16; NAF_LEN] {
    let bytes = scalar_bytes(k);
    let mut limbs = [0u64; 8];
    for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks(8)) {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        *limb = u64::from_le_bytes(b);
    }
    let window = 1i64 << w;
    let mut out = [0i16; NAF_LEN];
    let mut i = 0;
    while limbs.iter().any(|&l| l != 0) {
        if limbs[0] & 1 == 1 {
            let mut d = (limbs[0] & (window as u64 - 1)) as i64;
            if d >= window / 2 {
                d -= window;
            }
            out[i] = d as i16;
            if d >= 0 {
                let (v, mut borrow) = limbs[0].overflowing_sub(d as u64);
                limbs[0] = v;
                let mut j = 1;
                while borrow {
                    (limbs[j], borrow) = limbs[j].overflowing_sub(1);
                    j += 1;
                }
            } else {
                let (v, mut carry) = limbs[0].overflowing_add((-d) as u64);
                limbs[0] = v;
                let mut j = 1;
                while carry {
                    (limbs[j], carry) = limbs[j].overflowing_add(1);
                    j += 1;
                }
            }
        }
        for j in 0..8 {
            limbs[j] = (limbs[j] >> 1) | if j < 7 { limbs[j + 1] << 63 } else { 0 };
        }
        i += 1;
    }
    out
}

/// `P, 3P, ..., 15P` prepared for addition.
fn odd_multiples<B: Backend>(p: &B::Point) -> [B::Cached; 8] {
    let p2 = B::to_cached(&B::double(p));
    let mut m = *p;
    let mut out = [B::to_cached(p); 8];
    for entry in out.iter_mut().skip(1) {
        m = B::add_cached(&m, &p2);
        *entry = B::to_cached(&m);
    }
    out
}

#[inline(always)]
fn add_naf_cached<B: Backend>(acc: &B::Point, table: &[B::Cached], d: i16) -> B::Point {
    if d > 0 {
        B::add_cached(acc, &table[(d / 2) as usize])
    } else {
        B::sub_cached(acc, &table[(-d / 2) as usize])
    }
}

#[inline(always)]
fn add_naf_affine<B: Backend>(acc: &B::Point, table: &[B::Affine], d: i16) -> B::Point {
    if d > 0 {
        B::add_affine(acc, &table[(d / 2) as usize])
    } else {
        B::sub_affine(acc, &table[(-d / 2) as usize])
    }
}

/// Variable-time `a * G + b * P`. Public inputs only.
pub fn double_mul_vartime<B: Backend>(a: &DecafScalar, b: &DecafScalar, p: &B::Point) -> B::Point {
    double_mul_vartime_gw::<B>(a, b, p, G_WIDTH)
}

/// [`double_mul_vartime`] with a width-8 w-NAF (64 precomputed odd multiples) for `G`.
pub fn double_mul_vartime_wide_g<B: Backend>(
    a: &DecafScalar,
    b: &DecafScalar,
    p: &B::Point,
) -> B::Point {
    double_mul_vartime_gw::<B>(a, b, p, G_WIDTH_WIDE)
}

#[inline(never)]
fn double_mul_vartime_gw<B: Backend>(
    a: &DecafScalar,
    b: &DecafScalar,
    p: &B::Point,
    g_width: u32,
) -> B::Point {
    let na = wnaf(a, g_width);
    let nb = wnaf(b, P_WIDTH);
    let tg = &B::tables().g_odd;
    let tp = odd_multiples::<B>(p);
    let mut acc = B::identity();
    let mut owed = 0u32;
    let mut started = false;
    for i in (0..NAF_LEN).rev() {
        let (d, e) = (na[i], nb[i]);
        if started {
            owed += 1;
        }
        if d == 0 && e == 0 {
            continue;
        }
        acc = B::double_n(&acc, owed);
        owed = 0;
        started = true;
        if d != 0 {
            acc = add_naf_affine::<B>(&acc, tg, d);
        }
        if e != 0 {
            acc = add_naf_cached::<B>(&acc, &tp, e);
        }
    }
    B::double_n(&acc, owed)
}

/// Variable-time `k * G` (the generator term of a batch). Public inputs only.
pub fn mul_base_vartime<B: Backend>(k: &DecafScalar) -> B::Point {
    double_mul_vartime::<B>(k, &DecafScalar::ZERO, &B::identity())
}

/// Variable-time `sum k_i * P_i`, in Strauss passes of [`STRAUSS_POINTS`]. Public inputs only.
#[inline(never)]
pub fn multi_mul_vartime<B: Backend>(terms: &[(DecafScalar, B::Point)]) -> B::Point {
    let mut total = B::identity();
    for pass in terms.chunks(STRAUSS_POINTS) {
        let nafs: Vec<[i16; NAF_LEN]> = pass.iter().map(|(k, _)| wnaf(k, P_WIDTH)).collect();
        let tables: Vec<[B::Cached; 8]> = pass.iter().map(|(_, p)| odd_multiples::<B>(p)).collect();
        let mut acc = B::identity();
        let mut owed = 0u32;
        let mut started = false;
        for i in (0..NAF_LEN).rev() {
            if started {
                owed += 1;
            }
            if nafs.iter().all(|n| n[i] == 0) {
                continue;
            }
            acc = B::double_n(&acc, owed);
            owed = 0;
            started = true;
            for (n, t) in nafs.iter().zip(&tables) {
                if n[i] != 0 {
                    acc = add_naf_cached::<B>(&acc, t, n[i]);
                }
            }
        }
        acc = B::double_n(&acc, owed);
        total = B::add(&total, &acc);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed448_goldilocks::WideDecafScalarBytes;

    fn scalar(seed: u8) -> DecafScalar {
        let mut wide = WideDecafScalarBytes::default();
        for (i, b) in wide.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
        }
        DecafScalar::from_bytes_mod_order_wide(&wide)
    }

    fn edge_scalars() -> Vec<DecafScalar> {
        let mut v = vec![
            DecafScalar::ZERO,
            DecafScalar::ONE,
            DecafScalar::from(15u64),
            DecafScalar::from(16u64),
            -DecafScalar::ONE,
        ];
        v.extend((1..20).map(scalar));
        v
    }

    /// Every algorithm, on both backends, against `ed448-goldilocks`'s own `*`.
    fn check<B: Backend>() {
        let p_g = DecafPoint::GENERATOR * scalar(200);
        let p = B::decode(&p_g.compress().0).unwrap();
        for k in edge_scalars() {
            let k2 = scalar(77) * k + DecafScalar::ONE;
            assert_eq!(
                B::encode(&mul_base::<B>(&k)),
                (DecafPoint::GENERATOR * k).compress().0
            );
            let expected = (DecafPoint::GENERATOR * k + p_g * k2).compress().0;
            assert_eq!(B::encode(&double_mul_vartime::<B>(&k, &k2, &p)), expected);
            assert_eq!(
                B::encode(&double_mul_vartime_wide_g::<B>(&k, &k2, &p)),
                expected
            );
        }
        let terms: Vec<(DecafScalar, B::Point)> = (0..19u8)
            .map(|i| {
                let pt = DecafPoint::GENERATOR * scalar(i + 100);
                (scalar(i), B::decode(&pt.compress().0).unwrap())
            })
            .collect();
        let expected = (0..19u8).fold(DecafPoint::IDENTITY, |acc, i| {
            acc + DecafPoint::GENERATOR * scalar(i + 100) * scalar(i)
        });
        assert_eq!(
            B::encode(&multi_mul_vartime::<B>(&terms)),
            expected.compress().0
        );
        assert!(bool::from(B::is_identity(&mul_base::<B>(
            &DecafScalar::ZERO
        ))));
    }

    #[test]
    fn fiat_matches_ed448_goldilocks() {
        check::<Fiat>();
    }

    #[test]
    fn goldilocks_backend_matches_ed448_goldilocks() {
        check::<Goldilocks>();
    }
}
