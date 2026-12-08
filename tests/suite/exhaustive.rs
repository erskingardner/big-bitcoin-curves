//! Milestone 3: Exhaustive small-curve tests of `primeorder`'s `EquationAIsZero`
//! group law (`y^2 = x^3 + b`) and differential point-operation tests on the
//! real Finney-384 and Finney-512 curves against `RefCurve` (`num-bigint`).

use crate::parameters::{FINNEY_384_PARAMS, FINNEY_512_PARAMS};
use crate::ref_math::{RefCurve, RefPoint, is_probable_prime, mod_mul, parse_hex};
use core::{
    iter::{Product, Sum},
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};
use elliptic_curve::{
    CurveArithmetic, Generate, PrimeCurveArithmetic,
    array::Array,
    bigint::{Odd, U64, modular::Retrieve},
    consts::U1,
    ctutils,
    ff::{self, Field, PrimeField},
    hazmat::FieldArithmetic,
    ops::{BatchInvert, Double, Invert, MulVartime, Reduce, ReduceNonZero},
    point::{AffineCoordinates, PointCompaction, PointCompression},
    rand_core::{TryCryptoRng, TryRng},
    scalar::{FromUintUnchecked, IsHigh},
    sec1::{FromSec1Point, ToSec1Point},
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption},
    zeroize::DefaultIsZeroes,
};
use finneycurves::{finney384, finney512};
use num_bigint::BigUint;
use primefield::{FieldExt, PrimeFieldExt};
use primeorder::{PrimeCurveParams, point_arithmetic};
use proptest::prelude::*;

/// Minimal 1-byte (`< 256`) prime-field adapter implementing `PrimeFieldExt` so
/// `primeorder::PrimeCurveParams` (`EquationAIsZero`, `ProjectivePoint`,
/// `AffinePoint`, `LookupTable`, `WnafBase`) executes unmocked over tiny prime
/// fields where `primefield::MontyFieldElement` asserts `modulus.bits() > 64`.
macro_rules! define_tiny_prime_field {
    ($name:ident, $m:expr, $m_str:expr, $gen:expr) => {
        #[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(u8);

        impl $name {
            pub const MOD: u8 = $m;
            pub const ZERO: Self = Self(0);
            pub const ONE: Self = Self(1);

            pub const fn from_u64(v: u64) -> Self {
                Self((v % (Self::MOD as u64)) as u8)
            }

            pub const fn add_val(self, rhs: Self) -> Self {
                Self(((self.0 as u16 + rhs.0 as u16) % (Self::MOD as u16)) as u8)
            }

            pub const fn sub_val(self, rhs: Self) -> Self {
                Self(((self.0 as u16 + Self::MOD as u16 - rhs.0 as u16) % (Self::MOD as u16)) as u8)
            }

            pub const fn mul_val(self, rhs: Self) -> Self {
                Self(((self.0 as u16 * rhs.0 as u16) % (Self::MOD as u16)) as u8)
            }

            pub const fn neg_val(self) -> Self {
                if self.0 == 0 {
                    Self(0)
                } else {
                    Self(Self::MOD - self.0)
                }
            }

            pub const fn pow_u8(self, mut e: u8) -> Self {
                let mut base = self;
                let mut acc = Self::ONE;
                while e > 0 {
                    if e & 1 == 1 {
                        acc = acc.mul_val(base);
                    }
                    base = base.mul_val(base);
                    e >>= 1;
                }
                acc
            }

            pub const fn inv_const(self) -> Self {
                // Fermat's little theorem in F_m: a^(m - 2) mod m (0 -> 0).
                self.pow_u8(Self::MOD - 2)
            }

            const fn two_adicity() -> u32 {
                (Self::MOD - 1).trailing_zeros()
            }

            const fn odd_t() -> u8 {
                (Self::MOD - 1) >> Self::two_adicity()
            }
        }

        impl DefaultIsZeroes for $name {}

        impl ConditionallySelectable for $name {
            fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
                Self(u8::conditional_select(&a.0, &b.0, choice))
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }

        impl ctutils::CtEq for $name {
            fn ct_eq(&self, other: &Self) -> ctutils::Choice {
                ConstantTimeEq::ct_eq(self, other).into()
            }
        }

        impl ctutils::CtSelect for $name {
            fn ct_select(&self, other: &Self, choice: ctutils::Choice) -> Self {
                ConditionallySelectable::conditional_select(self, other, choice.into())
            }
        }

        impl Add for $name {
            type Output = Self;
            fn add(self, rhs: Self) -> Self {
                self.add_val(rhs)
            }
        }
        impl Add<&$name> for $name {
            type Output = Self;
            fn add(self, rhs: &$name) -> Self {
                self.add_val(*rhs)
            }
        }
        impl AddAssign for $name {
            fn add_assign(&mut self, rhs: Self) {
                *self = self.add_val(rhs);
            }
        }
        impl AddAssign<&$name> for $name {
            fn add_assign(&mut self, rhs: &$name) {
                *self = self.add_val(*rhs);
            }
        }
        impl Sub for $name {
            type Output = Self;
            fn sub(self, rhs: Self) -> Self {
                self.sub_val(rhs)
            }
        }
        impl Sub<&$name> for $name {
            type Output = Self;
            fn sub(self, rhs: &$name) -> Self {
                self.sub_val(*rhs)
            }
        }
        impl SubAssign for $name {
            fn sub_assign(&mut self, rhs: Self) {
                *self = self.sub_val(rhs);
            }
        }
        impl SubAssign<&$name> for $name {
            fn sub_assign(&mut self, rhs: &$name) {
                *self = self.sub_val(*rhs);
            }
        }
        impl Mul for $name {
            type Output = Self;
            fn mul(self, rhs: Self) -> Self {
                self.mul_val(rhs)
            }
        }
        impl Mul<&$name> for $name {
            type Output = Self;
            fn mul(self, rhs: &$name) -> Self {
                self.mul_val(*rhs)
            }
        }
        impl MulAssign for $name {
            fn mul_assign(&mut self, rhs: Self) {
                *self = self.mul_val(rhs);
            }
        }
        impl MulAssign<&$name> for $name {
            fn mul_assign(&mut self, rhs: &$name) {
                *self = self.mul_val(*rhs);
            }
        }
        impl Neg for $name {
            type Output = Self;
            fn neg(self) -> Self {
                self.neg_val()
            }
        }
        impl Sum for $name {
            fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ZERO, Add::add)
            }
        }
        impl<'a> Sum<&'a $name> for $name {
            fn sum<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.copied().sum()
            }
        }
        impl Product for $name {
            fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
                iter.fold(Self::ONE, Mul::mul)
            }
        }
        impl<'a> Product<&'a $name> for $name {
            fn product<I: Iterator<Item = &'a Self>>(iter: I) -> Self {
                iter.copied().product()
            }
        }
        impl From<u64> for $name {
            fn from(v: u64) -> Self {
                Self::from_u64(v)
            }
        }
        impl From<$name> for Array<u8, U1> {
            fn from(v: $name) -> Self {
                [v.0].into()
            }
        }
        impl From<$name> for U64 {
            fn from(v: $name) -> Self {
                U64::from_u8(v.0)
            }
        }
        impl From<&$name> for U64 {
            fn from(v: &$name) -> Self {
                U64::from_u8(v.0)
            }
        }

        impl Retrieve for $name {
            type Output = U64;
            fn retrieve(&self) -> U64 {
                U64::from_u8(self.0)
            }
        }

        impl Invert for $name {
            type Output = CtOption<Self>;
            fn invert(&self) -> CtOption<Self> {
                Field::invert(self)
            }
        }

        impl BatchInvert for $name {}

        impl Generate for $name {
            fn try_generate_from_rng<R: TryCryptoRng + ?Sized>(
                rng: &mut R,
            ) -> Result<Self, R::Error> {
                Field::try_random(rng)
            }
        }

        impl Field for $name {
            const ZERO: Self = Self::ZERO;
            const ONE: Self = Self::ONE;

            fn try_random<R: TryRng + ?Sized>(rng: &mut R) -> Result<Self, R::Error> {
                let mut b = [0u8; 1];
                loop {
                    rng.try_fill_bytes(&mut b)?;
                    if b[0] < Self::MOD {
                        return Ok(Self(b[0]));
                    }
                }
            }

            fn is_zero(&self) -> Choice {
                self.0.ct_eq(&0)
            }

            fn square(&self) -> Self {
                self.mul_val(*self)
            }

            fn double(&self) -> Self {
                self.add_val(*self)
            }

            fn invert(&self) -> CtOption<Self> {
                CtOption::new(self.inv_const(), !self.0.ct_eq(&0))
            }

            fn sqrt(&self) -> CtOption<Self> {
                // Constant-time scan over 0..MOD for tiny field (MOD < 100).
                let mut root = 0u8;
                let mut found = Choice::from(0);
                for cand in 0..Self::MOD {
                    let sq = ((cand as u16 * cand as u16) % (Self::MOD as u16)) as u8;
                    let eq = sq.ct_eq(&self.0);
                    root = u8::conditional_select(&root, &cand, eq & !found);
                    found |= eq;
                }
                CtOption::new(Self(root), found)
            }

            fn sqrt_ratio(num: &Self, div: &Self) -> (Choice, Self) {
                ff::helpers::sqrt_ratio_generic(num, div)
            }
        }

        impl PrimeField for $name {
            type Repr = Array<u8, U1>;

            const MODULUS: &'static str = $m_str;
            const NUM_BITS: u32 = 8 - (Self::MOD.leading_zeros());
            const CAPACITY: u32 = Self::NUM_BITS - 1;
            const TWO_INV: Self = Self(2).inv_const();
            const MULTIPLICATIVE_GENERATOR: Self = Self($gen);
            const S: u32 = Self::two_adicity();
            const ROOT_OF_UNITY: Self = Self($gen).pow_u8(Self::odd_t());
            const ROOT_OF_UNITY_INV: Self = Self::ROOT_OF_UNITY.inv_const();
            const DELTA: Self = Self($gen).pow_u8(1u8 << Self::S);

            fn from_repr(repr: Self::Repr) -> CtOption<Self> {
                let v = repr[0];
                let ok = Choice::from(u8::from(v < Self::MOD));
                CtOption::new(Self(if v < Self::MOD { v } else { 0 }), ok)
            }

            fn to_repr(&self) -> Self::Repr {
                [self.0].into()
            }

            fn is_odd(&self) -> Choice {
                Choice::from(self.0 & 1)
            }
        }

        impl FieldExt for $name {}
        impl PrimeFieldExt for $name {}
    };
}

macro_rules! define_tiny_curve {
    (
        mod_name: $mod_name:ident,
        curve_name: $curve:ident,
        p_u8: $p_u8:expr,
        p_str: $p_str:expr,
        p_gen: $p_gen:expr,
        n_u8: $n_u8:expr,
        n_str: $n_str:expr,
        n_hex_u64: $n_hex_u64:expr,
        n_gen: $n_gen:expr,
        b_u64: $b_u64:expr,
        gx_u64: $gx_u64:expr,
        gy_u64: $gy_u64:expr
    ) => {
        mod $mod_name {
            use super::*;

            #[derive(Copy, Clone, Debug, Default, Eq, PartialEq, PartialOrd, Ord)]
            pub struct $curve;

            pub const P_U64: u64 = TinyFe::MOD as u64;
            pub const N_U64: u64 = TinyScalar::MOD as u64;
            pub const B_U64: u64 = $b_u64;

            define_tiny_prime_field!(TinyFe, $p_u8, $p_str, $p_gen);
            define_tiny_prime_field!(TinyScalar, $n_u8, $n_str, $n_gen);

            impl elliptic_curve::Curve for $curve {
                type FieldBytesSize = U1;
                type Uint = U64;
                const ORDER: Odd<U64> = Odd::<U64>::from_be_hex($n_hex_u64);
            }

            impl elliptic_curve::PrimeCurve for $curve {}

            impl PointCompression for $curve {
                const COMPRESS_POINTS: bool = true;
            }

            impl PointCompaction for $curve {
                const COMPACT_POINTS: bool = false;
            }

            pub type Affine = primeorder::AffinePoint<$curve>;
            pub type Projective = primeorder::ProjectivePoint<$curve>;
            pub type FieldBytes = elliptic_curve::FieldBytes<$curve>;

            impl CurveArithmetic for $curve {
                type AffinePoint = Affine;
                type ProjectivePoint = Projective;
                type Scalar = TinyScalar;
            }

            impl FieldArithmetic for $curve {
                type FieldElement = TinyFe;
            }

            impl PrimeCurveArithmetic for $curve {
                type CurveGroup = Projective;
            }

            impl PrimeCurveParams for $curve {
                type PointArithmetic = point_arithmetic::EquationAIsZero;
                type Backend = primeorder::mul_backend::VariableOnly;

                const EQUATION_A: TinyFe = TinyFe::ZERO;
                const EQUATION_B: TinyFe = TinyFe::from_u64($b_u64);
                const GENERATOR: (TinyFe, TinyFe) =
                    (TinyFe::from_u64($gx_u64), TinyFe::from_u64($gy_u64));
            }

            elliptic_curve::scalar_impls!($curve, TinyScalar);
            primeorder::wnaf::impl_wnaf_size_for_scalar!(TinyScalar);

            impl AsRef<TinyScalar> for TinyScalar {
                fn as_ref(&self) -> &TinyScalar {
                    self
                }
            }

            impl FromUintUnchecked for TinyScalar {
                type Uint = U64;
                fn from_uint_unchecked(uint: U64) -> Self {
                    <Self as Reduce<U64>>::reduce(&uint)
                }
            }

            impl IsHigh for TinyScalar {
                fn is_high(&self) -> Choice {
                    Choice::from(u8::from(self.0 > (Self::MOD / 2)))
                }
            }

            impl Reduce<U64> for TinyScalar {
                fn reduce(w: &U64) -> Self {
                    let order = <$curve as elliptic_curve::Curve>::ORDER;
                    let (_, rem) = w.div_rem(&order.to_nz().expect("odd is non-zero"));
                    Self(rem.to_words()[0] as u8)
                }
            }

            impl Reduce<FieldBytes> for TinyScalar {
                fn reduce(bytes: &FieldBytes) -> Self {
                    Self(bytes[0] % Self::MOD)
                }
            }

            impl ReduceNonZero<U64> for TinyScalar {
                fn reduce_nonzero(w: &U64) -> Self {
                    let order_m1 = <$curve as elliptic_curve::Curve>::ORDER
                        .as_ref()
                        .wrapping_sub(&U64::ONE)
                        .to_nz()
                        .unwrap();
                    let (_, rem) = w.div_rem(&order_m1);
                    Self((rem.to_words()[0] as u8) + 1)
                }
            }

            impl ReduceNonZero<FieldBytes> for TinyScalar {
                fn reduce_nonzero(bytes: &FieldBytes) -> Self {
                    Self((bytes[0] % (Self::MOD - 1)) + 1)
                }
            }

            fn to_ref(pt: &Affine) -> RefPoint {
                if bool::from(pt.is_identity()) {
                    RefPoint::Infinity
                } else {
                    RefPoint::Affine {
                        x: BigUint::from(pt.x()[0]),
                        y: BigUint::from(pt.y()[0]),
                    }
                }
            }

            pub fn run_exhaustive() {
                let p_big = BigUint::from(P_U64);
                let n_big = BigUint::from(N_U64);
                let b_big = BigUint::from(B_U64);
                assert!(is_probable_prime(&p_big));
                assert!(is_probable_prime(&n_big));

                let ref_curve = RefCurve::new(p_big, b_big);

                // 1. Enumerate every byte pair (x, y) in 0..=255 x 0..=255 for canonical
                // and on-curve enforcement.
                let mut points: Vec<(Affine, RefPoint)> =
                    vec![(Affine::IDENTITY, RefPoint::Infinity)];
                for x in 0u16..=255 {
                    for y in 0u16..=255 {
                        let xb: FieldBytes = [x as u8].into();
                        let yb: FieldBytes = [y as u8].into();
                        let decoded = Affine::from_coordinates(&xb, &yb).into_option();
                        if (x as u64) < P_U64 && (y as u64) < P_U64 {
                            let cand_ref = RefPoint::Affine {
                                x: BigUint::from(x),
                                y: BigUint::from(y),
                            };
                            if ref_curve.is_on_curve(&cand_ref) {
                                let aff = decoded.expect("valid on-curve point must decode");
                                assert_eq!(to_ref(&aff), cand_ref);
                                points.push((aff, cand_ref));
                            } else {
                                assert!(decoded.is_none(), "off-curve ({x}, {y}) must be rejected");
                            }
                        } else {
                            assert!(
                                decoded.is_none(),
                                "non-canonical coordinate ({x}, {y}) >= p must be rejected"
                            );
                        }
                    }
                }

                // Exact prime group order check.
                assert_eq!(points.len() as u64, N_U64);

                // Build an alternative projective representation of each point with non-unit Z
                // (via `(P + G) - G`) so non-unit Z inputs run through RCB complete formulas.
                let g_proj = Projective::GENERATOR;
                let alt_proj: Vec<Projective> = points
                    .iter()
                    .map(|(aff, _)| (Projective::from(*aff) + g_proj) - g_proj)
                    .collect();

                // 2. Unary operations, SEC1 round-trips, and exhaustive scalar multiplication.
                for (idx, (aff, rpt)) in points.iter().enumerate() {
                    let proj = Projective::from(*aff);
                    let proj_z = alt_proj[idx];
                    assert_eq!(proj, proj_z);
                    assert_eq!(to_ref(&proj_z.to_affine()), *rpt);

                    assert_eq!(proj + Projective::IDENTITY, proj);
                    assert_eq!(Projective::IDENTITY + proj, proj);
                    assert_eq!(proj_z + &Affine::IDENTITY, proj);
                    assert_eq!(proj_z + (-proj_z), Projective::IDENTITY);
                    assert_eq!(to_ref(&(-*aff)), ref_curve.neg(rpt));
                    assert_eq!(to_ref(&(-proj_z).to_affine()), ref_curve.neg(rpt));

                    let expected_dbl = ref_curve.double(rpt);
                    assert_eq!(to_ref(&Double::double(&proj).to_affine()), expected_dbl);
                    assert_eq!(to_ref(&Double::double(&proj_z).to_affine()), expected_dbl);
                    assert_eq!(to_ref(&(proj_z + proj_z).to_affine()), expected_dbl);

                    let sec1_pt = aff.to_sec1_point(true);
                    let roundtrip = Affine::from_sec1_point(&sec1_pt)
                        .into_option()
                        .expect("SEC1 roundtrip must succeed");
                    assert_eq!(roundtrip, *aff);

                    for k in 0..N_U64 {
                        let k_sc = TinyScalar::from_u64(k);
                        let expected_mul = ref_curve.scalar_mul(&BigUint::from(k), rpt);
                        let ct_mul = proj_z * k_sc;
                        let vt_mul = proj_z.mul_vartime(&k_sc);
                        assert_eq!(to_ref(&ct_mul.to_affine()), expected_mul);
                        assert_eq!(to_ref(&vt_mul.to_affine()), expected_mul);
                    }
                }

                // 3. Exhaustive O(n^2) pair addition, subtraction, and mixed addition.
                for (i, (_aff_p, ref_p)) in points.iter().enumerate() {
                    let proj_p = alt_proj[i];
                    for (j, (aff_q, ref_q)) in points.iter().enumerate() {
                        let proj_q = alt_proj[j];
                        let expected_sum = ref_curve.add(ref_p, ref_q);
                        let expected_diff = ref_curve.add(ref_p, &ref_curve.neg(ref_q));

                        let sum_proj = proj_p + proj_q;
                        let sum_mixed = proj_p + aff_q;
                        let diff_proj = proj_p - proj_q;

                        assert_eq!(to_ref(&sum_proj.to_affine()), expected_sum);
                        assert_eq!(to_ref(&sum_mixed.to_affine()), expected_sum);
                        assert_eq!(to_ref(&diff_proj.to_affine()), expected_diff);
                    }
                }
            }
        }
    };
}

// 1) p = 13 (p == 1 mod 12), b = 7, prime order n = 7 < p, G = (7, 5)
define_tiny_curve!(
    mod_name: tiny_p13_b7,
    curve_name: TinyP13B7,
    p_u8: 13,
    p_str: "0x0d",
    p_gen: 2,
    n_u8: 7,
    n_str: "0x07",
    n_hex_u64: "0000000000000007",
    n_gen: 3,
    b_u64: 7,
    gx_u64: 7,
    gy_u64: 5
);

// 2) p = 19 (p == 7 mod 12), b = 2, prime order n = 13 < p, G = (4, 3)
define_tiny_curve!(
    mod_name: tiny_p19_b2,
    curve_name: TinyP19B2,
    p_u8: 19,
    p_str: "0x13",
    p_gen: 2,
    n_u8: 13,
    n_str: "0x0d",
    n_hex_u64: "000000000000000d",
    n_gen: 2,
    b_u64: 2,
    gx_u64: 4,
    gy_u64: 3
);

// 3) p = 43 (p == 7 mod 12), b = 7, prime order n = 31 < p, G = (2, 12) (miniature Finney-512)
define_tiny_curve!(
    mod_name: tiny_p43_b7,
    curve_name: TinyP43B7,
    p_u8: 43,
    p_str: "0x2b",
    p_gen: 2,
    n_u8: 31,
    n_str: "0x1f",
    n_hex_u64: "000000000000001f",
    n_gen: 3,
    b_u64: 7,
    gx_u64: 2,
    gy_u64: 12
);

// 4) p = 67 (p == 7 mod 12), b = 7, prime order n = 79 > p, G = (2, 22) (negative Frobenius trace)
define_tiny_curve!(
    mod_name: tiny_p67_b7,
    curve_name: TinyP67B7,
    p_u8: 67,
    p_str: "0x43",
    p_gen: 2,
    n_u8: 79,
    n_str: "0x4f",
    n_hex_u64: "000000000000004f",
    n_gen: 3,
    b_u64: 7,
    gx_u64: 2,
    gy_u64: 22
);

#[test]
fn search_and_exhaustively_verify_tiny_primeorder_curves() {
    let mut discovered = Vec::new();
    for p in 13u64..80 {
        if !is_probable_prime(&BigUint::from(p)) {
            continue;
        }
        for b in [2u64, 7] {
            let mut count = 1u64;
            let mut first_pt = None;
            for x in 0..p {
                let rhs = (x * x % p * x + b) % p;
                for y in 0..p {
                    if (y * y) % p == rhs {
                        count += 1;
                        if first_pt.is_none() {
                            first_pt = Some((x, y));
                        }
                    }
                }
            }
            if count != p && is_probable_prime(&BigUint::from(count)) {
                discovered.push((p, b, count, first_pt.unwrap()));
            }
        }
    }

    assert!(discovered.contains(&(13, 7, 7, (7, 5))));
    assert!(discovered.contains(&(19, 2, 13, (4, 3))));
    assert!(discovered.contains(&(43, 7, 31, (2, 12))));
    assert!(discovered.contains(&(67, 7, 79, (2, 22))));

    tiny_p13_b7::run_exhaustive();
    tiny_p19_b2::run_exhaustive();
    tiny_p43_b7::run_exhaustive();
    tiny_p67_b7::run_exhaustive();
}

fn big_to_be<const N: usize>(v: &BigUint) -> [u8; N] {
    let raw = v.to_bytes_be();
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

fn aff384_to_ref(pt: &finney384::AffinePoint) -> RefPoint {
    if bool::from(pt.is_identity()) {
        RefPoint::Infinity
    } else {
        RefPoint::Affine {
            x: BigUint::from_bytes_be(pt.x().as_slice()),
            y: BigUint::from_bytes_be(pt.y().as_slice()),
        }
    }
}

fn aff512_to_ref(pt: &finney512::AffinePoint) -> RefPoint {
    if bool::from(pt.is_identity()) {
        RefPoint::Infinity
    } else {
        RefPoint::Affine {
            x: BigUint::from_bytes_be(pt.x().as_slice()),
            y: BigUint::from_bytes_be(pt.y().as_slice()),
        }
    }
}

#[test]
fn real_curves_edge_points_and_endomorphism_match_reference() {
    // Finney-384
    {
        let p = parse_hex(FINNEY_384_PARAMS.p_hex);
        let n = parse_hex(FINNEY_384_PARAMS.n_hex);
        let beta = parse_hex(FINNEY_384_PARAMS.beta_hex);
        let ref_curve = RefCurve::new(p.clone(), BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_384_PARAMS.gx_hex),
            y: parse_hex(FINNEY_384_PARAMS.gy_hex),
        };

        let g_aff = finney384::GENERATOR;
        let g = finney384::ProjectivePoint::GENERATOR;
        let id = finney384::ProjectivePoint::IDENTITY;

        assert!(bool::from(finney384::is_on_curve(
            &finney384::GENERATOR_X,
            &finney384::GENERATOR_Y
        )));
        assert!(!bool::from(finney384::is_on_curve(
            &finney384::GENERATOR_X,
            &(finney384::GENERATOR_Y + finney384::FieldElement::ONE)
        )));

        assert_eq!(aff384_to_ref(&g_aff), ref_g);
        assert_eq!(g + id, g);
        assert_eq!(id + g, g);
        assert_eq!(g + (-g), id);
        assert_eq!(
            aff384_to_ref(&Double::double(&g).to_affine()),
            ref_curve.double(&ref_g)
        );
        assert_eq!(
            aff384_to_ref(&(Double::double(&g) + g_aff).to_affine()),
            ref_curve.add(&ref_curve.double(&ref_g), &ref_g)
        );

        let n_m1 = finney384::Scalar::from_repr(big_to_be::<48>(&(&n - 1u32)).into()).unwrap();
        assert_eq!(g * n_m1, -g);

        assert_eq!(finney384::endomorphism_projective(&id), id);
        let phi_g = finney384::endomorphism_projective(&g);
        let phi2_g = finney384::endomorphism_projective(&phi_g);
        assert_eq!(phi_g, g * finney384::LAMBDA);
        assert_eq!(
            aff384_to_ref(&phi_g.to_affine()),
            RefPoint::Affine {
                x: mod_mul(&beta, &parse_hex(FINNEY_384_PARAMS.gx_hex), &p),
                y: parse_hex(FINNEY_384_PARAMS.gy_hex),
            }
        );
        assert_eq!(g + phi_g + phi2_g, id);
    }

    // Finney-512
    {
        let p = parse_hex(FINNEY_512_PARAMS.p_hex);
        let n = parse_hex(FINNEY_512_PARAMS.n_hex);
        let beta = parse_hex(FINNEY_512_PARAMS.beta_hex);
        let ref_curve = RefCurve::new(p.clone(), BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_512_PARAMS.gx_hex),
            y: parse_hex(FINNEY_512_PARAMS.gy_hex),
        };

        let g_aff = finney512::GENERATOR;
        let g = finney512::ProjectivePoint::GENERATOR;
        let id = finney512::ProjectivePoint::IDENTITY;

        assert!(bool::from(finney512::is_on_curve(
            &finney512::GENERATOR_X,
            &finney512::GENERATOR_Y
        )));
        assert!(!bool::from(finney512::is_on_curve(
            &finney512::GENERATOR_X,
            &(finney512::GENERATOR_Y + finney512::FieldElement::ONE)
        )));

        assert_eq!(aff512_to_ref(&g_aff), ref_g);
        assert_eq!(g + id, g);
        assert_eq!(id + g, g);
        assert_eq!(g + (-g), id);
        assert_eq!(
            aff512_to_ref(&Double::double(&g).to_affine()),
            ref_curve.double(&ref_g)
        );
        assert_eq!(
            aff512_to_ref(&(Double::double(&g) + g_aff).to_affine()),
            ref_curve.add(&ref_curve.double(&ref_g), &ref_g)
        );

        let n_m1 = finney512::Scalar::from_repr(big_to_be::<64>(&(&n - 1u32)).into()).unwrap();
        assert_eq!(g * n_m1, -g);

        assert_eq!(finney512::endomorphism_projective(&id), id);
        let phi_g = finney512::endomorphism_projective(&g);
        let phi2_g = finney512::endomorphism_projective(&phi_g);
        assert_eq!(phi_g, g * finney512::LAMBDA);
        assert_eq!(
            aff512_to_ref(&phi_g.to_affine()),
            RefPoint::Affine {
                x: mod_mul(&beta, &parse_hex(FINNEY_512_PARAMS.gx_hex), &p),
                y: parse_hex(FINNEY_512_PARAMS.gy_hex),
            }
        );
        assert_eq!(g + phi_g + phi2_g, id);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn differential_finney384_group_ops(k1_raw in any::<[u8; 48]>(), k2_raw in any::<[u8; 48]>()) {
        let p = parse_hex(FINNEY_384_PARAMS.p_hex);
        let n = parse_hex(FINNEY_384_PARAMS.n_hex);
        let ref_curve = RefCurve::new(p, BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_384_PARAMS.gx_hex),
            y: parse_hex(FINNEY_384_PARAMS.gy_hex),
        };

        let k1_big = BigUint::from_bytes_be(&k1_raw) % &n;
        let k2_big = BigUint::from_bytes_be(&k2_raw) % &n;
        let k1 = finney384::Scalar::from_repr(big_to_be::<48>(&k1_big).into()).unwrap();
        let k2 = finney384::Scalar::from_repr(big_to_be::<48>(&k2_big).into()).unwrap();

        let g = finney384::ProjectivePoint::GENERATOR;
        let p1 = g * k1;
        let p2 = g.mul_vartime(&k2);
        let ref_p1 = ref_curve.scalar_mul(&k1_big, &ref_g);
        let ref_p2 = ref_curve.scalar_mul(&k2_big, &ref_g);

        assert_eq!(aff384_to_ref(&p1.to_affine()), ref_p1);
        assert_eq!(aff384_to_ref(&p2.to_affine()), ref_p2);
        assert_eq!(aff384_to_ref(&(p1 + p2).to_affine()), ref_curve.add(&ref_p1, &ref_p2));
        assert_eq!(aff384_to_ref(&(p1 + p2.to_affine()).to_affine()), ref_curve.add(&ref_p1, &ref_p2));
        assert_eq!(aff384_to_ref(&(p1 - p2).to_affine()), ref_curve.add(&ref_p1, &ref_curve.neg(&ref_p2)));
        assert_eq!(aff384_to_ref(&Double::double(&p1).to_affine()), ref_curve.double(&ref_p1));
        assert_eq!(finney384::endomorphism_projective(&p1), p1 * finney384::LAMBDA);
    }

    #[test]
    fn differential_finney512_group_ops(k1_raw in any::<[u8; 64]>(), k2_raw in any::<[u8; 64]>()) {
        let p = parse_hex(FINNEY_512_PARAMS.p_hex);
        let n = parse_hex(FINNEY_512_PARAMS.n_hex);
        let ref_curve = RefCurve::new(p, BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_512_PARAMS.gx_hex),
            y: parse_hex(FINNEY_512_PARAMS.gy_hex),
        };

        let k1_big = BigUint::from_bytes_be(&k1_raw) % &n;
        let k2_big = BigUint::from_bytes_be(&k2_raw) % &n;
        let k1 = finney512::Scalar::from_repr(big_to_be::<64>(&k1_big).into()).unwrap();
        let k2 = finney512::Scalar::from_repr(big_to_be::<64>(&k2_big).into()).unwrap();

        let g = finney512::ProjectivePoint::GENERATOR;
        let p1 = g * k1;
        let p2 = g.mul_vartime(&k2);
        let ref_p1 = ref_curve.scalar_mul(&k1_big, &ref_g);
        let ref_p2 = ref_curve.scalar_mul(&k2_big, &ref_g);

        assert_eq!(aff512_to_ref(&p1.to_affine()), ref_p1);
        assert_eq!(aff512_to_ref(&p2.to_affine()), ref_p2);
        assert_eq!(aff512_to_ref(&(p1 + p2).to_affine()), ref_curve.add(&ref_p1, &ref_p2));
        assert_eq!(aff512_to_ref(&(p1 + p2.to_affine()).to_affine()), ref_curve.add(&ref_p1, &ref_p2));
        assert_eq!(aff512_to_ref(&(p1 - p2).to_affine()), ref_curve.add(&ref_p1, &ref_curve.neg(&ref_p2)));
        assert_eq!(aff512_to_ref(&Double::double(&p1).to_affine()), ref_curve.double(&ref_p1));
        assert_eq!(finney512::endomorphism_projective(&p1), p1 * finney512::LAMBDA);
    }
}
