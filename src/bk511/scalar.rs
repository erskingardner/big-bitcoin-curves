//! Scalar-field arithmetic modulo `n` for `bk511`.

// `primefield::monty_field_params!` v0.14.0 calls `Uint::bits()` internally (deprecated in `crypto-bigint` 0.7.12).
#![allow(deprecated)]

use super::{Bk511, FieldBytes, ORDER, ORDER_HEX, U512};
use elliptic_curve::{
    bigint::{ArrayEncoding, Limb},
    ff::PrimeField as _,
    ops::{Reduce, ReduceNonZero},
    scalar::{FromUintUnchecked, IsHigh},
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq as _, ConstantTimeGreater, CtOption},
};

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
use crate::fiat::bk511_fn_64::*;

primefield::monty_field_params! {
    name: ScalarParams,
    modulus: ORDER_HEX,
    uint: U512,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 5,
    doc: "Montgomery parameters for the `bk511` group order `n`. The declared multiplicative generator 5 passes the known prime-factor checks for n − 1. Its full order remains unproved."
}

primefield::monty_field_element! {
    name: Scalar,
    params: ScalarParams,
    uint: U512,
    doc: "Element of the `bk511` scalar field `F_n`."
}

#[cfg(not(all(finneycurves_backend = "fiat", target_pointer_width = "64")))]
primefield::monty_field_arithmetic! {
    name: Scalar,
    params: ScalarParams,
    uint: U512
}

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
primefield::fiat_monty_field_arithmetic! {
    name: Scalar,
    params: ScalarParams,
    uint: U512,
    non_mont: fiat_bk511_sc_non_montgomery_domain_field_element,
    mont: fiat_bk511_sc_montgomery_domain_field_element,
    from_mont: fiat_bk511_sc_from_montgomery,
    to_mont: fiat_bk511_sc_to_montgomery,
    add: fiat_bk511_sc_add,
    sub: fiat_bk511_sc_sub,
    mul: fiat_bk511_sc_mul,
    neg: fiat_bk511_sc_opp,
    square: fiat_bk511_sc_square,
    divstep_precomp: fiat_bk511_sc_divstep_precomp,
    divstep: fiat_bk511_sc_divstep,
    msat: fiat_bk511_sc_msat,
    selectnz: fiat_bk511_sc_selectznz
}

elliptic_curve::scalar_impls!(Bk511, Scalar);

primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);

/// Non-trivial cube root of unity `lambda` in `F_n` (`lambda^3 == 1 mod n`, `lambda != 1`)
/// paired with [`super::BETA`] such that `lambda * G = (beta * Gx, Gy)`.
pub const LAMBDA: Scalar = Scalar::from_hex_vartime(
    "5ecf812e229f6d12699ba6127ff94bb7678ee749dd2132807812632105c7957dfba964ccf900e480e25195e574a5f08aeaab1b67e6a1218335d92307ead1b890",
);

impl AsRef<Scalar> for Scalar {
    #[inline]
    fn as_ref(&self) -> &Scalar {
        self
    }
}

impl FromUintUnchecked for Scalar {
    type Uint = U512;

    #[inline]
    fn from_uint_unchecked(uint: Self::Uint) -> Self {
        Self::from_uint_unchecked(uint)
    }
}

impl IsHigh for Scalar {
    #[inline]
    fn is_high(&self) -> Choice {
        const MODULUS_SHR1: U512 = ORDER.as_ref().shr_vartime(1);
        self.to_canonical().ct_gt(&MODULUS_SHR1)
    }
}

impl Reduce<U512> for Scalar {
    /// `w mod n`. The bk orders leave one spare top bit (`2^{bits+1} < 3n`), so up to two
    /// constant-time subtractions of `n` are needed, where the full-width curves need one.
    fn reduce(w: &U512) -> Self {
        let mut w = *w;
        for _ in 0..2 {
            let (r, underflow) = w.borrowing_sub(ORDER.as_ref(), Limb::ZERO);
            let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
            w = U512::conditional_select(&w, &r, !underflow);
        }
        Self::from_uint_unchecked(w)
    }
}

impl Reduce<FieldBytes> for Scalar {
    #[inline]
    fn reduce(bytes: &FieldBytes) -> Self {
        Self::reduce(&U512::from_be_byte_array(*bytes))
    }
}

impl ReduceNonZero<U512> for Scalar {
    /// `(w mod (n - 1)) + 1`, with up to two constant-time subtractions as in [`Reduce`].
    fn reduce_nonzero(w: &U512) -> Self {
        const ORDER_MINUS_ONE: U512 = ORDER.as_ref().wrapping_sub(&U512::ONE);
        let mut w = *w;
        for _ in 0..2 {
            let (r, underflow) = w.borrowing_sub(&ORDER_MINUS_ONE, Limb::ZERO);
            let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
            w = U512::conditional_select(&w, &r, !underflow);
        }
        Self::from_uint_unchecked(w.wrapping_add(&U512::ONE))
    }
}

impl ReduceNonZero<FieldBytes> for Scalar {
    #[inline]
    fn reduce_nonzero(bytes: &FieldBytes) -> Self {
        Self::reduce_nonzero(&U512::from_be_byte_array(*bytes))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_pointer_width = "64")]
    use super::ScalarParams;
    use super::{Scalar, U512};
    #[cfg(target_pointer_width = "64")]
    use crate::fiat::bk511_fn_64::*;
    #[cfg(target_pointer_width = "64")]
    use elliptic_curve::ff::PrimeField as _;
    #[cfg(target_pointer_width = "64")]
    use proptest::prelude::*;
    #[cfg(target_pointer_width = "64")]
    use subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::test_primefield!(Scalar, U512);

    #[cfg(target_pointer_width = "64")]
    primefield::test_fiat_monty_field_arithmetic!(
        name: Scalar,
        params: ScalarParams,
        uint: U512,
        non_mont: fiat_bk511_sc_non_montgomery_domain_field_element,
        mont: fiat_bk511_sc_montgomery_domain_field_element,
        to_mont: fiat_bk511_sc_to_montgomery,
        msat: fiat_bk511_sc_msat
    );

    #[cfg(target_pointer_width = "64")]
    mod cross_backend {
        use super::*;

        primefield::monty_field_element! {
            name: BigintSc,
            params: ScalarParams,
            uint: U512,
            doc: "`bk511` scalar pinned to crypto-bigint."
        }
        primefield::monty_field_arithmetic! {
            name: BigintSc,
            params: ScalarParams,
            uint: U512
        }

        primefield::monty_field_element! {
            name: FiatSc,
            params: ScalarParams,
            uint: U512,
            doc: "`bk511` scalar pinned to fiat-crypto."
        }
        primefield::fiat_monty_field_arithmetic! {
            name: FiatSc,
            params: ScalarParams,
            uint: U512,
            non_mont: fiat_bk511_sc_non_montgomery_domain_field_element,
            mont: fiat_bk511_sc_montgomery_domain_field_element,
            from_mont: fiat_bk511_sc_from_montgomery,
            to_mont: fiat_bk511_sc_to_montgomery,
            add: fiat_bk511_sc_add,
            sub: fiat_bk511_sc_sub,
            mul: fiat_bk511_sc_mul,
            neg: fiat_bk511_sc_opp,
            square: fiat_bk511_sc_square,
            divstep_precomp: fiat_bk511_sc_divstep_precomp,
            divstep: fiat_bk511_sc_divstep,
            msat: fiat_bk511_sc_msat,
            selectnz: fiat_bk511_sc_selectznz
        }

        fn check_pair(a_raw: &[u8; 64], b_raw: &[u8; 64]) {
            let a_arr: super::super::super::FieldBytes = (*a_raw).into();
            let a_big_opt = BigintSc::from_bytes(&a_arr).into_option();
            let a_fiat_opt = FiatSc::from_bytes(&a_arr).into_option();
            assert_eq!(a_big_opt.is_some(), a_fiat_opt.is_some());

            let ab = BigintSc::from_uint_unchecked(U512::from_be_slice(a_raw));
            let bb = BigintSc::from_uint_unchecked(U512::from_be_slice(b_raw));
            let af = FiatSc::from_bytes(&ab.to_bytes()).unwrap();
            let bf = FiatSc::from_bytes(&bb.to_bytes()).unwrap();

            assert_eq!(ab.to_bytes(), af.to_bytes());
            assert_eq!((ab + bb).to_bytes(), (af + bf).to_bytes());
            assert_eq!((ab - bb).to_bytes(), (af - bf).to_bytes());
            assert_eq!((ab * bb).to_bytes(), (af * bf).to_bytes());
            assert_eq!(ab.square().to_bytes(), af.square().to_bytes());
            assert_eq!(ab.double().to_bytes(), af.double().to_bytes());
            assert_eq!((-ab).to_bytes(), (-af).to_bytes());
            assert_eq!(bool::from(ab.ct_eq(&bb)), bool::from(af.ct_eq(&bf)));

            let inv_b = ab.invert().into_option().map(|v| v.to_bytes());
            let inv_f = af.invert().into_option().map(|v| v.to_bytes());
            assert_eq!(inv_b, inv_f);
        }

        #[test]
        fn cross_check_edge_cases() {
            let zero = [0u8; 64];
            let mut one = [0u8; 64];
            one[63] = 1;
            let n_minus_1: [u8; 64] = super::super::ORDER
                .as_ref()
                .wrapping_sub(&U512::ONE)
                .to_be_bytes()
                .into();
            let n_exact: [u8; 64] = super::super::ORDER.as_ref().to_be_bytes().into();
            let all_ff = [0xffu8; 64];

            let cases = [zero, one, n_minus_1, n_exact, all_ff];
            for a in &cases {
                for b in &cases {
                    check_pair(a, b);
                }
            }
        }

        proptest! {
            #[test]
            fn cross_check_proptest(a in any::<[u8; 64]>(), b in any::<[u8; 64]>()) {
                check_pair(&a, &b);
            }
        }
    }

    #[test]
    fn reduce_matches_integer_remainder() {
        use elliptic_curve::ops::{Reduce, ReduceNonZero};
        let n = *super::ORDER.as_ref();
        let n_minus_1 = n.wrapping_sub(&U512::ONE);
        let rem = |w: U512, m: U512| {
            let mut r = w;
            while r >= m {
                r = r.wrapping_sub(&m);
            }
            r
        };
        let cases = [
            U512::ZERO,
            U512::ONE,
            n_minus_1,
            n,
            n.wrapping_add(&U512::ONE),
            n.wrapping_add(&n_minus_1),
            n.wrapping_add(&n),
            U512::ONE.shl_vartime(511),
            U512::MAX,
        ];
        for w in cases {
            assert_eq!(
                <Scalar as Reduce<U512>>::reduce(&w).to_canonical(),
                rem(w, n)
            );
            assert_eq!(
                <Scalar as ReduceNonZero<U512>>::reduce_nonzero(&w).to_canonical(),
                rem(w, n_minus_1).wrapping_add(&U512::ONE)
            );
        }
    }
}
