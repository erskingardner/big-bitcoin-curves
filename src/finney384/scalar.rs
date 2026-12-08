//! Scalar-field arithmetic modulo `n` for Finney-384.

// `primefield::monty_field_params!` v0.14.0 calls `Uint::bits()` internally (deprecated in `crypto-bigint` 0.7.12).
#![allow(deprecated)]

use super::{FieldBytes, Finney384, ORDER, ORDER_HEX, U384};
use elliptic_curve::{
    bigint::{ArrayEncoding, Limb},
    ff::PrimeField as _,
    ops::{Reduce, ReduceNonZero},
    scalar::{FromUintUnchecked, IsHigh},
    subtle::{Choice, ConditionallySelectable, ConstantTimeEq as _, ConstantTimeGreater, CtOption},
};

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
use crate::fiat::fn384_64::*;

primefield::monty_field_params! {
    name: ScalarParams,
    modulus: ORDER_HEX,
    uint: U384,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 5,
    doc: "Montgomery parameters for the Finney-384 group order `n`."
}

primefield::monty_field_element! {
    name: Scalar,
    params: ScalarParams,
    uint: U384,
    doc: "Element of the Finney-384 scalar field `F_n`."
}

#[cfg(not(all(finneycurves_backend = "fiat", target_pointer_width = "64")))]
primefield::monty_field_arithmetic! {
    name: Scalar,
    params: ScalarParams,
    uint: U384
}

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
primefield::fiat_monty_field_arithmetic! {
    name: Scalar,
    params: ScalarParams,
    uint: U384,
    non_mont: fiat_finney384_sc_non_montgomery_domain_field_element,
    mont: fiat_finney384_sc_montgomery_domain_field_element,
    from_mont: fiat_finney384_sc_from_montgomery,
    to_mont: fiat_finney384_sc_to_montgomery,
    add: fiat_finney384_sc_add,
    sub: fiat_finney384_sc_sub,
    mul: fiat_finney384_sc_mul,
    neg: fiat_finney384_sc_opp,
    square: fiat_finney384_sc_square,
    divstep_precomp: fiat_finney384_sc_divstep_precomp,
    divstep: fiat_finney384_sc_divstep,
    msat: fiat_finney384_sc_msat,
    selectnz: fiat_finney384_sc_selectznz
}

elliptic_curve::scalar_impls!(Finney384, Scalar);

primeorder::wnaf::impl_wnaf_size_for_scalar!(Scalar);

/// Non-trivial cube root of unity `lambda` in `F_n` (`lambda^3 == 1 mod n`, `lambda != 1`)
/// paired with [`super::BETA`] such that `lambda * G = (beta * Gx, Gy)`.
pub const LAMBDA: Scalar = Scalar::from_hex_vartime(
    "1ed8c9e3ee45b84875020eea10bab47a8688231ff136628392fcfbfe630b58519d3a4d5bd879c1d4c5c7f45bb95b0608",
);

impl AsRef<Scalar> for Scalar {
    #[inline]
    fn as_ref(&self) -> &Scalar {
        self
    }
}

impl FromUintUnchecked for Scalar {
    type Uint = U384;

    #[inline]
    fn from_uint_unchecked(uint: Self::Uint) -> Self {
        Self::from_uint_unchecked(uint)
    }
}

impl IsHigh for Scalar {
    #[inline]
    fn is_high(&self) -> Choice {
        const MODULUS_SHR1: U384 = ORDER.as_ref().shr_vartime(1);
        self.to_canonical().ct_gt(&MODULUS_SHR1)
    }
}

impl Reduce<U384> for Scalar {
    fn reduce(w: &U384) -> Self {
        let (r, underflow) = w.borrowing_sub(ORDER.as_ref(), Limb::ZERO);
        let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
        Self::from_uint_unchecked(U384::conditional_select(w, &r, !underflow))
    }
}

impl Reduce<FieldBytes> for Scalar {
    #[inline]
    fn reduce(bytes: &FieldBytes) -> Self {
        Self::reduce(&U384::from_be_byte_array(*bytes))
    }
}

impl ReduceNonZero<U384> for Scalar {
    fn reduce_nonzero(w: &U384) -> Self {
        const ORDER_MINUS_ONE: U384 = ORDER.as_ref().wrapping_sub(&U384::ONE);
        let (r, underflow) = w.borrowing_sub(&ORDER_MINUS_ONE, Limb::ZERO);
        let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
        Self::from_uint_unchecked(
            U384::conditional_select(w, &r, !underflow).wrapping_add(&U384::ONE),
        )
    }
}

impl ReduceNonZero<FieldBytes> for Scalar {
    #[inline]
    fn reduce_nonzero(bytes: &FieldBytes) -> Self {
        Self::reduce_nonzero(&U384::from_be_byte_array(*bytes))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_pointer_width = "64")]
    use super::ScalarParams;
    use super::{Scalar, U384};
    #[cfg(target_pointer_width = "64")]
    use crate::fiat::fn384_64::*;
    #[cfg(target_pointer_width = "64")]
    use elliptic_curve::ff::PrimeField as _;
    #[cfg(target_pointer_width = "64")]
    use proptest::prelude::*;
    #[cfg(target_pointer_width = "64")]
    use subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::test_primefield!(Scalar, U384);

    #[cfg(target_pointer_width = "64")]
    primefield::test_fiat_monty_field_arithmetic!(
        name: Scalar,
        params: ScalarParams,
        uint: U384,
        non_mont: fiat_finney384_sc_non_montgomery_domain_field_element,
        mont: fiat_finney384_sc_montgomery_domain_field_element,
        to_mont: fiat_finney384_sc_to_montgomery,
        msat: fiat_finney384_sc_msat
    );

    #[cfg(target_pointer_width = "64")]
    mod cross_backend {
        use super::*;

        primefield::monty_field_element! {
            name: BigintSc,
            params: ScalarParams,
            uint: U384,
            doc: "Finney-384 scalar pinned to crypto-bigint."
        }
        primefield::monty_field_arithmetic! {
            name: BigintSc,
            params: ScalarParams,
            uint: U384
        }

        primefield::monty_field_element! {
            name: FiatSc,
            params: ScalarParams,
            uint: U384,
            doc: "Finney-384 scalar pinned to fiat-crypto."
        }
        primefield::fiat_monty_field_arithmetic! {
            name: FiatSc,
            params: ScalarParams,
            uint: U384,
            non_mont: fiat_finney384_sc_non_montgomery_domain_field_element,
            mont: fiat_finney384_sc_montgomery_domain_field_element,
            from_mont: fiat_finney384_sc_from_montgomery,
            to_mont: fiat_finney384_sc_to_montgomery,
            add: fiat_finney384_sc_add,
            sub: fiat_finney384_sc_sub,
            mul: fiat_finney384_sc_mul,
            neg: fiat_finney384_sc_opp,
            square: fiat_finney384_sc_square,
            divstep_precomp: fiat_finney384_sc_divstep_precomp,
            divstep: fiat_finney384_sc_divstep,
            msat: fiat_finney384_sc_msat,
            selectnz: fiat_finney384_sc_selectznz
        }

        fn check_pair(a_raw: &[u8; 48], b_raw: &[u8; 48]) {
            let a_arr: super::super::super::FieldBytes = (*a_raw).into();
            let a_big_opt = BigintSc::from_bytes(&a_arr).into_option();
            let a_fiat_opt = FiatSc::from_bytes(&a_arr).into_option();
            assert_eq!(a_big_opt.is_some(), a_fiat_opt.is_some());

            let ab = BigintSc::from_uint_unchecked(U384::from_be_slice(a_raw));
            let bb = BigintSc::from_uint_unchecked(U384::from_be_slice(b_raw));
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
            let zero = [0u8; 48];
            let mut one = [0u8; 48];
            one[47] = 1;
            let n_minus_1: [u8; 48] = super::super::ORDER
                .as_ref()
                .wrapping_sub(&U384::ONE)
                .to_be_bytes()
                .into();
            let n_exact: [u8; 48] = super::super::ORDER.as_ref().to_be_bytes().into();
            let all_ff = [0xffu8; 48];

            let cases = [zero, one, n_minus_1, n_exact, all_ff];
            for a in &cases {
                for b in &cases {
                    check_pair(a, b);
                }
            }
        }

        proptest! {
            #[test]
            fn cross_check_proptest(a in any::<[u8; 48]>(), b in any::<[u8; 48]>()) {
                check_pair(&a, &b);
            }
        }
    }
}
