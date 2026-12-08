//! Base-field arithmetic modulo `p = 2^384 - 225,114,369` for Finney-384.

// `primefield::monty_field_params!` v0.14.0 calls `Uint::bits()` internally (deprecated in `crypto-bigint` 0.7.12).
#![allow(deprecated)]

use super::{Finney384, MODULUS};
use elliptic_curve::{
    bigint::{Limb, U384},
    ff::PrimeField as _,
    ops::BatchInvert,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
use crate::fiat::fp384_64::*;

/// Base-field prime modulus `p = 2^384 - 225114369` in hexadecimal.
pub const MODULUS_HEX: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506ff";

primefield::monty_field_params! {
    name: FieldParams,
    modulus: MODULUS_HEX,
    uint: U384,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 3,
    doc: "Montgomery parameters for the Finney-384 base-field prime `p = 2^384 - 225,114,369`."
}

primefield::monty_field_element! {
    name: FieldElement,
    params: FieldParams,
    uint: U384,
    doc: "Element of the Finney-384 base field `F_p` (`p = 2^384 - 225,114,369`)."
}

#[cfg(not(all(finneycurves_backend = "fiat", target_pointer_width = "64")))]
primefield::monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U384
}

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
primefield::fiat_monty_field_arithmetic! {
    name: FieldElement,
    params: FieldParams,
    uint: U384,
    non_mont: fiat_finney384_fe_non_montgomery_domain_field_element,
    mont: fiat_finney384_fe_montgomery_domain_field_element,
    from_mont: fiat_finney384_fe_from_montgomery,
    to_mont: fiat_finney384_fe_to_montgomery,
    add: fiat_finney384_fe_add,
    sub: fiat_finney384_fe_sub,
    mul: fiat_finney384_fe_mul,
    neg: fiat_finney384_fe_opp,
    square: fiat_finney384_fe_square,
    divstep_precomp: fiat_finney384_fe_divstep_precomp,
    divstep: fiat_finney384_fe_divstep,
    msat: fiat_finney384_fe_msat,
    selectnz: fiat_finney384_fe_selectznz
}

impl BatchInvert for FieldElement {}

/// Curve equation coefficient `b = 7`.
pub const EQUATION_B: FieldElement = FieldElement::from_u64(7);

/// Non-trivial cube root of unity `beta` in `F_p` (`beta^3 == 1 mod p`, `beta != 1`)
/// paired with [`super::LAMBDA`] such that `lambda * (x, y) = (beta * x, y)`.
pub const BETA: FieldElement = FieldElement::from_hex_vartime(
    "7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc",
);

/// Canonical principal square root of `-3` in `F_p`: `(-3)^((p + 1) / 4) mod p`,
/// used by BIP-324 ElligatorSwift (`XSwiftEC` / `XSwiftECInv`).
pub const MINUS_3_SQRT: FieldElement = FieldElement::from_hex_vartime(
    "e12dd99df440af90a5242019e63c661b05745cb4ff47da1a8942f1e4e505e03696358342ec2dcaec8f439e61df4f19f9",
);

impl FieldElement {
    /// Reduce any 48-byte big-endian unsigned integer modulo `p` in constant time
    /// (`int_from_bytes(bytes) mod p`).
    ///
    /// Since `2^384 < 2 * p`, at most one subtraction of `p` is required.
    #[inline]
    #[must_use]
    pub fn reduce_bytes(bytes: &[u8; 48]) -> Self {
        let w = U384::from_be_slice(bytes);
        let (r, underflow) = w.borrowing_sub(MODULUS.as_ref(), Limb::ZERO);
        let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
        Self::from_uint_unchecked(U384::conditional_select(&w, &r, !underflow))
    }
    /// Exponent `(p + 1) / 4` used for constant-time square roots (`p == 3 mod 4`).
    const SQRT_EXP: U384 = MODULUS.as_ref().wrapping_add(&U384::ONE).shr_vartime(2);

    /// Compute the modular square root `self^((p + 1) / 4) mod p` in constant time
    /// using the active field arithmetic backend, verifying `root^2 == self`.
    ///
    /// Because `Self::SQRT_EXP` is a fixed public constant, iterating over its
    /// bits executes a fixed instruction trace with no secret-dependent branches.
    #[must_use]
    pub fn sqrt(&self) -> CtOption<Self> {
        let _ = core::marker::PhantomData::<Finney384>;
        let cand = self.pow_fixed_const(&Self::SQRT_EXP);
        CtOption::new(cand, cand.square().ct_eq(self))
    }

    /// Fixed-exponent binary exponentiation running strictly through `self.square()`
    /// and `self.multiply(...)` on the active backend (`bigint` or `fiat`).
    const fn pow_fixed_const(&self, exp: &U384) -> Self {
        let mut acc = Self::ONE;
        let mut i = U384::BITS;
        while i > 0 {
            i -= 1;
            acc = acc.square();
            if exp.bit_vartime(i) {
                acc = acc.multiply(self);
            }
        }
        acc
    }

    /// Variable-time field inversion (`1 / self`) using word-batched `jumpdivsteps`.
    ///
    /// **Security Warning:** Variable-time; strictly for public curve coordinates inside
    /// `double_mul_vartime` / `mul_base_vartime`.
    #[inline]
    #[must_use]
    pub(crate) fn invert_vartime_fast(&self) -> CtOption<Self> {
        self.0.invert_vartime().map(Self)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_pointer_width = "64")]
    use super::FieldParams;
    use super::{FieldElement, U384};
    #[cfg(target_pointer_width = "64")]
    use crate::fiat::fp384_64::*;
    #[cfg(target_pointer_width = "64")]
    use elliptic_curve::ff::PrimeField as _;
    #[cfg(target_pointer_width = "64")]
    use proptest::prelude::*;
    #[cfg(target_pointer_width = "64")]
    use subtle::{Choice, ConstantTimeEq, CtOption};

    primefield::test_primefield!(FieldElement, U384);

    #[cfg(target_pointer_width = "64")]
    primefield::test_fiat_monty_field_arithmetic!(
        name: FieldElement,
        params: FieldParams,
        uint: U384,
        non_mont: fiat_finney384_fe_non_montgomery_domain_field_element,
        mont: fiat_finney384_fe_montgomery_domain_field_element,
        to_mont: fiat_finney384_fe_to_montgomery,
        msat: fiat_finney384_fe_msat
    );

    // Side-by-side backend types so `cargo test` cross-checks `bigint` vs `fiat`
    // directly in every run regardless of `--cfg finneycurves_backend`.
    #[cfg(target_pointer_width = "64")]
    mod cross_backend {
        use super::*;

        primefield::monty_field_element! {
            name: BigintFe,
            params: FieldParams,
            uint: U384,
            doc: "Finney-384 base-field element pinned to crypto-bigint."
        }
        primefield::monty_field_arithmetic! {
            name: BigintFe,
            params: FieldParams,
            uint: U384
        }

        primefield::monty_field_element! {
            name: FiatFe,
            params: FieldParams,
            uint: U384,
            doc: "Finney-384 base-field element pinned to fiat-crypto."
        }
        primefield::fiat_monty_field_arithmetic! {
            name: FiatFe,
            params: FieldParams,
            uint: U384,
            non_mont: fiat_finney384_fe_non_montgomery_domain_field_element,
            mont: fiat_finney384_fe_montgomery_domain_field_element,
            from_mont: fiat_finney384_fe_from_montgomery,
            to_mont: fiat_finney384_fe_to_montgomery,
            add: fiat_finney384_fe_add,
            sub: fiat_finney384_fe_sub,
            mul: fiat_finney384_fe_mul,
            neg: fiat_finney384_fe_opp,
            square: fiat_finney384_fe_square,
            divstep_precomp: fiat_finney384_fe_divstep_precomp,
            divstep: fiat_finney384_fe_divstep,
            msat: fiat_finney384_fe_msat,
            selectnz: fiat_finney384_fe_selectznz
        }

        fn check_pair(a_raw: &[u8; 48], b_raw: &[u8; 48]) {
            let a_arr: super::super::super::FieldBytes = (*a_raw).into();
            let a_big_opt = BigintFe::from_bytes(&a_arr).into_option();
            let a_fiat_opt = FiatFe::from_bytes(&a_arr).into_option();
            assert_eq!(a_big_opt.is_some(), a_fiat_opt.is_some());

            // Reduce modulo p via U384 wrapping so non-canonical random 48-byte inputs also exercise ops.
            let a_u = U384::from_be_slice(a_raw);
            let b_u = U384::from_be_slice(b_raw);
            let ab = BigintFe::from_uint_unchecked(a_u);
            let bb = BigintFe::from_uint_unchecked(b_u);
            let af = FiatFe::from_bytes(&ab.to_bytes()).unwrap();
            let bf = FiatFe::from_bytes(&bb.to_bytes()).unwrap();

            assert_eq!(ab.to_bytes(), af.to_bytes());
            assert_eq!((ab + bb).to_bytes(), (af + bf).to_bytes());
            assert_eq!((ab - bb).to_bytes(), (af - bf).to_bytes());
            assert_eq!((ab * bb).to_bytes(), (af * bf).to_bytes());
            assert_eq!(ab.square().to_bytes(), af.square().to_bytes());
            assert_eq!(ab.double().to_bytes(), af.double().to_bytes());
            assert_eq!((-ab).to_bytes(), (-af).to_bytes());
            assert_eq!(bool::from(ab.is_zero()), bool::from(af.is_zero()));
            assert_eq!(bool::from(ab.is_odd()), bool::from(af.is_odd()));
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
            let mut p_minus_1 = [0xffu8; 48];
            p_minus_1[44..48].copy_from_slice(&[0xf2, 0x95, 0x06, 0xfe]);
            let mut p_exact = [0xffu8; 48];
            p_exact[44..48].copy_from_slice(&[0xf2, 0x95, 0x06, 0xff]);
            let all_ff = [0xffu8; 48];
            let mut limb_boundary = [0u8; 48];
            limb_boundary[8..16].copy_from_slice(&[0xff; 8]);
            limb_boundary[24..32].copy_from_slice(&[0xff; 8]);
            limb_boundary[40..48].copy_from_slice(&[0xff; 8]);

            let cases = [zero, one, p_minus_1, p_exact, all_ff, limb_boundary];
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
