//! Base-field arithmetic modulo `p = 2^384 - 225,114,369` for Finney-384.
//!
//! [`FieldElement`] is provided by one of three interchangeable backends (see the crate
//! documentation for how they are selected):
//!
//! - `solinas`: fiat-crypto special-form arithmetic over 7 unsaturated limbs
//!   (`crate::field_solinas`);
//! - `bigint`: `crypto-bigint` Montgomery arithmetic through `primefield`;
//! - `fiat`: fiat-crypto word-by-word Montgomery arithmetic through `primefield`.
//!
//! All three share the fixed addition chain of `crate::pow_chain` for square roots.

// `primefield::monty_field_params!` v0.14.0 calls `Uint::bits()` internally (deprecated in `crypto-bigint` 0.7.12).
#![allow(deprecated)]

use super::MODULUS;
use elliptic_curve::{bigint::U384, ops::BatchInvert};

cfg_field_monty! {
    use crate::pow_chain::OnesTail;
    use elliptic_curve::{bigint::Limb, ff::PrimeField as _};
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
}

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
use crate::fiat::fp384_64::*;

cfg_field_solinas! {
    use crate::fiat::{fp384_dettman::*, fp384_solinas::*};
}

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

cfg_field_solinas! {
    crate::field_solinas::solinas_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U384,
        repr: super::FieldBytes,
        modulus: MODULUS,
        limbs: 7,
        byte_len: 48,
        num_bits: 384,
        multiplicative_generator: 3,
        chain: FieldElementChain,
        tight: fiat_finney384_sol_tight_field_element,
        loose: fiat_finney384_sol_loose_field_element,
        carry: fiat_finney384_sol_carry,
        add: fiat_finney384_sol_add,
        sub: fiat_finney384_sol_sub,
        opp: fiat_finney384_sol_opp,
        to_bytes: fiat_finney384_sol_to_bytes,
        from_bytes: fiat_finney384_sol_from_bytes,
        mul: fiat_finney384_dett_mul,
        square: fiat_finney384_dett_square,
        doc: "Element of the Finney-384 base field `F_p` (`p = 2^384 - 225,114,369`)."
    }
}

cfg_field_monty! {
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

    crate::pow_chain::impl_pow_ones_tail!(FieldElement);

    impl FieldElement {
        /// `(p + 1) / 4`, the square-root exponent for `p == 3 (mod 4)`.
        const SQRT_CHAIN: OnesTail =
            OnesTail::of(&MODULUS.as_ref().wrapping_add(&U384::ONE).shr_vartime(2));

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

        /// Compute the modular square root `self^((p + 1) / 4) mod p` in constant time on
        /// the active backend, returning `None` when `self` is not a square.
        ///
        /// The exponent is a fixed public constant, evaluated with the addition chain of
        /// `crate::pow_chain`, so the instruction trace does not depend on `self`.
        #[must_use]
        pub fn sqrt(&self) -> CtOption<Self> {
            let cand = self.pow_ones_tail(&Self::SQRT_CHAIN);
            CtOption::new(cand, cand.square().ct_eq(self))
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

#[cfg(test)]
mod tests {
    use super::{FieldElement, FieldParams, U384};
    #[cfg(target_pointer_width = "64")]
    use crate::fiat::fp384_64::*;
    use crate::fiat::{fp384_dettman::*, fp384_solinas::*};
    use elliptic_curve::ff::{Field, PrimeField};
    use proptest::prelude::*;
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

    type FieldBytes = super::super::FieldBytes;

    /// The field modulus `p` as an integer (`test_primefield!` defines its own `MODULUS`).
    const P: U384 = *crate::finney384::MODULUS.as_ref();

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

    /// Reduce arbitrary bytes to the canonical encoding of the residue with plain
    /// `crypto-bigint` integer arithmetic (independent of every field backend).
    fn canonical(raw: &[u8; 48]) -> FieldBytes {
        let w = U384::from_be_slice(raw);
        let r = if w >= P { w.wrapping_sub(&P) } else { w };
        let bytes: [u8; 48] = r.to_be_bytes().into();
        bytes.into()
    }

    /// Canonical encodings of every operation on `(a, b)` for one field element type, so
    /// that the backends can be compared entry by entry.
    macro_rules! transcript {
        ($fe:ty, $a:expr, $b:expr) => {{
            let a = <$fe>::from_bytes($a).unwrap();
            let b = <$fe>::from_bytes($b).unwrap();
            let opt = |v: CtOption<$fe>| v.into_option().map(|v| v.to_bytes());
            let flags = [
                bool::from(a.is_zero()),
                bool::from(a.is_odd()),
                bool::from(a.ct_eq(&b)),
                bool::from(a.ct_eq(&a)),
                a == b,
                bool::from((a - b).is_zero()),
                bool::from((a * b).is_zero()),
            ];
            (
                [
                    a.to_bytes(),
                    (a + b).to_bytes(),
                    (a - b).to_bytes(),
                    (b - a).to_bytes(),
                    (a * b).to_bytes(),
                    a.square().to_bytes(),
                    a.double().to_bytes(),
                    (-a).to_bytes(),
                    (a - a).to_bytes(),
                    (a + (-a)).to_bytes(),
                    (a * b - b * a).to_bytes(),
                    ((a + b) * (a - b) - (a.square() - b.square())).to_bytes(),
                    a.pow_vartime(&U384::from_u64(0xDEAD_BEEF_0123_4567))
                        .to_bytes(),
                    a.sqn_vartime(3).to_bytes(),
                ],
                flags,
                [
                    opt(Field::invert(&a)),
                    opt(Field::sqrt(&a)),
                    opt(Field::sqrt(&a.square())),
                ],
            )
        }};
    }

    // Side-by-side backend types so `cargo test` cross-checks every backend against the
    // others in every run, regardless of which one `FieldElement` currently is.
    mod cross_backend {
        use super::*;
        #[cfg(not(target_pointer_width = "64"))]
        use crypto_bigint::modular::ConstMontyParams as _;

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

        #[cfg(target_pointer_width = "64")]
        primefield::monty_field_element! {
            name: FiatFe,
            params: FieldParams,
            uint: U384,
            doc: "Finney-384 base-field element pinned to fiat-crypto word-by-word Montgomery."
        }
        #[cfg(target_pointer_width = "64")]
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

        crate::field_solinas::solinas_field_element! {
            name: SolinasFe,
            params: FieldParams,
            uint: U384,
            repr: FieldBytes,
            modulus: crate::finney384::MODULUS,
            limbs: 7,
            byte_len: 48,
            num_bits: 384,
            multiplicative_generator: 3,
            chain: SolinasFeChain,
            tight: fiat_finney384_sol_tight_field_element,
            loose: fiat_finney384_sol_loose_field_element,
            carry: fiat_finney384_sol_carry,
            add: fiat_finney384_sol_add,
            sub: fiat_finney384_sol_sub,
            opp: fiat_finney384_sol_opp,
            to_bytes: fiat_finney384_sol_to_bytes,
            from_bytes: fiat_finney384_sol_from_bytes,
            mul: fiat_finney384_dett_mul,
            square: fiat_finney384_dett_square,
            doc: "Finney-384 base-field element pinned to the special-form backend."
        }

        primefield::test_primefield!(SolinasFe, U384);

        /// Limb width of every limb but the last, and of the last limb.
        const LIMB_BITS: u32 = 55;
        const LAST_LIMB_BITS: u32 = 54;

        /// fiat-crypto's *tight* bounds: the invariant every `SolinasFe` must satisfy.
        fn assert_tight(fe: &SolinasFe) {
            for (i, limb) in fe.0.iter().enumerate() {
                let bound = if i == 7 - 1 {
                    1u64 << LAST_LIMB_BITS
                } else {
                    1u64 << LIMB_BITS
                };
                assert!(
                    *limb <= bound,
                    "limb {i} = {limb:#x} exceeds the tight bound"
                );
            }
        }

        /// The limb-pattern zero test must agree with the canonical encoding.
        fn assert_zero_test_exact(fe: &SolinasFe) {
            assert_tight(fe);
            let canonical_zero = fe.to_bytes().iter().all(|b| *b == 0);
            assert_eq!(bool::from(fe.is_zero()), canonical_zero);
        }

        pub(super) fn check_pair(a_raw: &[u8; 48], b_raw: &[u8; 48]) {
            // Decoding must reject exactly the non-canonical encodings in every backend.
            let a_arr: FieldBytes = (*a_raw).into();
            let is_canonical = canonical(a_raw) == a_arr;
            assert_eq!(
                BigintFe::from_bytes(&a_arr).is_some().unwrap_u8() == 1,
                is_canonical
            );
            assert_eq!(
                SolinasFe::from_bytes(&a_arr).is_some().unwrap_u8() == 1,
                is_canonical
            );
            assert_eq!(
                FieldElement::from_bytes(&a_arr).is_some().unwrap_u8() == 1,
                is_canonical
            );
            assert_eq!(SolinasFe::from_slice(a_raw).is_some(), is_canonical);
            assert_eq!(
                SolinasFe::from_uint(&U384::from_be_slice(a_raw))
                    .is_some()
                    .unwrap_u8()
                    == 1,
                is_canonical
            );
            #[cfg(target_pointer_width = "64")]
            assert_eq!(
                FiatFe::from_bytes(&a_arr).is_some().unwrap_u8() == 1,
                is_canonical
            );

            // Total reduction of arbitrary bytes.
            let a = canonical(a_raw);
            let b = canonical(b_raw);
            assert_eq!(SolinasFe::reduce_bytes(a_raw).to_bytes(), a);
            assert_eq!(FieldElement::reduce_bytes(a_raw).to_bytes(), a);
            assert_zero_test_exact(&SolinasFe::reduce_bytes(a_raw));

            let expected = transcript!(BigintFe, &a, &b);
            assert_eq!(transcript!(SolinasFe, &a, &b), expected);
            assert_eq!(transcript!(FieldElement, &a, &b), expected);
            #[cfg(target_pointer_width = "64")]
            assert_eq!(transcript!(FiatFe, &a, &b), expected);

            // Inherent helpers of the active backend against the `primefield` reference.
            let fa = FieldElement::from_bytes(&a).unwrap();
            let ba = BigintFe::from_bytes(&a).unwrap();
            assert_eq!(
                fa.sqrt().into_option().map(|v| v.to_bytes()),
                Field::sqrt(&ba).into_option().map(|v| v.to_bytes())
            );
            assert_eq!(
                fa.invert_vartime_fast().into_option().map(|v| v.to_bytes()),
                Field::invert(&ba).into_option().map(|v| v.to_bytes())
            );
            assert_eq!(
                fa.invert().into_option().map(|v| v.to_bytes()),
                Field::invert(&ba).into_option().map(|v| v.to_bytes())
            );

            // Representation invariant and exact zero test of the special-form backend.
            let sa = SolinasFe::from_bytes(&a).unwrap();
            let sb = SolinasFe::from_bytes(&b).unwrap();
            #[allow(
                clippy::eq_op,
                reason = "`sa - sa` is a deliberate zero-by-construction input"
            )]
            let derived = [
                sa,
                sa + sb,
                sa - sb,
                sb - sa,
                sa * sb,
                sa.square(),
                sa.double(),
                -sa,
                sa - sa,
                sa + (-sa),
                (-sa) + sa,
                sa * SolinasFe::ZERO,
                sa * sb - sb * sa,
                (sa + sb).square() - sa.square() - sb.square() - (sa * sb).double(),
                sa.const_invert(),
                SolinasFe::conditional_select(&sa, &sb, Choice::from(1)),
            ];
            for fe in &derived {
                assert_zero_test_exact(fe);
            }
            assert_eq!(
                sa.invert_vartime().into_option().map(|v| v.to_bytes()),
                Field::invert(&ba).into_option().map(|v| v.to_bytes())
            );
            assert_eq!(sa.to_canonical(), U384::from_be_slice(&a));
            assert_eq!(SolinasFe::from_repr(sa.to_repr()).unwrap(), sa);
            assert_eq!(
                SolinasFe::conditional_select(&sa, &sb, Choice::from(0)).to_bytes(),
                a
            );
            assert_eq!(
                SolinasFe::conditional_select(&sa, &sb, Choice::from(1)).to_bytes(),
                b
            );
        }

        #[test]
        fn modulus_has_no_zero_digit() {
            // `is_zero` relies on `p` having exactly one tight limb pattern.
            let mut expected = [(1u64 << LIMB_BITS) - 1; 7];
            expected[0] = (1u64 << LIMB_BITS) - 225114369;
            expected[7 - 1] = (1u64 << LAST_LIMB_BITS) - 1;
            assert_eq!(SolinasFe::MODULUS_LIMBS, expected);
            assert!(expected.iter().all(|limb| *limb != 0));

            let mut p_bytes = [0xffu8; 48];
            p_bytes[48 - 4..].copy_from_slice(&[0xf2, 0x95, 0x06, 0xff]);
            let p = SolinasFe::reduce_bytes(&p_bytes);
            assert_eq!(p.0, expected);
            assert!(bool::from(p.is_zero()));
            assert!(bool::from(SolinasFe::ZERO.is_zero()));
            assert!(!bool::from(SolinasFe::ONE.is_zero()));
            assert_eq!(p.to_bytes(), SolinasFe::ZERO.to_bytes());
            assert_eq!(p, SolinasFe::ZERO);

            // `Debug` prints the canonical value as fixed-width upper-case hex.
            struct Sink {
                buf: [u8; 2 * 48 + 16],
                len: usize,
            }
            impl core::fmt::Write for Sink {
                fn write_str(&mut self, s: &str) -> core::fmt::Result {
                    self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
                    self.len += s.len();
                    Ok(())
                }
            }
            let mut sink = Sink {
                buf: [0; 2 * 48 + 16],
                len: 0,
            };
            core::fmt::Write::write_fmt(&mut sink, format_args!("{:?}", -SolinasFe::ONE)).unwrap();
            let text = core::str::from_utf8(&sink.buf[..sink.len]).unwrap();
            assert_eq!(text.len(), "SolinasFe(0x)".len() + 2 * 48);
            assert!(text.starts_with("SolinasFe(0xFFFFFFFF"));
            assert!(text.ends_with("F29506FE)"));
        }

        #[test]
        fn constants_match_across_backends() {
            assert_eq!(
                SolinasFe::from(7u32).to_bytes(),
                BigintFe::from(7u32).to_bytes()
            );
            assert_eq!(
                SolinasFe::from(u64::MAX).to_bytes(),
                BigintFe::from(u64::MAX).to_bytes()
            );
            assert_eq!(
                SolinasFe::from(u128::MAX).to_bytes(),
                BigintFe::from(u128::MAX).to_bytes()
            );
            assert_eq!(SolinasFe::TWO_INV.to_bytes(), BigintFe::TWO_INV.to_bytes());
            assert_eq!(SolinasFe::DELTA.to_bytes(), BigintFe::DELTA.to_bytes());
            assert_eq!(
                SolinasFe::ROOT_OF_UNITY.to_bytes(),
                BigintFe::ROOT_OF_UNITY.to_bytes()
            );
            assert_eq!(
                SolinasFe::ROOT_OF_UNITY_INV.to_bytes(),
                BigintFe::ROOT_OF_UNITY_INV.to_bytes()
            );
            assert_eq!(
                SolinasFe::MULTIPLICATIVE_GENERATOR.to_bytes(),
                BigintFe::MULTIPLICATIVE_GENERATOR.to_bytes()
            );
            assert_eq!(SolinasFe::S, BigintFe::S);
            assert_eq!(SolinasFe::NUM_BITS, BigintFe::NUM_BITS);
            assert_eq!(SolinasFe::CAPACITY, BigintFe::CAPACITY);
            assert_eq!(SolinasFe::MODULUS, BigintFe::MODULUS);
            assert_eq!(
                SolinasFe::from_hex_vartime(
                    "7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc"
                )
                .to_bytes(),
                BigintFe::from_hex_vartime(
                    "7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc"
                )
                .to_bytes()
            );
            assert_eq!(super::super::BETA.to_bytes(), {
                let b: [u8; 48] = super::super::BETA.to_canonical().to_be_bytes().into();
                FieldBytes::from(b)
            });
        }

        #[test]
        fn cross_check_edge_cases() {
            let zero = [0u8; 48];
            let mut one = [0u8; 48];
            one[48 - 1] = 1;
            let mut two = [0u8; 48];
            two[48 - 1] = 2;
            // The modulus is spelled out from its low bytes and checked against the integer
            // constant. Its neighbours come from integer arithmetic: a byte-wise `+ 1` would
            // overflow whenever the last byte of the modulus is `0xff` (as for Finney-384).
            let mut p_exact = [0xffu8; 48];
            p_exact[48 - 4..].copy_from_slice(&[0xf2, 0x95, 0x06, 0xff]);
            assert_eq!(U384::from_be_slice(&p_exact), P);
            let be = |v: U384| -> [u8; 48] { v.to_be_bytes().into() };
            let p_minus_2 = be(P.wrapping_sub(&U384::from_u8(2)));
            let p_minus_1 = be(P.wrapping_sub(&U384::ONE));
            let p_plus_1 = be(P.wrapping_add(&U384::ONE));
            assert!(p_minus_2 < p_minus_1 && p_minus_1 < p_exact && p_exact < p_plus_1);
            let all_ff = [0xffu8; 48];
            // Saturated-limb (64-bit) boundaries.
            let mut word_boundary = [0u8; 48];
            word_boundary[8..16].copy_from_slice(&[0xff; 8]);
            word_boundary[24..32].copy_from_slice(&[0xff; 8]);
            word_boundary[48 - 8..].copy_from_slice(&[0xff; 8]);
            // Unsaturated-limb boundaries: `2^(w * i)`, `2^(w * i) - 1` summed over the limbs.
            let mut limb_ones = U384::ZERO;
            let mut limb_tops = U384::ZERO;
            for i in 0..7 - 1 {
                limb_ones = limb_ones.wrapping_add(&U384::ONE.shl_vartime(LIMB_BITS * i));
                limb_tops = limb_tops.wrapping_add(&U384::ONE.shl_vartime(LIMB_BITS * (i + 1) - 1));
            }
            let limb_ones: [u8; 48] = limb_ones.to_be_bytes().into();
            let limb_tops: [u8; 48] = limb_tops.to_be_bytes().into();
            let limb_mask: [u8; 48] = U384::ONE
                .shl_vartime(LIMB_BITS)
                .wrapping_sub(&U384::ONE)
                .to_be_bytes()
                .into();
            let top_limb: [u8; 48] = U384::ONE
                .shl_vartime(LIMB_BITS * (7 - 1))
                .to_be_bytes()
                .into();

            let cases = [
                zero,
                one,
                two,
                p_minus_2,
                p_minus_1,
                p_exact,
                p_plus_1,
                all_ff,
                word_boundary,
                limb_ones,
                limb_tops,
                limb_mask,
                top_limb,
            ];
            for a in &cases {
                for b in &cases {
                    check_pair(a, b);
                }
            }
        }

        #[test]
        fn long_operation_chains_stay_tight_and_agree() {
            // Repeated mixed operations exercise every carry path without intermediate
            // canonicalization.
            let mut s = SolinasFe::from(3u32);
            let mut m = BigintFe::from(3u32);
            let mut s_prev = SolinasFe::ONE;
            let mut m_prev = BigintFe::ONE;
            for i in 0..2_000u32 {
                let (s_next, m_next) = match i % 5 {
                    0 => (s * s_prev + s, m * m_prev + m),
                    1 => (s.square() - s_prev, m.square() - m_prev),
                    2 => (-(s + s_prev).double(), -(m + m_prev).double()),
                    3 => (s_prev - s * s, m_prev - m * m),
                    _ => (s - s_prev - s_prev, m - m_prev - m_prev),
                };
                s_prev = s;
                m_prev = m;
                s = s_next;
                m = m_next;
                assert_zero_test_exact(&s);
                assert_eq!(s.to_bytes(), m.to_bytes(), "diverged at step {i}");
            }
        }

        proptest! {
            #[test]
            fn cross_check_proptest(a in any::<[u8; 48]>(), b in any::<[u8; 48]>()) {
                check_pair(&a, &b);
            }

            /// Values a few units away from multiples of the modulus and of the limb radix.
            #[test]
            fn cross_check_near_boundaries(
                limb in 0u32..7,
                delta in -4i64..=4,
                other in any::<[u8; 48]>(),
            ) {
                let base = if limb == 0 {
                    P
                } else {
                    U384::ONE.shl_vartime(LIMB_BITS * limb)
                };
                let d = U384::from_u64(delta.unsigned_abs());
                let v = if delta < 0 { base.wrapping_sub(&d) } else { base.wrapping_add(&d) };
                let raw: [u8; 48] = v.to_be_bytes().into();
                check_pair(&raw, &other);
                check_pair(&other, &raw);
            }
        }
    }
}
