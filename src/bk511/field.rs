//! Base-field arithmetic modulo `p = 2^511 - 66,464,101` for `bk511`.
//!
//! [`FieldElement`] is provided by one of three interchangeable backends, selected like the
//! other curves' (see the crate documentation):
//!
//! - `solinas`: special-form arithmetic over 9 unsaturated limbs (8 x 57 + 55 bits) through
//!   `crate::field_solinas`. `mul` and `square` are fiat-crypto `dettman-multiplication`
//!   output (`src/fiat/bk511_fp_dettman.rs`); `carry`, `add`, `sub`, `opp` and the byte
//!   conversions are the hand-written helpers of `crate::bk_limbs`, because fiat-crypto's
//!   `unsaturated-solinas` has no matching limb layout for this prime.
//! - `bigint`: `crypto-bigint` Montgomery arithmetic through `primefield`;
//! - `fiat`: fiat-crypto word-by-word Montgomery arithmetic through `primefield`.
//!
//! All three share the fixed addition chain of `crate::pow_chain` for square roots.

// `primefield::monty_field_params!` v0.14.0 calls `Uint::bits()` internally (deprecated in `crypto-bigint` 0.7.12).
#![allow(deprecated)]

use super::MODULUS;
use elliptic_curve::{bigint::U512, ops::BatchInvert};

cfg_field_monty! {
    use crate::pow_chain::OnesTail;
    use elliptic_curve::{bigint::Limb, ff::PrimeField as _};
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
}

#[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
use crate::fiat::bk511_fp_64::*;

cfg_field_solinas! {
    use crate::bk_limbs::bk511::{
        Loose as Bk511Loose, Tight as Bk511Tight, add as bk511_add, carry as bk511_carry,
        from_bytes as bk511_from_bytes, opp as bk511_opp, sub as bk511_sub,
        to_bytes as bk511_to_bytes,
    };
    use crate::fiat::bk511_fp_dettman::*;
}

/// Base-field prime modulus `p = 2^511 - 66464101` in hexadecimal.
pub const MODULUS_HEX: &str = "7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc09d69b";

primefield::monty_field_params! {
    name: FieldParams,
    modulus: MODULUS_HEX,
    uint: U512,
    byte_order: primefield::ByteOrder::BigEndian,
    multiplicative_generator: 2,
    doc: "Montgomery parameters for the `bk511` base field. The declared multiplicative generator 2 is a quadratic non-residue (`p == 3 mod 8`) and passes the known prime-factor checks for p − 1. Its full order remains unproved."
}

cfg_field_solinas! {
    crate::field_solinas::solinas_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        repr: super::FieldBytes,
        modulus: MODULUS,
        limbs: 9,
        byte_len: 64,
        num_bits: 511,
        multiplicative_generator: 2,
        chain: FieldElementChain,
        tight: Bk511Tight,
        loose: Bk511Loose,
        carry: bk511_carry,
        add: bk511_add,
        sub: bk511_sub,
        opp: bk511_opp,
        to_bytes: bk511_to_bytes,
        from_bytes: bk511_from_bytes,
        mul: fiat_bk511_dett_mul,
        square: fiat_bk511_dett_square,
        doc: "Element of the `bk511` base field `F_p` (`p = 2^511 - 66,464,101`)."
    }
}

cfg_field_monty! {
    primefield::monty_field_element! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        doc: "Element of the `bk511` base field `F_p` (`p = 2^511 - 66,464,101`)."
    }

    #[cfg(not(all(finneycurves_backend = "fiat", target_pointer_width = "64")))]
    primefield::monty_field_arithmetic! {
        name: FieldElement,
        params: FieldParams,
        uint: U512
    }

    #[cfg(all(finneycurves_backend = "fiat", target_pointer_width = "64"))]
    primefield::fiat_monty_field_arithmetic! {
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        non_mont: fiat_bk511_fe_non_montgomery_domain_field_element,
        mont: fiat_bk511_fe_montgomery_domain_field_element,
        from_mont: fiat_bk511_fe_from_montgomery,
        to_mont: fiat_bk511_fe_to_montgomery,
        add: fiat_bk511_fe_add,
        sub: fiat_bk511_fe_sub,
        mul: fiat_bk511_fe_mul,
        neg: fiat_bk511_fe_opp,
        square: fiat_bk511_fe_square,
        divstep_precomp: fiat_bk511_fe_divstep_precomp,
        divstep: fiat_bk511_fe_divstep,
        msat: fiat_bk511_fe_msat,
        selectnz: fiat_bk511_fe_selectznz
    }

    crate::pow_chain::impl_pow_ones_tail!(FieldElement);

    impl FieldElement {
        /// `(p + 1) / 4`, the square-root exponent for `p == 3 (mod 4)`.
        const SQRT_CHAIN: OnesTail =
            OnesTail::of(&MODULUS.as_ref().wrapping_add(&U512::ONE).shr_vartime(2));

        /// Reduce any 64-byte big-endian unsigned integer modulo `p` in constant time
        /// (`int_from_bytes(bytes) mod p`).
        ///
        /// The input is below `2^(k + 1) = 2p + 2c < 3p`, so at most two subtractions of `p`
        /// are required.
        #[inline]
        #[must_use]
        pub fn reduce_bytes(bytes: &[u8; 64]) -> Self {
            let mut w = U512::from_be_slice(bytes);
            for _ in 0..2 {
                let (r, underflow) = w.borrowing_sub(MODULUS.as_ref(), Limb::ZERO);
                let underflow = Choice::from((underflow.0 >> (Limb::BITS - 1)) as u8);
                w = U512::conditional_select(&w, &r, !underflow);
            }
            Self::from_uint_unchecked(w)
        }

        /// Compute the modular square root `self^((p + 1) / 4) mod p` in constant time,
        /// returning `None` when `self` is not a square.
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
        /// **Security Warning:** Variable-time; strictly for public curve coordinates.
        #[inline]
        #[must_use]
        pub(crate) fn invert_vartime_fast(&self) -> CtOption<Self> {
            self.0.invert_vartime().map(Self)
        }
    }
}

impl BatchInvert for FieldElement {}

/// Curve equation coefficient `b = 3` (`y^2 = x^3 + 3`).
pub const EQUATION_B: FieldElement = FieldElement::from_u64(3);

/// Non-trivial cube root of unity `beta` in `F_p` (`beta^3 == 1 mod p`, `beta != 1`)
/// paired with [`super::LAMBDA`] such that `lambda * (x, y) = (beta * x, y)`.
pub const BETA: FieldElement = FieldElement::from_hex_vartime(
    "392f67a18414fa9c6b3f7e3b2567932ec1e3f5b4d86058db182dcd2c4a984e46d4a261a0b077a6c5806bee54d32c57204cfdf61a9716a2947cc42b41e670c85d",
);

#[cfg(test)]
mod tests {
    use super::{FieldElement, FieldParams, U512};
    use crate::bk_limbs::bk511::{
        Loose as Bk511Loose, Tight as Bk511Tight, add as bk511_add, carry as bk511_carry,
        from_bytes as bk511_from_bytes, opp as bk511_opp, sub as bk511_sub,
        to_bytes as bk511_to_bytes,
    };
    #[cfg(target_pointer_width = "64")]
    use crate::fiat::bk511_fp_64::*;
    use crate::fiat::bk511_fp_dettman::*;
    use elliptic_curve::ff::{Field, PrimeField};
    use proptest::prelude::*;
    use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};

    type FieldBytes = super::super::FieldBytes;

    /// The field modulus `p` as an integer.
    const P: U512 = *crate::bk511::MODULUS.as_ref();

    /// Field bits `k` (`p = 2^k - c`), `c`, and the limb layout of the special-form backend.
    const K: u32 = 511;
    const C: u64 = 66_464_101;
    const LIMBS: usize = 9;
    const LIMB_BITS: u32 = 57;
    const LAST_LIMB_BITS: u32 = 55;

    primefield::test_primefield!(FieldElement, U512);

    #[cfg(target_pointer_width = "64")]
    primefield::test_fiat_monty_field_arithmetic!(
        name: FieldElement,
        params: FieldParams,
        uint: U512,
        non_mont: fiat_bk511_fe_non_montgomery_domain_field_element,
        mont: fiat_bk511_fe_montgomery_domain_field_element,
        to_mont: fiat_bk511_fe_to_montgomery,
        msat: fiat_bk511_fe_msat
    );

    /// `raw mod p` by repeated subtraction (independent of every field backend).
    fn reduced(raw: &[u8; 64]) -> U512 {
        let mut r = U512::from_be_slice(raw);
        while r >= P {
            r = r.wrapping_sub(&P);
        }
        r
    }

    fn be(v: U512) -> [u8; 64] {
        v.to_be_bytes().into()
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
                    (a + (-a)).to_bytes(),
                    ((a + b) * (a - b) - (a.square() - b.square())).to_bytes(),
                    a.pow_vartime(&U512::from_u64(0xDEAD_BEEF_0123_4567))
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

    #[test]
    fn spare_top_bit() {
        // 2^k is the spare bit of the encoding: never canonical, and `c` mod p.
        let top = be(U512::ONE.shl_vartime(K));
        assert!(bool::from(FieldElement::from_bytes(&top.into()).is_none()));
        assert_eq!(
            FieldElement::reduce_bytes(&top).to_canonical(),
            U512::from_u64(C)
        );
        let p_bytes = be(P);
        assert!(bool::from(
            FieldElement::from_bytes(&p_bytes.into()).is_none()
        ));
        assert!(bool::from(FieldElement::reduce_bytes(&p_bytes).is_zero()));
        assert_eq!(
            FieldElement::reduce_bytes(&[0xff; 64]).to_canonical(),
            reduced(&[0xff; 64])
        );
    }

    #[test]
    fn beta_is_a_primitive_cube_root_of_unity() {
        let beta = super::BETA;
        assert_ne!(beta, FieldElement::ONE);
        assert_eq!(beta.square() * beta, FieldElement::ONE);
        assert_eq!(FieldElement::NUM_BITS, K);
    }

    // Side-by-side backend types so `cargo test` cross-checks every backend against the
    // others in every run, regardless of which one `FieldElement` currently is.
    mod cross_backend {
        use super::*;

        primefield::monty_field_element! {
            name: BigintFe,
            params: FieldParams,
            uint: U512,
            doc: "`bk511` base-field element pinned to crypto-bigint."
        }
        primefield::monty_field_arithmetic! {
            name: BigintFe,
            params: FieldParams,
            uint: U512
        }

        #[cfg(target_pointer_width = "64")]
        primefield::monty_field_element! {
            name: FiatFe,
            params: FieldParams,
            uint: U512,
            doc: "`bk511` base-field element pinned to fiat-crypto word-by-word Montgomery."
        }
        #[cfg(target_pointer_width = "64")]
        primefield::fiat_monty_field_arithmetic! {
            name: FiatFe,
            params: FieldParams,
            uint: U512,
            non_mont: fiat_bk511_fe_non_montgomery_domain_field_element,
            mont: fiat_bk511_fe_montgomery_domain_field_element,
            from_mont: fiat_bk511_fe_from_montgomery,
            to_mont: fiat_bk511_fe_to_montgomery,
            add: fiat_bk511_fe_add,
            sub: fiat_bk511_fe_sub,
            mul: fiat_bk511_fe_mul,
            neg: fiat_bk511_fe_opp,
            square: fiat_bk511_fe_square,
            divstep_precomp: fiat_bk511_fe_divstep_precomp,
            divstep: fiat_bk511_fe_divstep,
            msat: fiat_bk511_fe_msat,
            selectnz: fiat_bk511_fe_selectznz
        }

        crate::field_solinas::solinas_field_element! {
            name: SolinasFe,
            params: FieldParams,
            uint: U512,
            repr: FieldBytes,
            modulus: crate::bk511::MODULUS,
            limbs: 9,
            byte_len: 64,
            num_bits: 511,
            multiplicative_generator: 2,
            chain: SolinasFeChain,
            tight: Bk511Tight,
            loose: Bk511Loose,
            carry: bk511_carry,
            add: bk511_add,
            sub: bk511_sub,
            opp: bk511_opp,
            to_bytes: bk511_to_bytes,
            from_bytes: bk511_from_bytes,
            mul: fiat_bk511_dett_mul,
            square: fiat_bk511_dett_square,
            doc: "`bk511` base-field element pinned to the special-form backend."
        }

        primefield::test_primefield!(SolinasFe, U512);

        /// The tight bounds of `crate::bk_limbs`: the invariant every `SolinasFe` keeps.
        fn assert_tight(fe: &SolinasFe) {
            for (i, limb) in fe.0.iter().enumerate() {
                let bits = if i == LIMBS - 1 {
                    LAST_LIMB_BITS
                } else {
                    LIMB_BITS
                };
                assert!(
                    *limb <= 1u64 << bits,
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

        /// The integer value of a limb pattern.
        fn limb_value(limbs: &[u64; LIMBS]) -> U512 {
            let mut value = U512::ZERO;
            for (i, limb) in limbs.iter().enumerate() {
                value =
                    value.wrapping_add(&U512::from_u64(*limb).shl_vartime(LIMB_BITS * i as u32));
            }
            value
        }

        pub(super) fn check_pair(a_raw: &[u8; 64], b_raw: &[u8; 64]) {
            let a_arr: FieldBytes = (*a_raw).into();
            let is_canonical = U512::from_be_slice(a_raw) < P;
            assert_eq!(
                bool::from(BigintFe::from_bytes(&a_arr).is_some()),
                is_canonical
            );
            assert_eq!(
                bool::from(SolinasFe::from_bytes(&a_arr).is_some()),
                is_canonical
            );
            assert_eq!(
                bool::from(FieldElement::from_bytes(&a_arr).is_some()),
                is_canonical
            );
            assert_eq!(SolinasFe::from_slice(a_raw).is_some(), is_canonical);
            assert_eq!(
                bool::from(SolinasFe::from_uint(&U512::from_be_slice(a_raw)).is_some()),
                is_canonical
            );
            #[cfg(target_pointer_width = "64")]
            assert_eq!(
                bool::from(FiatFe::from_bytes(&a_arr).is_some()),
                is_canonical
            );

            let a: FieldBytes = be(reduced(a_raw)).into();
            let b: FieldBytes = be(reduced(b_raw)).into();
            let decoded = SolinasFe::reduce_bytes(a_raw);
            assert_eq!(decoded.to_bytes(), a);
            assert_eq!(FieldElement::reduce_bytes(a_raw).to_bytes(), a);
            assert_zero_test_exact(&decoded);
            if is_canonical {
                // Below `p`, decoding only slices bits into limbs.
                assert_eq!(limb_value(&decoded.0), U512::from_be_slice(a_raw));
            }

            let expected = transcript!(BigintFe, &a, &b);
            assert_eq!(transcript!(SolinasFe, &a, &b), expected);
            assert_eq!(transcript!(FieldElement, &a, &b), expected);
            #[cfg(target_pointer_width = "64")]
            assert_eq!(transcript!(FiatFe, &a, &b), expected);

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
            assert_eq!(sa.to_canonical(), U512::from_be_slice(&a));
            assert_eq!(SolinasFe::from_repr(sa.to_repr()).unwrap(), sa);
        }

        #[test]
        fn modulus_has_no_zero_digit() {
            let mut expected = [(1u64 << LIMB_BITS) - 1; LIMBS];
            expected[0] = (1u64 << LIMB_BITS) - C;
            expected[LIMBS - 1] = (1u64 << LAST_LIMB_BITS) - 1;
            assert_eq!(SolinasFe::MODULUS_LIMBS, expected);
            assert_eq!(limb_value(&expected), P);
            assert!(expected.iter().all(|limb| *limb != 0));

            let p = SolinasFe::reduce_bytes(&be(P));
            assert_eq!(p.0, expected);
            assert!(bool::from(p.is_zero()));
            assert!(bool::from(SolinasFe::ZERO.is_zero()));
            assert!(!bool::from(SolinasFe::ONE.is_zero()));
            assert_eq!(p, SolinasFe::ZERO);
        }

        /// Every limb at its tight maximum: the largest value the representation allows
        /// (above `2^k`), which still encodes canonically and multiplies correctly.
        #[test]
        fn largest_tight_limbs_encode_canonically() {
            let mut limbs = [1u64 << LIMB_BITS; LIMBS];
            limbs[LIMBS - 1] = 1u64 << LAST_LIMB_BITS;
            let value = limb_value(&limbs);
            assert!(value > U512::ONE.shl_vartime(K));
            let fe = SolinasFe(limbs);
            let expected = reduced(&be(value));
            assert_eq!(fe.to_canonical(), expected);
            let bigint = BigintFe::from_uint(&expected).unwrap();
            for result in [fe * fe, fe.square(), fe + fe, fe - SolinasFe::ONE, -fe] {
                assert_tight(&result);
            }
            assert_eq!((fe * fe).to_bytes(), (bigint * bigint).to_bytes());
            assert_eq!(fe.square().to_bytes(), bigint.square().to_bytes());
            assert_eq!((fe + fe).to_bytes(), (bigint + bigint).to_bytes());
            assert_eq!((-fe).to_bytes(), (-bigint).to_bytes());
        }

        #[test]
        fn constants_match_across_backends() {
            for v in [0u64, 1, 3, u64::MAX] {
                assert_eq!(SolinasFe::from(v).to_bytes(), BigintFe::from(v).to_bytes());
            }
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
                SolinasFe::MULTIPLICATIVE_GENERATOR.to_bytes(),
                BigintFe::MULTIPLICATIVE_GENERATOR.to_bytes()
            );
            assert_eq!(SolinasFe::S, BigintFe::S);
            assert_eq!(SolinasFe::NUM_BITS, BigintFe::NUM_BITS);
            assert_eq!(SolinasFe::CAPACITY, BigintFe::CAPACITY);
            assert_eq!(SolinasFe::MODULUS, BigintFe::MODULUS);
        }

        #[test]
        fn cross_check_edge_cases() {
            let two_k = U512::ONE.shl_vartime(K);
            let mut limb_ones = U512::ZERO;
            let mut limb_tops = U512::ZERO;
            for i in 0..LIMBS as u32 - 1 {
                limb_ones = limb_ones.wrapping_add(&U512::ONE.shl_vartime(LIMB_BITS * i));
                limb_tops = limb_tops.wrapping_add(&U512::ONE.shl_vartime(LIMB_BITS * (i + 1) - 1));
            }
            let cases = [
                be(U512::ZERO),
                be(U512::ONE),
                be(U512::from_u8(2)),
                be(P.wrapping_sub(&U512::from_u8(2))),
                be(P.wrapping_sub(&U512::ONE)),
                be(P),
                be(P.wrapping_add(&U512::ONE)),
                be(two_k.wrapping_sub(&U512::ONE)),
                be(two_k),
                be(two_k.wrapping_add(&P)),
                [0xff; 64],
                be(limb_ones),
                be(limb_tops),
                be(U512::ONE.shl_vartime(LIMB_BITS).wrapping_sub(&U512::ONE)),
                be(U512::ONE.shl_vartime(LIMB_BITS * (LIMBS as u32 - 1))),
            ];
            for a in &cases {
                for b in &cases {
                    check_pair(a, b);
                }
            }
        }

        #[test]
        fn long_operation_chains_stay_tight_and_agree() {
            let mut s = SolinasFe::from(7u32);
            let mut m = BigintFe::from(7u32);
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

        /// A limb pattern inside the tight bounds, biased towards `0`, `2^w - 1` and `2^w`.
        fn tight_limbs() -> impl Strategy<Value = [u64; LIMBS]> {
            any::<[(u64, u8); LIMBS]>().prop_map(|raw| {
                let mut limbs = [0u64; LIMBS];
                for (i, (word, pick)) in raw.iter().enumerate() {
                    let bits = if i == LIMBS - 1 {
                        LAST_LIMB_BITS
                    } else {
                        LIMB_BITS
                    };
                    limbs[i] = match pick % 4 {
                        0 => 0,
                        1 => 1u64 << bits,
                        2 => (1u64 << bits) - 1,
                        _ => word % ((1u64 << bits) + 1),
                    };
                }
                limbs
            })
        }

        proptest! {
            /// Arbitrary tight limb patterns, including values in `[p, 2p)` and limbs equal to
            /// `2^w` that canonical inputs never produce, against `crypto-bigint`.
            #[test]
            fn arbitrary_tight_limbs_agree(a in tight_limbs(), b in tight_limbs()) {
                let (sa, sb) = (SolinasFe(a), SolinasFe(b));
                let to_bigint = |limbs: &[u64; LIMBS]| {
                    BigintFe::from_uint(&reduced(&be(limb_value(limbs)))).unwrap()
                };
                let (ba, bb) = (to_bigint(&a), to_bigint(&b));
                prop_assert_eq!(sa.to_bytes(), ba.to_bytes());
                prop_assert_eq!(bool::from(sa.is_zero()), bool::from(ba.is_zero()));
                prop_assert_eq!(sa == sb, ba == bb);
                let pairs = [
                    (sa + sb, ba + bb),
                    (sa - sb, ba - bb),
                    (sa * sb, ba * bb),
                    (sa.square(), ba.square()),
                    (-sa, -ba),
                ];
                for (s, b) in &pairs {
                    assert_zero_test_exact(s);
                    prop_assert_eq!(s.to_bytes(), b.to_bytes());
                }
            }
        }

        proptest! {
            #[test]
            fn cross_check_proptest(a in any::<[u8; 64]>(), b in any::<[u8; 64]>()) {
                check_pair(&a, &b);
            }

            /// Values a few units away from `p`, `2^k` and the limb boundaries.
            #[test]
            fn cross_check_near_boundaries(
                limb in 0u32..=LIMBS as u32,
                delta in -4i64..=4,
                other in any::<[u8; 64]>(),
            ) {
                let base = match limb {
                    0 => P,
                    l if l == LIMBS as u32 => U512::ONE.shl_vartime(K),
                    _ => U512::ONE.shl_vartime(LIMB_BITS * limb),
                };
                let d = U512::from_u64(delta.unsigned_abs());
                let v = if delta < 0 { base.wrapping_sub(&d) } else { base.wrapping_add(&d) };
                check_pair(&be(v), &other);
                check_pair(&other, &be(v));
            }
        }
    }
}
