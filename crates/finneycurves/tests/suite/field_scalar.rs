//! Milestone 2: Differential tests of `secp384k1` and `secp512k1` (and, under
//! `--features finney`, Finney-384 and Finney-512) base fields and scalar fields
//! against `num-bigint` (`tests/suite/ref_math.rs`).
//!
//! Runs against whichever arithmetic backend the crate is compiled with:
//! - Default `solinas` on 64-bit targets (`cargo test`)
//! - `bigint` (`RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo test`)
//! - Formally verified `fiat` (`RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo test`)

#[cfg(feature = "finney")]
use crate::parameters::{FINNEY_384_PARAMS, FINNEY_512_PARAMS};
use crate::parameters::{SECP384K1_PARAMS, SECP512K1_PARAMS};
use crate::ref_math::{mod_add, mod_inv, mod_mul, mod_neg, mod_sqrt_3mod4, mod_sub, parse_hex};
use elliptic_curve::{
    ff::{Field, PrimeField},
    ops::{Reduce, ReduceNonZero},
    scalar::IsHigh,
};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};
use finneycurves::{secp384k1, secp512k1};
use num_bigint::BigUint;
use proptest::prelude::*;
use subtle::{ConditionallySelectable, ConstantTimeEq};

fn big_to_be<const N: usize>(v: &BigUint) -> [u8; N] {
    let raw = v.to_bytes_be();
    assert!(raw.len() <= N, "BigUint exceeds {N} bytes");
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

fn edge_vectors<const N: usize>(modulus: &BigUint) -> Vec<BigUint> {
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let half: BigUint = modulus >> 1u32;
    let mut out = vec![
        BigUint::ZERO,
        one.clone(),
        two,
        BigUint::from(7u32),
        BigUint::from(u64::MAX),
        half.clone(),
        &half + &one,
        modulus - 2u32,
        modulus - 1u32,
    ];

    // Values near 2^(64*i) and all-ones limb patterns reduced into [0, modulus).
    for limb_idx in 1..(N / 8) {
        let shift = limb_idx * 64;
        let pow = (&one << shift) % modulus;
        let mask = ((&one << shift) - &one) % modulus;
        out.push(pow);
        out.push(mask);
    }

    // Alternating 0xff / 0x00 limb pattern.
    let mut alt = [0u8; N];
    for chunk in alt.as_chunks_mut::<16>().0 {
        chunk[..8].fill(0xff);
    }
    out.push(BigUint::from_bytes_be(&alt) % modulus);
    out
}

macro_rules! impl_curve_field_scalar_suite {
    (
        suite_mod: $suite_mod:ident,
        curve_mod: $m:ident,
        params: $params:expr,
        byte_len: $len:literal,
        bit_len: $bits:literal
    ) => {
        mod $suite_mod {
            use super::*;

            fn check_fe_ops(a_big: &BigUint, b_big: &BigUint, p: &BigUint) {
                let a_bytes = big_to_be::<$len>(a_big);
                let b_bytes = big_to_be::<$len>(b_big);
                let a = $m::FieldElement::from_bytes(&a_bytes.into())
                    .into_option()
                    .expect("canonical < p");
                let b = $m::FieldElement::from_bytes(&b_bytes.into())
                    .into_option()
                    .expect("canonical < p");

                assert_eq!(a.to_bytes().as_slice(), &a_bytes);
                assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
                assert_eq!(bool::from(a.is_odd()), a_big.bit(0));
                assert_eq!(bool::from(a.ct_eq(&b)), a_big == b_big);
                assert_eq!($m::FieldElement::conditional_select(&a, &b, 0.into()), a);
                assert_eq!($m::FieldElement::conditional_select(&a, &b, 1.into()), b);

                assert_eq!(
                    (a + b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_add(a_big, b_big, p))
                );
                assert_eq!(
                    (a - b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_sub(a_big, b_big, p))
                );
                assert_eq!(
                    (a * b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_mul(a_big, b_big, p))
                );
                assert_eq!(
                    a.square().to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_mul(a_big, a_big, p))
                );
                assert_eq!(
                    a.double().to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_add(a_big, a_big, p))
                );
                assert_eq!(
                    (-a).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_neg(a_big, p))
                );

                let expected_inv = mod_inv(a_big, p).map(|v| big_to_be::<$len>(&v));
                let actual_inv = a.invert().into_option().map(|v| {
                    let mut arr = [0u8; $len];
                    arr.copy_from_slice(v.to_bytes().as_slice());
                    arr
                });
                assert_eq!(actual_inv, expected_inv);

                // Both inherent `sqrt()` and `ff::Field::sqrt()` must agree with mod_sqrt_3mod4.
                let expected_sqrt = mod_sqrt_3mod4(a_big, p).map(|v| big_to_be::<$len>(&v));
                let actual_sqrt = a.sqrt().into_option().map(|v| {
                    assert_eq!(v.square(), a);
                    let mut arr = [0u8; $len];
                    arr.copy_from_slice(v.to_bytes().as_slice());
                    arr
                });
                let trait_sqrt = <$m::FieldElement as Field>::sqrt(&a)
                    .into_option()
                    .map(|v| {
                        let mut arr = [0u8; $len];
                        arr.copy_from_slice(v.to_bytes().as_slice());
                        arr
                    });
                assert_eq!(actual_sqrt, expected_sqrt);
                assert_eq!(trait_sqrt, expected_sqrt);
            }

            fn check_sc_ops(a_big: &BigUint, b_big: &BigUint, n: &BigUint) {
                let a_bytes = big_to_be::<$len>(a_big);
                let b_bytes = big_to_be::<$len>(b_big);
                let a = $m::Scalar::from_repr(a_bytes.into())
                    .into_option()
                    .expect("canonical < n");
                let b = $m::Scalar::from_repr(b_bytes.into())
                    .into_option()
                    .expect("canonical < n");

                assert_eq!(a.to_bytes().as_slice(), &a_bytes);
                assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
                assert_eq!(bool::from(a.is_high()), *a_big > (n >> 1u32));

                assert_eq!(
                    (a + b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_add(a_big, b_big, n))
                );
                assert_eq!(
                    (a - b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_sub(a_big, b_big, n))
                );
                assert_eq!(
                    (a * b).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_mul(a_big, b_big, n))
                );
                assert_eq!(
                    a.square().to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_mul(a_big, a_big, n))
                );
                assert_eq!(
                    (-a).to_bytes().as_slice(),
                    &big_to_be::<$len>(&mod_neg(a_big, n))
                );

                let expected_inv = mod_inv(a_big, n).map(|v| big_to_be::<$len>(&v));
                let actual_inv = a.invert().into_option().map(|v| {
                    let mut arr = [0u8; $len];
                    arr.copy_from_slice(v.to_bytes().as_slice());
                    arr
                });
                assert_eq!(actual_inv, expected_inv);
            }

            #[test]
            fn canonical_encoding_rejects_non_canonical_inputs() {
                let p = parse_hex($params.p_hex);
                let n = parse_hex($params.n_hex);

                // Reject p, p + 1, 2^BITS - 1 for base field.
                for bad in [&p, &(&p + 1u32), &((BigUint::from(1u32) << $bits) - 1u32)] {
                    let bytes = big_to_be::<$len>(bad);
                    assert!(bool::from(
                        $m::FieldElement::from_bytes(&bytes.into()).is_none()
                    ));
                }
                // Reject n, n + 1, p, 2^BITS - 1 for scalar field.
                for bad in [
                    &n,
                    &(&n + 1u32),
                    &p,
                    &((BigUint::from(1u32) << $bits) - 1u32),
                ] {
                    let bytes = big_to_be::<$len>(bad);
                    assert!(bool::from($m::Scalar::from_repr(bytes.into()).is_none()));
                    let fb: $m::FieldBytes = bytes.into();
                    let reduced = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&fb);
                    assert_eq!(
                        reduced.to_bytes().as_slice(),
                        &big_to_be::<$len>(&(bad % &n))
                    );
                    let reduced_nz =
                        <$m::Scalar as ReduceNonZero<$m::FieldBytes>>::reduce_nonzero(&fb);
                    assert!(!bool::from(reduced_nz.is_zero()));
                    assert_eq!(
                        reduced_nz.to_bytes().as_slice(),
                        &big_to_be::<$len>(&(bad % (&n - 1u32) + 1u32))
                    );
                }
            }

            #[test]
            fn structured_edge_cases_match_bigint_reference() {
                let p = parse_hex($params.p_hex);
                let n = parse_hex($params.n_hex);

                assert_eq!($m::BETA * $m::BETA * $m::BETA, $m::FieldElement::ONE);
                assert_ne!($m::BETA, $m::FieldElement::ONE);
                assert_eq!($m::LAMBDA * $m::LAMBDA * $m::LAMBDA, $m::Scalar::ONE);
                assert_ne!($m::LAMBDA, $m::Scalar::ONE);

                let fe_edges = edge_vectors::<$len>(&p);
                for a in &fe_edges {
                    for b in &fe_edges {
                        check_fe_ops(a, b, &p);
                    }
                }

                let sc_edges = edge_vectors::<$len>(&n);
                for a in &sc_edges {
                    for b in &sc_edges {
                        check_sc_ops(a, b, &n);
                    }
                }
            }

            proptest! {
                #![proptest_config(ProptestConfig::with_cases(64))]

                #[test]
                fn differential_field_and_scalar(
                    a_raw in any::<[u8; $len]>(),
                    b_raw in any::<[u8; $len]>(),
                ) {
                    let p = parse_hex($params.p_hex);
                    let n = parse_hex($params.n_hex);
                    let a_fe = BigUint::from_bytes_be(&a_raw) % &p;
                    let b_fe = BigUint::from_bytes_be(&b_raw) % &p;
                    check_fe_ops(&a_fe, &b_fe, &p);

                    let a_sc = BigUint::from_bytes_be(&a_raw) % &n;
                    let b_sc = BigUint::from_bytes_be(&b_raw) % &n;
                    check_sc_ops(&a_sc, &b_sc, &n);
                }
            }
        }
    };
}

impl_curve_field_scalar_suite!(
    suite_mod: secp384k1_field_scalar,
    curve_mod: secp384k1,
    params: SECP384K1_PARAMS,
    byte_len: 48,
    bit_len: 384
);

impl_curve_field_scalar_suite!(
    suite_mod: secp512k1_field_scalar,
    curve_mod: secp512k1,
    params: SECP512K1_PARAMS,
    byte_len: 64,
    bit_len: 512
);

#[cfg(feature = "finney")]
impl_curve_field_scalar_suite!(
    suite_mod: finney384_field_scalar,
    curve_mod: finney384,
    params: FINNEY_384_PARAMS,
    byte_len: 48,
    bit_len: 384
);

#[cfg(feature = "finney")]
impl_curve_field_scalar_suite!(
    suite_mod: finney512_field_scalar,
    curve_mod: finney512,
    params: FINNEY_512_PARAMS,
    byte_len: 64,
    bit_len: 512
);
