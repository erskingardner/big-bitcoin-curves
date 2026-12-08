//! Milestone 2: Differential tests of Finney-384 and Finney-512 base fields
//! and scalar fields against `num-bigint` (`tests/suite/ref_math.rs`).
//!
//! Runs against whichever arithmetic backend the crate is compiled with:
//! - Default `bigint` (`cargo test`)
//! - Formally verified `fiat` (`RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo test`)

use crate::parameters::{FINNEY_384_PARAMS, FINNEY_512_PARAMS};
use crate::ref_math::{mod_add, mod_inv, mod_mul, mod_neg, mod_sqrt_3mod4, mod_sub, parse_hex};
use elliptic_curve::{
    ff::{Field, PrimeField},
    ops::{Reduce, ReduceNonZero},
    scalar::IsHigh,
};
use finneycurves::{finney384, finney512};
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

fn check_fe384_ops(a_big: &BigUint, b_big: &BigUint, p: &BigUint) {
    let a_bytes = big_to_be::<48>(a_big);
    let b_bytes = big_to_be::<48>(b_big);
    let a = finney384::FieldElement::from_bytes(&a_bytes.into())
        .into_option()
        .expect("canonical < p");
    let b = finney384::FieldElement::from_bytes(&b_bytes.into())
        .into_option()
        .expect("canonical < p");

    assert_eq!(a.to_bytes().as_slice(), &a_bytes);
    assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
    assert_eq!(bool::from(a.is_odd()), a_big.bit(0));
    assert_eq!(bool::from(a.ct_eq(&b)), a_big == b_big);
    assert_eq!(
        finney384::FieldElement::conditional_select(&a, &b, 0.into()),
        a
    );
    assert_eq!(
        finney384::FieldElement::conditional_select(&a, &b, 1.into()),
        b
    );

    assert_eq!(
        (a + b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_add(a_big, b_big, p))
    );
    assert_eq!(
        (a - b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_sub(a_big, b_big, p))
    );
    assert_eq!(
        (a * b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_mul(a_big, b_big, p))
    );
    assert_eq!(
        a.square().to_bytes().as_slice(),
        &big_to_be::<48>(&mod_mul(a_big, a_big, p))
    );
    assert_eq!(
        a.double().to_bytes().as_slice(),
        &big_to_be::<48>(&mod_add(a_big, a_big, p))
    );
    assert_eq!(
        (-a).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_neg(a_big, p))
    );

    let expected_inv = mod_inv(a_big, p).map(|v| big_to_be::<48>(&v));
    let actual_inv = a.invert().into_option().map(|v| {
        let mut arr = [0u8; 48];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    assert_eq!(actual_inv, expected_inv);

    // Both inherent `sqrt()` and `ff::Field::sqrt()` must agree with mod_sqrt_3mod4.
    let expected_sqrt = mod_sqrt_3mod4(a_big, p).map(|v| big_to_be::<48>(&v));
    let actual_sqrt = a.sqrt().into_option().map(|v| {
        assert_eq!(v.square(), a);
        let mut arr = [0u8; 48];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    let trait_sqrt = <finney384::FieldElement as Field>::sqrt(&a)
        .into_option()
        .map(|v| {
            let mut arr = [0u8; 48];
            arr.copy_from_slice(v.to_bytes().as_slice());
            arr
        });
    assert_eq!(actual_sqrt, expected_sqrt);
    assert_eq!(trait_sqrt, expected_sqrt);
}

fn check_sc384_ops(a_big: &BigUint, b_big: &BigUint, n: &BigUint) {
    let a_bytes = big_to_be::<48>(a_big);
    let b_bytes = big_to_be::<48>(b_big);
    let a = finney384::Scalar::from_repr(a_bytes.into())
        .into_option()
        .expect("canonical < n");
    let b = finney384::Scalar::from_repr(b_bytes.into())
        .into_option()
        .expect("canonical < n");

    assert_eq!(a.to_bytes().as_slice(), &a_bytes);
    assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
    assert_eq!(bool::from(a.is_high()), *a_big > (n >> 1u32));

    assert_eq!(
        (a + b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_add(a_big, b_big, n))
    );
    assert_eq!(
        (a - b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_sub(a_big, b_big, n))
    );
    assert_eq!(
        (a * b).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_mul(a_big, b_big, n))
    );
    assert_eq!(
        a.square().to_bytes().as_slice(),
        &big_to_be::<48>(&mod_mul(a_big, a_big, n))
    );
    assert_eq!(
        (-a).to_bytes().as_slice(),
        &big_to_be::<48>(&mod_neg(a_big, n))
    );

    let expected_inv = mod_inv(a_big, n).map(|v| big_to_be::<48>(&v));
    let actual_inv = a.invert().into_option().map(|v| {
        let mut arr = [0u8; 48];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    assert_eq!(actual_inv, expected_inv);
}

fn check_fe512_ops(a_big: &BigUint, b_big: &BigUint, p: &BigUint) {
    let a_bytes = big_to_be::<64>(a_big);
    let b_bytes = big_to_be::<64>(b_big);
    let a = finney512::FieldElement::from_bytes(&a_bytes.into())
        .into_option()
        .expect("canonical < p");
    let b = finney512::FieldElement::from_bytes(&b_bytes.into())
        .into_option()
        .expect("canonical < p");

    assert_eq!(a.to_bytes().as_slice(), &a_bytes);
    assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
    assert_eq!(bool::from(a.is_odd()), a_big.bit(0));
    assert_eq!(bool::from(a.ct_eq(&b)), a_big == b_big);
    assert_eq!(
        finney512::FieldElement::conditional_select(&a, &b, 0.into()),
        a
    );
    assert_eq!(
        finney512::FieldElement::conditional_select(&a, &b, 1.into()),
        b
    );

    assert_eq!(
        (a + b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_add(a_big, b_big, p))
    );
    assert_eq!(
        (a - b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_sub(a_big, b_big, p))
    );
    assert_eq!(
        (a * b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_mul(a_big, b_big, p))
    );
    assert_eq!(
        a.square().to_bytes().as_slice(),
        &big_to_be::<64>(&mod_mul(a_big, a_big, p))
    );
    assert_eq!(
        a.double().to_bytes().as_slice(),
        &big_to_be::<64>(&mod_add(a_big, a_big, p))
    );
    assert_eq!(
        (-a).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_neg(a_big, p))
    );

    let expected_inv = mod_inv(a_big, p).map(|v| big_to_be::<64>(&v));
    let actual_inv = a.invert().into_option().map(|v| {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    assert_eq!(actual_inv, expected_inv);

    let expected_sqrt = mod_sqrt_3mod4(a_big, p).map(|v| big_to_be::<64>(&v));
    let actual_sqrt = a.sqrt().into_option().map(|v| {
        assert_eq!(v.square(), a);
        let mut arr = [0u8; 64];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    let trait_sqrt = <finney512::FieldElement as Field>::sqrt(&a)
        .into_option()
        .map(|v| {
            let mut arr = [0u8; 64];
            arr.copy_from_slice(v.to_bytes().as_slice());
            arr
        });
    assert_eq!(actual_sqrt, expected_sqrt);
    assert_eq!(trait_sqrt, expected_sqrt);
}

fn check_sc512_ops(a_big: &BigUint, b_big: &BigUint, n: &BigUint) {
    let a_bytes = big_to_be::<64>(a_big);
    let b_bytes = big_to_be::<64>(b_big);
    let a = finney512::Scalar::from_repr(a_bytes.into())
        .into_option()
        .expect("canonical < n");
    let b = finney512::Scalar::from_repr(b_bytes.into())
        .into_option()
        .expect("canonical < n");

    assert_eq!(a.to_bytes().as_slice(), &a_bytes);
    assert_eq!(bool::from(a.is_zero()), *a_big == BigUint::ZERO);
    assert_eq!(bool::from(a.is_high()), *a_big > (n >> 1u32));

    assert_eq!(
        (a + b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_add(a_big, b_big, n))
    );
    assert_eq!(
        (a - b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_sub(a_big, b_big, n))
    );
    assert_eq!(
        (a * b).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_mul(a_big, b_big, n))
    );
    assert_eq!(
        a.square().to_bytes().as_slice(),
        &big_to_be::<64>(&mod_mul(a_big, a_big, n))
    );
    assert_eq!(
        (-a).to_bytes().as_slice(),
        &big_to_be::<64>(&mod_neg(a_big, n))
    );

    let expected_inv = mod_inv(a_big, n).map(|v| big_to_be::<64>(&v));
    let actual_inv = a.invert().into_option().map(|v| {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(v.to_bytes().as_slice());
        arr
    });
    assert_eq!(actual_inv, expected_inv);
}

#[test]
fn canonical_encoding_rejects_non_canonical_inputs() {
    let p384 = parse_hex(FINNEY_384_PARAMS.p_hex);
    let n384 = parse_hex(FINNEY_384_PARAMS.n_hex);
    let p512 = parse_hex(FINNEY_512_PARAMS.p_hex);
    let n512 = parse_hex(FINNEY_512_PARAMS.n_hex);

    // Reject p, p + 1, 2^384 - 1 for Finney-384 base field.
    for bad in [
        &p384,
        &(&p384 + 1u32),
        &((BigUint::from(1u32) << 384) - 1u32),
    ] {
        let bytes = big_to_be::<48>(bad);
        assert!(bool::from(
            finney384::FieldElement::from_bytes(&bytes.into()).is_none()
        ));
    }
    // Reject n, n + 1, p, 2^384 - 1 for Finney-384 scalar field.
    for bad in [
        &n384,
        &(&n384 + 1u32),
        &p384,
        &((BigUint::from(1u32) << 384) - 1u32),
    ] {
        let bytes = big_to_be::<48>(bad);
        assert!(bool::from(
            finney384::Scalar::from_repr(bytes.into()).is_none()
        ));
        // Reduce and ReduceNonZero must map out-of-range byte arrays cleanly mod n / mod (n-1)+1.
        let fb: finney384::FieldBytes = bytes.into();
        let reduced = <finney384::Scalar as Reduce<finney384::FieldBytes>>::reduce(&fb);
        assert_eq!(
            reduced.to_bytes().as_slice(),
            &big_to_be::<48>(&(bad % &n384))
        );
        let reduced_nz =
            <finney384::Scalar as ReduceNonZero<finney384::FieldBytes>>::reduce_nonzero(&fb);
        assert!(!bool::from(reduced_nz.is_zero()));
        assert_eq!(
            reduced_nz.to_bytes().as_slice(),
            &big_to_be::<48>(&(bad % (&n384 - 1u32) + 1u32))
        );
    }

    // Reject p, p + 1, 2^512 - 1 for Finney-512 base field.
    for bad in [
        &p512,
        &(&p512 + 1u32),
        &((BigUint::from(1u32) << 512) - 1u32),
    ] {
        let bytes = big_to_be::<64>(bad);
        assert!(bool::from(
            finney512::FieldElement::from_bytes(&bytes.into()).is_none()
        ));
    }
    // Reject n, n + 1, p, 2^512 - 1 for Finney-512 scalar field.
    for bad in [
        &n512,
        &(&n512 + 1u32),
        &p512,
        &((BigUint::from(1u32) << 512) - 1u32),
    ] {
        let bytes = big_to_be::<64>(bad);
        assert!(bool::from(
            finney512::Scalar::from_repr(bytes.into()).is_none()
        ));
        let fb: finney512::FieldBytes = bytes.into();
        let reduced = <finney512::Scalar as Reduce<finney512::FieldBytes>>::reduce(&fb);
        assert_eq!(
            reduced.to_bytes().as_slice(),
            &big_to_be::<64>(&(bad % &n512))
        );
        let reduced_nz =
            <finney512::Scalar as ReduceNonZero<finney512::FieldBytes>>::reduce_nonzero(&fb);
        assert!(!bool::from(reduced_nz.is_zero()));
        assert_eq!(
            reduced_nz.to_bytes().as_slice(),
            &big_to_be::<64>(&(bad % (&n512 - 1u32) + 1u32))
        );
    }
}

#[test]
fn structured_edge_cases_match_bigint_reference() {
    let p384 = parse_hex(FINNEY_384_PARAMS.p_hex);
    let n384 = parse_hex(FINNEY_384_PARAMS.n_hex);
    let p512 = parse_hex(FINNEY_512_PARAMS.p_hex);
    let n512 = parse_hex(FINNEY_512_PARAMS.n_hex);

    // Check endomorphism cube-root constants in the field/scalar types.
    assert_eq!(
        finney384::BETA * finney384::BETA * finney384::BETA,
        finney384::FieldElement::ONE
    );
    assert_ne!(finney384::BETA, finney384::FieldElement::ONE);
    assert_eq!(
        finney384::LAMBDA * finney384::LAMBDA * finney384::LAMBDA,
        finney384::Scalar::ONE
    );
    assert_ne!(finney384::LAMBDA, finney384::Scalar::ONE);

    assert_eq!(
        finney512::BETA * finney512::BETA * finney512::BETA,
        finney512::FieldElement::ONE
    );
    assert_ne!(finney512::BETA, finney512::FieldElement::ONE);
    assert_eq!(
        finney512::LAMBDA * finney512::LAMBDA * finney512::LAMBDA,
        finney512::Scalar::ONE
    );
    assert_ne!(finney512::LAMBDA, finney512::Scalar::ONE);

    let fe384_edges = edge_vectors::<48>(&p384);
    for a in &fe384_edges {
        for b in &fe384_edges {
            check_fe384_ops(a, b, &p384);
        }
    }

    let sc384_edges = edge_vectors::<48>(&n384);
    for a in &sc384_edges {
        for b in &sc384_edges {
            check_sc384_ops(a, b, &n384);
        }
    }

    let fe512_edges = edge_vectors::<64>(&p512);
    for a in &fe512_edges {
        for b in &fe512_edges {
            check_fe512_ops(a, b, &p512);
        }
    }

    let sc512_edges = edge_vectors::<64>(&n512);
    for a in &sc512_edges {
        for b in &sc512_edges {
            check_sc512_ops(a, b, &n512);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn differential_finney384_field_and_scalar(
        a_raw in any::<[u8; 48]>(),
        b_raw in any::<[u8; 48]>(),
    ) {
        let p = parse_hex(FINNEY_384_PARAMS.p_hex);
        let n = parse_hex(FINNEY_384_PARAMS.n_hex);
        let a_fe = BigUint::from_bytes_be(&a_raw) % &p;
        let b_fe = BigUint::from_bytes_be(&b_raw) % &p;
        check_fe384_ops(&a_fe, &b_fe, &p);

        let a_sc = BigUint::from_bytes_be(&a_raw) % &n;
        let b_sc = BigUint::from_bytes_be(&b_raw) % &n;
        check_sc384_ops(&a_sc, &b_sc, &n);
    }

    #[test]
    fn differential_finney512_field_and_scalar(
        a_raw in any::<[u8; 64]>(),
        b_raw in any::<[u8; 64]>(),
    ) {
        let p = parse_hex(FINNEY_512_PARAMS.p_hex);
        let n = parse_hex(FINNEY_512_PARAMS.n_hex);
        let a_fe = BigUint::from_bytes_be(&a_raw) % &p;
        let b_fe = BigUint::from_bytes_be(&b_raw) % &p;
        check_fe512_ops(&a_fe, &b_fe, &p);

        let a_sc = BigUint::from_bytes_be(&a_raw) % &n;
        let b_sc = BigUint::from_bytes_be(&b_raw) % &n;
        check_sc512_ops(&a_sc, &b_sc, &n);
    }
}
