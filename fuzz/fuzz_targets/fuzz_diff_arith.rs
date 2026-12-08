//! Fuzz target: differential check of field arithmetic, GLV split bounds, and
//! constant-time vs variable-time scalar multiplication against `num-bigint`.

#![no_main]

use arbitrary::Arbitrary;
use finneycurves::{
    elliptic_curve::{ff::PrimeField, ops::Reduce},
    finney384, finney512,
};
use libfuzzer_sys::fuzz_target;
use num_bigint::{BigInt, BigUint};

#[derive(Arbitrary, Debug)]
struct DiffInput {
    a384: [u8; 48],
    b384: [u8; 48],
    a512: [u8; 64],
    b512: [u8; 64],
}

fn parse_hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

fuzz_target!(|inp: DiffInput| {
    // 1. Finney-384 differential field, GLV split, and scalar multiplication agreement
    {
        let p = parse_hex(finney384::MODULUS_HEX);
        let n = parse_hex(finney384::ORDER_HEX);
        let lam = BigUint::from_bytes_be(finney384::LAMBDA.to_repr().as_slice());

        let a_big = BigUint::from_bytes_be(&inp.a384) % &p;
        let b_big = BigUint::from_bytes_be(&inp.b384) % &p;
        let mut a_bytes = [0u8; 48];
        let mut b_bytes = [0u8; 48];
        let ab = a_big.to_bytes_be();
        let bb = b_big.to_bytes_be();
        a_bytes[48 - ab.len()..].copy_from_slice(&ab);
        b_bytes[48 - bb.len()..].copy_from_slice(&bb);

        let fe_a = finney384::FieldElement::from_bytes(&a_bytes.into()).unwrap();
        let fe_b = finney384::FieldElement::from_bytes(&b_bytes.into()).unwrap();
        let prod_big = (&a_big * &b_big) % &p;
        assert_eq!(
            BigUint::from_bytes_be((fe_a * fe_b).to_bytes().as_slice()),
            prod_big
        );
        if let Some(inv) = fe_a.invert().into_option() {
            assert_eq!(fe_a * inv, finney384::FieldElement::ONE);
        }

        let ka = <finney384::Scalar as Reduce<finney384::FieldBytes>>::reduce(&inp.a384.into());
        let kb = <finney384::Scalar as Reduce<finney384::FieldBytes>>::reduce(&inp.b384.into());
        let split = finney384::split_scalar_glv(&ka);
        let k1 = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k1.to_be_bytes()));
        let k2 = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k2.to_be_bytes()));
        assert!(k1 < (BigUint::from(1u32) << 192));
        assert!(k2 < (BigUint::from(1u32) << 192));
        let s1 = if bool::from(split.k1_neg) {
            -BigInt::from(k1)
        } else {
            BigInt::from(k1)
        };
        let s2 = if bool::from(split.k2_neg) {
            -BigInt::from(k2)
        } else {
            BigInt::from(k2)
        };
        let n_int = BigInt::from(n);
        let recon = ((s1 + s2 * BigInt::from(lam)) % &n_int + &n_int) % &n_int;
        assert_eq!(
            recon.to_biguint().unwrap(),
            BigUint::from_bytes_be(ka.to_repr().as_slice())
        );

        let p_pt = finney384::mul_base_ct(&ka);
        assert_eq!(
            finney384::mul_ct(&finney384::ProjectivePoint::GENERATOR, &ka),
            p_pt
        );
        assert_eq!(
            finney384::double_mul_vartime(&kb, &p_pt, &ka),
            finney384::mul_ct(&p_pt, &kb) + p_pt
        );
    }

    // 2. Finney-512 differential field, GLV split, and scalar multiplication agreement
    {
        let p = parse_hex(finney512::MODULUS_HEX);
        let n = parse_hex(finney512::ORDER_HEX);
        let lam = BigUint::from_bytes_be(finney512::LAMBDA.to_repr().as_slice());

        let a_big = BigUint::from_bytes_be(&inp.a512) % &p;
        let b_big = BigUint::from_bytes_be(&inp.b512) % &p;
        let mut a_bytes = [0u8; 64];
        let mut b_bytes = [0u8; 64];
        let ab = a_big.to_bytes_be();
        let bb = b_big.to_bytes_be();
        a_bytes[64 - ab.len()..].copy_from_slice(&ab);
        b_bytes[64 - bb.len()..].copy_from_slice(&bb);

        let fe_a = finney512::FieldElement::from_bytes(&a_bytes.into()).unwrap();
        let fe_b = finney512::FieldElement::from_bytes(&b_bytes.into()).unwrap();
        let prod_big = (&a_big * &b_big) % &p;
        assert_eq!(
            BigUint::from_bytes_be((fe_a * fe_b).to_bytes().as_slice()),
            prod_big
        );
        if let Some(inv) = fe_a.invert().into_option() {
            assert_eq!(fe_a * inv, finney512::FieldElement::ONE);
        }

        let ka = <finney512::Scalar as Reduce<finney512::FieldBytes>>::reduce(&inp.a512.into());
        let kb = <finney512::Scalar as Reduce<finney512::FieldBytes>>::reduce(&inp.b512.into());
        let split = finney512::split_scalar_glv(&ka);
        let k1 = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k1.to_be_bytes()));
        let k2 = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k2.to_be_bytes()));
        assert!(k1 < (BigUint::from(1u32) << 256));
        assert!(k2 < (BigUint::from(1u32) << 256));
        let s1 = if bool::from(split.k1_neg) {
            -BigInt::from(k1)
        } else {
            BigInt::from(k1)
        };
        let s2 = if bool::from(split.k2_neg) {
            -BigInt::from(k2)
        } else {
            BigInt::from(k2)
        };
        let n_int = BigInt::from(n);
        let recon = ((s1 + s2 * BigInt::from(lam)) % &n_int + &n_int) % &n_int;
        assert_eq!(
            recon.to_biguint().unwrap(),
            BigUint::from_bytes_be(ka.to_repr().as_slice())
        );

        let p_pt = finney512::mul_base_ct(&ka);
        assert_eq!(
            finney512::mul_ct(&finney512::ProjectivePoint::GENERATOR, &ka),
            p_pt
        );
        assert_eq!(
            finney512::double_mul_vartime(&kb, &p_pt, &ka),
            finney512::mul_ct(&p_pt, &kb) + p_pt
        );
    }
});
