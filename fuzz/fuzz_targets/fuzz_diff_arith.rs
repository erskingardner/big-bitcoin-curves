//! Fuzz target: differential check of field arithmetic, GLV split bounds, and
//! constant-time vs variable-time scalar multiplication against `num-bigint`.
//!
//! The field checks run against whichever backend the crate was built with (`solinas`
//! by default on 64-bit targets); build with
//! `RUSTFLAGS='--cfg finneycurves_backend="bigint"'` (or `"fiat"`) to fuzz the others.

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

/// Differential check of every base-field operation against `num-bigint`, including
/// results that are zero by construction (`a - a`, `a * b - b * a`, ...), which exercise the
/// non-canonical internal representations of the special-form backend.
macro_rules! check_field {
    ($m:ident, $p:expr, $a_raw:expr, $a_big:expr, $b_big:expr, $fe_a:expr, $fe_b:expr) => {{
        type Fe = $m::FieldElement;
        let p: &BigUint = $p;
        let (a, b): (&BigUint, &BigUint) = ($a_big, $b_big);
        let (fa, fb): (Fe, Fe) = ($fe_a, $fe_b);
        let big = |fe: Fe| BigUint::from_bytes_be(fe.to_bytes().as_slice());

        assert_eq!(big(fa + fb), (a + b) % p);
        assert_eq!(big(fa - fb), (p + a - b) % p);
        assert_eq!(big(fb - fa), (p + b - a) % p);
        assert_eq!(big(-fa), (p - a) % p);
        assert_eq!(big(fa * fb), (a * b) % p);
        assert_eq!(big(fa.square()), (a * a) % p);
        assert_eq!(big(fa.double()), (a + a) % p);
        assert_eq!(big((fa + fb) * (fa - fb)), ((a + b) * (p + a - b)) % p);

        for zero in [
            fa - fa,
            fa + (-fa),
            fa * fb - fb * fa,
            (fa + fb).square() - fa.square() - fb.square() - (fa * fb).double(),
        ] {
            assert!(bool::from(zero.is_zero()));
            assert_eq!(zero, Fe::ZERO);
            assert!(zero.to_bytes().iter().all(|byte| *byte == 0));
        }
        assert_eq!(bool::from(fa.is_zero()), a.bits() == 0);
        assert_eq!(bool::from(fa.is_odd()), a.bit(0));
        assert_eq!(fa == fb, a == b);

        // Inversion against Fermat's little theorem.
        match fa.invert().into_option() {
            Some(inv) => assert_eq!(big(inv), a.modpow(&(p - 2u32), p)),
            None => assert_eq!(a.bits(), 0),
        }

        // Square roots exist exactly for quadratic residues, and the principal root
        // `a^((p + 1) / 4)` is returned.
        let root = a.modpow(&((p + 1u32) >> 2), p);
        let is_square = (&root * &root) % p == *a;
        match fa.sqrt().into_option() {
            Some(r) => {
                assert!(is_square);
                assert_eq!(big(r), root);
            }
            None => assert!(!is_square),
        }

        // Canonical decoding and total reduction of the raw (possibly `>= p`) input.
        let raw = BigUint::from_bytes_be($a_raw);
        assert_eq!(
            bool::from(Fe::from_bytes(&(*$a_raw).into()).is_some()),
            raw < *p
        );
        assert_eq!(big(Fe::reduce_bytes($a_raw)), raw % p);
    }};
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
        check_field!(finney384, &p, &inp.a384, &a_big, &b_big, fe_a, fe_b);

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
        check_field!(finney512, &p, &inp.a512, &a_big, &b_big, fe_a, fe_b);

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
