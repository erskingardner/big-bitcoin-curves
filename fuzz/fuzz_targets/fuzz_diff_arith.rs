//! Fuzz target: differential check of field arithmetic, GLV split bounds, and
//! constant-time vs variable-time scalar multiplication against `num-bigint` across
//! `secp384k1`, `secp512k1`, `finney384`, and `finney512`.
//!
//! The field checks run against whichever backend the crate was built with (`solinas`
//! by default on 64-bit targets); build with
//! `RUSTFLAGS='--cfg finneycurves_backend="bigint"'` (or `"fiat"`) to fuzz the others.

#![no_main]

use arbitrary::Arbitrary;
use finneycurves::{
    elliptic_curve::{ff::PrimeField, ops::Reduce},
    finney384, finney512, secp384k1, secp512k1,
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

macro_rules! check_curve_diff {
    ($m:ident, $len:literal, $half_bits:literal, $a_raw:expr, $b_raw:expr) => {{
        let p = parse_hex($m::MODULUS_HEX);
        let n = parse_hex($m::ORDER_HEX);
        let lam = BigUint::from_bytes_be($m::LAMBDA.to_repr().as_slice());

        let a_big = BigUint::from_bytes_be($a_raw) % &p;
        let b_big = BigUint::from_bytes_be($b_raw) % &p;
        let mut a_bytes = [0u8; $len];
        let mut b_bytes = [0u8; $len];
        let ab = a_big.to_bytes_be();
        let bb = b_big.to_bytes_be();
        a_bytes[$len - ab.len()..].copy_from_slice(&ab);
        b_bytes[$len - bb.len()..].copy_from_slice(&bb);

        let fe_a = $m::FieldElement::from_bytes(&a_bytes.into()).unwrap();
        let fe_b = $m::FieldElement::from_bytes(&b_bytes.into()).unwrap();
        check_field!($m, &p, $a_raw, &a_big, &b_big, fe_a, fe_b);

        let ka = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&(*$a_raw).into());
        let kb = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&(*$b_raw).into());
        let split = $m::split_scalar_glv(&ka);
        let k1 = BigUint::from_bytes_be(&<[u8; $len]>::from(split.k1.to_be_bytes()));
        let k2 = BigUint::from_bytes_be(&<[u8; $len]>::from(split.k2.to_be_bytes()));
        assert!(k1 < (BigUint::from(1u32) << $half_bits));
        assert!(k2 < (BigUint::from(1u32) << $half_bits));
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

        let p_pt = $m::mul_base_ct(&ka);
        assert_eq!($m::mul_ct(&$m::ProjectivePoint::GENERATOR, &ka), p_pt);
        assert_eq!(
            $m::double_mul_vartime(&kb, &p_pt, &ka),
            $m::mul_ct(&p_pt, &kb) + p_pt
        );
    }};
}

fuzz_target!(|inp: DiffInput| {
    check_curve_diff!(secp384k1, 48, 192, &inp.a384, &inp.b384);
    check_curve_diff!(secp512k1, 64, 256, &inp.a512, &inp.b512);
    check_curve_diff!(finney384, 48, 192, &inp.a384, &inp.b384);
    check_curve_diff!(finney512, 64, 256, &inp.a512, &inp.b512);
});
