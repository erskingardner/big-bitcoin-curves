//! Milestone 1: Independent parameter verification for `secp384k1`, `secp512k1`,
//! and (with `--features finney`) Finney-384 and Finney-512 using only `num-bigint`.

use crate::ref_math::{
    RefCurve, RefPoint, is_probable_prime, is_strong_lucas_selfridge, is_strong_miller_rabin,
    mod_add, mod_mul, mod_sqrt_3mod4, parse_hex,
};
use num_bigint::{BigInt, BigUint};

pub enum GeneratorRule {
    /// NUMS hashed `x = int(H("{seed_prefix}:{try_idx}")) mod p` (with `0..try_idx` off-curve),
    /// taking the even root `Gy % 2 == 0`.
    NumsHashEvenY {
        seed_prefix: &'static str,
        try_idx: u32,
        use_sha512: bool,
        gy_is_principal_root: bool,
    },
    /// Smallest positive integer `x >= 1` on `y^2 = x^3 + b`, taking the smaller root `Gy < p - Gy`.
    #[cfg(feature = "finney")]
    SmallestPositiveXSmallerY { gy_is_principal_root: bool },
}

pub struct PublishedCurveParams {
    pub name: &'static str,
    pub width_bits: u64,
    pub c: u64,
    pub expected_p_mod_8: u32,
    pub expected_complement_bits: u64,
    pub p_hex: &'static str,
    pub n_hex: &'static str,
    pub b: u32,
    pub gx_hex: &'static str,
    pub gy_hex: &'static str,
    pub generator_rule: GeneratorRule,
    pub beta_hex: &'static str,
    pub lambda_hex: &'static str,
}

pub const SECP384K1_PARAMS: PublishedCurveParams = PublishedCurveParams {
    name: "secp384k1 (callebtc/secp384k1)",
    width_bits: 384,
    c: 25_454_517,
    expected_p_mod_8: 3,
    expected_complement_bits: 193,
    p_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b984b",
    n_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467",
    b: 10,
    gx_hex: "0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7",
    gy_hex: "0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc",
    generator_rule: GeneratorRule::NumsHashEvenY {
        seed_prefix: "secp384k1 generator",
        try_idx: 2,
        use_sha512: false,
        gy_is_principal_root: false,
    },
    beta_hex: "0xfd555c6a4f68ff0c6d755a8354984168edfc9a3e962a52f171bf6ebe1418be85c51d1e52a9ff5c4fdf2e645920891f0d",
    lambda_hex: "0x6417e77252cbc928b6a90cd652f36bb0b64eed39bcd29d27074e3e536baf28a67554cde7aae22ad4d7451e986aa807c8",
};

pub const SECP512K1_PARAMS: PublishedCurveParams = PublishedCurveParams {
    name: "secp512k1 (callebtc/libsecp512k1)",
    width_bits: 512,
    c: 115_401_765,
    expected_p_mod_8: 3,
    expected_complement_bits: 257,
    p_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff91f1bdb",
    n_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909",
    b: 3,
    gx_hex: "0x5c09747717fd1ccbc3aca3c3ef3c6d6ab648bfe2744a58dc60683c883961072cb21bc16ccc727fa042ac65dda7549f812720c1a3a5718f1918141759f7c58c5a",
    gy_hex: "0x83f6bb3a9c287ffe6bab91dbfd2043c96840a8ee39079e51f6e56541520205ff365040ded04278ba63ad360a50dc7be78b8c0a330be59b0bceae671e6f3ebbbc",
    generator_rule: GeneratorRule::NumsHashEvenY {
        seed_prefix: "secp512k1 generator",
        try_idx: 0,
        use_sha512: true,
        gy_is_principal_root: false,
    },
    beta_hex: "0xbdc02cf7b389ed8dfb274d03f0bd39778ff4b11ab89ba4d2ea6ece04733fee92963608252706acec1cd1d6eec030dc881f070c019485a07afdf6e195c499206d",
    lambda_hex: "0x727fb04826c055850af86b0da4b919c65cf8060eea41ab998836d5d50d4e6ffcb4cd1266560d6a1217b678a0f53962cfd3d6f6c8357d7eb2dfb86d7d1621d5be",
};

#[cfg(feature = "finney")]
pub const FINNEY_384_PARAMS: PublishedCurveParams = PublishedCurveParams {
    name: "Finney-384 (roasbeef/finneycurves)",
    width_bits: 384,
    c: 225_114_369,
    expected_p_mod_8: 7,
    expected_complement_bits: 193,
    p_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506ff",
    n_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71",
    b: 7,
    gx_hex: "0x1",
    gy_hex: "0x74ca6fba6612e219b7e2e1100ca93b9ca808c90a692df81d671c842fceeaed9422614bee9aece32569bd9f8e6eef0065",
    generator_rule: GeneratorRule::SmallestPositiveXSmallerY {
        gy_is_principal_root: true,
    },
    beta_hex: "0x7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc",
    lambda_hex: "0x1ed8c9e3ee45b84875020eea10bab47a8688231ff136628392fcfbfe630b58519d3a4d5bd879c1d4c5c7f45bb95b0608",
};

#[cfg(feature = "finney")]
pub const FINNEY_512_PARAMS: PublishedCurveParams = PublishedCurveParams {
    name: "Finney-512 (roasbeef/finneycurves)",
    width_bits: 512,
    c: 314_258_493,
    expected_p_mod_8: 3,
    expected_complement_bits: 257,
    p_hex: "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3",
    n_hex: "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077",
    b: 7,
    gx_hex: "0x2",
    gy_hex: "0x53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2",
    generator_rule: GeneratorRule::SmallestPositiveXSmallerY {
        gy_is_principal_root: false,
    },
    beta_hex: "0x6e2d97a3412465768bd58d01498bca70c46da16f0793456bfcb09cef8d6bd8b7d0a9b41c4bc17716868276084804a246f4d83ff18b017f66924fa0af5853a859",
    lambda_hex: "0x7cff05120594f77deddfd9793d9cd4a313b88e2a274a43da68aff4ffd25221d7d0221b22cac5d3bb2afa1d29adb57751b452b1955d9e7cf9aa021a57fcd312bf",
};

/// Contract: Baillie-PSW's two components independently catch each other's pseudoprimes,
/// and perfect squares / Carmichael numbers are rejected.
#[test]
fn baillie_psw_catches_known_pseudoprimes() {
    // Strong base-2 Miller-Rabin pseudoprimes: MR(2) passes, Strong Lucas rejects.
    let base2_spsps = [2047u64, 3277, 4033, 4681, 8321, 15841, 29341];
    for &n in &base2_spsps {
        let bn = BigUint::from(n);
        assert!(
            is_strong_miller_rabin(&bn, &BigUint::from(2u32)),
            "{n} must be a strong base-2 pseudoprime"
        );
        assert!(
            !is_strong_lucas_selfridge(&bn),
            "Strong Lucas must reject base-2 pseudoprime {n}"
        );
        assert!(!is_probable_prime(&bn));
    }

    // Strong Selfridge Lucas pseudoprimes (OEIS A217255): Strong Lucas passes, MR(2) rejects.
    let lucas_spsps = [5459u64, 5777, 10877, 16109, 18971, 22499, 24569];
    for &n in &lucas_spsps {
        let bn = BigUint::from(n);
        assert!(
            is_strong_lucas_selfridge(&bn),
            "{n} must be a strong Selfridge Lucas pseudoprime"
        );
        assert!(
            !is_strong_miller_rabin(&bn, &BigUint::from(2u32)),
            "Miller-Rabin base 2 must reject Lucas pseudoprime {n}"
        );
        assert!(!is_probable_prime(&bn));
    }

    // Arnault's 3-factor strong pseudoprime to the first 46 prime bases (up to 199):
    // p1 = 31322839700161430428822789087831260411457468902913289310654450488443400898908923638568962357766863
    // Wait: let's also test Jaeschke's famous ψ_9 composite 341550071728321 = 10670053 * 32010157,
    // which is a strong pseudoprime to bases 2, 3, 5, 7, 11, 13, 17!
    let psi7 = BigUint::from(341_550_071_728_321u64);
    for &b in &[2u32, 3, 5, 7, 11, 13, 17] {
        assert!(is_strong_miller_rabin(&psi7, &BigUint::from(b)));
    }
    assert!(
        !is_strong_lucas_selfridge(&psi7),
        "Strong Lucas must reject Jaeschke's 7-base strong pseudoprime"
    );
    assert!(!is_probable_prime(&psi7));

    // Carmichael numbers and prime squares must be rejected.
    for &n in &[
        561u64,
        1105,
        1729,
        2465,
        2821,
        6601,
        8911,
        104_729 * 104_729,
    ] {
        assert!(
            !is_probable_prime(&BigUint::from(n)),
            "{n} must be rejected"
        );
    }
}

fn verify_curve_parameters(params: &PublishedCurveParams) {
    let p = parse_hex(params.p_hex);
    let n = parse_hex(params.n_hex);
    let b = BigUint::from(params.b);
    let gx = parse_hex(params.gx_hex);
    let gy = parse_hex(params.gy_hex);
    let beta = parse_hex(params.beta_hex);
    let lambda = parse_hex(params.lambda_hex);

    // 1. Pseudo-Mersenne structure and modular congruences.
    let one = BigUint::from(1u32);
    let two_to_k = &one << (params.width_bits as usize);
    assert_eq!(
        &two_to_k - BigUint::from(params.c),
        p,
        "{}: p != 2^k - c",
        params.name
    );
    assert_eq!(p.bits(), params.width_bits, "{}: p bitwidth", params.name);
    assert_eq!(n.bits(), params.width_bits, "{}: n bitwidth", params.name);
    assert!(n < p, "{}: expected n < p", params.name);
    assert_eq!(
        (&two_to_k - &n).bits(),
        params.expected_complement_bits,
        "{}: 2^k - n bitwidth",
        params.name
    );

    assert_eq!(
        &p % 4u32,
        BigUint::from(3u32),
        "{}: p must be 3 (mod 4)",
        params.name
    );
    assert_eq!(&p % 3u32, one, "{}: p must be 1 (mod 3)", params.name);
    assert_eq!(
        &p % 12u32,
        BigUint::from(7u32),
        "{}: p must be 7 (mod 12)",
        params.name
    );
    assert_eq!(
        &p % 8u32,
        BigUint::from(params.expected_p_mod_8),
        "{}: p mod 8 mismatch",
        params.name
    );

    // Check generator x-coordinate derivation rule.
    match params.generator_rule {
        #[cfg(feature = "finney")]
        GeneratorRule::SmallestPositiveXSmallerY { .. } => {
            let mut x_scan = 1u32;
            while BigUint::from(x_scan) < gx {
                let xs = BigUint::from(x_scan);
                let rhs = (&xs * &xs * &xs + &b) % &p;
                assert!(
                    mod_sqrt_3mod4(&rhs, &p).is_none(),
                    "{}: smaller positive x={x_scan} unexpectedly lies on the curve",
                    params.name
                );
                x_scan += 1;
            }
        }
        GeneratorRule::NumsHashEvenY {
            seed_prefix,
            try_idx,
            use_sha512,
            ..
        } => {
            #[cfg(any(feature = "ecdh", feature = "schnorr", feature = "ellswift"))]
            {
                use finneycurves::sha2::{Digest, Sha384, Sha512};
                let hash_x = |idx: u32| -> BigUint {
                    let seed = format!("{seed_prefix}:{idx}");
                    if use_sha512 {
                        BigUint::from_bytes_be(&Sha512::digest(seed.as_bytes())) % &p
                    } else {
                        BigUint::from_bytes_be(&Sha384::digest(seed.as_bytes())) % &p
                    }
                };
                for prev in 0..try_idx {
                    let cand_x = hash_x(prev);
                    let rhs = (&cand_x * &cand_x * &cand_x + &b) % &p;
                    assert!(
                        mod_sqrt_3mod4(&rhs, &p).is_none(),
                        "{}: earlier NUMS candidate {prev} unexpectedly lies on the curve",
                        params.name
                    );
                }
                assert_eq!(
                    hash_x(try_idx),
                    gx,
                    "{}: Gx does not match NUMS hash {seed_prefix}:{try_idx}",
                    params.name
                );
            }
            #[cfg(not(any(feature = "ecdh", feature = "schnorr", feature = "ellswift")))]
            let _ = (seed_prefix, try_idx, use_sha512);
        }
    }

    // 2. Primality of p and n via Baillie-PSW + 25-base Miller-Rabin.
    assert!(
        is_probable_prime(&p),
        "{}: p failed primality test",
        params.name
    );
    assert!(
        is_probable_prime(&n),
        "{}: n failed primality test",
        params.name
    );

    // Hasse's interval check: |p + 1 - n|^2 <= 4p.
    let trace = BigInt::from(p.clone()) + BigInt::from(1i32) - BigInt::from(n.clone());
    let trace_sq = (&trace * &trace).to_biguint().unwrap();
    let four_p = &p << 2;
    assert!(
        trace_sq <= four_p,
        "{}: n violates Hasse's theorem bound",
        params.name
    );

    // 3. Generator on-curve check and prime order check n * G = O.
    let curve = RefCurve::new(p.clone(), b.clone());
    let g = RefPoint::Affine {
        x: gx.clone(),
        y: gy.clone(),
    };
    assert!(
        curve.is_on_curve(&g),
        "{}: generator G is not on y^2 = x^3 + b",
        params.name
    );
    // 3a. Generator `y` selection rule.
    let rhs = mod_add(&(&gx * &gx * &gx % &p), &b, &p);
    let principal = mod_sqrt_3mod4(&rhs, &p).expect("Gx^3 + b is a quadratic residue");
    let neg_gy = &p - &gy;
    assert!(
        gy == principal || neg_gy == principal,
        "{}: Gy is not a square root of Gx^3 + b",
        params.name
    );
    match params.generator_rule {
        #[cfg(feature = "finney")]
        GeneratorRule::SmallestPositiveXSmallerY {
            gy_is_principal_root,
        } => {
            assert!(
                gy < neg_gy,
                "{}: Gy is not the smaller of the two roots",
                params.name
            );
            assert_eq!(
                gy == principal,
                gy_is_principal_root,
                "{}: Gy / principal-root relation changed",
                params.name
            );
        }
        GeneratorRule::NumsHashEvenY {
            gy_is_principal_root,
            ..
        } => {
            assert_eq!(
                &gy % 2u32,
                BigUint::ZERO,
                "{}: NUMS generator Gy must have even parity",
                params.name
            );
            assert_eq!(
                gy == principal,
                gy_is_principal_root,
                "{}: Gy / principal-root relation changed",
                params.name
            );
        }
    }

    assert_eq!(
        curve.scalar_mul(&n, &g),
        RefPoint::Infinity,
        "{}: n * G != O",
        params.name
    );
    // Also verify (n - 1) * G == -G as an explicit sanity check on group order.
    assert_eq!(
        curve.scalar_mul(&(&n - 1u32), &g),
        curve.neg(&g),
        "{}: (n - 1) * G != -G",
        params.name
    );

    // 4. Endomorphism constants: beta^3 = 1 (mod p), lambda^3 = 1 (mod n),
    // and lambda * G = (beta * Gx mod p, Gy).
    assert!(beta != BigUint::ZERO && beta < p && beta != one);
    assert_eq!(
        beta.modpow(&BigUint::from(3u32), &p),
        one,
        "{}: beta^3 != 1 (mod p)",
        params.name
    );
    // Non-trivial cube root satisfies 1 + beta + beta^2 = 0 (mod p).
    let beta2 = mod_mul(&beta, &beta, &p);
    assert_eq!(
        mod_add(&one, &mod_add(&beta, &beta2, &p), &p),
        BigUint::ZERO,
        "{}: 1 + beta + beta^2 != 0 (mod p)",
        params.name
    );

    assert!(lambda != BigUint::ZERO && lambda < n && lambda != one);
    assert_eq!(
        lambda.modpow(&BigUint::from(3u32), &n),
        one,
        "{}: lambda^3 != 1 (mod n)",
        params.name
    );
    let lambda2 = mod_mul(&lambda, &lambda, &n);
    assert_eq!(
        mod_add(&one, &mod_add(&lambda, &lambda2, &n), &n),
        BigUint::ZERO,
        "{}: 1 + lambda + lambda^2 != 0 (mod n)",
        params.name
    );

    let phi_g = RefPoint::Affine {
        x: mod_mul(&beta, &gx, &p),
        y: gy.clone(),
    };
    assert!(
        curve.is_on_curve(&phi_g),
        "{}: phi(G) is not on curve",
        params.name
    );
    assert_eq!(
        curve.scalar_mul(&lambda, &g),
        phi_g,
        "{}: lambda * G != (beta * Gx, Gy) — beta and lambda are mispaired!",
        params.name
    );
    let phi2_g = RefPoint::Affine {
        x: mod_mul(&beta2, &gx, &p),
        y: gy.clone(),
    };
    assert_eq!(
        curve.scalar_mul(&lambda2, &g),
        phi2_g,
        "{}: lambda^2 * G != (beta^2 * Gx, Gy)",
        params.name
    );

    // 5. Optimal quadratic twist order: #E' = 2p + 2 - n = 3 * m with m a (k-1)-bit probable prime.
    let twist_order: BigUint = (&p << 1) + 2u32 - &n;
    assert_eq!(
        &twist_order % BigUint::from(3u32),
        BigUint::ZERO,
        "{}: twist order not divisible by 3",
        params.name
    );
    let twist_cofactor = &twist_order / 3u32;
    assert_eq!(
        twist_cofactor.bits(),
        params.width_bits - 1,
        "{}: twist cofactor bitwidth mismatch",
        params.name
    );
    assert!(
        is_probable_prime(&twist_cofactor),
        "{}: twist cofactor m = #E'/3 failed primality test",
        params.name
    );

    // Algebraically confirm the quadratic twist y^2 = x^3 - b (since -1 is non-square for p = 3 mod 4)
    // has order #E' = 3 * m by finding a point on E' not killed by 3 or m and checking #E' * P' = O.
    let twist_curve = RefCurve::new_signed_b(p.clone(), -(params.b as i64));
    let mut twist_pt = None;
    for cand_x in 1u32..100 {
        let cx = BigUint::from(cand_x);
        let rhs = mod_add(
            &mod_mul(&mod_mul(&cx, &cx, &p), &cx, &p),
            &twist_curve.b,
            &p,
        );
        if let Some(cy) = mod_sqrt_3mod4(&rhs, &p) {
            let pt = RefPoint::Affine { x: cx, y: cy };
            assert!(twist_curve.is_on_curve(&pt));
            if twist_curve.scalar_mul(&BigUint::from(3u32), &pt) != RefPoint::Infinity
                && twist_curve.scalar_mul(&twist_cofactor, &pt) != RefPoint::Infinity
            {
                twist_pt = Some(pt);
                break;
            }
        }
    }
    let twist_g = twist_pt.expect("must find non-3-torsion point on quadratic twist");
    assert_eq!(
        twist_curve.scalar_mul(&twist_order, &twist_g),
        RefPoint::Infinity,
        "{}: #E' * P' != O on quadratic twist",
        params.name
    );
}

#[test]
fn verify_secp384k1_parameters() {
    verify_curve_parameters(&SECP384K1_PARAMS);
}

#[test]
fn verify_secp512k1_parameters() {
    verify_curve_parameters(&SECP512K1_PARAMS);
}

#[cfg(feature = "finney")]
#[test]
fn verify_finney384_parameters() {
    verify_curve_parameters(&FINNEY_384_PARAMS);
}

#[cfg(feature = "finney")]
#[test]
fn verify_finney512_parameters() {
    verify_curve_parameters(&FINNEY_512_PARAMS);
}
