//! Milestone 4: GLV lattice basis & split-bound verification, 6-way cross-checks
//! of constant-time and variable-time scalar multiplication (`mul_base_ct`,
//! `mul_ct`, `double_mul_vartime`, `MulBackend`), and SEC1 / BIP-340 x-only
//! point encoding & rejection tests.

#[cfg(feature = "finney")]
use crate::parameters::{FINNEY_384_PARAMS, FINNEY_512_PARAMS};
use crate::parameters::{SECP384K1_PARAMS, SECP512K1_PARAMS};
use crate::ref_math::{RefCurve, RefPoint, mod_bigint, mod_sqrt_3mod4, parse_hex};
use elliptic_curve::{
    ff::PrimeField,
    ops::{MulByGeneratorVartime, MulVartime},
    point::AffineCoordinates,
    sec1::{FromSec1Point, ToSec1Point},
};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};
use finneycurves::{secp384k1, secp512k1};
use num_bigint::{BigInt, BigUint};
use proptest::prelude::*;

fn big_to_be<const N: usize>(v: &BigUint) -> [u8; N] {
    let raw = v.to_bytes_be();
    assert!(raw.len() <= N, "BigUint exceeds {N} bytes");
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

#[cfg(feature = "finney")]
fn aff384_to_ref(pt: &finney384::AffinePoint) -> RefPoint {
    if bool::from(pt.is_identity()) {
        RefPoint::Infinity
    } else {
        RefPoint::Affine {
            x: BigUint::from_bytes_be(pt.x().as_slice()),
            y: BigUint::from_bytes_be(pt.y().as_slice()),
        }
    }
}

#[cfg(feature = "finney")]
fn aff512_to_ref(pt: &finney512::AffinePoint) -> RefPoint {
    if bool::from(pt.is_identity()) {
        RefPoint::Infinity
    } else {
        RefPoint::Affine {
            x: BigUint::from_bytes_be(pt.x().as_slice()),
            y: BigUint::from_bytes_be(pt.y().as_slice()),
        }
    }
}

/// Independently derive the GLV lattice basis from `(n, lambda)` using Extended Euclid
/// (HMV Algorithm 3.74) and verify `a1*b2 - b1*a2 == n` and `a_i + b_i*lambda == 0 (mod n)`.
fn derive_glv_basis_euclid(n: &BigUint, lambda: &BigUint) -> ((BigInt, BigInt), (BigInt, BigInt)) {
    let n_int = BigInt::from(n.clone());
    let mut r_prev = n_int.clone();
    let mut r_curr = BigInt::from(lambda.clone());
    let mut t_prev = BigInt::ZERO;
    let mut t_curr = BigInt::from(1i32);

    while &r_curr * &r_curr >= n_int {
        let q = &r_prev / &r_curr;
        let r_next = &r_prev - &q * &r_curr;
        let t_next = &t_prev - &q * &t_curr;
        r_prev = r_curr;
        r_curr = r_next;
        t_prev = t_curr;
        t_curr = t_next;
    }

    let q_next = &r_prev / &r_curr;
    let r_next = &r_prev - &q_next * &r_curr;
    let t_next = &t_prev - &q_next * &t_curr;

    let v1 = (r_curr, -t_curr);
    let cand_prev = (r_prev, -t_prev);
    let cand_next = (r_next, -t_next);
    let norm_prev = &cand_prev.0 * &cand_prev.0 + &cand_prev.1 * &cand_prev.1;
    let norm_next = &cand_next.0 * &cand_next.0 + &cand_next.1 * &cand_next.1;
    let mut v2 = if norm_prev <= norm_next {
        cand_prev
    } else {
        cand_next
    };

    let det = &v1.0 * &v2.1 - &v1.1 * &v2.0;
    if det == -&n_int {
        v2 = (-v2.0, -v2.1);
    }
    assert_eq!(&v1.0 * &v2.1 - &v1.1 * &v2.0, n_int);
    assert_eq!(
        mod_bigint(&(&v1.0 + &v1.1 * BigInt::from(lambda.clone())), n),
        BigUint::ZERO
    );
    assert_eq!(
        mod_bigint(&(&v2.0 + &v2.1 * BigInt::from(lambda.clone())), n),
        BigUint::ZERO
    );
    (v1, v2)
}

/// Certify in exact `BigInt` arithmetic (no floating-point approximations) that for
/// shift `S = 2^s_bits`, half-shift `H = S / 2`, and bound `L = 2^l_bits`:
///
/// `n * |S * t - g1 * a - g2 * b| + H * |a| + H * |b| < S * L`
///
/// holds for both coordinates `(t=1, a=a1, b=a2)` and `(t=0, a=b1, b=b2)`, with `2 * L < n`.
/// By the triangle inequality on
/// `S * (k*t - u*a - v*b) = k*(S*t - g1*a - g2*b) + (k*g1 - S*u)*a + (k*g2 - S*v)*b`
/// where `-H <= k*g_i - S*u_i <= H` for `u_i = floor((k*g_i + H)/S)`, this algebraically proves
/// `|k1| < L`, `|k2| < L`, and exact centering recovery for **every** integer `0 <= k < n`
/// (adapted from the integer budget certificate in `mjamiv`'s `ReciprocalSplit`).
fn certify_glv_reciprocal_budget(
    n: &BigUint,
    lambda: &BigUint,
    v1: &(BigInt, BigInt),
    v2: &(BigInt, BigInt),
    s_bits: usize,
    l_bits: usize,
) -> (BigUint, BigUint) {
    let (a1, b1) = v1;
    let (a2, b2) = v2;
    assert!(b1.sign() == num_bigint::Sign::Minus && b2.sign() == num_bigint::Sign::Plus);

    let n_int = BigInt::from(n.clone());
    let lam_int = BigInt::from(lambda.clone());
    assert_eq!(mod_bigint(&(a1 + b1 * &lam_int), n), BigUint::ZERO);
    assert_eq!(mod_bigint(&(a2 + b2 * &lam_int), n), BigUint::ZERO);

    let g1 = ((b2.magnitude() << s_bits) + (n >> 1u32)) / n;
    let g2 = ((b1.magnitude() << s_bits) + (n >> 1u32)) / n;
    let g1_int = BigInt::from(g1.clone());
    let g2_int = BigInt::from(g2.clone());

    let s = BigInt::from(1u32) << s_bits;
    let h = BigInt::from(1u32) << (s_bits - 1);
    let l = BigInt::from(1u32) << l_bits;
    assert!(&l * 2u32 < n_int, "centering requires 2*L < n");

    let abs_int = |z: &BigInt| BigInt::from(z.magnitude().clone());
    let budget_x =
        &n_int * abs_int(&(&s - &g1_int * a1 - &g2_int * a2)) + &h * abs_int(a1) + &h * abs_int(a2);
    let budget_y =
        &n_int * abs_int(&(-&g1_int * b1 - &g2_int * b2)) + &h * abs_int(b1) + &h * abs_int(b2);

    assert!(
        budget_x < &s * &l,
        "GLV x-coordinate budget certificate failed: {budget_x} >= {}",
        &s * &l
    );
    assert!(
        budget_y < &s * &l,
        "GLV y-coordinate budget certificate failed: {budget_y} >= {}",
        &s * &l
    );
    (g1, g2)
}

/// Deterministic scalars right on the `floor((k * g + H) / S)` rounding cliffs `(first - 1, first, first + 1)`
/// where `first = ceil((q * S - H) / g)` for both `g1` and `g2`, guarded to `0 <= k < n`.
fn rounding_boundary_scalars(
    n: &BigUint,
    g1: &BigUint,
    g2: &BigUint,
    s_bits: usize,
) -> Vec<BigUint> {
    let s = BigUint::from(1u32) << s_bits;
    let h = BigUint::from(1u32) << (s_bits - 1);
    let n_minus_1 = n - 1u32;
    let mut out = Vec::new();

    for g in [g1, g2] {
        let last = (&n_minus_1 * g + &h) / &s;
        let quotients = [
            BigUint::from(1u32),
            BigUint::from(2u32),
            BigUint::from(3u32),
            &last >> 2u32,
            &last >> 1u32,
            (&last * 3u32) >> 2u32,
            &last - 1u32,
            last,
        ];
        for q in quotients {
            if q == BigUint::ZERO {
                continue;
            }
            let first = (&q * &s - &h + g - 1u32) / g;
            if first > BigUint::ZERO && &first - 1u32 < *n {
                out.push(&first - 1u32);
            }
            if first < *n {
                out.push(first.clone());
            }
            let plus_one = &first + 1u32;
            if plus_one < *n {
                out.push(plus_one);
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Core algebraic/window edge scalars used for full 6-way EC scalar-mul cross-checks,
/// plus long bit-run scalars used for fast GLV split-bound and witness checks.
fn algebraic_edge_scalars(width: usize, n: &BigUint, lambda: &BigUint) -> Vec<BigUint> {
    let one = BigUint::from(1u32);
    let half_bound = &one << (width / 2);
    vec![
        BigUint::ZERO,
        one.clone(),
        BigUint::from(2u32),
        BigUint::from(3u32),
        BigUint::from(15u32),
        BigUint::from(16u32),
        BigUint::from(17u32),
        n - 1u32,
        n - 2u32,
        n >> 1u32,
        (n >> 1u32) + 1u32,
        lambda.clone(),
        (lambda * lambda) % n,
        n - lambda,
        &half_bound - 1u32,
        half_bound.clone(),
        &half_bound + 1u32,
        ((&one << (width - 17)) - 1u32) % n,
        (&one << (width - 31)) % n,
    ]
}

fn bit_run_scalars(width: usize, n: &BigUint) -> Vec<BigUint> {
    let one = BigUint::from(1u32);
    let mut out = Vec::new();
    for run in (1..width).step_by(19) {
        let ones = (&one << run) - 1u32;
        out.push(&ones % n);
        out.push((n - (&ones % n)) % n);
        out.push((&one << run) % n);
    }
    out
}

fn expected_glv_witnesses(
    k_big: &BigUint,
    v1: &(BigInt, BigInt),
    v2: &(BigInt, BigInt),
    g1: &BigUint,
    g2: &BigUint,
    s_bits: usize,
) -> (BigInt, BigInt) {
    let h = BigUint::from(1u32) << (s_bits - 1);
    let u = BigInt::from((k_big * g1 + &h) >> s_bits);
    let v = BigInt::from((k_big * g2 + &h) >> s_bits);
    let x = BigInt::from(k_big.clone()) - &u * &v1.0 - &v * &v2.0;
    let y = -&u * &v1.1 - &v * &v2.1;
    (x, y)
}

#[cfg(feature = "finney")]
fn check_glv384_scalar(
    k_big: &BigUint,
    n: &BigUint,
    lambda: &BigUint,
    exact_witness: Option<(&BigInt, &BigInt)>,
) {
    let half_bound = BigUint::from(1u32) << 192;
    let k = finney384::Scalar::from_repr(big_to_be::<48>(k_big).into()).unwrap();
    let split = finney384::split_scalar_glv(&k);

    let k1_mag = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k1.to_be_bytes()));
    let k2_mag = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k2.to_be_bytes()));
    assert!(
        k1_mag < half_bound,
        "Finney-384 |k1| = {k1_mag:#x} >= 2^192"
    );
    assert!(
        k2_mag < half_bound,
        "Finney-384 |k2| = {k2_mag:#x} >= 2^192"
    );

    if k1_mag == BigUint::ZERO {
        assert!(!bool::from(split.k1_neg));
    }
    if k2_mag == BigUint::ZERO {
        assert!(!bool::from(split.k2_neg));
    }

    let s1 = if bool::from(split.k1_neg) {
        -BigInt::from(k1_mag)
    } else {
        BigInt::from(k1_mag)
    };
    let s2 = if bool::from(split.k2_neg) {
        -BigInt::from(k2_mag)
    } else {
        BigInt::from(k2_mag)
    };
    if let Some((want_x, want_y)) = exact_witness {
        assert_eq!(
            &s1, want_x,
            "Finney-384 exact k1 witness mismatch at k={k_big:#x}"
        );
        assert_eq!(
            &s2, want_y,
            "Finney-384 exact k2 witness mismatch at k={k_big:#x}"
        );
    }
    let recon = mod_bigint(&(s1 + s2 * BigInt::from(lambda.clone())), n);
    assert_eq!(&recon, k_big, "Finney-384 GLV reconstruction mismatch");
}

#[cfg(feature = "finney")]
fn check_glv512_scalar(
    k_big: &BigUint,
    n: &BigUint,
    lambda: &BigUint,
    exact_witness: Option<(&BigInt, &BigInt)>,
) {
    let half_bound = BigUint::from(1u32) << 256;
    let k = finney512::Scalar::from_repr(big_to_be::<64>(k_big).into()).unwrap();
    let split = finney512::split_scalar_glv(&k);

    let k1_mag = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k1.to_be_bytes()));
    let k2_mag = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k2.to_be_bytes()));
    assert!(
        k1_mag < half_bound,
        "Finney-512 |k1| = {k1_mag:#x} >= 2^256"
    );
    assert!(
        k2_mag < half_bound,
        "Finney-512 |k2| = {k2_mag:#x} >= 2^256"
    );

    if k1_mag == BigUint::ZERO {
        assert!(!bool::from(split.k1_neg));
    }
    if k2_mag == BigUint::ZERO {
        assert!(!bool::from(split.k2_neg));
    }

    let s1 = if bool::from(split.k1_neg) {
        -BigInt::from(k1_mag)
    } else {
        BigInt::from(k1_mag)
    };
    let s2 = if bool::from(split.k2_neg) {
        -BigInt::from(k2_mag)
    } else {
        BigInt::from(k2_mag)
    };
    if let Some((want_x, want_y)) = exact_witness {
        assert_eq!(
            &s1, want_x,
            "Finney-512 exact k1 witness mismatch at k={k_big:#x}"
        );
        assert_eq!(
            &s2, want_y,
            "Finney-512 exact k2 witness mismatch at k={k_big:#x}"
        );
    }
    let recon = mod_bigint(&(s1 + s2 * BigInt::from(lambda.clone())), n);
    assert_eq!(&recon, k_big, "Finney-512 GLV reconstruction mismatch");
}

#[test]
fn linear_combination_accepts_empty_arrays_and_slices() {
    macro_rules! check {
        ($curve:ident) => {{
            use finneycurves::$curve::{ProjectivePoint, Scalar, lincomb};
            let empty: [(ProjectivePoint, Scalar); 0] = [];
            assert_eq!(lincomb(&empty), ProjectivePoint::IDENTITY);
            assert_eq!(lincomb(empty.as_slice()), ProjectivePoint::IDENTITY);
            let g = ProjectivePoint::GENERATOR;
            let terms = [(g, Scalar::from_u64(2)), (-g, Scalar::ONE)];
            assert_eq!(lincomb(&terms), g);
            assert_eq!(lincomb(terms.as_slice()), g);
        }};
    }
    check!(secp384k1);
    check!(secp512k1);
    #[cfg(feature = "finney")]
    {
        check!(finney384);
        check!(finney512);
    }
}

#[cfg(feature = "finney")]
#[test]
fn verify_finney_glv_basis_and_edge_scalar_bounds_and_mul_agreement() {
    // 1. Finney-384
    {
        let p = parse_hex(FINNEY_384_PARAMS.p_hex);
        let n = parse_hex(FINNEY_384_PARAMS.n_hex);
        let lambda = parse_hex(FINNEY_384_PARAMS.lambda_hex);
        let (v1, v2) = derive_glv_basis_euclid(&n, &lambda);
        assert!(v1.0.magnitude().bits() <= 192 && v2.1.magnitude().bits() <= 193);
        let (g1, g2) = certify_glv_reciprocal_budget(&n, &lambda, &v1, &v2, 575, 192);

        let boundaries = rounding_boundary_scalars(&n, &g1, &g2, 575);
        assert!(boundaries.len() >= 40);
        let alg_edges = algebraic_edge_scalars(384, &n, &lambda);
        let runs = bit_run_scalars(384, &n);

        // Verify exact integer GLV witnesses across all rounding cliffs, bit runs, and edge scalars.
        for k_big in boundaries.iter().chain(alg_edges.iter()).chain(runs.iter()) {
            let (wx, wy) = expected_glv_witnesses(k_big, &v1, &v2, &g1, &g2, 575);
            check_glv384_scalar(k_big, &n, &lambda, Some((&wx, &wy)));
        }

        let ref_curve = RefCurve::new(p, BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_384_PARAMS.gx_hex),
            y: parse_hex(FINNEY_384_PARAMS.gy_hex),
        };
        let g = finney384::ProjectivePoint::GENERATOR;

        // 6-way EC scalar multiplication cross-check on algebraic edges + selected rounding cliffs.
        for k_big in alg_edges.iter().chain(boundaries.iter().step_by(8)) {
            let k = finney384::Scalar::from_repr(big_to_be::<48>(k_big).into()).unwrap();
            let expected = ref_curve.scalar_mul(k_big, &ref_g);

            let r_base_ct = finney384::mul_base_ct(&k);
            let r_var_ct = finney384::mul_ct(&g, &k);
            let r_primeorder_ct = g * k;
            let r_base_vt = finney384::ProjectivePoint::mul_by_generator_vartime(&k);
            let r_strauss_b = finney384::double_mul_vartime(
                &finney384::Scalar::ZERO,
                &finney384::ProjectivePoint::IDENTITY,
                &k,
            );
            let r_strauss_a = finney384::double_mul_vartime(&k, &g, &finney384::Scalar::ZERO);

            assert_eq!(aff384_to_ref(&r_base_ct.to_affine()), expected);
            assert_eq!(r_var_ct, r_base_ct);
            assert_eq!(r_primeorder_ct, r_base_ct);
            assert_eq!(r_base_vt, r_base_ct);
            assert_eq!(r_strauss_b, r_base_ct);
            assert_eq!(r_strauss_a, r_base_ct);
        }

        // Degenerate/colliding 4-stream Strauss combinations: P = G, -G, phi(G), cancellations,
        // and multi-bit mid-loop Jacobian `H == 0` collisions (`P == Q` and `P == -Q`).
        let one = finney384::Scalar::ONE;
        let neg_one = -one;
        let lam = finney384::LAMBDA;
        let phi_g = finney384::endomorphism_projective(&g);
        let multi = finney384::Scalar::from_u64(0x0135_79bd_f246_8ace);
        assert_eq!(
            finney384::double_mul_vartime(&one, &g, &neg_one),
            finney384::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney384::double_mul_vartime(&one, &phi_g, &(-lam)),
            finney384::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney384::double_mul_vartime(&lam, &g, &lam),
            finney384::mul_base_ct(&(lam + lam))
        );
        assert_eq!(
            finney384::double_mul_affine_vartime(&multi, &finney384::GENERATOR, &multi),
            finney384::mul_base_ct(&(multi + multi))
        );
        assert_eq!(
            finney384::double_mul_affine_vartime(&multi, &finney384::GENERATOR, &(-multi)),
            finney384::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney384::double_mul_affine_vartime(&multi, &finney384::AffinePoint::IDENTITY, &lam),
            finney384::mul_base_ct(&lam)
        );
    }

    // 2. Finney-512
    {
        let p = parse_hex(FINNEY_512_PARAMS.p_hex);
        let n = parse_hex(FINNEY_512_PARAMS.n_hex);
        let lambda = parse_hex(FINNEY_512_PARAMS.lambda_hex);
        let (v1, v2) = derive_glv_basis_euclid(&n, &lambda);
        assert!(v1.1.magnitude().bits() <= 256 && v2.0.magnitude().bits() <= 257);
        let (g1, g2) = certify_glv_reciprocal_budget(&n, &lambda, &v1, &v2, 768, 256);

        let boundaries = rounding_boundary_scalars(&n, &g1, &g2, 768);
        assert!(boundaries.len() >= 40);
        let alg_edges = algebraic_edge_scalars(512, &n, &lambda);
        let runs = bit_run_scalars(512, &n);

        for k_big in boundaries.iter().chain(alg_edges.iter()).chain(runs.iter()) {
            let (wx, wy) = expected_glv_witnesses(k_big, &v1, &v2, &g1, &g2, 768);
            check_glv512_scalar(k_big, &n, &lambda, Some((&wx, &wy)));
        }

        let ref_curve = RefCurve::new(p, BigUint::from(7u32));
        let ref_g = RefPoint::Affine {
            x: parse_hex(FINNEY_512_PARAMS.gx_hex),
            y: parse_hex(FINNEY_512_PARAMS.gy_hex),
        };
        let g = finney512::ProjectivePoint::GENERATOR;

        for k_big in alg_edges.iter().chain(boundaries.iter().step_by(8)) {
            let k = finney512::Scalar::from_repr(big_to_be::<64>(k_big).into()).unwrap();
            let expected = ref_curve.scalar_mul(k_big, &ref_g);

            let r_base_ct = finney512::mul_base_ct(&k);
            let r_var_ct = finney512::mul_ct(&g, &k);
            let r_primeorder_ct = g * k;
            let r_base_vt = finney512::ProjectivePoint::mul_by_generator_vartime(&k);
            let r_strauss_b = finney512::double_mul_vartime(
                &finney512::Scalar::ZERO,
                &finney512::ProjectivePoint::IDENTITY,
                &k,
            );
            let r_strauss_a = finney512::double_mul_vartime(&k, &g, &finney512::Scalar::ZERO);

            assert_eq!(aff512_to_ref(&r_base_ct.to_affine()), expected);
            assert_eq!(r_var_ct, r_base_ct);
            assert_eq!(r_primeorder_ct, r_base_ct);
            assert_eq!(r_base_vt, r_base_ct);
            assert_eq!(r_strauss_b, r_base_ct);
            assert_eq!(r_strauss_a, r_base_ct);
        }

        let one = finney512::Scalar::ONE;
        let neg_one = -one;
        let lam = finney512::LAMBDA;
        let phi_g = finney512::endomorphism_projective(&g);
        let multi = finney512::Scalar::from_u64(0x0135_79bd_f246_8ace);
        assert_eq!(
            finney512::double_mul_vartime(&one, &g, &neg_one),
            finney512::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney512::double_mul_vartime(&one, &phi_g, &(-lam)),
            finney512::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney512::double_mul_vartime(&lam, &g, &lam),
            finney512::mul_base_ct(&(lam + lam))
        );
        assert_eq!(
            finney512::double_mul_affine_vartime(&multi, &finney512::GENERATOR, &multi),
            finney512::mul_base_ct(&(multi + multi))
        );
        assert_eq!(
            finney512::double_mul_affine_vartime(&multi, &finney512::GENERATOR, &(-multi)),
            finney512::ProjectivePoint::IDENTITY
        );
        assert_eq!(
            finney512::double_mul_affine_vartime(&multi, &finney512::AffinePoint::IDENTITY, &lam),
            finney512::mul_base_ct(&lam)
        );
    }
}

#[cfg(feature = "finney")]
#[test]
fn finney_point_encoding_roundtrips_and_mandatory_validation_rejections() {
    // 1. Finney-384
    {
        let p = parse_hex(FINNEY_384_PARAMS.p_hex);
        let g = finney384::GENERATOR;
        let id = finney384::AffinePoint::IDENTITY;

        // Identity handling: fixed-width compressed & x-only encoders reject IDENTITY,
        // whereas variable-length Sec1Point encodes IDENTITY as 1-byte [0x00].
        assert!(bool::from(finney384::encode_compressed(&id).is_none()));
        assert!(bool::from(finney384::encode_xonly(&id).is_none()));
        let sec1_id = id.to_sec1_point(true);
        assert_eq!(sec1_id.as_bytes(), &[0x00]);
        assert_eq!(
            finney384::AffinePoint::from_sec1_point(&sec1_id).unwrap(),
            id
        );

        // Generator G on Finney-384 has odd Gy -> SEC1 tag 0x03, x-only lift returns -G (even y).
        let comp_g = finney384::encode_compressed(&g).unwrap();
        assert_eq!(comp_g[0], 0x03);
        assert_eq!(finney384::decode_compressed(&comp_g).unwrap(), g);

        let comp_neg_g = finney384::encode_compressed(&(-g)).unwrap();
        assert_eq!(comp_neg_g[0], 0x02);
        assert_eq!(finney384::decode_compressed(&comp_neg_g).unwrap(), -g);

        let xonly_g = finney384::encode_xonly(&g).unwrap();
        let lifted_g = finney384::decode_xonly(&xonly_g).unwrap();
        assert!(!bool::from(lifted_g.y_is_odd()));
        assert_eq!(lifted_g, -g);

        // Reject invalid SEC1 tags even with valid x = Gx.
        for bad_tag in [0x00u8, 0x01, 0x04, 0x06, 0x07, 0xff] {
            let mut bad = comp_g;
            bad[0] = bad_tag;
            assert!(bool::from(finney384::decode_compressed(&bad).is_none()));
        }

        // Reject non-canonical x >= p (specifically x = p and x = p + 1 where (p + 1) mod p == Gx == 1!).
        for bad_x in [&p, &(&p + 1u32), &((BigUint::from(1u32) << 384) - 1u32)] {
            let xb = big_to_be::<48>(bad_x);
            assert!(bool::from(finney384::decode_xonly(&xb).is_none()));
            let mut comp = [0u8; 49];
            comp[0] = 0x03;
            comp[1..].copy_from_slice(&xb);
            assert!(bool::from(finney384::decode_compressed(&comp).is_none()));
        }

        // Reject off-curve x values (points on the quadratic twist where x^3 + 7 is non-square).
        let mut twist_checked = 0;
        for cand_x in 2u32..30 {
            let cx = BigUint::from(cand_x);
            let rhs = (&cx * &cx * &cx + 7u32) % &p;
            if mod_sqrt_3mod4(&rhs, &p).is_none() {
                let xb = big_to_be::<48>(&cx);
                assert!(bool::from(finney384::decode_xonly(&xb).is_none()));
                for tag in [0x02u8, 0x03] {
                    let mut comp = [0u8; 49];
                    comp[0] = tag;
                    comp[1..].copy_from_slice(&xb);
                    assert!(bool::from(finney384::decode_compressed(&comp).is_none()));
                }
                twist_checked += 1;
            }
        }
        assert!(twist_checked >= 5);
    }

    // 2. Finney-512
    {
        let p = parse_hex(FINNEY_512_PARAMS.p_hex);
        let g = finney512::GENERATOR;
        let id = finney512::AffinePoint::IDENTITY;

        assert!(bool::from(finney512::encode_compressed(&id).is_none()));
        assert!(bool::from(finney512::encode_xonly(&id).is_none()));

        // Generator G on Finney-512 has even Gy -> SEC1 tag 0x02, x-only lift returns +G.
        let comp_g = finney512::encode_compressed(&g).unwrap();
        assert_eq!(comp_g[0], 0x02);
        assert_eq!(finney512::decode_compressed(&comp_g).unwrap(), g);

        let comp_neg_g = finney512::encode_compressed(&(-g)).unwrap();
        assert_eq!(comp_neg_g[0], 0x03);
        assert_eq!(finney512::decode_compressed(&comp_neg_g).unwrap(), -g);

        let xonly_g = finney512::encode_xonly(&g).unwrap();
        let lifted_g = finney512::decode_xonly(&xonly_g).unwrap();
        assert!(!bool::from(lifted_g.y_is_odd()));
        assert_eq!(lifted_g, g);

        for bad_tag in [0x00u8, 0x01, 0x04, 0x06, 0x07, 0xff] {
            let mut bad = comp_g;
            bad[0] = bad_tag;
            assert!(bool::from(finney512::decode_compressed(&bad).is_none()));
        }

        // Reject non-canonical x >= p (specifically x = p and x = p + 2 where (p + 2) mod p == Gx == 2!).
        for bad_x in [&p, &(&p + 2u32), &((BigUint::from(1u32) << 512) - 1u32)] {
            let xb = big_to_be::<64>(bad_x);
            assert!(bool::from(finney512::decode_xonly(&xb).is_none()));
            let mut comp = [0u8; 65];
            comp[0] = 0x02;
            comp[1..].copy_from_slice(&xb);
            assert!(bool::from(finney512::decode_compressed(&comp).is_none()));
        }

        // x = 1 is specifically NOT on Finney-512 (p == 3 mod 8 -> 1^3 + 7 = 8 is non-square).
        let x_one = big_to_be::<64>(&BigUint::from(1u32));
        assert!(bool::from(finney512::decode_xonly(&x_one).is_none()));
        for tag in [0x02u8, 0x03] {
            let mut comp = [0u8; 65];
            comp[0] = tag;
            comp[1..].copy_from_slice(&x_one);
            assert!(bool::from(finney512::decode_compressed(&comp).is_none()));
        }
    }
}

/// The generic RustCrypto SEC 1 parsers (`AffinePoint::from_sec1_point`,
/// `PublicKey::from_sec1_bytes`) accept several encodings of the same point. That behaviour
/// comes from `primeorder` / `sec1` and cannot be narrowed from this crate, so the exact
/// accepted set is pinned here: a dependency upgrade that widens it fails this test. The
/// strict fixed-width decoder used by every protocol in this crate accepts `0x02` / `0x03` only.
macro_rules! sec1_acceptance_test {
    ($name:ident, $m:ident, $len:literal, $p_hex:expr) => {
        #[test]
        fn $name() {
            use finneycurves::$m::{
                AffinePoint, GENERATOR, PublicKey, Sec1Point, decode_compressed,
            };
            const N: usize = $len;

            // The three ways an encoded point can enter the library.
            let parse_point = |bytes: &[u8]| -> Option<AffinePoint> {
                let encoded = Sec1Point::from_bytes(bytes).ok()?;
                AffinePoint::from_sec1_point(&encoded).into_option()
            };
            let parse_key = |bytes: &[u8]| -> Option<AffinePoint> {
                PublicKey::from_sec1_bytes(bytes)
                    .ok()
                    .map(|key| *key.as_affine())
            };
            let parse_strict = |bytes: &[u8]| -> Option<AffinePoint> {
                let fixed = <&[u8; N + 1]>::try_from(bytes).ok()?;
                decode_compressed(fixed).into_option()
            };
            let cat = |tag: u8, parts: &[&[u8]]| -> Vec<u8> {
                let mut out = vec![tag];
                for part in parts {
                    out.extend_from_slice(part);
                }
                out
            };

            let p = parse_hex($p_hex);
            let g = GENERATOR;
            let id = AffinePoint::IDENTITY;
            let (x, y, neg_y) = (g.x(), g.y(), (-g).y());
            let (x, y, neg_y) = (x.as_slice(), y.as_slice(), neg_y.as_slice());
            let g_tag = 0x02 + u8::from(bool::from(g.y_is_odd()));
            let neg_g_tag = g_tag ^ 1;
            // SEC 1 "compact" form (tag 0x05) denotes the point whose `y` is the smaller of
            // `y` and `p - y`, so it names exactly one of `G` and `-G`.
            let compact = if y < neg_y { g } else { -g };

            // (encoding, generic point parser, generic key parser, strict decoder)
            type Case<'a> = (
                &'a str,
                Vec<u8>,
                Option<AffinePoint>,
                Option<AffinePoint>,
                Option<AffinePoint>,
            );
            let accepted: Vec<Case<'_>> = vec![
                ("identity", vec![0x00], Some(id), None, None),
                ("compressed G", cat(g_tag, &[x]), Some(g), Some(g), Some(g)),
                (
                    "compressed -G",
                    cat(neg_g_tag, &[x]),
                    Some(-g),
                    Some(-g),
                    Some(-g),
                ),
                ("uncompressed G", cat(0x04, &[x, y]), Some(g), Some(g), None),
                (
                    "uncompressed -G",
                    cat(0x04, &[x, neg_y]),
                    Some(-g),
                    Some(-g),
                    None,
                ),
                (
                    "compact",
                    cat(0x05, &[x]),
                    Some(compact),
                    Some(compact),
                    None,
                ),
            ];
            for (what, bytes, point, key, strict) in &accepted {
                assert_eq!(
                    parse_point(bytes),
                    *point,
                    "{what}: AffinePoint::from_sec1_point"
                );
                assert_eq!(parse_key(bytes), *key, "{what}: PublicKey::from_sec1_bytes");
                assert_eq!(parse_strict(bytes), *strict, "{what}: decode_compressed");
            }

            // `x_small + p < 2^(8*N)` would alias an on-curve `x_small` if a parser reduced
            // instead of rejecting (`x_small = Gx = 1` on Finney-384, `Gx = 2` on Finney-512,
            // and the smallest positive on-curve `x` on NUMS-generator curves).
            let alias_pt = (1u32..)
                .find_map(|cx| {
                    finneycurves::$m::decode_xonly(&big_to_be::<N>(&BigUint::from(cx)))
                        .into_option()
                })
                .unwrap();
            let alias_y = alias_pt.y();
            let x_alias = big_to_be::<N>(&(BigUint::from_bytes_be(alias_pt.x().as_slice()) + &p));
            let all_ones = [0xffu8; N];
            let zero = [0u8; N];
            let mut y_plus_one = y.to_vec();
            y_plus_one[N - 1] ^= 1;
            // Smallest `x` on the quadratic twist: `x^3 + b` is a non-residue.
            let b_eq = BigUint::from_bytes_be(finneycurves::$m::EQUATION_B.to_bytes().as_slice());
            let twist_x = (2u32..)
                .map(BigUint::from)
                .find(|cx| mod_sqrt_3mod4(&((cx * cx * cx + &b_eq) % &p), &p).is_none())
                .map(|cx| big_to_be::<N>(&cx))
                .unwrap();

            let mut rejected: Vec<(&str, Vec<u8>)> = vec![
                ("empty input", vec![]),
                ("identity with a trailing byte", vec![0x00, 0x00]),
                ("identity tag at compressed length", cat(0x00, &[x])),
                ("hybrid even (0x06)", cat(0x06, &[x, y])),
                ("hybrid odd (0x07)", cat(0x07, &[x, y])),
                ("hybrid even (0x06), -G", cat(0x06, &[x, neg_y])),
                ("hybrid odd (0x07), -G", cat(0x07, &[x, neg_y])),
                ("tag 0x01", cat(0x01, &[x])),
                ("tag 0x08", cat(0x08, &[x])),
                ("tag 0xff", cat(0xff, &[x])),
                ("compressed tag at uncompressed length", cat(g_tag, &[x, y])),
                ("uncompressed tag at compressed length", cat(0x04, &[x])),
                ("compact tag at uncompressed length", cat(0x05, &[x, y])),
                ("compressed, one byte short", cat(g_tag, &[&x[1..]])),
                ("compressed, one byte long", cat(g_tag, &[x, &[0]])),
                ("uncompressed, one byte short", cat(0x04, &[x, &y[1..]])),
                ("uncompressed, one byte long", cat(0x04, &[x, y, &[0]])),
                ("uncompressed, y off by one", cat(0x04, &[x, &y_plus_one])),
                ("uncompressed (0, 0)", cat(0x04, &[&zero, &zero])),
                ("uncompressed, y = 2^k - 1", cat(0x04, &[x, &all_ones])),
                ("compressed, x = Gx + p", cat(g_tag, &[&x_alias])),
                (
                    "compressed, x = Gx + p, other parity",
                    cat(neg_g_tag, &[&x_alias]),
                ),
                ("compact, x = Gx + p", cat(0x05, &[&x_alias])),
                (
                    "uncompressed, x = Gx + p",
                    cat(0x04, &[&x_alias, alias_y.as_slice()]),
                ),
                ("compressed, x = 2^k - 1", cat(0x02, &[&all_ones])),
                ("compact, x = 2^k - 1", cat(0x05, &[&all_ones])),
                ("compressed even, x on the twist", cat(0x02, &[&twist_x])),
                ("compressed odd, x on the twist", cat(0x03, &[&twist_x])),
                ("compact, x on the twist", cat(0x05, &[&twist_x])),
            ];
            // Every other tag byte is rejected at every length a parser could accept.
            for tag in 0u8..=255 {
                if !matches!(tag, 0x00 | 0x02..=0x05) {
                    rejected.push(("unassigned tag, compressed length", cat(tag, &[x])));
                    rejected.push(("unassigned tag, uncompressed length", cat(tag, &[x, y])));
                }
            }
            for (what, bytes) in &rejected {
                assert_eq!(
                    parse_point(bytes),
                    None,
                    "{what}: AffinePoint::from_sec1_point"
                );
                assert_eq!(parse_key(bytes), None, "{what}: PublicKey::from_sec1_bytes");
                assert_eq!(parse_strict(bytes), None, "{what}: decode_compressed");
            }

            // Summary of the table above, as counts: the generic key parser has three byte
            // strings for the compact-form point and two for its negation; the strict decoder
            // has exactly one per point.
            let encodings_of =
                |target: AffinePoint, parser: &dyn Fn(&[u8]) -> Option<AffinePoint>| {
                    accepted
                        .iter()
                        .filter(|case| parser(&case.1) == Some(target))
                        .count()
                };
            assert_eq!(encodings_of(compact, &parse_key), 3);
            assert_eq!(encodings_of(-compact, &parse_key), 2);
            assert_eq!(encodings_of(g, &parse_strict), 1);
            assert_eq!(encodings_of(-g, &parse_strict), 1);
            assert_eq!(
                finneycurves::$m::encode_compact(&AffinePoint::IDENTITY),
                None
            );
            assert_eq!(finneycurves::$m::encode_compact(&-compact), None);
            assert_eq!(
                finneycurves::$m::encode_compact(&compact)
                    .unwrap()
                    .as_bytes(),
                cat(0x05, &[x])
            );
        }
    };
}

sec1_acceptance_test!(
    secp384k1_generic_sec1_parsers_accept_exactly_the_pinned_encodings,
    secp384k1,
    48,
    SECP384K1_PARAMS.p_hex
);
sec1_acceptance_test!(
    secp512k1_generic_sec1_parsers_accept_exactly_the_pinned_encodings,
    secp512k1,
    64,
    SECP512K1_PARAMS.p_hex
);

#[cfg(feature = "finney")]
sec1_acceptance_test!(
    finney384_generic_sec1_parsers_accept_exactly_the_pinned_encodings,
    finney384,
    48,
    FINNEY_384_PARAMS.p_hex
);
#[cfg(feature = "finney")]
sec1_acceptance_test!(
    finney512_generic_sec1_parsers_accept_exactly_the_pinned_encodings,
    finney512,
    64,
    FINNEY_512_PARAMS.p_hex
);

mod secp_glv_and_encoding_tests {
    use super::*;

    fn aff_s384_to_ref(pt: &secp384k1::AffinePoint) -> RefPoint {
        if bool::from(pt.is_identity()) {
            RefPoint::Infinity
        } else {
            RefPoint::Affine {
                x: BigUint::from_bytes_be(pt.x().as_slice()),
                y: BigUint::from_bytes_be(pt.y().as_slice()),
            }
        }
    }

    fn aff_s512_to_ref(pt: &secp512k1::AffinePoint) -> RefPoint {
        if bool::from(pt.is_identity()) {
            RefPoint::Infinity
        } else {
            RefPoint::Affine {
                x: BigUint::from_bytes_be(pt.x().as_slice()),
                y: BigUint::from_bytes_be(pt.y().as_slice()),
            }
        }
    }

    fn check_secp384k1_glv_scalar(
        k_big: &BigUint,
        n: &BigUint,
        lambda: &BigUint,
        exact_witness: Option<(&BigInt, &BigInt)>,
    ) {
        let half_bound = BigUint::from(1u32) << 192;
        let k = secp384k1::Scalar::from_repr(big_to_be::<48>(k_big).into()).unwrap();
        let split = secp384k1::split_scalar_glv(&k);
        let k1_mag = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k1.to_be_bytes()));
        let k2_mag = BigUint::from_bytes_be(&<[u8; 48]>::from(split.k2.to_be_bytes()));
        assert!(k1_mag < half_bound, "secp384k1 |k1| >= 2^192");
        assert!(k2_mag < half_bound, "secp384k1 |k2| >= 2^192");
        if k1_mag == BigUint::ZERO {
            assert!(!bool::from(split.k1_neg));
        }
        if k2_mag == BigUint::ZERO {
            assert!(!bool::from(split.k2_neg));
        }
        let s1 = if bool::from(split.k1_neg) {
            -BigInt::from(k1_mag)
        } else {
            BigInt::from(k1_mag)
        };
        let s2 = if bool::from(split.k2_neg) {
            -BigInt::from(k2_mag)
        } else {
            BigInt::from(k2_mag)
        };
        if let Some((wx, wy)) = exact_witness {
            assert_eq!(&s1, wx);
            assert_eq!(&s2, wy);
        }
        let recon = mod_bigint(&(s1 + s2 * BigInt::from(lambda.clone())), n);
        assert_eq!(&recon, k_big);
    }

    fn check_secp512k1_glv_scalar(
        k_big: &BigUint,
        n: &BigUint,
        lambda: &BigUint,
        exact_witness: Option<(&BigInt, &BigInt)>,
    ) {
        let half_bound = BigUint::from(1u32) << 256;
        let k = secp512k1::Scalar::from_repr(big_to_be::<64>(k_big).into()).unwrap();
        let split = secp512k1::split_scalar_glv(&k);
        let k1_mag = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k1.to_be_bytes()));
        let k2_mag = BigUint::from_bytes_be(&<[u8; 64]>::from(split.k2.to_be_bytes()));
        assert!(k1_mag < half_bound, "secp512k1 |k1| >= 2^256");
        assert!(k2_mag < half_bound, "secp512k1 |k2| >= 2^256");
        if k1_mag == BigUint::ZERO {
            assert!(!bool::from(split.k1_neg));
        }
        if k2_mag == BigUint::ZERO {
            assert!(!bool::from(split.k2_neg));
        }
        let s1 = if bool::from(split.k1_neg) {
            -BigInt::from(k1_mag)
        } else {
            BigInt::from(k1_mag)
        };
        let s2 = if bool::from(split.k2_neg) {
            -BigInt::from(k2_mag)
        } else {
            BigInt::from(k2_mag)
        };
        if let Some((wx, wy)) = exact_witness {
            assert_eq!(&s1, wx);
            assert_eq!(&s2, wy);
        }
        let recon = mod_bigint(&(s1 + s2 * BigInt::from(lambda.clone())), n);
        assert_eq!(&recon, k_big);
    }

    #[test]
    fn verify_secp_glv_basis_and_edge_scalar_bounds_and_mul_agreement() {
        // 1. secp384k1 (word-aligned shift S = 576 = 384 + 192)
        {
            let p = parse_hex(SECP384K1_PARAMS.p_hex);
            let n = parse_hex(SECP384K1_PARAMS.n_hex);
            let lambda = parse_hex(SECP384K1_PARAMS.lambda_hex);
            let (v1, v2) = derive_glv_basis_euclid(&n, &lambda);
            let (g1, g2) = certify_glv_reciprocal_budget(&n, &lambda, &v1, &v2, 576, 192);
            assert!(g1.bits() <= 384 && g2.bits() <= 384);

            let boundaries = rounding_boundary_scalars(&n, &g1, &g2, 576);
            assert!(boundaries.len() >= 40);
            let alg_edges = algebraic_edge_scalars(384, &n, &lambda);
            let runs = bit_run_scalars(384, &n);

            for k_big in boundaries.iter().chain(alg_edges.iter()).chain(runs.iter()) {
                let (wx, wy) = expected_glv_witnesses(k_big, &v1, &v2, &g1, &g2, 576);
                check_secp384k1_glv_scalar(k_big, &n, &lambda, Some((&wx, &wy)));
            }

            let ref_curve = RefCurve::new(p, BigUint::from(10u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(SECP384K1_PARAMS.gx_hex),
                y: parse_hex(SECP384K1_PARAMS.gy_hex),
            };
            let g = secp384k1::ProjectivePoint::GENERATOR;

            for k_big in alg_edges.iter().chain(boundaries.iter().step_by(8)) {
                let k = secp384k1::Scalar::from_repr(big_to_be::<48>(k_big).into()).unwrap();
                let expected = ref_curve.scalar_mul(k_big, &ref_g);
                let r_base_ct = secp384k1::mul_base_ct(&k);
                assert_eq!(aff_s384_to_ref(&r_base_ct.to_affine()), expected);
                assert_eq!(secp384k1::mul_ct(&g, &k), r_base_ct);
                assert_eq!(g * k, r_base_ct);
                assert_eq!(
                    secp384k1::ProjectivePoint::mul_by_generator_vartime(&k),
                    r_base_ct
                );
                assert_eq!(
                    secp384k1::double_mul_vartime(
                        &secp384k1::Scalar::ZERO,
                        &secp384k1::ProjectivePoint::IDENTITY,
                        &k,
                    ),
                    r_base_ct
                );
                assert_eq!(
                    secp384k1::double_mul_vartime(&k, &g, &secp384k1::Scalar::ZERO),
                    r_base_ct
                );
            }

            let one = secp384k1::Scalar::ONE;
            let lam = secp384k1::LAMBDA;
            let phi_g = secp384k1::endomorphism_projective(&g);
            let multi = secp384k1::Scalar::from_u64(0x0135_79bd_f246_8ace);
            assert_eq!(
                secp384k1::double_mul_vartime(&one, &g, &(-one)),
                secp384k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp384k1::double_mul_vartime(&one, &phi_g, &(-lam)),
                secp384k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp384k1::double_mul_affine_vartime(&multi, &secp384k1::GENERATOR, &multi),
                secp384k1::mul_base_ct(&(multi + multi))
            );
            assert_eq!(
                secp384k1::double_mul_affine_vartime(&multi, &secp384k1::GENERATOR, &(-multi)),
                secp384k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp384k1::double_mul_affine_vartime(
                    &multi,
                    &secp384k1::AffinePoint::IDENTITY,
                    &lam
                ),
                secp384k1::mul_base_ct(&lam)
            );
        }

        // 2. secp512k1 (word-aligned shift S = 768 = 512 + 256, using hexagonal partner v2 = (a1 - b1, a1))
        {
            let p = parse_hex(SECP512K1_PARAMS.p_hex);
            let n = parse_hex(SECP512K1_PARAMS.n_hex);
            let lambda = parse_hex(SECP512K1_PARAMS.lambda_hex);
            let (v1, mut v2) = derive_glv_basis_euclid(&n, &lambda);
            // When Euclid returns `(-b1, a1 - b1)` with `b2 = a1 - b1` (257 bits), the unimodular
            // hexagonal partner `v1 + v2 = (a1 - b1, a1)` has `det(v1, v1 + v2) == n` and 256-bit
            // `b2 = a1 < n / 2^256`, keeping `g1` inside 512 bits at `S = 768`.
            if ((v2.1.magnitude() << 768usize) + (&n >> 1u32)) / &n >= (BigUint::from(1u32) << 512)
            {
                v2 = (&v1.0 + &v2.0, &v1.1 + &v2.1);
            }
            let (g1, g2) = certify_glv_reciprocal_budget(&n, &lambda, &v1, &v2, 768, 256);
            assert!(g1.bits() <= 512 && g2.bits() <= 512);

            let boundaries = rounding_boundary_scalars(&n, &g1, &g2, 768);
            assert!(boundaries.len() >= 40);
            let alg_edges = algebraic_edge_scalars(512, &n, &lambda);
            let runs = bit_run_scalars(512, &n);

            for k_big in boundaries.iter().chain(alg_edges.iter()).chain(runs.iter()) {
                let (wx, wy) = expected_glv_witnesses(k_big, &v1, &v2, &g1, &g2, 768);
                check_secp512k1_glv_scalar(k_big, &n, &lambda, Some((&wx, &wy)));
            }

            let ref_curve = RefCurve::new(p, BigUint::from(3u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(SECP512K1_PARAMS.gx_hex),
                y: parse_hex(SECP512K1_PARAMS.gy_hex),
            };
            let g = secp512k1::ProjectivePoint::GENERATOR;

            for k_big in alg_edges.iter().chain(boundaries.iter().step_by(8)) {
                let k = secp512k1::Scalar::from_repr(big_to_be::<64>(k_big).into()).unwrap();
                let expected = ref_curve.scalar_mul(k_big, &ref_g);
                let r_base_ct = secp512k1::mul_base_ct(&k);
                assert_eq!(aff_s512_to_ref(&r_base_ct.to_affine()), expected);
                assert_eq!(secp512k1::mul_ct(&g, &k), r_base_ct);
                assert_eq!(g * k, r_base_ct);
                assert_eq!(
                    secp512k1::ProjectivePoint::mul_by_generator_vartime(&k),
                    r_base_ct
                );
                assert_eq!(
                    secp512k1::double_mul_vartime(
                        &secp512k1::Scalar::ZERO,
                        &secp512k1::ProjectivePoint::IDENTITY,
                        &k,
                    ),
                    r_base_ct
                );
                assert_eq!(
                    secp512k1::double_mul_vartime(&k, &g, &secp512k1::Scalar::ZERO),
                    r_base_ct
                );
            }

            let one = secp512k1::Scalar::ONE;
            let lam = secp512k1::LAMBDA;
            let phi_g = secp512k1::endomorphism_projective(&g);
            let multi = secp512k1::Scalar::from_u64(0x0135_79bd_f246_8ace);
            assert_eq!(
                secp512k1::double_mul_vartime(&one, &g, &(-one)),
                secp512k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp512k1::double_mul_vartime(&one, &phi_g, &(-lam)),
                secp512k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp512k1::double_mul_affine_vartime(&multi, &secp512k1::GENERATOR, &multi),
                secp512k1::mul_base_ct(&(multi + multi))
            );
            assert_eq!(
                secp512k1::double_mul_affine_vartime(&multi, &secp512k1::GENERATOR, &(-multi)),
                secp512k1::ProjectivePoint::IDENTITY
            );
            assert_eq!(
                secp512k1::double_mul_affine_vartime(
                    &multi,
                    &secp512k1::AffinePoint::IDENTITY,
                    &lam
                ),
                secp512k1::mul_base_ct(&lam)
            );
        }
    }

    #[test]
    fn secp_point_encoding_roundtrips_and_mandatory_validation_rejections() {
        // 1. secp384k1 (even Gy -> SEC1 tag 0x02, x-only lift returns +G)
        {
            let p = parse_hex(SECP384K1_PARAMS.p_hex);
            let g = secp384k1::GENERATOR;
            let id = secp384k1::AffinePoint::IDENTITY;

            assert!(bool::from(secp384k1::encode_compressed(&id).is_none()));
            assert!(bool::from(secp384k1::encode_xonly(&id).is_none()));
            let sec1_id = id.to_sec1_point(true);
            assert_eq!(sec1_id.as_bytes(), &[0x00]);
            assert_eq!(
                secp384k1::AffinePoint::from_sec1_point(&sec1_id).unwrap(),
                id
            );

            let comp_g = secp384k1::encode_compressed(&g).unwrap();
            assert_eq!(comp_g[0], 0x02);
            assert_eq!(secp384k1::decode_compressed(&comp_g).unwrap(), g);

            let comp_neg_g = secp384k1::encode_compressed(&(-g)).unwrap();
            assert_eq!(comp_neg_g[0], 0x03);
            assert_eq!(secp384k1::decode_compressed(&comp_neg_g).unwrap(), -g);

            let xonly_g = secp384k1::encode_xonly(&g).unwrap();
            let lifted_g = secp384k1::decode_xonly(&xonly_g).unwrap();
            assert!(!bool::from(lifted_g.y_is_odd()));
            assert_eq!(lifted_g, g);

            for bad_tag in [0x00u8, 0x01, 0x04, 0x06, 0x07, 0xff] {
                let mut bad = comp_g;
                bad[0] = bad_tag;
                assert!(bool::from(secp384k1::decode_compressed(&bad).is_none()));
            }

            let small_x = (1u32..)
                .find(|&cx| {
                    bool::from(
                        secp384k1::decode_xonly(&big_to_be::<48>(&BigUint::from(cx))).is_some(),
                    )
                })
                .unwrap();
            for bad_x in [&p, &(&p + small_x), &((BigUint::from(1u32) << 384) - 1u32)] {
                let xb = big_to_be::<48>(bad_x);
                assert!(bool::from(secp384k1::decode_xonly(&xb).is_none()));
                let mut comp = [0u8; 49];
                comp[0] = 0x02;
                comp[1..].copy_from_slice(&xb);
                assert!(bool::from(secp384k1::decode_compressed(&comp).is_none()));
            }
        }

        // 2. secp512k1 (even Gy -> SEC1 tag 0x02, x-only lift returns +G)
        {
            let p = parse_hex(SECP512K1_PARAMS.p_hex);
            let g = secp512k1::GENERATOR;
            let id = secp512k1::AffinePoint::IDENTITY;

            assert!(bool::from(secp512k1::encode_compressed(&id).is_none()));
            assert!(bool::from(secp512k1::encode_xonly(&id).is_none()));

            let comp_g = secp512k1::encode_compressed(&g).unwrap();
            assert_eq!(comp_g[0], 0x02);
            assert_eq!(secp512k1::decode_compressed(&comp_g).unwrap(), g);

            let comp_neg_g = secp512k1::encode_compressed(&(-g)).unwrap();
            assert_eq!(comp_neg_g[0], 0x03);
            assert_eq!(secp512k1::decode_compressed(&comp_neg_g).unwrap(), -g);

            let xonly_g = secp384k1::encode_xonly(&secp384k1::GENERATOR).unwrap();
            let _ = xonly_g;
            let xonly_g512 = secp512k1::encode_xonly(&g).unwrap();
            let lifted_g = secp512k1::decode_xonly(&xonly_g512).unwrap();
            assert!(!bool::from(lifted_g.y_is_odd()));
            assert_eq!(lifted_g, g);

            for bad_tag in [0x00u8, 0x01, 0x04, 0x06, 0x07, 0xff] {
                let mut bad = comp_g;
                bad[0] = bad_tag;
                assert!(bool::from(secp512k1::decode_compressed(&bad).is_none()));
            }

            let small_x = (1u32..)
                .find(|&cx| {
                    bool::from(
                        secp512k1::decode_xonly(&big_to_be::<64>(&BigUint::from(cx))).is_some(),
                    )
                })
                .unwrap();
            for bad_x in [&p, &(&p + small_x), &((BigUint::from(1u32) << 512) - 1u32)] {
                let xb = big_to_be::<64>(bad_x);
                assert!(bool::from(secp512k1::decode_xonly(&xb).is_none()));
                let mut comp = [0u8; 65];
                comp[0] = 0x02;
                comp[1..].copy_from_slice(&xb);
                assert!(bool::from(secp512k1::decode_compressed(&comp).is_none()));
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        #[test]
        fn proptest_secp384k1_glv_mul_and_encoding(
            p_scalar_raw in any::<[u8; 48]>(),
            a_raw in any::<[u8; 48]>(),
            b_raw in any::<[u8; 48]>(),
        ) {
            let p_mod = parse_hex(SECP384K1_PARAMS.p_hex);
            let n_mod = parse_hex(SECP384K1_PARAMS.n_hex);
            let lam_mod = parse_hex(SECP384K1_PARAMS.lambda_hex);
            let ref_curve = RefCurve::new(p_mod, BigUint::from(10u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(SECP384K1_PARAMS.gx_hex),
                y: parse_hex(SECP384K1_PARAMS.gy_hex),
            };

            let kp_big = BigUint::from_bytes_be(&p_scalar_raw) % &n_mod;
            let a_big = BigUint::from_bytes_be(&a_raw) % &n_mod;
            let b_big = BigUint::from_bytes_be(&b_raw) % &n_mod;

            check_secp384k1_glv_scalar(&kp_big, &n_mod, &lam_mod, None);
            check_secp384k1_glv_scalar(&a_big, &n_mod, &lam_mod, None);
            check_secp384k1_glv_scalar(&b_big, &n_mod, &lam_mod, None);

            let kp = secp384k1::Scalar::from_repr(big_to_be::<48>(&kp_big).into()).unwrap();
            let a = secp384k1::Scalar::from_repr(big_to_be::<48>(&a_big).into()).unwrap();
            let b = secp384k1::Scalar::from_repr(big_to_be::<48>(&b_big).into()).unwrap();

            let pt_p = secp384k1::mul_base_ct(&kp);
            assert_eq!(secp384k1::mul_ct(&secp384k1::ProjectivePoint::GENERATOR, &kp), pt_p);
            assert_eq!(secp384k1::ProjectivePoint::GENERATOR * kp, pt_p);
            assert_eq!(secp384k1::ProjectivePoint::GENERATOR.mul_vartime(&kp), pt_p);
            let ref_p = ref_curve.scalar_mul(&kp_big, &ref_g);
            assert_eq!(aff_s384_to_ref(&pt_p.to_affine()), ref_p);

            let dbl_vt = secp384k1::double_mul_vartime(&a, &pt_p, &b);
            let dbl_trait = secp384k1::ProjectivePoint::mul_by_generator_and_mul_add_vartime(&b, &a, &pt_p);
            let dbl_ct = secp384k1::mul_ct(&pt_p, &a) + secp384k1::mul_base_ct(&b);
            assert_eq!(dbl_vt, dbl_ct);
            assert_eq!(dbl_trait, dbl_ct);

            let aff_p = pt_p.to_affine();
            if !bool::from(aff_p.is_identity()) {
                let comp = secp384k1::encode_compressed(&aff_p).unwrap();
                assert_eq!(secp384k1::decode_compressed(&comp).unwrap(), aff_p);

                let xonly = secp384k1::encode_xonly(&aff_p).unwrap();
                let lifted = secp384k1::decode_xonly(&xonly).unwrap();
                assert!(!bool::from(lifted.y_is_odd()));
                let expected_lift = if bool::from(aff_p.y_is_odd()) { -aff_p } else { aff_p };
                assert_eq!(lifted, expected_lift);
            }
        }

        #[test]
        fn proptest_secp512k1_glv_mul_and_encoding(
            p_scalar_raw in any::<[u8; 64]>(),
            a_raw in any::<[u8; 64]>(),
            b_raw in any::<[u8; 64]>(),
        ) {
            let p_mod = parse_hex(SECP512K1_PARAMS.p_hex);
            let n_mod = parse_hex(SECP512K1_PARAMS.n_hex);
            let lam_mod = parse_hex(SECP512K1_PARAMS.lambda_hex);
            let ref_curve = RefCurve::new(p_mod, BigUint::from(3u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(SECP512K1_PARAMS.gx_hex),
                y: parse_hex(SECP512K1_PARAMS.gy_hex),
            };

            let kp_big = BigUint::from_bytes_be(&p_scalar_raw) % &n_mod;
            let a_big = BigUint::from_bytes_be(&a_raw) % &n_mod;
            let b_big = BigUint::from_bytes_be(&b_raw) % &n_mod;

            check_secp512k1_glv_scalar(&kp_big, &n_mod, &lam_mod, None);
            check_secp512k1_glv_scalar(&a_big, &n_mod, &lam_mod, None);
            check_secp512k1_glv_scalar(&b_big, &n_mod, &lam_mod, None);

            let kp = secp512k1::Scalar::from_repr(big_to_be::<64>(&kp_big).into()).unwrap();
            let a = secp512k1::Scalar::from_repr(big_to_be::<64>(&a_big).into()).unwrap();
            let b = secp512k1::Scalar::from_repr(big_to_be::<64>(&b_big).into()).unwrap();

            let pt_p = secp512k1::mul_base_ct(&kp);
            assert_eq!(secp512k1::mul_ct(&secp512k1::ProjectivePoint::GENERATOR, &kp), pt_p);
            assert_eq!(secp512k1::ProjectivePoint::GENERATOR * kp, pt_p);
            assert_eq!(secp512k1::ProjectivePoint::GENERATOR.mul_vartime(&kp), pt_p);
            let ref_p = ref_curve.scalar_mul(&kp_big, &ref_g);
            assert_eq!(aff_s512_to_ref(&pt_p.to_affine()), ref_p);

            let dbl_vt = secp512k1::double_mul_vartime(&a, &pt_p, &b);
            let dbl_trait = secp512k1::ProjectivePoint::mul_by_generator_and_mul_add_vartime(&b, &a, &pt_p);
            let dbl_ct = secp512k1::mul_ct(&pt_p, &a) + secp512k1::mul_base_ct(&b);
            assert_eq!(dbl_vt, dbl_ct);
            assert_eq!(dbl_trait, dbl_ct);

            let aff_p = pt_p.to_affine();
            if !bool::from(aff_p.is_identity()) {
                let comp = secp512k1::encode_compressed(&aff_p).unwrap();
                assert_eq!(secp512k1::decode_compressed(&comp).unwrap(), aff_p);

                let xonly = secp512k1::encode_xonly(&aff_p).unwrap();
                let lifted = secp512k1::decode_xonly(&xonly).unwrap();
                assert!(!bool::from(lifted.y_is_odd()));
                let expected_lift = if bool::from(aff_p.y_is_odd()) { -aff_p } else { aff_p };
                assert_eq!(lifted, expected_lift);
            }
        }
    }
}

#[cfg(feature = "finney")]
mod finney_glv_proptests {
    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]

        #[test]
        fn proptest_finney384_glv_mul_and_encoding(
            p_scalar_raw in any::<[u8; 48]>(),
            a_raw in any::<[u8; 48]>(),
            b_raw in any::<[u8; 48]>(),
        ) {
            let p_mod = parse_hex(FINNEY_384_PARAMS.p_hex);
            let n_mod = parse_hex(FINNEY_384_PARAMS.n_hex);
            let lam_mod = parse_hex(FINNEY_384_PARAMS.lambda_hex);
            let ref_curve = RefCurve::new(p_mod, BigUint::from(7u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(FINNEY_384_PARAMS.gx_hex),
                y: parse_hex(FINNEY_384_PARAMS.gy_hex),
            };

            let kp_big = BigUint::from_bytes_be(&p_scalar_raw) % &n_mod;
            let a_big = BigUint::from_bytes_be(&a_raw) % &n_mod;
            let b_big = BigUint::from_bytes_be(&b_raw) % &n_mod;

            check_glv384_scalar(&kp_big, &n_mod, &lam_mod, None);
            check_glv384_scalar(&a_big, &n_mod, &lam_mod, None);
            check_glv384_scalar(&b_big, &n_mod, &lam_mod, None);

            let kp = finney384::Scalar::from_repr(big_to_be::<48>(&kp_big).into()).unwrap();
            let a = finney384::Scalar::from_repr(big_to_be::<48>(&a_big).into()).unwrap();
            let b = finney384::Scalar::from_repr(big_to_be::<48>(&b_big).into()).unwrap();

            let pt_p = finney384::mul_base_ct(&kp);
            assert_eq!(finney384::mul_ct(&finney384::ProjectivePoint::GENERATOR, &kp), pt_p);
            assert_eq!(finney384::ProjectivePoint::GENERATOR * kp, pt_p);
            assert_eq!(finney384::ProjectivePoint::GENERATOR.mul_vartime(&kp), pt_p);
            let ref_p = ref_curve.scalar_mul(&kp_big, &ref_g);
            assert_eq!(aff384_to_ref(&pt_p.to_affine()), ref_p);

            let dbl_vt = finney384::double_mul_vartime(&a, &pt_p, &b);
            let dbl_trait = finney384::ProjectivePoint::mul_by_generator_and_mul_add_vartime(&b, &a, &pt_p);
            let dbl_ct = finney384::mul_ct(&pt_p, &a) + finney384::mul_base_ct(&b);
            assert_eq!(dbl_vt, dbl_ct);
            assert_eq!(dbl_trait, dbl_ct);
        }

        #[test]
        fn proptest_finney512_glv_mul_and_encoding(
            p_scalar_raw in any::<[u8; 64]>(),
            a_raw in any::<[u8; 64]>(),
            b_raw in any::<[u8; 64]>(),
        ) {
            let p_mod = parse_hex(FINNEY_512_PARAMS.p_hex);
            let n_mod = parse_hex(FINNEY_512_PARAMS.n_hex);
            let lam_mod = parse_hex(FINNEY_512_PARAMS.lambda_hex);
            let ref_curve = RefCurve::new(p_mod, BigUint::from(7u32));
            let ref_g = RefPoint::Affine {
                x: parse_hex(FINNEY_512_PARAMS.gx_hex),
                y: parse_hex(FINNEY_512_PARAMS.gy_hex),
            };

            let kp_big = BigUint::from_bytes_be(&p_scalar_raw) % &n_mod;
            let a_big = BigUint::from_bytes_be(&a_raw) % &n_mod;
            let b_big = BigUint::from_bytes_be(&b_raw) % &n_mod;

            check_glv512_scalar(&kp_big, &n_mod, &lam_mod, None);
            check_glv512_scalar(&a_big, &n_mod, &lam_mod, None);
            check_glv512_scalar(&b_big, &n_mod, &lam_mod, None);

            let kp = finney512::Scalar::from_repr(big_to_be::<64>(&kp_big).into()).unwrap();
            let a = finney512::Scalar::from_repr(big_to_be::<64>(&a_big).into()).unwrap();
            let b = finney512::Scalar::from_repr(big_to_be::<64>(&b_big).into()).unwrap();

            let pt_p = finney512::mul_base_ct(&kp);
            assert_eq!(finney512::mul_ct(&finney512::ProjectivePoint::GENERATOR, &kp), pt_p);
            assert_eq!(finney512::ProjectivePoint::GENERATOR * kp, pt_p);
            assert_eq!(finney512::ProjectivePoint::GENERATOR.mul_vartime(&kp), pt_p);
            let ref_p = ref_curve.scalar_mul(&kp_big, &ref_g);
            assert_eq!(aff512_to_ref(&pt_p.to_affine()), ref_p);

            let dbl_vt = finney512::double_mul_vartime(&a, &pt_p, &b);
            let dbl_trait = finney512::ProjectivePoint::mul_by_generator_and_mul_add_vartime(&b, &a, &pt_p);
            let dbl_ct = finney512::mul_ct(&pt_p, &a) + finney512::mul_base_ct(&b);
            assert_eq!(dbl_vt, dbl_ct);
            assert_eq!(dbl_trait, dbl_ct);
        }
    }
}
