//! Deterministic generator and `--check` verifier for cross-implementation test vectors:
//! - `vectors/secp384k1_v1.json` & `vectors/secp384k1_protocols_v1.json` (`secp384k1`)
//! - `vectors/secp512k1_v1.json` & `vectors/secp512k1_protocols_v1.json` (`secp512k1`)
//! - Under `--features finney`: `vectors/finney384*_v1.json` & `vectors/finney512*_v1.json`
//!
//! Schema documented in `vectors/SCHEMA.md` (`finneycurves-vectors-v1` / `finneycurves-protocols-v1`).
//!
//! Usage:
//!   cargo run --release --example gen_vectors
//!   cargo run --release --features finney --example gen_vectors
//!   cargo run --release --features finney --example gen_vectors -- --check

#![allow(missing_docs)]

use std::{fmt::Write as _, fs, path::Path};

use finneycurves::{
    elliptic_curve::{
        ff::{Field, PrimeField},
        ops::Double,
        point::AffineCoordinates,
        scalar::IsHigh,
    },
    secp384k1, secp512k1, sha2,
};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};
use num_bigint::{BigInt, BigUint};

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        for chunk in out.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
        out
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

fn parse_hex(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

fn big_to_be<const N: usize>(v: &BigUint) -> [u8; N] {
    let raw = v.to_bytes_be();
    assert!(raw.len() <= N, "BigUint exceeds {N} bytes");
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

fn json_opt(v: Option<&str>) -> String {
    match v {
        Some(s) => format!("\"{s}\""),
        None => "null".to_string(),
    }
}

fn derive_euclid_basis(n: &BigUint, lambda: &BigUint) -> ((BigInt, BigInt), (BigInt, BigInt)) {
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
    if &v1.0 * &v2.1 - &v1.1 * &v2.0 == -&n_int {
        v2 = (-v2.0, -v2.1);
    }
    (v1, v2)
}

fn glv_cliff_scalars(
    n: &BigUint,
    lambda: &BigUint,
    s_bits: usize,
    fit_width_bits: Option<u64>,
) -> Vec<(String, BigUint)> {
    let (v1, mut v2) = derive_euclid_basis(n, lambda);
    if let Some(w_bits) = fit_width_bits
        && (((v2.1.magnitude() << s_bits) + (n >> 1u32)) / n).bits() > w_bits
    {
        v2 = (&v1.0 + &v2.0, &v1.1 + &v2.1);
    }
    let g1 = ((v2.1.magnitude() << s_bits) + (n >> 1u32)) / n;
    let g2 = ((v1.1.magnitude() << s_bits) + (n >> 1u32)) / n;
    let s = BigUint::from(1u32) << s_bits;
    let h = BigUint::from(1u32) << (s_bits - 1);
    let n_minus_1 = n - 1u32;

    let mut out = Vec::new();
    for (gi, g) in [(1usize, &g1), (2usize, &g2)] {
        let last = (&n_minus_1 * g + &h) / &s;
        for (q_tag, q) in [
            ("q1", BigUint::from(1u32)),
            ("q_mid", &last >> 1u32),
            ("q_last", last),
        ] {
            let first = (&q * &s - &h + g - 1u32) / g;
            if first > BigUint::ZERO && &first - 1u32 < *n {
                out.push((format!("glv_s{s_bits}_g{gi}_{q_tag}_minus1"), &first - 1u32));
            }
            if first < *n {
                out.push((format!("glv_s{s_bits}_g{gi}_{q_tag}_exact"), first.clone()));
            }
            if &first + 1u32 < *n {
                out.push((format!("glv_s{s_bits}_g{gi}_{q_tag}_plus1"), &first + 1u32));
            }
        }
    }
    out
}

macro_rules! impl_vector_generator {
    (
        fn_name: $fn_name:ident,
        mod_name: $m:ident,
        curve_label: $curve_label:expr,
        sys_label: $sys_label:expr,
        len: $len:expr,
        comp_len: $comp_len:expr,
        glv_shifts: [$($s_bits:expr),+],
        glv_fit_width: $fit_w:expr,
        seed: $seed:expr
    ) => {
        #[allow(clippy::too_many_lines)]
        fn $fn_name() -> String {
            let p = parse_hex($m::MODULUS_HEX);
            let n = parse_hex($m::ORDER_HEX);
            let two_8l: BigUint = BigUint::from(1u32) << ($len * 8usize);
            let half_w: BigUint = BigUint::from(1u32) << ($len * 4usize);
            let gx_hex = hex_encode($m::GENERATOR_X.to_bytes().as_slice());
            let gy_hex = hex_encode($m::GENERATOR_Y.to_bytes().as_slice());
            let g_comp_hex = hex_encode(&$m::encode_compressed(&$m::GENERATOR).unwrap());
            let g_xonly_hex = hex_encode(&$m::encode_xonly(&$m::GENERATOR).unwrap());
            let beta_hex = hex_encode($m::BETA.to_bytes().as_slice());
            let lambda_hex = hex_encode($m::LAMBDA.to_repr().as_slice());
            let lambda_big = parse_hex(&lambda_hex);
            let b_hex = hex_encode($m::EQUATION_B.to_bytes().as_slice());

            let mut rng = Rng::new($seed);
            let mut j = String::with_capacity(256 * 1024);

            writeln!(j, "{{").unwrap();
            writeln!(j, "  \"schema\": \"finneycurves-vectors-v1\",").unwrap();
            writeln!(j, "  \"parameters\": {{").unwrap();
            writeln!(j, "    \"curve\": \"{}\",", $curve_label).unwrap();
            writeln!(j, "    \"systematic_name\": \"{}\",", $sys_label).unwrap();
            writeln!(j, "    \"field_bytes\": {},", $len).unwrap();
            writeln!(j, "    \"p\": \"{}\",", hex_encode(&big_to_be::<$len>(&p))).unwrap();
            writeln!(j, "    \"n\": \"{}\",", hex_encode(&big_to_be::<$len>(&n))).unwrap();
            writeln!(j, "    \"b\": \"{b_hex}\",").unwrap();
            writeln!(j, "    \"gx\": \"{gx_hex}\",").unwrap();
            writeln!(j, "    \"gy\": \"{gy_hex}\",").unwrap();
            writeln!(j, "    \"g_compressed\": \"{g_comp_hex}\",").unwrap();
            writeln!(j, "    \"g_xonly\": \"{g_xonly_hex}\",").unwrap();
            writeln!(j, "    \"beta\": \"{beta_hex}\",").unwrap();
            writeln!(j, "    \"lambda\": \"{lambda_hex}\"").unwrap();
            writeln!(j, "  }},").unwrap();

            // 1. field_encoding
            let fe_enc_cases: Vec<(&str, BigUint)> = vec![
                ("zero", BigUint::ZERO),
                ("one", BigUint::from(1u32)),
                ("p_minus_2", &p - 2u32),
                ("p_minus_1", &p - 1u32),
                ("p_exact_reject", p.clone()),
                ("p_plus_1_reject", &p + 1u32),
                ("p_plus_2_reject", &p + 2u32),
                ("max_bytes_reject", &two_8l - 1u32),
            ];
            writeln!(j, "  \"field_encoding\": [").unwrap();
            for (idx, (label, val)) in fe_enc_cases.iter().enumerate() {
                let raw = big_to_be::<$len>(val);
                let valid = bool::from($m::FieldElement::from_bytes(&raw.into()).is_some());
                assert_eq!(valid, val < &p);
                let comma = if idx + 1 == fe_enc_cases.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"bytes\": \"{}\", \"valid\": {valid} }}{comma}",
                    hex_encode(&raw)
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 2. field_ops
            let mut fe_pairs: Vec<(String, BigUint, BigUint)> = vec![
                ("zero_zero".into(), BigUint::ZERO, BigUint::ZERO),
                ("one_one".into(), BigUint::from(1u32), BigUint::from(1u32)),
                ("p_minus_1_and_1".into(), &p - 1u32, BigUint::from(1u32)),
                ("p_minus_1_and_p_minus_1".into(), &p - 1u32, &p - 1u32),
                ("seven_and_beta".into(), BigUint::from(7u32), parse_hex(&beta_hex)),
                ("gy_and_beta".into(), parse_hex(&gy_hex), parse_hex(&beta_hex)),
                ("half_width_carry".into(), &half_w - 1u32, &half_w + 1u32),
                ("small_nonresidue_2_or_3".into(), BigUint::from(3u32), BigUint::from(5u32)),
            ];
            for r in 0..16 {
                let a = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &p;
                let b = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &p;
                fe_pairs.push((format!("rand_{r:02}"), a, b));
            }
            writeln!(j, "  \"field_ops\": [").unwrap();
            for (idx, (label, a_big, b_big)) in fe_pairs.iter().enumerate() {
                let a_bytes = big_to_be::<$len>(a_big);
                let b_bytes = big_to_be::<$len>(b_big);
                let a = $m::FieldElement::from_bytes(&a_bytes.into()).unwrap();
                let b = $m::FieldElement::from_bytes(&b_bytes.into()).unwrap();

                let add = hex_encode((a + b).to_bytes().as_slice());
                let sub = hex_encode((a - b).to_bytes().as_slice());
                let mul = hex_encode((a * b).to_bytes().as_slice());
                let sq = hex_encode(a.square().to_bytes().as_slice());
                let neg = hex_encode((-a).to_bytes().as_slice());
                let inv = a
                    .invert()
                    .into_option()
                    .map(|v| hex_encode(v.to_bytes().as_slice()));
                let sqrt_princ = a.sqrt().into_option();
                let sqrt_princ_hex = sqrt_princ.map(|v| hex_encode(v.to_bytes().as_slice()));
                let sqrt_even_hex = sqrt_princ.map(|v| {
                    let ev = if bool::from(v.is_odd()) { -v } else { v };
                    hex_encode(ev.to_bytes().as_slice())
                });

                assert_eq!(parse_hex(&add), (a_big + b_big) % &p);
                assert_eq!(parse_hex(&mul), (a_big * b_big) % &p);

                let comma = if idx + 1 == fe_pairs.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"a\": \"{}\", \"b\": \"{}\", \"add\": \"{add}\", \"sub\": \"{sub}\", \"mul\": \"{mul}\", \"a_square\": \"{sq}\", \"a_neg\": \"{neg}\", \"a_inv\": {}, \"a_sqrt_principal\": {}, \"a_sqrt_even\": {} }}{comma}",
                    hex_encode(&a_bytes),
                    hex_encode(&b_bytes),
                    json_opt(inv.as_deref()),
                    json_opt(sqrt_princ_hex.as_deref()),
                    json_opt(sqrt_even_hex.as_deref()),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 3. scalar_encoding
            let sc_enc_cases: Vec<(&str, BigUint)> = vec![
                ("zero", BigUint::ZERO),
                ("one", BigUint::from(1u32)),
                ("n_minus_2", &n - 2u32),
                ("n_minus_1", &n - 1u32),
                ("n_exact_reject", n.clone()),
                ("n_plus_1_reject", &n + 1u32),
                ("p_reject", p.clone()),
                ("max_bytes_reject", &two_8l - 1u32),
            ];
            writeln!(j, "  \"scalar_encoding\": [").unwrap();
            for (idx, (label, val)) in sc_enc_cases.iter().enumerate() {
                let raw = big_to_be::<$len>(val);
                let valid = bool::from($m::Scalar::from_repr(raw.into()).is_some());
                assert_eq!(valid, val < &n);
                let comma = if idx + 1 == sc_enc_cases.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"bytes\": \"{}\", \"valid\": {valid} }}{comma}",
                    hex_encode(&raw)
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 4. scalar_ops
            let mut sc_pairs: Vec<(String, BigUint, BigUint)> = vec![
                ("zero_zero".into(), BigUint::ZERO, BigUint::ZERO),
                ("one_one".into(), BigUint::from(1u32), BigUint::from(1u32)),
                ("n_minus_1_and_1".into(), &n - 1u32, BigUint::from(1u32)),
                ("half_order_low".into(), (&n - 1u32) >> 1u32, BigUint::from(2u32)),
                ("half_order_high".into(), ((&n - 1u32) >> 1u32) + 1u32, BigUint::from(2u32)),
                ("lambda_and_lambda_sq".into(), lambda_big.clone(), (&lambda_big * &lambda_big) % &n),
                ("half_width_carry".into(), &half_w - 1u32, &half_w + 1u32),
            ];
            for r in 0..16 {
                let a = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                let b = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                sc_pairs.push((format!("rand_{r:02}"), a, b));
            }
            writeln!(j, "  \"scalar_ops\": [").unwrap();
            for (idx, (label, a_big, b_big)) in sc_pairs.iter().enumerate() {
                let a_bytes = big_to_be::<$len>(a_big);
                let b_bytes = big_to_be::<$len>(b_big);
                let a = $m::Scalar::from_repr(a_bytes.into()).unwrap();
                let b = $m::Scalar::from_repr(b_bytes.into()).unwrap();

                let add = hex_encode((a + b).to_repr().as_slice());
                let sub = hex_encode((a - b).to_repr().as_slice());
                let mul = hex_encode((a * b).to_repr().as_slice());
                let sq = hex_encode(a.square().to_repr().as_slice());
                let neg = hex_encode((-a).to_repr().as_slice());
                let inv = Field::invert(&a)
                    .into_option()
                    .map(|v| hex_encode(v.to_repr().as_slice()));
                let is_high = bool::from(a.is_high());

                assert_eq!(parse_hex(&add), (a_big + b_big) % &n);
                assert_eq!(parse_hex(&mul), (a_big * b_big) % &n);

                let comma = if idx + 1 == sc_pairs.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"a\": \"{}\", \"b\": \"{}\", \"add\": \"{add}\", \"sub\": \"{sub}\", \"mul\": \"{mul}\", \"a_square\": \"{sq}\", \"a_neg\": \"{neg}\", \"a_inv\": {}, \"a_is_high\": {is_high} }}{comma}",
                    hex_encode(&a_bytes),
                    hex_encode(&b_bytes),
                    json_opt(inv.as_deref()),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 5. point_validation
            let mut pt_val_cases: Vec<(String, [u8; $comp_len], [u8; $len])> = Vec::new();
            let g_comp = $m::encode_compressed(&$m::GENERATOR).unwrap();
            let neg_g_comp = $m::encode_compressed(&(-$m::GENERATOR)).unwrap();
            let g_xo = $m::encode_xonly(&$m::GENERATOR).unwrap();
            pt_val_cases.push(("valid_generator".into(), g_comp, g_xo));
            pt_val_cases.push(("valid_neg_generator".into(), neg_g_comp, g_xo));

            let two_g = ($m::ProjectivePoint::GENERATOR + $m::ProjectivePoint::GENERATOR).to_affine();
            pt_val_cases.push((
                "valid_2g".into(),
                $m::encode_compressed(&two_g).unwrap(),
                $m::encode_xonly(&two_g).unwrap(),
            ));

            for (tag_name, bad_tag) in [("tag_00", 0x00u8), ("tag_01", 0x01), ("tag_04", 0x04), ("tag_06", 0x06), ("tag_ff", 0xff)] {
                let mut bad = g_comp;
                bad[0] = bad_tag;
                pt_val_cases.push((format!("invalid_sec1_{tag_name}"), bad, g_xo));
            }

            let small_on_curve_x = (1u32..)
                .map(BigUint::from)
                .find(|cx| bool::from($m::decode_xonly(&big_to_be::<$len>(cx)).is_some()))
                .unwrap();
            for (lbl, bad_x) in [
                ("noncanonical_x_eq_p", p.clone()),
                ("noncanonical_x_eq_p_plus_gx", &p + &small_on_curve_x),
                ("noncanonical_x_all_ff", &two_8l - 1u32),
            ] {
                let xb = big_to_be::<$len>(&bad_x);
                let mut comp = [0u8; $comp_len];
                comp[0] = 0x02;
                comp[1..].copy_from_slice(&xb);
                pt_val_cases.push((lbl.into(), comp, xb));
            }

            // First 6 off-curve quadratic-twist x values (starting at x = 1, catching x = 1 on Finney-512!).
            let mut found_twist = 0;
            let mut cand_x = 1u32;
            while found_twist < 6 {
                let xb = big_to_be::<$len>(&BigUint::from(cand_x));
                if bool::from($m::decode_xonly(&xb).is_none()) {
                    let mut comp_even = [0u8; $comp_len];
                    comp_even[0] = 0x02;
                    comp_even[1..].copy_from_slice(&xb);
                    pt_val_cases.push((format!("off_curve_twist_x_{cand_x}_even"), comp_even, xb));

                    let mut comp_odd = [0u8; $comp_len];
                    comp_odd[0] = 0x03;
                    comp_odd[1..].copy_from_slice(&xb);
                    pt_val_cases.push((format!("off_curve_twist_x_{cand_x}_odd"), comp_odd, xb));
                    found_twist += 1;
                }
                cand_x += 1;
            }

            writeln!(j, "  \"point_validation\": [").unwrap();
            for (idx, (label, comp_bytes, xo_bytes)) in pt_val_cases.iter().enumerate() {
                let comp_dec = $m::decode_compressed(comp_bytes).into_option();
                let xo_dec = $m::decode_xonly(xo_bytes).into_option();
                let cx = comp_dec.map(|pt| hex_encode(pt.x().as_slice()));
                let cy = comp_dec.map(|pt| hex_encode(pt.y().as_slice()));
                let xx = xo_dec.map(|pt| hex_encode(pt.x().as_slice()));
                let xy = xo_dec.map(|pt| hex_encode(pt.y().as_slice()));
                let comma = if idx + 1 == pt_val_cases.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"compressed\": \"{}\", \"compressed_valid\": {}, \"compressed_x\": {}, \"compressed_y\": {}, \"xonly\": \"{}\", \"xonly_valid\": {}, \"xonly_x\": {}, \"xonly_y\": {} }}{comma}",
                    hex_encode(comp_bytes),
                    comp_dec.is_some(),
                    json_opt(cx.as_deref()),
                    json_opt(cy.as_deref()),
                    hex_encode(xo_bytes),
                    xo_dec.is_some(),
                    json_opt(xx.as_deref()),
                    json_opt(xy.as_deref()),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 6. group_law
            let lam2 = (&lambda_big * &lambda_big) % &n;
            let mut grp_cases: Vec<(String, BigUint, BigUint)> = vec![
                ("inf_plus_inf".into(), BigUint::ZERO, BigUint::ZERO),
                ("inf_plus_g".into(), BigUint::ZERO, BigUint::from(1u32)),
                ("g_plus_inf".into(), BigUint::from(1u32), BigUint::ZERO),
                ("g_plus_neg_g_cancel".into(), BigUint::from(1u32), &n - 1u32),
                ("g_plus_g_equal".into(), BigUint::from(1u32), BigUint::from(1u32)),
                ("2g_plus_neg_g".into(), BigUint::from(2u32), &n - 1u32),
                ("g_plus_phi_g".into(), BigUint::from(1u32), lambda_big.clone()),
                ("phi_g_plus_phi2_g_eq_neg_g".into(), lambda_big.clone(), lam2.clone()),
            ];
            for r in 0..8 {
                let ps = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                let qs = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                grp_cases.push((format!("rand_{r:02}"), ps, qs));
            }
            writeln!(j, "  \"group_law\": [").unwrap();
            for (idx, (label, ps_big, qs_big)) in grp_cases.iter().enumerate() {
                let ps_b = big_to_be::<$len>(ps_big);
                let qs_b = big_to_be::<$len>(qs_big);
                let ps = $m::Scalar::from_repr(ps_b.into()).unwrap();
                let qs = $m::Scalar::from_repr(qs_b.into()).unwrap();
                let pt_p = $m::mul_base_ct(&ps);
                let pt_q = $m::mul_base_ct(&qs);
                let pt_dbl = Double::double(&pt_p);
                let pt_sum = pt_p + pt_q;

                let fmt_pt = |pt: $m::ProjectivePoint| -> (bool, Option<String>, Option<String>) {
                    let aff = pt.to_affine();
                    if bool::from(aff.is_identity()) {
                        (true, None, None)
                    } else {
                        (
                            false,
                            Some(hex_encode(aff.x().as_slice())),
                            Some(hex_encode(aff.y().as_slice())),
                        )
                    }
                };
                let (pi, px, py) = fmt_pt(pt_p);
                let (qi, qx, qy) = fmt_pt(pt_q);
                let (di, dx, dy) = fmt_pt(pt_dbl);
                let (si, sx, sy) = fmt_pt(pt_sum);
                let comma = if idx + 1 == grp_cases.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"p_scalar\": \"{}\", \"q_scalar\": \"{}\", \"p_infinity\": {pi}, \"p_x\": {}, \"p_y\": {}, \"q_infinity\": {qi}, \"q_x\": {}, \"q_y\": {}, \"p_double_infinity\": {di}, \"p_double_x\": {}, \"p_double_y\": {}, \"p_plus_q_infinity\": {si}, \"p_plus_q_x\": {}, \"p_plus_q_y\": {} }}{comma}",
                    hex_encode(&ps_b),
                    hex_encode(&qs_b),
                    json_opt(px.as_deref()),
                    json_opt(py.as_deref()),
                    json_opt(qx.as_deref()),
                    json_opt(qy.as_deref()),
                    json_opt(dx.as_deref()),
                    json_opt(dy.as_deref()),
                    json_opt(sx.as_deref()),
                    json_opt(sy.as_deref()),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 7. scalar_mul
            let mut sm_cases: Vec<(String, BigUint, BigUint, BigUint, BigUint)> = vec![
                ("k_zero".into(), BigUint::ZERO, BigUint::from(1u32), BigUint::ZERO, BigUint::ZERO),
                ("k_one".into(), BigUint::from(1u32), BigUint::from(1u32), BigUint::from(1u32), BigUint::ZERO),
                ("k_two".into(), BigUint::from(2u32), BigUint::from(1u32), BigUint::from(1u32), BigUint::from(1u32)),
                ("window_15".into(), BigUint::from(15u32), BigUint::from(3u32), BigUint::from(5u32), BigUint::from(15u32)),
                ("window_16".into(), BigUint::from(16u32), BigUint::from(3u32), BigUint::from(16u32), BigUint::from(1u32)),
                ("window_17".into(), BigUint::from(17u32), BigUint::from(3u32), BigUint::from(17u32), &n - 1u32),
                ("half_bound_minus_1".into(), &half_w - 1u32, BigUint::from(7u32), &half_w - 1u32, BigUint::from(1u32)),
                ("half_bound_exact".into(), half_w.clone(), BigUint::from(7u32), half_w.clone(), &n - 7u32),
                ("half_bound_plus_1".into(), &half_w + 1u32, BigUint::from(7u32), &half_w + 1u32, lambda_big.clone()),
                ("lambda".into(), lambda_big.clone(), BigUint::from(1u32), lambda_big.clone(), &n - &lambda_big),
                ("lambda_sq".into(), lam2.clone(), lambda_big.clone(), BigUint::from(1u32), &n - &lambda_big),
                ("strauss_g_minus_g_cancel".into(), &n - 1u32, BigUint::from(1u32), BigUint::from(1u32), &n - 1u32),
                ("strauss_phi_g_cancel".into(), &n - &lambda_big, lambda_big.clone(), BigUint::from(1u32), &n - &lambda_big),
                ("strauss_double_lambda_g".into(), (&lambda_big * 2u32) % &n, BigUint::from(1u32), lambda_big.clone(), lambda_big.clone()),
                ("half_order".into(), &n >> 1u32, BigUint::from(5u32), &n >> 1u32, (&n >> 1u32) + 1u32),
                ("n_minus_2".into(), &n - 2u32, BigUint::from(2u32), &n - 2u32, BigUint::from(4u32)),
                ("n_minus_1".into(), &n - 1u32, &n - 1u32, &n - 1u32, &n - 1u32),
            ];

            // Include GLV reciprocal-rounding cliffs across every specified shift (e.g. BOTH 2^575 and 2^576 on 384!).
            $(
                for (lbl, k_cliff) in glv_cliff_scalars(&n, &lambda_big, $s_bits, $fit_w) {
                    let ps = (BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % (&n - 1u32)) + 1u32;
                    let b_sc = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                    sm_cases.push((lbl, k_cliff.clone(), ps, k_cliff, b_sc));
                }
            )+

            for r in 0..24 {
                let k = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                let ps = (BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % (&n - 1u32)) + 1u32;
                let a = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                let b = BigUint::from_bytes_be(&rng.next_bytes::<$len>()) % &n;
                sm_cases.push((format!("rand_{r:02}"), k, ps, a, b));
            }

            writeln!(j, "  \"scalar_mul\": [").unwrap();
            for (idx, (label, k_big, ps_big, a_big, b_big)) in sm_cases.iter().enumerate() {
                let kb = big_to_be::<$len>(k_big);
                let psb = big_to_be::<$len>(ps_big);
                let ab = big_to_be::<$len>(a_big);
                let bb = big_to_be::<$len>(b_big);

                let k = $m::Scalar::from_repr(kb.into()).unwrap();
                let ps = $m::Scalar::from_repr(psb.into()).unwrap();
                let a = $m::Scalar::from_repr(ab.into()).unwrap();
                let b = $m::Scalar::from_repr(bb.into()).unwrap();

                let kg = $m::mul_base_ct(&k);
                assert_eq!($m::mul_ct(&$m::ProjectivePoint::GENERATOR, &k), kg);

                let p_pt = $m::mul_base_ct(&ps);
                let ap = $m::mul_ct(&p_pt, &a);
                let lin = $m::double_mul_vartime(&a, &p_pt, &b);
                assert_eq!(lin, ap + $m::mul_base_ct(&b));

                let fmt_pt = |pt: $m::ProjectivePoint| -> (bool, Option<String>, Option<String>) {
                    let aff = pt.to_affine();
                    if bool::from(aff.is_identity()) {
                        (true, None, None)
                    } else {
                        (
                            false,
                            Some(hex_encode(aff.x().as_slice())),
                            Some(hex_encode(aff.y().as_slice())),
                        )
                    }
                };
                let (kgi, kgx, kgy) = fmt_pt(kg);
                let (api, apx, apy) = fmt_pt(ap);
                let (li, lx, ly) = fmt_pt(lin);

                let comma = if idx + 1 == sm_cases.len() { "" } else { "," };
                writeln!(
                    j,
                    "    {{ \"label\": \"{label}\", \"k\": \"{}\", \"k_g_infinity\": {kgi}, \"k_g_x\": {}, \"k_g_y\": {}, \"p_scalar\": \"{}\", \"a\": \"{}\", \"b\": \"{}\", \"a_p_infinity\": {api}, \"a_p_x\": {}, \"a_p_y\": {}, \"lincomb_infinity\": {li}, \"lincomb_x\": {}, \"lincomb_y\": {} }}{comma}",
                    hex_encode(&kb),
                    json_opt(kgx.as_deref()),
                    json_opt(kgy.as_deref()),
                    hex_encode(&psb),
                    hex_encode(&ab),
                    hex_encode(&bb),
                    json_opt(apx.as_deref()),
                    json_opt(apy.as_deref()),
                    json_opt(lx.as_deref()),
                    json_opt(ly.as_deref()),
                )
                .unwrap();
            }
            writeln!(j, "  ]").unwrap();
            writeln!(j, "}}").unwrap();
            j
        }
    };
}

impl_vector_generator!(
    fn_name: generate_secp384k1_json,
    mod_name: secp384k1,
    curve_label: "secp384k1",
    sys_label: "secp384k1",
    len: 48,
    comp_len: 49,
    glv_shifts: [576],
    glv_fit_width: Some(384),
    seed: 0x3840_CA11_2026_0003
);

impl_vector_generator!(
    fn_name: generate_secp512k1_json,
    mod_name: secp512k1,
    curve_label: "secp512k1",
    sys_label: "secp512k1",
    len: 64,
    comp_len: 65,
    glv_shifts: [768],
    glv_fit_width: Some(512),
    seed: 0x5120_CA11_2026_0004
);

#[cfg(feature = "finney")]
impl_vector_generator!(
    fn_name: generate_finney384_json,
    mod_name: finney384,
    curve_label: "Finney-384",
    sys_label: "secp384k1",
    len: 48,
    comp_len: 49,
    glv_shifts: [575, 576],
    glv_fit_width: None,
    seed: 0x3840_F14E_2026_0001
);

#[cfg(feature = "finney")]
impl_vector_generator!(
    fn_name: generate_finney512_json,
    mod_name: finney512,
    curve_label: "Finney-512",
    sys_label: "secp512k1",
    len: 64,
    comp_len: 65,
    glv_shifts: [768],
    glv_fit_width: None,
    seed: 0x5120_F14E_2026_0002
);

macro_rules! impl_protocol_vector_generator {
    (
        fn_name: $fn_name:ident,
        mod_name: $m:ident,
        hasher: $hasher:ty,
        curve_label: $curve_label:expr,
        sys_label: $sys_label:expr,
        hash_name: $hash_name:expr,
        schnorr_status_header: $schnorr_status_hdr:expr,
        schnorr_nil_aux_rule: $schnorr_nil_aux_rule:expr,
        ellswift_tags_status_header: $ellswift_tags_status_hdr:expr,
        musig2_final_sig_status_header: $musig2_final_status_hdr:expr,
        musig2_tags_status_header: $musig2_tags_status_hdr:expr,
        tags_status_short: $tags_status_short:expr,
        emit_musig_pubnonces: $emit_musig_pn:expr,
        len: $len:expr,
        comp_len: $comp_len:expr,
        sig_len: $sig_len:expr,
        ell_len: $ell_len:expr,
        glv_shift: $s_bits:expr,
        seed: $seed:expr
    ) => {
        #[allow(clippy::too_many_lines)]
        fn $fn_name() -> String {
            use finneycurves::elliptic_curve::ops::Reduce;
            use finneycurves::sha2::Digest;

            let p = parse_hex($m::MODULUS_HEX);
            let n = parse_hex($m::ORDER_HEX);
            let lambda = BigUint::from_bytes_be($m::LAMBDA.to_repr().as_slice());
            let mut rng = Rng::new($seed);

            let mut j = String::with_capacity(196 * 1024);
            writeln!(j, "{{").unwrap();
            writeln!(j, "  \"schema\": \"finneycurves-protocols-v1\",").unwrap();
            writeln!(j, "  \"curve\": \"{}\",", $curve_label).unwrap();
            writeln!(j, "  \"systematic_name\": \"{}\",", $sys_label).unwrap();
            writeln!(j, "  \"hash_function\": \"{}\",", $hash_name).unwrap();
            writeln!(j, "  \"field_bytes\": {},", $len).unwrap();

            // Explicit upstream-vs-draft registry right inside the JSON header for Go/C consumers!
            writeln!(j, "  \"domain_tags_and_status\": {{").unwrap();
            writeln!(
                j,
                "    \"schnorr_status\": \"{}\",",
                $schnorr_status_hdr
            )
            .unwrap();
            writeln!(j, "    \"schnorr_aux_tag\": \"{}\",", $m::schnorr::AUX_TAG).unwrap();
            writeln!(j, "    \"schnorr_nonce_tag\": \"{}\",", $m::schnorr::NONCE_TAG).unwrap();
            writeln!(
                j,
                "    \"schnorr_challenge_tag\": \"{}\",",
                $m::schnorr::CHALLENGE_TAG
            )
            .unwrap();
            writeln!(
                j,
                "    \"schnorr_nil_aux_rule\": \"{}\",",
                $schnorr_nil_aux_rule
            )
            .unwrap();
            writeln!(
                j,
                "    \"ecdh_point_status\": \"upstream-verified (ScalarMult)\","
            )
            .unwrap();
            writeln!(
                j,
                "    \"ecdh_kdf_status\": \"{} ({}(encode_compressed(d * P)))\",",
                $tags_status_short,
                $hash_name
            )
            .unwrap();
            writeln!(
                j,
                "    \"ellswift_codec_status\": \"pure-algebraic-bip324 (tag-free; MINUS_3_SQRT = (-3)^((p+1)/4) mod p)\","
            )
            .unwrap();
            writeln!(
                j,
                "    \"ellswift_minus_3_sqrt\": \"{}\",",
                hex_encode($m::MINUS_3_SQRT.to_bytes().as_slice())
            )
            .unwrap();
            writeln!(
                j,
                "    \"ellswift_hash_tags_status\": \"{}\",",
                $ellswift_tags_status_hdr
            )
            .unwrap();
            writeln!(
                j,
                "    \"ellswift_create_tag_draft\": \"{}\",",
                $m::ellswift::CREATE_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"ellswift_xdh_tag_draft\": \"{}\",",
                $m::ellswift::XDH_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_final_sig_status\": \"{}\",",
                $musig2_final_status_hdr
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_internal_tags_status\": \"{}\",",
                $musig2_tags_status_hdr
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_keyagg_list_tag_draft\": \"{}\",",
                $m::musig2::KEYAGG_LIST_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_keyagg_coeff_tag_draft\": \"{}\",",
                $m::musig2::KEYAGG_COEFF_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_aux_tag_draft\": \"{}\",",
                $m::musig2::AUX_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_nonce_tag_draft\": \"{}\",",
                $m::musig2::NONCE_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_det_nonce_tag_draft\": \"{}\",",
                $m::musig2::DET_NONCE_TAG_DRAFT
            )
            .unwrap();
            writeln!(
                j,
                "    \"musig2_noncecoef_tag_draft\": \"{}\"",
                $m::musig2::NONCECOEF_TAG_DRAFT
            )
            .unwrap();
            writeln!(j, "  }},").unwrap();

            // 1. schnorr_sign_verify
            let cliffs = glv_cliff_scalars(&n, &lambda, $s_bits, Some(($len * 8) as u64));
            let mut sk_cases: Vec<(String, [u8; $len])> = vec![
                ("sk_1_generator".to_string(), big_to_be::<$len>(&BigUint::from(1u32))),
                ("sk_2".to_string(), big_to_be::<$len>(&BigUint::from(2u32))),
                ("sk_n_minus_1".to_string(), big_to_be::<$len>(&(&n - 1u32))),
                ("sk_lambda".to_string(), big_to_be::<$len>(&lambda)),
            ];
            if let Some((lbl, sc_big)) = cliffs.first() {
                sk_cases.push((format!("sk_{lbl}"), big_to_be::<$len>(sc_big)));
            }
            for i in 0..3 {
                let raw = rng.next_bytes::<$len>();
                let val = (BigUint::from_bytes_be(&raw) % (&n - 1u32)) + 1u32;
                sk_cases.push((format!("sk_rand_{i}"), big_to_be::<$len>(&val)));
            }

            let msg_cases: Vec<(&str, Vec<u8>)> = vec![
                ("empty", Vec::new()),
                ("1b", vec![0x61]),
                ("field_width", (0..$len).map(|i| (i as u8).wrapping_mul(13)).collect()),
                ("sha_block_128b", (0..128).map(|i| (i as u8).wrapping_mul(29) ^ 0x5a).collect()),
                ("multiblock_257b", (0..257).map(|i| ((i * 17 + 3) & 0xff) as u8).collect()),
            ];

            struct SchnorrSignRec {
                label: String,
                sk: String,
                pk: String,
                msg: String,
                aux: Option<String>,
                sig: String,
            }
            let mut schnorr_sign_recs = Vec::new();
            for (ki, (klbl, sk_bytes)) in sk_cases.iter().enumerate() {
                let sk = $m::schnorr::SigningKey::from_bytes(sk_bytes).unwrap();
                let pk_hex = hex_encode(&sk.verifying_key().to_bytes());
                let (mlbl, msg) = &msg_cases[ki % msg_cases.len()];

                // Deterministic (aux == None / nil in Go)
                let sig_det = sk.sign_deterministic(msg).unwrap();
                schnorr_sign_recs.push(SchnorrSignRec {
                    label: format!("{klbl}_{mlbl}_det"),
                    sk: hex_encode(sk_bytes),
                    pk: pk_hex.clone(),
                    msg: hex_encode(msg),
                    aux: None,
                    sig: hex_encode(&sig_det.to_bytes()),
                });

                // Hedged with explicit aux_rand
                let aux = rng.next_bytes::<$len>();
                let sig_aux = sk.sign_with_aux(msg, &aux).unwrap();
                schnorr_sign_recs.push(SchnorrSignRec {
                    label: format!("{klbl}_{mlbl}_aux"),
                    sk: hex_encode(sk_bytes),
                    pk: pk_hex,
                    msg: hex_encode(msg),
                    aux: Some(hex_encode(&aux)),
                    sig: hex_encode(&sig_aux.to_bytes()),
                });
            }

            writeln!(j, "  \"schnorr_sign_verify\": [").unwrap();
            for (i, r) in schnorr_sign_recs.iter().enumerate() {
                let comma = if i + 1 < schnorr_sign_recs.len() { "," } else { "" };
                writeln!(
                    j,
                    "    {{ \"label\": \"{}\", \"status\": \"upstream-verified\", \"sk\": \"{}\", \"xonly_pk\": \"{}\", \"msg\": \"{}\", \"aux\": {}, \"sig\": \"{}\" }}{comma}",
                    r.label,
                    r.sk,
                    r.pk,
                    r.msg,
                    json_opt(r.aux.as_deref()),
                    r.sig,
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 2. schnorr_verify_only (positive + negative edge cases, upstream-verified against Go)
            struct VerifyOnlyRec {
                label: &'static str,
                pk: String,
                msg: String,
                sig: String,
                valid: bool,
            }
            let base_sk = $m::schnorr::SigningKey::from_bytes(&sk_cases[0].1).unwrap();
            let base_pk = base_sk.verifying_key().to_bytes();
            let base_msg = b"Finney Schnorr verification vector";
            let base_sig = base_sk.sign_deterministic(base_msg).unwrap().to_bytes();

            let mut r_eq_p = base_sig;
            r_eq_p[..$len].copy_from_slice(&big_to_be::<$len>(&p));

            let mut s_eq_n = base_sig;
            s_eq_n[$len..].copy_from_slice(&big_to_be::<$len>(&n));

            let mut flip_r = base_sig;
            flip_r[$len - 1] ^= 0x01;

            let mut flip_s = base_sig;
            flip_s[$sig_len - 1] ^= 0x01;

            // Quadratic-twist x-only public key
            let mut twist_pk = [0u8; $len];
            for cand_x in 1u32..40 {
                let cx = BigUint::from(cand_x);
                let xb = big_to_be::<$len>(&cx);
                if bool::from($m::decode_xonly(&xb).is_none()) {
                    twist_pk = xb;
                    break;
                }
            }

            // Signature crafted for odd-y nonce point -R (passes X == r*Z^2, fails even-Y check!)
            let mut odd_r_sig = [0u8; $sig_len];
            let mut k_cand = $m::Scalar::ONE;
            loop {
                let r_pt = $m::mul_base_ct(&k_cand).to_affine();
                if bool::from(r_pt.y_is_odd()) {
                    let mut rb = [0u8; $len];
                    rb.copy_from_slice(r_pt.x().as_slice());
                    let mut hc = $m::schnorr::tagged_hash_new($m::schnorr::CHALLENGE_TAG.as_bytes());
                    hc.update(&rb);
                    hc.update(&base_pk);
                    hc.update(base_msg);
                    let ed: $m::FieldBytes = hc.finalize();
                    let e = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&ed);
                    let s_bad = k_cand + e * (**base_sk.signing_scalar());
                    odd_r_sig[..$len].copy_from_slice(&rb);
                    odd_r_sig[$len..].copy_from_slice(s_bad.to_repr().as_slice());
                    break;
                }
                k_cand += $m::Scalar::ONE;
            }

            let verify_only = vec![
                VerifyOnlyRec {
                    label: "valid_baseline",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&base_sig),
                    valid: true,
                },
                VerifyOnlyRec {
                    label: "invalid_r_equals_p",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&r_eq_p),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_s_equals_n",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&s_eq_n),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_pk_equals_p",
                    pk: hex_encode(&big_to_be::<$len>(&p)),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&base_sig),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_pk_on_quadratic_twist",
                    pk: hex_encode(&twist_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&base_sig),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_negated_nonce_odd_ry",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&odd_r_sig),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_flipped_r_bit",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&flip_r),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_flipped_s_bit",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(base_msg),
                    sig: hex_encode(&flip_s),
                    valid: false,
                },
                VerifyOnlyRec {
                    label: "invalid_wrong_message",
                    pk: hex_encode(&base_pk),
                    msg: hex_encode(b"tampered message"),
                    sig: hex_encode(&base_sig),
                    valid: false,
                },
            ];

            writeln!(j, "  \"schnorr_verify_only\": [").unwrap();
            for (i, r) in verify_only.iter().enumerate() {
                let comma = if i + 1 < verify_only.len() { "," } else { "" };
                writeln!(
                    j,
                    "    {{ \"label\": \"{}\", \"status\": \"upstream-verified\", \"xonly_pk\": \"{}\", \"msg\": \"{}\", \"sig\": \"{}\", \"valid\": {} }}{comma}",
                    r.label, r.pk, r.msg, r.sig, r.valid,
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 3. xonly_tweak (Taproot key tweaking, upstream-verified point & Schnorr sig in Go)
            writeln!(j, "  \"xonly_tweak\": [").unwrap();
            let tweak_vals = [2u64, 7, 42, 1337];
            for (i, &tv) in tweak_vals.iter().enumerate() {
                let comma = if i + 1 < tweak_vals.len() { "," } else { "" };
                let sk = $m::schnorr::SigningKey::from_bytes(&sk_cases[i].1).unwrap();
                let t = $m::Scalar::from_u64(tv);
                let mut t_bytes = [0u8; $len];
                t_bytes.copy_from_slice(t.to_repr().as_slice());
                let (tw_vk, y_odd) = sk.verifying_key().tweak_add(&t).unwrap();
                let tw_sk = sk.tweak_add(&t).unwrap();
                let msg = b"tweaked key signature";
                let sig = tw_sk.sign_deterministic(msg).unwrap();
                writeln!(
                    j,
                    "    {{ \"label\": \"tweak_{i}\", \"status\": \"upstream-verified\", \"base_sk\": \"{}\", \"base_xonly_pk\": \"{}\", \"tweak\": \"{}\", \"tweaked_xonly_pk\": \"{}\", \"y_was_odd\": {}, \"msg\": \"{}\", \"tweaked_sig\": \"{}\" }}{comma}",
                    hex_encode(&sk_cases[i].1),
                    hex_encode(&sk.verifying_key().to_bytes()),
                    hex_encode(&t_bytes),
                    hex_encode(&tw_vk.to_bytes()),
                    bool::from(y_odd),
                    hex_encode(msg),
                    hex_encode(&sig.to_bytes()),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 4. ecdh (raw point upstream-verified; hashed KDF draft-finneycurves-rs)
            writeln!(j, "  \"ecdh\": [").unwrap();
            for i in 0..4 {
                let comma = if i + 1 < 4 { "," } else { "" };
                let a_bytes = sk_cases[i].1;
                let b_bytes = sk_cases[i + 1].1;
                let a_nz = $m::NonZeroScalar::from_repr(a_bytes.into()).unwrap();
                let b_nz = $m::NonZeroScalar::from_repr(b_bytes.into()).unwrap();
                let pk_a = $m::encode_compressed(&$m::mul_base_ct(&a_nz).to_affine()).unwrap();
                let pk_b_pt = $m::mul_base_ct(&b_nz).to_affine();
                let pk_b = $m::encode_compressed(&pk_b_pt).unwrap();
                let shared_pt = $m::ecdh::diffie_hellman_point(&a_nz, &pk_b_pt).unwrap();
                let shared_kdf = $m::ecdh::diffie_hellman(&a_nz, &pk_b_pt).unwrap();
                writeln!(
                    j,
                    "    {{ \"label\": \"ecdh_pair_{i}\", \"point_status\": \"upstream-verified\", \"kdf_status\": \"{}\", \"alice_sk\": \"{}\", \"alice_pk_compressed\": \"{}\", \"bob_sk\": \"{}\", \"bob_pk_compressed\": \"{}\", \"shared_x\": \"{}\", \"shared_y\": \"{}\", \"kdf_sha_compressed\": \"{}\" }}{comma}",
                    $tags_status_short,
                    hex_encode(&a_bytes),
                    hex_encode(&pk_a),
                    hex_encode(&b_bytes),
                    hex_encode(&pk_b),
                    hex_encode(shared_pt.x().as_slice()),
                    hex_encode(shared_pt.y().as_slice()),
                    hex_encode(&shared_kdf),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 5. ellswift_decode (pure BIP-324 XSwiftEC algebra, tag-free!) & ellswift_xdh (draft tags)
            let mut deg_ell = [0u8; $ell_len];
            for cand_u in 1u64..100 {
                let u_fe = $m::FieldElement::from_u64(cand_u);
                let neg_rhs = -(u_fe.square() * u_fe + $m::EQUATION_B);
                if let Some(t_fe) = neg_rhs.sqrt().into_option()
                    && !bool::from(t_fe.is_zero())
                {
                    deg_ell[..$len].copy_from_slice(u_fe.to_bytes().as_slice());
                    deg_ell[$len..].copy_from_slice(t_fe.to_bytes().as_slice());
                    break;
                }
            }
            let mut u_eq_p_ell = [0u8; $ell_len];
            u_eq_p_ell[..$len].copy_from_slice(&big_to_be::<$len>(&p));
            u_eq_p_ell[$len..].copy_from_slice(&big_to_be::<$len>(&(&p + 1u32)));

            let ell_decode_inputs: [(&str, [u8; $ell_len]); 5] = [
                ("all_zero_u0_t0", [0u8; $ell_len]),
                ("all_ff_noncanonical_mod_p", [0xffu8; $ell_len]),
                ("u_equals_p_t_equals_p_plus_1", u_eq_p_ell),
                ("degenerate_u3_plus_t2_plus_7_eq_0", deg_ell),
                ("pseudo_random_bytes", rng.next_bytes::<$ell_len>()),
            ];

            writeln!(j, "  \"ellswift_decode\": [").unwrap();
            for (i, (lbl, raw)) in ell_decode_inputs.iter().enumerate() {
                let comma = if i + 1 < ell_decode_inputs.len() { "," } else { "" };
                let ell = $m::ellswift::EllSwiftPubKey::from_bytes(*raw);
                let x = ell.decode_xonly();
                writeln!(
                    j,
                    "    {{ \"label\": \"{lbl}\", \"status\": \"pure-algebraic-bip324\", \"ellswift\": \"{}\", \"xonly_pk\": \"{}\" }}{comma}",
                    hex_encode(raw),
                    hex_encode(&x),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            writeln!(j, "  \"ellswift_xdh\": [").unwrap();
            for i in 0..3 {
                let comma = if i + 1 < 3 { "," } else { "" };
                let a_sk_bytes = sk_cases[i].1;
                let b_sk_bytes = sk_cases[i + 2].1;
                let a_sk = $m::NonZeroScalar::from_repr(a_sk_bytes.into()).unwrap();
                let b_sk = $m::NonZeroScalar::from_repr(b_sk_bytes.into()).unwrap();
                let a_aux = rng.next_bytes::<$len>();
                let b_aux = rng.next_bytes::<$len>();
                let a_ell = $m::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&a_sk, &a_aux);
                let b_ell = $m::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&b_sk, &b_aux);
                let raw_x = $m::ellswift::ecdh_xonly_raw(&b_ell, &a_sk);
                let xdh_key = $m::ellswift::bip324_ecdh_xonly(&b_ell, &a_ell, &a_sk, true);
                writeln!(
                    j,
                    "    {{ \"label\": \"bip324_handshake_{i}\", \"raw_x_status\": \"upstream-verified\", \"tags_status\": \"{}\", \"alice_sk\": \"{}\", \"alice_aux\": \"{}\", \"alice_ellswift\": \"{}\", \"alice_xonly_pk\": \"{}\", \"bob_sk\": \"{}\", \"bob_aux\": \"{}\", \"bob_ellswift\": \"{}\", \"bob_xonly_pk\": \"{}\", \"shared_x_raw\": \"{}\", \"bip324_xdh_shared_secret\": \"{}\" }}{comma}",
                    $tags_status_short,
                    hex_encode(&a_sk_bytes),
                    hex_encode(&a_aux),
                    hex_encode(a_ell.as_bytes()),
                    hex_encode(&a_ell.decode_xonly()),
                    hex_encode(&b_sk_bytes),
                    hex_encode(&b_aux),
                    hex_encode(b_ell.as_bytes()),
                    hex_encode(&b_ell.decode_xonly()),
                    hex_encode(&raw_x),
                    hex_encode(&xdh_key),
                )
                .unwrap();
            }
            writeln!(j, "  ],").unwrap();

            // 6. musig2 (internal tags draft-finneycurves-rs; final agg_sig upstream-verified by Go Schnorr Verify!)
            writeln!(j, "  \"musig2\": [").unwrap();
            let sk1 = sk_cases[0].1; // d = 1 (odd Gy on Finney-384!)
            let sk2 = sk_cases[1].1;
            let sk3 = sk_cases[4].1;
            let pk_of = |skb: &[u8; $len]| -> [u8; $comp_len] {
                let nz = $m::NonZeroScalar::from_repr((*skb).into()).unwrap();
                $m::encode_compressed(&$m::mul_base_ct(&nz).to_affine()).unwrap()
            };
            let pk1 = pk_of(&sk1);
            let pk2 = pk_of(&sk2);
            let pk3 = pk_of(&sk3);

            // Case A: 2-of-2 untweaked
            {
                let mut pks = [pk2, pk1];
                $m::musig2::key_sort(&mut pks);
                let keyagg = $m::musig2::KeyAggContext::new(&pks).unwrap();
                let agg_x = keyagg.xonly_pubkey().to_bytes();
                let msg_digest = <$hasher>::digest(b"MuSig2 2-of-2 untweaked vector");
                let msg: &[u8] = if $emit_musig_pn {
                    msg_digest.as_slice()
                } else {
                    b"MuSig2 2-of-2 untweaked vector"
                };
                let r1 = rng.next_bytes::<$len>();
                let r2 = rng.next_bytes::<$len>();
                let (sec1, pub1) =
                    $m::musig2::nonce_gen_internal(&r1, Some(&sk1), &pk1, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let (sec2, pub2) =
                    $m::musig2::nonce_gen_internal(&r2, Some(&sk2), &pk2, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let aggnonce = $m::musig2::nonce_agg(&[pub1, pub2]).unwrap();
                let sess = $m::musig2::Session::new(keyagg, &aggnonce, msg);
                let ps1 = sess.sign(sec1, &sk1, &pks).unwrap();
                let ps2 = sess.sign(sec2, &sk2, &pks).unwrap();
                let agg_sig = sess.partial_sig_agg(&[ps1, ps2]).unwrap();
                let extra_pn = if $emit_musig_pn {
                    format!(
                        ", \"signer_sks\": [\"{}\", \"{}\"], \"signer_pks\": [\"{}\", \"{}\"], \"rand_seeds\": [\"{}\", \"{}\"], \"pubnonces\": [\"{}\", \"{}\"]",
                        hex_encode(&sk1),
                        hex_encode(&sk2),
                        hex_encode(&pk1),
                        hex_encode(&pk2),
                        hex_encode(&r1),
                        hex_encode(&r2),
                        hex_encode(&pub1.to_bytes()),
                        hex_encode(&pub2.to_bytes()),
                    )
                } else {
                    String::new()
                };
                writeln!(
                    j,
                    "    {{ \"label\": \"musig2_2of2_untweaked\", \"final_sig_status\": \"upstream-verified\", \"internal_tags_status\": \"{}\", \"pubkeys_sorted\": [\"{}\", \"{}\"], \"plain_tweak\": null, \"xonly_tweak\": null, \"agg_xonly_pk\": \"{}\", \"aggnonce\": \"{}\", \"msg\": \"{}\", \"partial_sigs\": [\"{}\", \"{}\"]{extra_pn}, \"agg_sig\": \"{}\" }},",
                    $tags_status_short,
                    hex_encode(&pks[0]),
                    hex_encode(&pks[1]),
                    hex_encode(&agg_x),
                    hex_encode(&aggnonce.to_bytes()),
                    hex_encode(msg),
                    hex_encode(&ps1),
                    hex_encode(&ps2),
                    hex_encode(&agg_sig.to_bytes()),
                )
                .unwrap();
            }

            // Case B: 3-of-3 with chained plain tweak + x-only Taproot tweak
            {
                let mut pks = [pk3, pk1, pk2];
                $m::musig2::key_sort(&mut pks);
                let mut keyagg = $m::musig2::KeyAggContext::new(&pks).unwrap();
                let t_plain = big_to_be::<$len>(&BigUint::from(23u32));
                let t_xonly = big_to_be::<$len>(&BigUint::from(89u32));
                keyagg = keyagg.apply_tweak(&t_plain, false).unwrap();
                keyagg = keyagg.apply_tweak(&t_xonly, true).unwrap();
                let agg_x = keyagg.xonly_pubkey().to_bytes();
                let msg_digest = <$hasher>::digest(b"MuSig2 3-of-3 plain+xonly tweaked vector");
                let msg: &[u8] = if $emit_musig_pn {
                    msg_digest.as_slice()
                } else {
                    b"MuSig2 3-of-3 plain+xonly tweaked vector"
                };
                let r1 = rng.next_bytes::<$len>();
                let r2 = rng.next_bytes::<$len>();
                let r3 = rng.next_bytes::<$len>();
                let (sec1, pub1) =
                    $m::musig2::nonce_gen_internal(&r1, Some(&sk1), &pk1, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let (sec2, pub2) =
                    $m::musig2::nonce_gen_internal(&r2, Some(&sk2), &pk2, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let (sec3, pub3) =
                    $m::musig2::nonce_gen_internal(&r3, Some(&sk3), &pk3, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let aggnonce = $m::musig2::nonce_agg(&[pub1, pub2, pub3]).unwrap();
                let sess = $m::musig2::Session::new(keyagg, &aggnonce, msg);
                let ps1 = sess.sign(sec1, &sk1, &pks).unwrap();
                let ps2 = sess.sign(sec2, &sk2, &pks).unwrap();
                let ps3 = sess.sign(sec3, &sk3, &pks).unwrap();
                let agg_sig = sess.partial_sig_agg(&[ps1, ps2, ps3]).unwrap();
                let extra_pn = if $emit_musig_pn {
                    format!(
                        ", \"signer_sks\": [\"{}\", \"{}\", \"{}\"], \"signer_pks\": [\"{}\", \"{}\", \"{}\"], \"rand_seeds\": [\"{}\", \"{}\", \"{}\"], \"pubnonces\": [\"{}\", \"{}\", \"{}\"]",
                        hex_encode(&sk1),
                        hex_encode(&sk2),
                        hex_encode(&sk3),
                        hex_encode(&pk1),
                        hex_encode(&pk2),
                        hex_encode(&pk3),
                        hex_encode(&r1),
                        hex_encode(&r2),
                        hex_encode(&r3),
                        hex_encode(&pub1.to_bytes()),
                        hex_encode(&pub2.to_bytes()),
                        hex_encode(&pub3.to_bytes()),
                    )
                } else {
                    String::new()
                };
                writeln!(
                    j,
                    "    {{ \"label\": \"musig2_3of3_plain_and_xonly_tweaked\", \"final_sig_status\": \"upstream-verified\", \"internal_tags_status\": \"{}\", \"pubkeys_sorted\": [\"{}\", \"{}\", \"{}\"], \"plain_tweak\": \"{}\", \"xonly_tweak\": \"{}\", \"agg_xonly_pk\": \"{}\", \"aggnonce\": \"{}\", \"msg\": \"{}\", \"partial_sigs\": [\"{}\", \"{}\", \"{}\"]{extra_pn}, \"agg_sig\": \"{}\" }},",
                    $tags_status_short,
                    hex_encode(&pks[0]),
                    hex_encode(&pks[1]),
                    hex_encode(&pks[2]),
                    hex_encode(&t_plain),
                    hex_encode(&t_xonly),
                    hex_encode(&agg_x),
                    hex_encode(&aggnonce.to_bytes()),
                    hex_encode(msg),
                    hex_encode(&ps1),
                    hex_encode(&ps2),
                    hex_encode(&ps3),
                    hex_encode(&agg_sig.to_bytes()),
                )
                .unwrap();
            }

            // Case C: 2-of-2 with stateless deterministic_sign for signer 2
            {
                let mut pks = [pk2, pk1];
                $m::musig2::key_sort(&mut pks);
                let keyagg = $m::musig2::KeyAggContext::new(&pks).unwrap();
                let agg_x = keyagg.xonly_pubkey().to_bytes();
                let msg_digest = <$hasher>::digest(b"MuSig2 stateless deterministic final signer");
                let msg: &[u8] = if $emit_musig_pn {
                    msg_digest.as_slice()
                } else {
                    b"MuSig2 stateless deterministic final signer"
                };
                let r1 = rng.next_bytes::<$len>();
                let (sec1, pub1) =
                    $m::musig2::nonce_gen_internal(&r1, Some(&sk1), &pk1, Some(&agg_x), Some(msg), None)
                        .unwrap();
                let other_agg = $m::musig2::nonce_agg(&[pub1]).unwrap();
                let det_aux = rng.next_bytes::<$len>();
                let (pub2, ps2) = $m::musig2::deterministic_sign(
                    &sk2,
                    &other_agg,
                    keyagg,
                    &pks,
                    msg,
                    Some(&det_aux),
                )
                .unwrap();
                let aggnonce = $m::musig2::nonce_agg(&[pub1, pub2]).unwrap();
                let sess = $m::musig2::Session::new(keyagg, &aggnonce, msg);
                let ps1 = sess.sign(sec1, &sk1, &pks).unwrap();
                let agg_sig = sess.partial_sig_agg(&[ps1, ps2]).unwrap();
                let extra_pn = if $emit_musig_pn {
                    format!(
                        ", \"signer_pks\": [\"{}\", \"{}\"], \"pubnonces\": [\"{}\", \"{}\"]",
                        hex_encode(&pk1),
                        hex_encode(&pk2),
                        hex_encode(&pub1.to_bytes()),
                        hex_encode(&pub2.to_bytes()),
                    )
                } else {
                    String::new()
                };
                writeln!(
                    j,
                    "    {{ \"label\": \"musig2_2of2_deterministic_signer2\", \"final_sig_status\": \"upstream-verified\", \"internal_tags_status\": \"{}\", \"pubkeys_sorted\": [\"{}\", \"{}\"], \"plain_tweak\": null, \"xonly_tweak\": null, \"agg_xonly_pk\": \"{}\", \"aggnonce\": \"{}\", \"msg\": \"{}\", \"partial_sigs\": [\"{}\", \"{}\"]{extra_pn}, \"agg_sig\": \"{}\" }}",
                    $tags_status_short,
                    hex_encode(&pks[0]),
                    hex_encode(&pks[1]),
                    hex_encode(&agg_x),
                    hex_encode(&aggnonce.to_bytes()),
                    hex_encode(msg),
                    hex_encode(&ps1),
                    hex_encode(&ps2),
                    hex_encode(&agg_sig.to_bytes()),
                )
                .unwrap();
            }
            writeln!(j, "  ]").unwrap();
            writeln!(j, "}}").unwrap();
            j
        }
    };
}

impl_protocol_vector_generator!(
    fn_name: generate_secp384k1_protocols_json,
    mod_name: secp384k1,
    hasher: sha2::Sha384,
    curve_label: "secp384k1",
    sys_label: "secp384k1",
    hash_name: "SHA-384",
    schnorr_status_header: "upstream-verified (github.com/callebtc/secp384k1)",
    schnorr_nil_aux_rule: "zero-masked (aux_rand = 0x00^48 when aux == None/NULL, matching secp384k1_nonce_function_bip340)",
    ellswift_tags_status_header: "upstream-verified XDH tag (bip324_ellswift_xonly_ecdh_384 in callebtc/secp384k1); create PRNG implementation-defined per BIP-324",
    musig2_final_sig_status_header: "upstream-verified (verifies under callebtc/secp384k1 secp384k1_schnorrsig_verify)",
    musig2_tags_status_header: "upstream-verified (KeyAgg-384 / MuSig-384 tags in callebtc/secp384k1)",
    tags_status_short: "upstream-verified-c",
    emit_musig_pubnonces: true,
    len: 48,
    comp_len: 49,
    sig_len: 96,
    ell_len: 96,
    glv_shift: 576,
    seed: 0x3840_CA11_2026_0033
);

impl_protocol_vector_generator!(
    fn_name: generate_secp512k1_protocols_json,
    mod_name: secp512k1,
    hasher: sha2::Sha512,
    curve_label: "secp512k1",
    sys_label: "secp512k1",
    hash_name: "SHA-512",
    schnorr_status_header: "upstream-verified (github.com/callebtc/libsecp512k1)",
    schnorr_nil_aux_rule: "zero-masked (aux_rand = 0x00^64 when aux == None/NULL, matching secp512k1_nonce_function_bip340)",
    ellswift_tags_status_header: "upstream-verified XDH tag (bip324_ellswift_xonly_ecdh_512 in callebtc/libsecp512k1); create PRNG implementation-defined per BIP-324",
    musig2_final_sig_status_header: "upstream-verified (verifies under callebtc/libsecp512k1 secp512k1_schnorrsig_verify)",
    musig2_tags_status_header: "upstream-verified (KeyAgg-512 / MuSig-512 tags in callebtc/libsecp512k1)",
    tags_status_short: "upstream-verified-c",
    emit_musig_pubnonces: true,
    len: 64,
    comp_len: 65,
    sig_len: 128,
    ell_len: 128,
    glv_shift: 768,
    seed: 0x5120_CA11_2026_0044
);

#[cfg(feature = "finney")]
impl_protocol_vector_generator!(
    fn_name: generate_finney384_protocols_json,
    mod_name: finney384,
    hasher: sha2::Sha384,
    curve_label: "Finney-384",
    sys_label: "secp384k1",
    hash_name: "SHA-384",
    schnorr_status_header: "upstream-verified (github.com/roasbeef/finneycurves)",
    schnorr_nil_aux_rule: "zero-masked (aux_rand = 0x00^field_bytes, matching Go Sign(msg, nil))",
    ellswift_tags_status_header: "draft-finneycurves-rs (must match on Go side for deterministic create & BIP-324 XDH)",
    musig2_final_sig_status_header: "upstream-verified (reuses schnorr_challenge_tag; verifies under Go PublicKey.Verify)",
    musig2_tags_status_header: "draft-finneycurves-rs (must match on Go side for KeyAgg, NonceGen, and Session)",
    tags_status_short: "draft-finneycurves-rs",
    emit_musig_pubnonces: false,
    len: 48,
    comp_len: 49,
    sig_len: 96,
    ell_len: 96,
    glv_shift: 575,
    seed: 0x3840_B340_2026_0011
);

#[cfg(feature = "finney")]
impl_protocol_vector_generator!(
    fn_name: generate_finney512_protocols_json,
    mod_name: finney512,
    hasher: sha2::Sha512,
    curve_label: "Finney-512",
    sys_label: "secp512k1",
    hash_name: "SHA-512",
    schnorr_status_header: "upstream-verified (github.com/roasbeef/finneycurves)",
    schnorr_nil_aux_rule: "zero-masked (aux_rand = 0x00^field_bytes, matching Go Sign(msg, nil))",
    ellswift_tags_status_header: "draft-finneycurves-rs (must match on Go side for deterministic create & BIP-324 XDH)",
    musig2_final_sig_status_header: "upstream-verified (reuses schnorr_challenge_tag; verifies under Go PublicKey.Verify)",
    musig2_tags_status_header: "draft-finneycurves-rs (must match on Go side for KeyAgg, NonceGen, and Session)",
    tags_status_short: "draft-finneycurves-rs",
    emit_musig_pubnonces: false,
    len: 64,
    comp_len: 65,
    sig_len: 128,
    ell_len: 128,
    glv_shift: 768,
    seed: 0x5120_B340_2026_0022
);

fn verify_or_write(path: &Path, expected: &str, check_only: bool) {
    if check_only {
        let actual = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        if actual != expected {
            eprintln!("ERROR: {} is out of sync with generator.", path.display());
            std::process::exit(1);
        }
        println!(
            "OK: {} matches deterministic vector generator ({} bytes).",
            path.display(),
            expected.len()
        );
    } else {
        fs::write(path, expected)
            .unwrap_or_else(|e| panic!("failed to write {}: {e}", path.display()));
        println!("Wrote {} ({} bytes).", path.display(), expected.len());
    }
}

fn main() {
    let check_only = std::env::args().skip(1).any(|a| a == "--check");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors");
    fs::create_dir_all(&root).unwrap();

    let secp_json384 = generate_secp384k1_json();
    let secp_json512 = generate_secp512k1_json();
    let secp_proto384 = generate_secp384k1_protocols_json();
    let secp_proto512 = generate_secp512k1_protocols_json();

    verify_or_write(&root.join("secp384k1_v1.json"), &secp_json384, check_only);
    verify_or_write(&root.join("secp512k1_v1.json"), &secp_json512, check_only);
    verify_or_write(
        &root.join("secp384k1_protocols_v1.json"),
        &secp_proto384,
        check_only,
    );
    verify_or_write(
        &root.join("secp512k1_protocols_v1.json"),
        &secp_proto512,
        check_only,
    );

    #[cfg(feature = "finney")]
    {
        let json384 = generate_finney384_json();
        let json512 = generate_finney512_json();
        let proto384 = generate_finney384_protocols_json();
        let proto512 = generate_finney512_protocols_json();

        verify_or_write(&root.join("finney384_v1.json"), &json384, check_only);
        verify_or_write(&root.join("finney512_v1.json"), &json512, check_only);
        verify_or_write(
            &root.join("finney384_protocols_v1.json"),
            &proto384,
            check_only,
        );
        verify_or_write(
            &root.join("finney512_protocols_v1.json"),
            &proto512,
            check_only,
        );
    }
}
