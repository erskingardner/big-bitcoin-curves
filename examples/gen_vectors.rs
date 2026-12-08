//! Deterministic generator and `--check` verifier for cross-implementation test vectors:
//! - `vectors/finney384_v1.json` (`Finney-384` / `secp384k1`)
//! - `vectors/finney512_v1.json` (`Finney-512` / `secp512k1` candidate)
//!
//! Schema documented in `vectors/SCHEMA.md` (`finneycurves-vectors-v1`).
//!
//! Usage:
//!   cargo run --release --example gen_vectors
//!   cargo run --release --example gen_vectors -- --check

#![allow(missing_docs)]

use std::{fmt::Write as _, fs, path::Path};

use finneycurves::{
    elliptic_curve::{
        ff::{Field, PrimeField},
        ops::Double,
        point::AffineCoordinates,
        scalar::IsHigh,
    },
    finney384, finney512,
};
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

fn glv_cliff_scalars(n: &BigUint, lambda: &BigUint, s_bits: usize) -> Vec<(String, BigUint)> {
    let (v1, v2) = derive_euclid_basis(n, lambda);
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

            let gx_big = parse_hex(&gx_hex);
            for (lbl, bad_x) in [
                ("noncanonical_x_eq_p", p.clone()),
                ("noncanonical_x_eq_p_plus_gx", &p + &gx_big),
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
                for (lbl, k_cliff) in glv_cliff_scalars(&n, &lambda_big, $s_bits) {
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
    fn_name: generate_finney384_json,
    mod_name: finney384,
    curve_label: "Finney-384",
    sys_label: "secp384k1",
    len: 48,
    comp_len: 49,
    glv_shifts: [575, 576],
    seed: 0x3840_F14E_2026_0001
);

impl_vector_generator!(
    fn_name: generate_finney512_json,
    mod_name: finney512,
    curve_label: "Finney-512",
    sys_label: "secp512k1",
    len: 64,
    comp_len: 65,
    glv_shifts: [768],
    seed: 0x5120_F14E_2026_0002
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

    let json384 = generate_finney384_json();
    let json512 = generate_finney512_json();

    verify_or_write(&root.join("finney384_v1.json"), &json384, check_only);
    verify_or_write(&root.join("finney512_v1.json"), &json512, check_only);
}
