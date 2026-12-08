//! Cross-implementation test-vector verification (`vectors/finney384_v1.json` and
//! `vectors/finney512_v1.json`, schema `finneycurves-vectors-v1`).
//!
//! Parses the committed language-neutral JSON vector files (shared with
//! `scripts/crosscheck-go.sh`) and verifies every record against the active
//! `finneycurves` backend (`bigint` or `fiat`).

use elliptic_curve::{
    ff::{Field, PrimeField},
    ops::Double,
    point::AffineCoordinates,
    scalar::IsHigh,
};
use finneycurves::{finney384, finney512};

fn decode_hex_exact<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(
        s.len(),
        N * 2,
        "expected {}-char hex, got {}",
        N * 2,
        s.len()
    );
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

/// Extract `"key": <raw value>` from a flat single-line JSON record `{ ... }`.
fn raw_field<'a>(line: &'a str, key: &str) -> &'a str {
    let pat = format!("\"{key}\": ");
    let idx = line
        .find(&pat)
        .unwrap_or_else(|| panic!("missing key {key:?} in record: {line}"));
    let rest = &line[idx + pat.len()..];
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"').expect("unterminated JSON string");
        &rest[..=end + 1]
    } else {
        let end = rest.find([',', ' ', '}']).unwrap_or(rest.len());
        &rest[..end]
    }
}

fn get_str<'a>(line: &'a str, key: &str) -> &'a str {
    let raw = raw_field(line, key);
    raw.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or_else(|| panic!("expected string for {key:?}, got {raw:?}"))
}

fn get_opt_str<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let raw = raw_field(line, key);
    if raw == "null" {
        None
    } else {
        Some(
            raw.strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or_else(|| panic!("expected string or null for {key:?}, got {raw:?}")),
        )
    }
}

fn get_bool(line: &str, key: &str) -> bool {
    match raw_field(line, key) {
        "true" => true,
        "false" => false,
        other => panic!("expected bool for {key:?}, got {other:?}"),
    }
}

fn section_records<'a>(json: &'a str, section: &str) -> Vec<&'a str> {
    let header = format!("  \"{section}\": [");
    let start = json
        .find(&header)
        .unwrap_or_else(|| panic!("missing section {section:?}"));
    let after = &json[start + header.len()..];
    let end = after.find("\n  ]").expect("unterminated section array");
    after[..end]
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with('{'))
        .collect()
}

macro_rules! verify_curve_vectors {
    ($json:expr, $m:ident, $len:expr, $comp_len:expr) => {{
        let json: &str = $json;
        assert!(json.contains("\"schema\": \"finneycurves-vectors-v1\""));

        let mut total = 0usize;

        for rec in section_records(json, "field_encoding") {
            let lbl = get_str(rec, "label");
            let raw = decode_hex_exact::<$len>(get_str(rec, "bytes"));
            let valid = get_bool(rec, "valid");
            let parsed = $m::FieldElement::from_bytes(&raw.into()).into_option();
            assert_eq!(parsed.is_some(), valid, "field_encoding/{lbl}");
            if let Some(fe) = parsed {
                assert_eq!(<[u8; $len]>::from(fe.to_bytes()), raw);
            }
            total += 1;
        }

        for rec in section_records(json, "field_ops") {
            let lbl = get_str(rec, "label");
            let a =
                $m::FieldElement::from_bytes(&decode_hex_exact::<$len>(get_str(rec, "a")).into())
                    .unwrap();
            let b =
                $m::FieldElement::from_bytes(&decode_hex_exact::<$len>(get_str(rec, "b")).into())
                    .unwrap();
            assert_eq!(
                encode_hex((a + b).to_bytes().as_slice()),
                get_str(rec, "add"),
                "fe_add/{lbl}"
            );
            assert_eq!(
                encode_hex((a - b).to_bytes().as_slice()),
                get_str(rec, "sub"),
                "fe_sub/{lbl}"
            );
            assert_eq!(
                encode_hex((a * b).to_bytes().as_slice()),
                get_str(rec, "mul"),
                "fe_mul/{lbl}"
            );
            assert_eq!(
                encode_hex(a.square().to_bytes().as_slice()),
                get_str(rec, "a_square"),
                "fe_sq/{lbl}"
            );
            assert_eq!(
                encode_hex((-a).to_bytes().as_slice()),
                get_str(rec, "a_neg"),
                "fe_neg/{lbl}"
            );

            let inv = a
                .invert()
                .into_option()
                .map(|v| encode_hex(v.to_bytes().as_slice()));
            assert_eq!(inv.as_deref(), get_opt_str(rec, "a_inv"), "fe_inv/{lbl}");

            let sq = a.sqrt().into_option();
            let sq_princ = sq.map(|v| encode_hex(v.to_bytes().as_slice()));
            let sq_even = sq.map(|v| {
                let ev = if bool::from(v.is_odd()) { -v } else { v };
                encode_hex(ev.to_bytes().as_slice())
            });
            assert_eq!(
                sq_princ.as_deref(),
                get_opt_str(rec, "a_sqrt_principal"),
                "fe_sqrt_p/{lbl}"
            );
            assert_eq!(
                sq_even.as_deref(),
                get_opt_str(rec, "a_sqrt_even"),
                "fe_sqrt_e/{lbl}"
            );
            total += 1;
        }

        for rec in section_records(json, "scalar_encoding") {
            let lbl = get_str(rec, "label");
            let raw = decode_hex_exact::<$len>(get_str(rec, "bytes"));
            let valid = get_bool(rec, "valid");
            let parsed = $m::Scalar::from_repr(raw.into()).into_option();
            assert_eq!(parsed.is_some(), valid, "scalar_encoding/{lbl}");
            total += 1;
        }

        for rec in section_records(json, "scalar_ops") {
            let lbl = get_str(rec, "label");
            let a =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "a")).into()).unwrap();
            let b =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "b")).into()).unwrap();
            assert_eq!(
                encode_hex((a + b).to_repr().as_slice()),
                get_str(rec, "add"),
                "sc_add/{lbl}"
            );
            assert_eq!(
                encode_hex((a - b).to_repr().as_slice()),
                get_str(rec, "sub"),
                "sc_sub/{lbl}"
            );
            assert_eq!(
                encode_hex((a * b).to_repr().as_slice()),
                get_str(rec, "mul"),
                "sc_mul/{lbl}"
            );
            assert_eq!(
                encode_hex(a.square().to_repr().as_slice()),
                get_str(rec, "a_square"),
                "sc_sq/{lbl}"
            );
            assert_eq!(
                encode_hex((-a).to_repr().as_slice()),
                get_str(rec, "a_neg"),
                "sc_neg/{lbl}"
            );
            assert_eq!(
                bool::from(a.is_high()),
                get_bool(rec, "a_is_high"),
                "sc_high/{lbl}"
            );
            let inv = Field::invert(&a)
                .into_option()
                .map(|v| encode_hex(v.to_repr().as_slice()));
            assert_eq!(inv.as_deref(), get_opt_str(rec, "a_inv"), "sc_inv/{lbl}");
            total += 1;
        }

        for rec in section_records(json, "point_validation") {
            let lbl = get_str(rec, "label");
            let comp = decode_hex_exact::<$comp_len>(get_str(rec, "compressed"));
            let dec_c = $m::decode_compressed(&comp).into_option();
            assert_eq!(
                dec_c.is_some(),
                get_bool(rec, "compressed_valid"),
                "pt_comp_valid/{lbl}"
            );
            if let Some(pt) = dec_c {
                assert_eq!(
                    Some(encode_hex(pt.x().as_slice())).as_deref(),
                    get_opt_str(rec, "compressed_x")
                );
                assert_eq!(
                    Some(encode_hex(pt.y().as_slice())).as_deref(),
                    get_opt_str(rec, "compressed_y")
                );
            }

            let xo = decode_hex_exact::<$len>(get_str(rec, "xonly"));
            let dec_x = $m::decode_xonly(&xo).into_option();
            assert_eq!(
                dec_x.is_some(),
                get_bool(rec, "xonly_valid"),
                "pt_xo_valid/{lbl}"
            );
            if let Some(pt) = dec_x {
                assert_eq!(
                    Some(encode_hex(pt.x().as_slice())).as_deref(),
                    get_opt_str(rec, "xonly_x")
                );
                assert_eq!(
                    Some(encode_hex(pt.y().as_slice())).as_deref(),
                    get_opt_str(rec, "xonly_y")
                );
            }
            total += 1;
        }

        let check_pt =
            |pt: $m::ProjectivePoint, inf: bool, wx: Option<&str>, wy: Option<&str>, ctx: &str| {
                let aff = pt.to_affine();
                assert_eq!(bool::from(aff.is_identity()), inf, "{ctx}/inf");
                if !inf {
                    assert_eq!(
                        Some(encode_hex(aff.x().as_slice())).as_deref(),
                        wx,
                        "{ctx}/x"
                    );
                    assert_eq!(
                        Some(encode_hex(aff.y().as_slice())).as_deref(),
                        wy,
                        "{ctx}/y"
                    );
                }
            };

        for rec in section_records(json, "group_law") {
            let lbl = get_str(rec, "label");
            let ps =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "p_scalar")).into())
                    .unwrap();
            let qs =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "q_scalar")).into())
                    .unwrap();
            let p_pt = $m::mul_base_ct(&ps);
            let q_pt = $m::mul_base_ct(&qs);
            check_pt(
                p_pt,
                get_bool(rec, "p_infinity"),
                get_opt_str(rec, "p_x"),
                get_opt_str(rec, "p_y"),
                lbl,
            );
            check_pt(
                q_pt,
                get_bool(rec, "q_infinity"),
                get_opt_str(rec, "q_x"),
                get_opt_str(rec, "q_y"),
                lbl,
            );
            check_pt(
                Double::double(&p_pt),
                get_bool(rec, "p_double_infinity"),
                get_opt_str(rec, "p_double_x"),
                get_opt_str(rec, "p_double_y"),
                lbl,
            );
            check_pt(
                p_pt + q_pt,
                get_bool(rec, "p_plus_q_infinity"),
                get_opt_str(rec, "p_plus_q_x"),
                get_opt_str(rec, "p_plus_q_y"),
                lbl,
            );
            total += 1;
        }

        for rec in section_records(json, "scalar_mul") {
            let lbl = get_str(rec, "label");
            let k =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "k")).into()).unwrap();
            let ps =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "p_scalar")).into())
                    .unwrap();
            let a =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "a")).into()).unwrap();
            let b =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "b")).into()).unwrap();

            check_pt(
                $m::mul_base_ct(&k),
                get_bool(rec, "k_g_infinity"),
                get_opt_str(rec, "k_g_x"),
                get_opt_str(rec, "k_g_y"),
                lbl,
            );
            check_pt(
                $m::mul_ct(&$m::ProjectivePoint::GENERATOR, &k),
                get_bool(rec, "k_g_infinity"),
                get_opt_str(rec, "k_g_x"),
                get_opt_str(rec, "k_g_y"),
                lbl,
            );
            let p_pt = $m::mul_base_ct(&ps);
            check_pt(
                $m::mul_ct(&p_pt, &a),
                get_bool(rec, "a_p_infinity"),
                get_opt_str(rec, "a_p_x"),
                get_opt_str(rec, "a_p_y"),
                lbl,
            );
            check_pt(
                $m::double_mul_vartime(&a, &p_pt, &b),
                get_bool(rec, "lincomb_infinity"),
                get_opt_str(rec, "lincomb_x"),
                get_opt_str(rec, "lincomb_y"),
                lbl,
            );
            total += 1;
        }

        total
    }};
}

#[test]
fn verify_committed_cross_impl_vectors_v1() {
    let json384 = include_str!("../../vectors/finney384_v1.json");
    let json512 = include_str!("../../vectors/finney512_v1.json");

    let n384 = verify_curve_vectors!(json384, finney384, 48, 49);
    let n512 = verify_curve_vectors!(json512, finney512, 64, 65);
    assert_eq!(n384, 179);
    assert_eq!(n512, 161);
}
