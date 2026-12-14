//! Cross-implementation test-vector verification (`vectors/secp384k1*_v1.json`,
//! `vectors/secp512k1*_v1.json`, and under `--features finney` `vectors/finney*_v1.json`).
//!
//! Parses the committed language-neutral JSON vector files (shared with
//! `scripts/crosscheck-c.sh` and `scripts/crosscheck-go.sh`) and verifies every record
//! against the active `finneycurves` backend (`solinas`, `bigint`, or `fiat`).

use elliptic_curve::{
    ff::{Field, PrimeField},
    ops::Double,
    point::AffineCoordinates,
    scalar::IsHigh,
};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};
use finneycurves::{secp384k1, secp512k1};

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

// The two helpers below are only used by the protocol vectors, which need every protocol
// feature; gating them the same way keeps a build with fewer features free of warnings.
#[cfg(all(
    feature = "schnorr",
    feature = "ecdh",
    feature = "ellswift",
    feature = "musig2"
))]
fn decode_hex_vec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd-length hex string");
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in 0..(s.len() / 2) {
        out.push(u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap());
    }
    out
}

#[cfg(all(
    feature = "schnorr",
    feature = "ecdh",
    feature = "ellswift",
    feature = "musig2"
))]
fn get_str_array<'a>(line: &'a str, key: &str) -> Vec<&'a str> {
    let pat = format!("\"{key}\": [");
    let idx = line
        .find(&pat)
        .unwrap_or_else(|| panic!("missing array key {key:?} in record: {line}"));
    let after = &line[idx + pat.len()..];
    let end = after.find(']').expect("unterminated JSON array");
    let inner = after[..end].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|elem| {
            elem.trim()
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .expect("expected string element in JSON array")
        })
        .collect()
}

#[test]
fn verify_committed_cross_impl_vectors_v1() {
    let s384 = include_str!("../../../../vectors/secp384k1_v1.json");
    let s512 = include_str!("../../../../vectors/secp512k1_v1.json");
    let ns384 = verify_curve_vectors!(s384, secp384k1, 48, 49);
    let ns512 = verify_curve_vectors!(s512, secp512k1, 64, 65);
    assert_eq!(ns384, 161);
    assert_eq!(ns512, 161);

    #[cfg(feature = "finney")]
    {
        let json384 = include_str!("../../../../vectors/finney384_v1.json");
        let json512 = include_str!("../../../../vectors/finney512_v1.json");
        let n384 = verify_curve_vectors!(json384, finney384, 48, 49);
        let n512 = verify_curve_vectors!(json512, finney512, 64, 65);
        assert_eq!(n384, 179);
        assert_eq!(n512, 161);
    }
}

#[cfg(all(
    feature = "schnorr",
    feature = "ecdh",
    feature = "ellswift",
    feature = "musig2"
))]
macro_rules! verify_protocol_vectors {
    ($json:expr, $m:ident, $len:expr, $comp_len:expr, $sig_len:expr, $ell_len:expr, $pn_len:expr) => {{
        let json: &str = $json;
        assert!(json.contains("\"schema\": \"finneycurves-protocols-v1\""));

        // Contract: every curve's exported protocol provenance/status and domain-separation tag
        // constants must match the committed `domain_tags_and_status` header for that curve.
        for (key, expected) in [
            ("schnorr_status", $m::schnorr::SPEC_STATUS),
            ("schnorr_aux_tag", $m::schnorr::AUX_TAG),
            ("schnorr_nonce_tag", $m::schnorr::NONCE_TAG),
            ("schnorr_challenge_tag", $m::schnorr::CHALLENGE_TAG),
            ("schnorr_nil_aux_rule", $m::schnorr::NIL_AUX_RULE),
            ("ecdh_kdf_status", $m::ecdh::KDF_SPEC_STATUS),
            ("ellswift_codec_status", $m::ellswift::CODEC_SPEC_STATUS),
            ("ellswift_hash_tags_status", $m::ellswift::HASH_TAGS_STATUS),
            ("ellswift_create_tag_draft", $m::ellswift::CREATE_TAG_DRAFT),
            ("ellswift_xdh_tag_draft", $m::ellswift::XDH_TAG),
            ("musig2_final_sig_status", $m::musig2::AGG_SIG_STATUS),
            (
                "musig2_internal_tags_status",
                $m::musig2::INTERNAL_TAGS_STATUS,
            ),
            ("musig2_keyagg_list_tag_draft", $m::musig2::KEYAGG_LIST_TAG),
            (
                "musig2_keyagg_coeff_tag_draft",
                $m::musig2::KEYAGG_COEFF_TAG,
            ),
            ("musig2_aux_tag_draft", $m::musig2::AUX_TAG),
            ("musig2_nonce_tag_draft", $m::musig2::NONCE_TAG),
            ("musig2_det_nonce_tag_draft", $m::musig2::DET_NONCE_TAG),
            ("musig2_noncecoef_tag_draft", $m::musig2::NONCECOEF_TAG),
        ] {
            assert_eq!(get_str(json, key), expected, "header mismatch on {key}");
        }

        let mut total = 0usize;

        for rec in section_records(json, "schnorr_sign_verify") {
            let lbl = get_str(rec, "label");
            let sk_bytes = decode_hex_exact::<$len>(get_str(rec, "sk"));
            let want_pk = decode_hex_exact::<$len>(get_str(rec, "xonly_pk"));
            let msg = decode_hex_vec(get_str(rec, "msg"));
            let want_sig = decode_hex_exact::<$sig_len>(get_str(rec, "sig"));

            let sk = $m::schnorr::SigningKey::from_bytes(&sk_bytes).unwrap();
            assert_eq!(sk.verifying_key().to_bytes(), want_pk, "schnorr_pk/{lbl}");

            let sig = if let Some(aux_hex) = get_opt_str(rec, "aux") {
                let aux = decode_hex_exact::<$len>(aux_hex);
                sk.sign_with_aux(&msg, &aux).unwrap()
            } else {
                sk.sign_deterministic(&msg).unwrap()
            };
            assert_eq!(sig.to_bytes(), want_sig, "schnorr_sig/{lbl}");
            sk.verifying_key().verify(&msg, &sig).unwrap();
            total += 1;
        }

        for rec in section_records(json, "schnorr_verify_only") {
            let lbl = get_str(rec, "label");
            let pk_bytes = decode_hex_exact::<$len>(get_str(rec, "xonly_pk"));
            let msg = decode_hex_vec(get_str(rec, "msg"));
            let sig_bytes = decode_hex_exact::<$sig_len>(get_str(rec, "sig"));
            let want_valid = get_bool(rec, "valid");

            let got_valid = match (
                $m::schnorr::VerifyingKey::from_bytes(&pk_bytes),
                $m::schnorr::Signature::from_bytes(&sig_bytes),
            ) {
                (Ok(vk), Ok(sig)) => vk.verify(&msg, &sig).is_ok(),
                _ => false,
            };
            assert_eq!(got_valid, want_valid, "schnorr_verify_only/{lbl}");
            total += 1;
        }

        for rec in section_records(json, "xonly_tweak") {
            let lbl = get_str(rec, "label");
            let base_sk = $m::schnorr::SigningKey::from_bytes(&decode_hex_exact::<$len>(get_str(
                rec, "base_sk",
            )))
            .unwrap();
            let tweak =
                $m::Scalar::from_repr(decode_hex_exact::<$len>(get_str(rec, "tweak")).into())
                    .unwrap();
            let want_tw_pk = decode_hex_exact::<$len>(get_str(rec, "tweaked_xonly_pk"));
            let want_odd = get_bool(rec, "y_was_odd");
            let msg = decode_hex_vec(get_str(rec, "msg"));
            let want_sig = decode_hex_exact::<$sig_len>(get_str(rec, "tweaked_sig"));

            let (tw_vk, got_odd) = base_sk.verifying_key().tweak_add(&tweak).unwrap();
            assert_eq!(tw_vk.to_bytes(), want_tw_pk, "tweak_pk/{lbl}");
            assert_eq!(bool::from(got_odd), want_odd, "tweak_odd/{lbl}");
            let tw_sk = base_sk.tweak_add(&tweak).unwrap();
            let sig = tw_sk.sign_deterministic(&msg).unwrap();
            assert_eq!(sig.to_bytes(), want_sig, "tweak_sig/{lbl}");
            tw_vk.verify(&msg, &sig).unwrap();
            total += 1;
        }

        for rec in section_records(json, "ecdh") {
            let lbl = get_str(rec, "label");
            let a_sk = $m::NonZeroScalar::from_repr(
                decode_hex_exact::<$len>(get_str(rec, "alice_sk")).into(),
            )
            .unwrap();
            let b_pk = $m::decode_compressed(&decode_hex_exact::<$comp_len>(get_str(
                rec,
                "bob_pk_compressed",
            )))
            .unwrap();
            let pt = $m::ecdh::diffie_hellman_point(&a_sk, &b_pk).unwrap();
            assert_eq!(
                encode_hex(pt.x().as_slice()),
                get_str(rec, "shared_x"),
                "ecdh_x/{lbl}"
            );
            assert_eq!(
                encode_hex(pt.y().as_slice()),
                get_str(rec, "shared_y"),
                "ecdh_y/{lbl}"
            );
            let kdf = $m::ecdh::diffie_hellman(&a_sk, &b_pk).unwrap();
            assert_eq!(
                encode_hex(&kdf),
                get_str(rec, "kdf_sha_compressed"),
                "ecdh_kdf/{lbl}"
            );
            total += 1;
        }

        for rec in section_records(json, "ellswift_decode") {
            let lbl = get_str(rec, "label");
            let raw = decode_hex_exact::<$ell_len>(get_str(rec, "ellswift"));
            let want_x = decode_hex_exact::<$len>(get_str(rec, "xonly_pk"));
            let ell = $m::ellswift::EllSwiftPubKey::from_bytes(raw);
            assert_eq!(ell.decode_xonly(), want_x, "ellswift_decode/{lbl}");
            total += 1;
        }

        for rec in section_records(json, "ellswift_xdh") {
            let lbl = get_str(rec, "label");
            let a_sk = $m::NonZeroScalar::from_repr(
                decode_hex_exact::<$len>(get_str(rec, "alice_sk")).into(),
            )
            .unwrap();
            let a_aux = decode_hex_exact::<$len>(get_str(rec, "alice_aux"));
            let b_sk = $m::NonZeroScalar::from_repr(
                decode_hex_exact::<$len>(get_str(rec, "bob_sk")).into(),
            )
            .unwrap();
            let b_aux = decode_hex_exact::<$len>(get_str(rec, "bob_aux"));

            let a_ell = $m::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&a_sk, &a_aux);
            let b_ell = $m::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&b_sk, &b_aux);
            assert_eq!(
                encode_hex(a_ell.as_bytes()),
                get_str(rec, "alice_ellswift"),
                "{lbl}"
            );
            assert_eq!(
                encode_hex(b_ell.as_bytes()),
                get_str(rec, "bob_ellswift"),
                "{lbl}"
            );

            let raw_x = $m::ellswift::ecdh_xonly_raw(&b_ell, &a_sk);
            assert_eq!(encode_hex(&raw_x), get_str(rec, "shared_x_raw"), "{lbl}");

            let xdh_init = $m::ellswift::bip324_ecdh_xonly(&b_ell, &a_ell, &a_sk, true);
            let xdh_resp = $m::ellswift::bip324_ecdh_xonly(&a_ell, &b_ell, &b_sk, false);
            assert_eq!(xdh_init, xdh_resp);
            assert_eq!(
                encode_hex(&xdh_init),
                get_str(rec, "bip324_xdh_shared_secret"),
                "{lbl}"
            );
            total += 1;
        }

        for rec in section_records(json, "musig2") {
            let lbl = get_str(rec, "label");
            let pks: Vec<[u8; $comp_len]> = get_str_array(rec, "pubkeys_sorted")
                .into_iter()
                .map(decode_hex_exact::<$comp_len>)
                .collect();
            let mut keyagg = $m::musig2::KeyAggContext::new(&pks).unwrap();
            if let Some(pt_hex) = get_opt_str(rec, "plain_tweak") {
                keyagg = keyagg
                    .apply_tweak(&decode_hex_exact::<$len>(pt_hex), false)
                    .unwrap();
            }
            if let Some(xt_hex) = get_opt_str(rec, "xonly_tweak") {
                keyagg = keyagg
                    .apply_tweak(&decode_hex_exact::<$len>(xt_hex), true)
                    .unwrap();
            }
            assert_eq!(
                encode_hex(&keyagg.xonly_pubkey().to_bytes()),
                get_str(rec, "agg_xonly_pk"),
                "musig2_aggpk/{lbl}"
            );

            let aggnonce = $m::musig2::AggNonce::from_bytes(&decode_hex_exact::<$pn_len>(get_str(
                rec, "aggnonce",
            )))
            .unwrap();
            let msg = decode_hex_vec(get_str(rec, "msg"));
            let psigs: Vec<[u8; $len]> = get_str_array(rec, "partial_sigs")
                .into_iter()
                .map(decode_hex_exact::<$len>)
                .collect();
            let sess = $m::musig2::Session::new(keyagg, &aggnonce, &msg);
            if rec.contains("\"pubnonces\": [") {
                let signer_pks: Vec<[u8; $comp_len]> = get_str_array(rec, "signer_pks")
                    .into_iter()
                    .map(decode_hex_exact::<$comp_len>)
                    .collect();
                let pubnonces: Vec<$m::musig2::PubNonce> = get_str_array(rec, "pubnonces")
                    .into_iter()
                    .map(|h| {
                        $m::musig2::PubNonce::from_bytes(&decode_hex_exact::<$pn_len>(h)).unwrap()
                    })
                    .collect();
                assert_eq!(
                    $m::musig2::nonce_agg(&pubnonces).unwrap().to_bytes(),
                    aggnonce.to_bytes(),
                    "musig2_nonce_agg/{lbl}"
                );
                for ((ps, pn), spk) in psigs.iter().zip(&pubnonces).zip(&signer_pks) {
                    assert!(
                        sess.partial_sig_verify(ps, pn, spk, &pks),
                        "musig2_partial_verify/{lbl}"
                    );
                }
            }
            let agg_sig = sess.partial_sig_agg(&psigs).unwrap();
            assert_eq!(
                encode_hex(&agg_sig.to_bytes()),
                get_str(rec, "agg_sig"),
                "musig2_aggsig/{lbl}"
            );
            keyagg.xonly_pubkey().verify(&msg, &agg_sig).unwrap();
            total += 1;
        }

        total
    }};
}

#[cfg(all(
    feature = "schnorr",
    feature = "ecdh",
    feature = "ellswift",
    feature = "musig2"
))]
#[test]
fn verify_committed_protocol_vectors_v1() {
    let sp384 = include_str!("../../../../vectors/secp384k1_protocols_v1.json");
    let sp512 = include_str!("../../../../vectors/secp512k1_protocols_v1.json");
    let ns384 = verify_protocol_vectors!(sp384, secp384k1, 48, 49, 96, 96, 98);
    let ns512 = verify_protocol_vectors!(sp512, secp512k1, 64, 65, 128, 128, 130);
    assert_eq!(ns384, 44);
    assert_eq!(ns512, 44);

    #[cfg(feature = "finney")]
    {
        let p384 = include_str!("../../../../vectors/finney384_protocols_v1.json");
        let p512 = include_str!("../../../../vectors/finney512_protocols_v1.json");
        let n384 = verify_protocol_vectors!(p384, finney384, 48, 49, 96, 96, 98);
        let n512 = verify_protocol_vectors!(p512, finney512, 64, 65, 128, 128, 130);
        assert_eq!(n384, 44);
        assert_eq!(n512, 44);
    }
}
