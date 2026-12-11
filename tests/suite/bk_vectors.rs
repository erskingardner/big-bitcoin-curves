//! `bip-bk-schnorr` test vectors for `bk383` and `bk511`, replayed byte for byte.
//!
//! `vectors/bk_schnorr_upstream.csv` is an unmodified copy of `rbtc/bk/test-vectors.csv` from
//! `rbitcoin-org/bips` (branch `rbtc/pq-outline`, commit
//! `cecd936740ff1f064e83f82b05c008b7a6094994`), generated there by `bk/gen_vectors.py` from the
//! pure-Python reference `bk/reference.py`. 16 vectors per curve: valid signatures (keys `3`,
//! `n - 1` and random, both parities, messages of 0, 1, 32 and 100 bytes) and invalid ones
//! (bad keys, bad `R`, `s >= n`, wrong length, `R'` at infinity).

use finneycurves::{bk383, bk511};

const CSV: &str = include_str!("../../vectors/bk_schnorr_upstream.csv");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Row {
    curve: String,
    index: u32,
    secret_key: Vec<u8>,
    public_key: Vec<u8>,
    aux: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
    valid: bool,
}

fn rows() -> Vec<Row> {
    CSV.lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            // The comment (last column) may contain quoted commas; the others are hex or flags.
            let f: Vec<&str> = line.splitn(9, ',').collect();
            Row {
                curve: f[0].to_owned(),
                index: f[1].parse().unwrap(),
                secret_key: hex(f[2]),
                public_key: hex(f[3]),
                aux: hex(f[4]),
                message: hex(f[5]),
                signature: hex(f[6]),
                valid: match f[7] {
                    "TRUE" => true,
                    "FALSE" => false,
                    other => panic!("bad verification result {other}"),
                },
            }
        })
        .collect()
}

macro_rules! replay {
    ($curve:ident, $name:literal) => {{
        use $curve::schnorr::{BatchItem, Signature, SigningKey, VerifyingKey, verify_batch};
        let rows: Vec<Row> = rows().into_iter().filter(|r| r.curve == $name).collect();
        assert_eq!(rows.len(), 16, "{} vectors", $name);
        let mut valid_items = Vec::new();
        for row in &rows {
            let ctx = format!("{} vector {}", $name, row.index);
            if !row.secret_key.is_empty() {
                let sk = SigningKey::from_slice(&row.secret_key).expect(&ctx);
                assert_eq!(
                    sk.verifying_key().to_bytes().as_slice(),
                    row.public_key,
                    "{ctx}: pubkey"
                );
                let aux: [u8; 32] = row.aux.as_slice().try_into().expect(&ctx);
                let sig = sk.sign_with_aux(&row.message, &aux).expect(&ctx);
                assert_eq!(sig.to_bytes().as_slice(), row.signature, "{ctx}: signature");
            }
            let verified = match (
                VerifyingKey::from_slice(&row.public_key),
                Signature::from_slice(&row.signature),
            ) {
                (Ok(vk), Ok(sig)) => {
                    let ok = vk.verify(&row.message, &sig).is_ok();
                    if ok {
                        valid_items.push((vk, row.message.clone(), sig));
                    }
                    ok
                }
                _ => false,
            };
            assert_eq!(verified, row.valid, "{ctx}: verification result");
        }
        // As `gen_vectors.py` checks: batch verification accepts the valid set and rejects it
        // with one message altered.
        let mut items: Vec<BatchItem<'_>> = valid_items
            .iter()
            .map(|(vk, msg, sig)| BatchItem {
                verifying_key: *vk,
                message: msg,
                signature: *sig,
            })
            .collect();
        assert_eq!(items.len(), 5);
        assert!(verify_batch(&items, &[0x42; 32]).is_ok());
        items[1].message = b"altered";
        assert!(verify_batch(&items, &[0x42; 32]).is_err());
    }};
}

#[test]
fn bk383_upstream_vectors() {
    replay!(bk383, "BK383");
}

#[test]
fn bk511_upstream_vectors() {
    replay!(bk511, "BK511");
}

#[test]
fn native_point_encoding_roundtrips_and_rejects() {
    use elliptic_curve::{Group, point::AffineCoordinates};
    let g = bk383::GENERATOR;
    let enc = bk383::encode_point(&g).unwrap();
    assert_eq!(enc[0] & 0x80, 0, "G has even y");
    assert_eq!(bk383::decode_point(&enc).unwrap(), g);
    let neg = (-bk383::ProjectivePoint::GENERATOR).to_affine();
    let enc_neg = bk383::encode_point(&neg).unwrap();
    assert_eq!(enc_neg[0] & 0x80, 0x80);
    assert_eq!(enc_neg[1..], enc[1..]);
    assert_eq!(bk383::decode_point(&enc_neg).unwrap(), neg);
    assert!(bool::from(
        bk383::encode_point(&bk383::AffinePoint::IDENTITY).is_none()
    ));
    assert!(bool::from(bk383::decode_point(&[0u8; 48]).is_none()));
    assert!(
        bool::from(bk383::decode_point(&[0x80; 48]).is_none()) || {
            // Whatever it decodes to, it must re-encode to the same bytes.
            let p = bk383::decode_point(&[0x80; 48]).unwrap();
            bk383::encode_point(&p).unwrap() == [0x80; 48]
        }
    );
    // bk511's generator is (1, 2).
    let g511 = bk511::GENERATOR;
    let mut one = [0u8; 64];
    one[63] = 1;
    assert_eq!(bk511::encode_point(&g511).unwrap(), one);
    assert_eq!(g511.x().as_slice(), &one[..]);
    assert!(!bool::from(bk511::ProjectivePoint::GENERATOR.is_identity()));
}
