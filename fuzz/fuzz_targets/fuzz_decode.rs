//! Fuzz target: canonical field, scalar, compressed SEC1, BIP-340 x-only, and
//! arbitrary `Sec1Point` decoding across `secp384k1`, `secp512k1`, `finney384`, and `finney512`.
//!
//! Invariants verified on every input:
//! - Decoders never panic on arbitrary byte slices.
//! - Any accepted `FieldElement` or `Scalar` re-encodes to the exact input bytes.
//! - Any accepted `AffinePoint` satisfies `is_on_curve(x, y)` and round-trips cleanly.
//!
//! The generic SEC 1 parser (`AffinePoint::from_sec1_point`, also behind `PublicKey`) accepts
//! four encodings per point: identity (`0x00`), compressed (`0x02`/`0x03`), uncompressed
//! (`0x04`) and compact (`0x05 || x`, `primeorder` accepts it on every curve regardless of
//! `PointCompaction::COMPACT_POINTS`). Each has its own round-trip law, checked by
//! `check_sec1!`. The strict codecs (`decode_compressed`, `decode_xonly`) accept exactly one
//! encoding per point.

#![no_main]

use finneycurves::{
    elliptic_curve::{
        ff::PrimeField,
        point::AffineCoordinates,
        sec1::{FromSec1Point, Sec1Point, ToSec1Point},
    },
    finney384, finney512, secp384k1, secp512k1,
};
use libfuzzer_sys::fuzz_target;

/// Round-trip laws of the generic SEC 1 parser, one per accepted tag class.
macro_rules! check_sec1 {
    ($m:ident, $curve:ty, $data:expr) => {
        if let Ok(sec1) = Sec1Point::<$curve>::from_bytes($data)
            && let Some(pt) = $m::AffinePoint::from_sec1_point(&sec1).into_option()
        {
            if sec1.is_identity() {
                assert!(bool::from(pt.is_identity()));
                assert_eq!($m::encode_compact(&pt), None);
                assert_eq!(pt.to_sec1_point(false), sec1);
                assert_eq!(pt.to_sec1_point(true), sec1);
            } else {
                assert!(!bool::from(pt.is_identity()));
                let x = $m::FieldElement::from_bytes(&pt.x()).unwrap();
                let y = $m::FieldElement::from_bytes(&pt.y()).unwrap();
                assert!(bool::from($m::is_on_curve(&x, &y)));
                assert_eq!(pt.x().as_slice(), &$data[1..1 + pt.x().len()]);
                if sec1.is_compact() {
                    // `0x05 || x` carries no `y` bit: the decoder picks the smaller root, and
                    // the compact encoder reproduces the input exactly for that point. The
                    // ordinary encoders would emit a different (compressed or uncompressed)
                    // string, which is why this case needs its own law.
                    assert!(y.to_bytes().as_slice() < (-y).to_bytes().as_slice());
                    assert_eq!($m::encode_compact(&pt), Some(sec1));
                } else {
                    assert_eq!(pt.to_sec1_point(sec1.is_compressed()), sec1);
                }
            }
        }
    };
}

macro_rules! check_curve_decode {
    ($m:ident, $curve:ty, $fe_len:literal, $comp_len:literal, $nonce_len:literal, $data:expr) => {
        if let Ok(arr) = <[u8; $fe_len]>::try_from($data) {
            if let Some(fe) = $m::FieldElement::from_bytes(&arr.into()).into_option() {
                assert_eq!(<[u8; $fe_len]>::from(fe.to_bytes()), arr);
            }
            if let Some(sc) = $m::Scalar::from_repr(arr.into()).into_option() {
                assert_eq!(<[u8; $fe_len]>::from(sc.to_repr()), arr);
            }
            if let Some(pt) = $m::decode_xonly(&arr).into_option() {
                assert!(!bool::from(pt.is_identity()));
                assert!(!bool::from(pt.y_is_odd()));
                let x = $m::FieldElement::from_bytes(&pt.x()).unwrap();
                let y = $m::FieldElement::from_bytes(&pt.y()).unwrap();
                assert!(bool::from($m::is_on_curve(&x, &y)));
                assert_eq!($m::encode_xonly(&pt).unwrap(), arr);
            }
        }

        if let Ok(comp) = <[u8; $comp_len]>::try_from($data)
            && let Some(pt) = $m::decode_compressed(&comp).into_option()
        {
            let x = $m::FieldElement::from_bytes(&pt.x()).unwrap();
            let y = $m::FieldElement::from_bytes(&pt.y()).unwrap();
            assert!(bool::from($m::is_on_curve(&x, &y)));
            assert_eq!($m::encode_compressed(&pt).unwrap(), comp);
        }

        check_sec1!($m, $curve, $data);

        if let Ok(sig) = $m::schnorr::Signature::from_slice($data) {
            assert_eq!(sig.to_bytes().as_slice(), $data);
        }
        if let Ok(vk) = $m::schnorr::VerifyingKey::from_slice($data) {
            assert_eq!(vk.to_bytes().as_slice(), $data);
        }
        if let Some(ell) = $m::ellswift::EllSwiftPubKey::from_slice($data) {
            let pt = ell.decode_point();
            assert!(!bool::from(pt.is_identity()));
            assert!(!bool::from(pt.y_is_odd()));
        }
        if let Ok(nonce) = <[u8; $nonce_len]>::try_from($data) {
            if let Ok(pn) = $m::musig2::PubNonce::from_bytes(&nonce) {
                assert_eq!(pn.to_bytes(), nonce);
            }
            if let Ok(an) = $m::musig2::AggNonce::from_bytes(&nonce) {
                assert_eq!(an.to_bytes(), nonce);
            }
        }
    };
}

fuzz_target!(|data: &[u8]| {
    check_curve_decode!(secp384k1, secp384k1::Secp384k1, 48, 49, 98, data);
    check_curve_decode!(secp512k1, secp512k1::Secp512k1, 64, 65, 130, data);
    check_curve_decode!(finney384, finney384::Finney384, 48, 49, 98, data);
    check_curve_decode!(finney512, finney512::Finney512, 64, 65, 130, data);
});
