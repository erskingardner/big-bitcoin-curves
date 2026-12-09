//! Fuzz target: canonical field, scalar, compressed SEC1, BIP-340 x-only, and
//! arbitrary `Sec1Point` decoding on `secp384k1` and `secp512k1`.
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
    secp384k1, secp512k1,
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

fuzz_target!(|data: &[u8]| {
    if let Ok(arr48) = <[u8; 48]>::try_from(data) {
        if let Some(fe) = secp384k1::FieldElement::from_bytes(&arr48.into()).into_option() {
            assert_eq!(<[u8; 48]>::from(fe.to_bytes()), arr48);
        }
        if let Some(sc) = secp384k1::Scalar::from_repr(arr48.into()).into_option() {
            assert_eq!(<[u8; 48]>::from(sc.to_repr()), arr48);
        }
        if let Some(pt) = secp384k1::decode_xonly(&arr48).into_option() {
            assert!(!bool::from(pt.is_identity()));
            assert!(!bool::from(pt.y_is_odd()));
            let x = secp384k1::FieldElement::from_bytes(&pt.x()).unwrap();
            let y = secp384k1::FieldElement::from_bytes(&pt.y()).unwrap();
            assert!(bool::from(secp384k1::is_on_curve(&x, &y)));
            assert_eq!(secp384k1::encode_xonly(&pt).unwrap(), arr48);
        }
    }

    if let Ok(arr49) = <[u8; 49]>::try_from(data)
        && let Some(pt) = secp384k1::decode_compressed(&arr49).into_option()
    {
        let x = secp384k1::FieldElement::from_bytes(&pt.x()).unwrap();
        let y = secp384k1::FieldElement::from_bytes(&pt.y()).unwrap();
        assert!(bool::from(secp384k1::is_on_curve(&x, &y)));
        assert_eq!(secp384k1::encode_compressed(&pt).unwrap(), arr49);
    }

    check_sec1!(secp384k1, secp384k1::Secp384k1, data);

    if let Ok(arr64) = <[u8; 64]>::try_from(data) {
        if let Some(fe) = secp512k1::FieldElement::from_bytes(&arr64.into()).into_option() {
            assert_eq!(<[u8; 64]>::from(fe.to_bytes()), arr64);
        }
        if let Some(sc) = secp512k1::Scalar::from_repr(arr64.into()).into_option() {
            assert_eq!(<[u8; 64]>::from(sc.to_repr()), arr64);
        }
        if let Some(pt) = secp512k1::decode_xonly(&arr64).into_option() {
            assert!(!bool::from(pt.is_identity()));
            assert!(!bool::from(pt.y_is_odd()));
            let x = secp512k1::FieldElement::from_bytes(&pt.x()).unwrap();
            let y = secp512k1::FieldElement::from_bytes(&pt.y()).unwrap();
            assert!(bool::from(secp512k1::is_on_curve(&x, &y)));
            assert_eq!(secp512k1::encode_xonly(&pt).unwrap(), arr64);
        }
    }

    if let Ok(arr65) = <[u8; 65]>::try_from(data)
        && let Some(pt) = secp512k1::decode_compressed(&arr65).into_option()
    {
        let x = secp512k1::FieldElement::from_bytes(&pt.x()).unwrap();
        let y = secp512k1::FieldElement::from_bytes(&pt.y()).unwrap();
        assert!(bool::from(secp512k1::is_on_curve(&x, &y)));
        assert_eq!(secp512k1::encode_compressed(&pt).unwrap(), arr65);
    }

    check_sec1!(secp512k1, secp512k1::Secp512k1, data);

    // Protocol decoders: Schnorr, ElligatorSwift, and MuSig2 nonces
    if let Ok(sig384) = secp384k1::schnorr::Signature::from_slice(data) {
        assert_eq!(sig384.to_bytes().as_slice(), data);
    }
    if let Ok(vk384) = secp384k1::schnorr::VerifyingKey::from_slice(data) {
        assert_eq!(vk384.to_bytes().as_slice(), data);
    }
    if let Some(ell384) = secp384k1::ellswift::EllSwiftPubKey::from_slice(data) {
        let pt = ell384.decode_point();
        assert!(!bool::from(pt.is_identity()));
        assert!(!bool::from(pt.y_is_odd()));
    }
    if let Ok(arr98) = <[u8; 98]>::try_from(data) {
        if let Ok(pn) = secp384k1::musig2::PubNonce::from_bytes(&arr98) {
            assert_eq!(pn.to_bytes(), arr98);
        }
        if let Ok(an) = secp384k1::musig2::AggNonce::from_bytes(&arr98) {
            assert_eq!(an.to_bytes(), arr98);
        }
    }

    if let Ok(sig512) = secp512k1::schnorr::Signature::from_slice(data) {
        assert_eq!(sig512.to_bytes().as_slice(), data);
    }
    if let Ok(vk512) = secp512k1::schnorr::VerifyingKey::from_slice(data) {
        assert_eq!(vk512.to_bytes().as_slice(), data);
    }
    if let Some(ell512) = secp512k1::ellswift::EllSwiftPubKey::from_slice(data) {
        let pt = ell512.decode_point();
        assert!(!bool::from(pt.is_identity()));
        assert!(!bool::from(pt.y_is_odd()));
    }
    if let Ok(arr130) = <[u8; 130]>::try_from(data) {
        if let Ok(pn) = secp512k1::musig2::PubNonce::from_bytes(&arr130) {
            assert_eq!(pn.to_bytes(), arr130);
        }
        if let Ok(an) = secp512k1::musig2::AggNonce::from_bytes(&arr130) {
            assert_eq!(an.to_bytes(), arr130);
        }
    }
});
