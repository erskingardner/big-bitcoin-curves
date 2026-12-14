//! Comprehensive unit, property, and `num-bigint` differential tests for:
//! - Milestone A: `schnorr` (BIP-340 signing, zero-inversion Jacobian verify, zero-`alloc` batch
//!   verify, Taproot x-only tweaking) & `ecdh`
//! - Milestone B: `ellswift` (BIP-324 `XSwiftEC` / `XSwiftECInv` all 8 cases, degenerate inputs,
//!   and directional v2 transport XDH)
//! - Milestone C: `musig2` (BIP-327 KeyAgg, plain & x-only chained tweaks, single-use `SecNonce`,
//!   `AggNonce` infinity cancellation, `deterministic_sign`, and standard Schnorr verification)

use elliptic_curve::{ff::PrimeField, ops::Reduce, point::AffineCoordinates};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};
use finneycurves::{
    secp384k1, secp512k1,
    sha2::Digest,
    signature::{MultipartSigner, MultipartVerifier, Signer},
};
use num_bigint::BigUint;

use crate::ref_math::{mod_add, mod_inv, mod_mul, mod_sqrt_3mod4, mod_sub, parse_hex};

fn big_to_be<const N: usize>(v: &BigUint) -> [u8; N] {
    let raw = v.to_bytes_be();
    assert!(raw.len() <= N);
    let mut out = [0u8; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

/// Independent `num-bigint` reference oracle for BIP-324 `XSwiftEC(u_bytes, t_bytes)` modulo `p`.
fn ref_xswiftec<const L: usize>(
    u_bytes: &[u8; L],
    t_bytes: &[u8; L],
    p: &BigUint,
    b: &BigUint,
    c0: &BigUint,
) -> [u8; L] {
    let one = BigUint::from(1u32);
    let two = BigUint::from(2u32);
    let four = BigUint::from(4u32);
    let inv2 = (p + &one) >> 1u32;

    let mut u = BigUint::from_bytes_be(u_bytes) % p;
    let mut t = BigUint::from_bytes_be(t_bytes) % p;
    if u == BigUint::ZERO {
        u = one.clone();
    }
    if t == BigUint::ZERO {
        t = one;
    }

    let u3_plus_b = mod_add(&u.modpow(&BigUint::from(3u32), p), b, p);
    let t2_init = mod_mul(&t, &t, p);
    if mod_add(&u3_plus_b, &t2_init, p) == BigUint::ZERO {
        t = mod_mul(&t, &two, p);
    }
    let t2 = mod_mul(&t, &t, p);

    let inv_2t = mod_inv(&mod_mul(&two, &t, p), p).unwrap();
    let cap_x = mod_mul(&mod_sub(&u3_plus_b, &t2, p), &inv_2t, p);
    let inv_c0u = mod_inv(&mod_mul(c0, &u, p), p).unwrap();
    let cap_y = mod_mul(&mod_add(&cap_x, &t, p), &inv_c0u, p);
    let inv_y = mod_inv(&cap_y, p).unwrap();

    let x1 = mod_add(&u, &mod_mul(&four, &mod_mul(&cap_y, &cap_y, p), p), p);
    let x_over_y = mod_mul(&cap_x, &inv_y, p);
    let neg_x_over_y = if x_over_y == BigUint::ZERO {
        BigUint::ZERO
    } else {
        p - &x_over_y
    };
    let x2 = mod_mul(&mod_sub(&neg_x_over_y, &u, p), &inv2, p);
    let x3 = mod_mul(&mod_sub(&x_over_y, &u, p), &inv2, p);

    for cand in [x1, x2, x3] {
        let rhs = mod_add(&cand.modpow(&BigUint::from(3u32), p), b, p);
        if mod_sqrt_3mod4(&rhs, p).is_some() {
            return big_to_be::<L>(&cand);
        }
    }
    panic!("Shallue-van de Woestijne invariant violated");
}

macro_rules! impl_protocol_suite {
    (
        mod_name: $m:ident,
        field_len: $len:expr,
        comp_len: $comp_len:expr,
        sig_len: $sig_len:expr,
        ell_len: $ell_len:expr,
        pubnonce_len: $pn_len:expr,
        gy_is_odd: $gy_odd:expr,
        fn_schnorr: $fn_schnorr:ident,
        fn_ecdh: $fn_ecdh:ident,
        fn_ellswift: $fn_ellswift:ident,
        fn_musig2: $fn_musig2:ident,
        fn_musig2_hardening: $fn_musig2_hardening:ident
    ) => {
        #[test]
        fn $fn_schnorr() {
            use $m::schnorr::{BatchItem, Signature, SigningKey, VerifyingKey, verify_batch};

            let p = parse_hex($m::MODULUS_HEX);
            let n = parse_hex($m::ORDER_HEX);

            // 1. Key parity & lossless round-trip on d = 1 (odd Gy on Finney-384, even Gy on Finney-512)
            let mut d1 = [0u8; $len];
            d1[$len - 1] = 1;
            let sk1 = SigningKey::from_bytes(&d1).unwrap();
            assert_eq!(
                sk1.to_bytes(),
                d1,
                "SigningKey::to_bytes must round-trip input d"
            );
            if $gy_odd {
                assert_eq!(
                    **sk1.signing_scalar(),
                    -$m::Scalar::ONE,
                    "odd-Gy curve must negate d=1 to n-1 for signing_scalar"
                );
            } else {
                assert_eq!(
                    **sk1.signing_scalar(),
                    $m::Scalar::ONE,
                    "even-Gy curve must keep d=1 for signing_scalar"
                );
            }
            assert_eq!(
                sk1.verifying_key().to_bytes(),
                $m::encode_xonly(&$m::GENERATOR).unwrap()
            );

            // Reject d = 0 and d >= n
            assert!(SigningKey::from_bytes(&[0u8; $len]).is_err());
            assert!(SigningKey::from_bytes(&big_to_be::<$len>(&n)).is_err());
            assert!(SigningKey::from_bytes(&[0xffu8; $len]).is_err());

            // 1b. A verifying key built from a point: the identity is rejected, and a point
            //     and its negation give the same key, stored with even `y`.
            assert!(VerifyingKey::from_affine($m::AffinePoint::IDENTITY).is_err());
            assert!(VerifyingKey::try_from($m::AffinePoint::IDENTITY).is_err());
            for k in [1u64, 2, 3, 5, 8] {
                let pt = $m::mul_base_ct_affine(&$m::Scalar::from_u64(k));
                let vk = VerifyingKey::from_affine(pt).unwrap();
                assert_eq!(VerifyingKey::from_affine(-pt).unwrap(), vk);
                assert!(!bool::from(vk.as_affine().y_is_odd()));
                assert_eq!(vk.as_bytes().as_slice(), pt.x().as_slice());
                assert_eq!(VerifyingKey::from_bytes(vk.as_bytes()).unwrap(), vk);
            }

            // 2. Deterministic, multipart, and hedged signing across block boundaries (0, 1, 48, 128, 300B)
            let msg_sizes = [0usize, 1, 48, 64, 127, 128, 129, 300];
            let mut keys = Vec::new();
            let mut sigs = Vec::new();
            let mut msgs: Vec<Vec<u8>> = Vec::new();

            for (idx, &mlen) in msg_sizes.iter().enumerate() {
                let mut sk_bytes = [0u8; $len];
                sk_bytes[$len - 1] = (idx as u8) + 1;
                sk_bytes[0] = (idx as u8) * 17;
                // Ensure < n (top byte <= 7*17 = 119 < 0xff)
                let sk = SigningKey::from_bytes(&sk_bytes).unwrap();
                let msg: Vec<u8> = (0..mlen)
                    .map(|j| ((j * 31 + idx * 7) & 0xff) as u8)
                    .collect();

                let sig_det = sk.sign_deterministic(&msg).unwrap();
                let sig_trait = sk.try_sign(&msg).unwrap();
                assert_eq!(sig_det, sig_trait);

                let mid = mlen / 2;
                let sig_multi = sk.try_multipart_sign(&[&msg[..mid], &msg[mid..]]).unwrap();
                assert_eq!(sig_det, sig_multi);

                sk.verifying_key().verify(&msg, &sig_det).unwrap();
                sk.verifying_key()
                    .multipart_verify(&[&msg[..mid], &msg[mid..]], &sig_det)
                    .unwrap();

                let mut aux = [0xa5u8; $len];
                aux[0] ^= idx as u8;
                let sig_aux = sk.sign_with_aux_verified(&msg, &aux).unwrap();
                assert_ne!(sig_aux, sig_det);
                sk.verifying_key().verify(&msg, &sig_aux).unwrap();

                keys.push(*sk.verifying_key());
                sigs.push(sig_aux);
                msgs.push(msg);
            }

            // 3. Zero-alloc batch verification (positive + single-bit corruption rejection)
            let batch: Vec<BatchItem<'_>> = (0..keys.len())
                .map(|i| BatchItem::new(keys[i], &msgs[i], sigs[i]))
                .collect();
            let seed = [0x42u8; $len];
            verify_batch(&[], &seed).unwrap();
            verify_batch(&batch[..1], &seed).unwrap();
            verify_batch(&batch, &seed).unwrap();

            for corrupt_idx in [0usize, batch.len() / 2, batch.len() - 1] {
                let mut bad_sig_bytes = sigs[corrupt_idx].to_bytes();
                bad_sig_bytes[$len + 3] ^= 0x01;
                if let Ok(bad_sig) = Signature::from_bytes(&bad_sig_bytes) {
                    let mut bad_batch = batch.clone();
                    bad_batch[corrupt_idx].signature = bad_sig;
                    assert!(
                        verify_batch(&bad_batch, &seed).is_err(),
                        "batch verify must reject single tampered item at {corrupt_idx}"
                    );
                }
            }

            // 3b. Every batch size across the 4-signature Strauss pass boundary. Items repeat
            //     beyond 8, which also puts identical points into one shared-doubling pass.
            //     A tampered signature, a foreign key or a foreign message at any position
            //     must fail the whole batch, whatever the randomizer seed is.
            for size in 2usize..=11 {
                let items: Vec<BatchItem<'_>> = (0..size).map(|i| batch[i % batch.len()]).collect();
                for seed_byte in [0x00u8, 0x42, 0xff] {
                    verify_batch(&items, &[seed_byte; $len]).unwrap();
                }

                for pos in 0..size {
                    let src = pos % batch.len();
                    let other = (src + 1) % batch.len();

                    let mut tampered_s = sigs[src].to_bytes();
                    tampered_s[2 * $len - 1] ^= 0x01;
                    let mut tampered_r = sigs[src].to_bytes();
                    tampered_r[$len - 1] ^= 0x01;
                    for bytes in [tampered_s, tampered_r] {
                        if let Ok(bad_sig) = Signature::from_bytes(&bytes) {
                            let mut bad = items.clone();
                            bad[pos].signature = bad_sig;
                            assert!(
                                verify_batch(&bad, &seed).is_err(),
                                "size {size}: tampered signature at {pos} must be rejected"
                            );
                        }
                    }

                    let mut bad = items.clone();
                    bad[pos].verifying_key = keys[other];
                    assert!(
                        verify_batch(&bad, &seed).is_err(),
                        "size {size}: foreign key at {pos} must be rejected"
                    );

                    let mut bad = items.clone();
                    bad[pos].message = b"a message nobody signed";
                    assert!(
                        verify_batch(&bad, &seed).is_err(),
                        "size {size}: foreign message at {pos} must be rejected"
                    );
                }

                // Two invalid items whose errors would cancel only for one specific pair of
                // randomizers: swapping two signatures must still be rejected.
                let mut swapped = items.clone();
                let (first, second) = (swapped[0].signature, swapped[1].signature);
                swapped[0].signature = second;
                swapped[1].signature = first;
                assert!(verify_batch(&swapped, &seed).is_err());
            }

            // 3c. Two crafted batches that a weaker combination rule would accept.
            //     (i)  Errors that cancel in an unweighted sum: `s_0 + delta` and `s_1 - delta`
            //          leave `s_0 + s_1` unchanged, so only the per-item randomizers reject it.
            //     (ii) Every `s_i` negated: the two sides of the batch equation are then the
            //          same point instead of opposite points, which must not count as a match.
            let with_s = |sig: &Signature, s: $m::Scalar| -> Signature {
                let mut raw = sig.to_bytes();
                raw[$len..].copy_from_slice(s.to_repr().as_slice());
                Signature::from_bytes(&raw).unwrap()
            };
            let delta = $m::Scalar::from_u64(0x5eed);
            for size in [2usize, 3, 4, 5, 9] {
                let items: Vec<BatchItem<'_>> = (0..size).map(|i| batch[i % batch.len()]).collect();

                let mut cancelling = items.clone();
                cancelling[0].signature =
                    with_s(&items[0].signature, *items[0].signature.s() + delta);
                cancelling[1].signature =
                    with_s(&items[1].signature, *items[1].signature.s() - delta);
                for item in &cancelling[..2] {
                    assert!(
                        item.verifying_key
                            .verify(item.message, &item.signature)
                            .is_err()
                    );
                }

                let mut negated = items.clone();
                for item in &mut negated {
                    item.signature = with_s(&item.signature, -*item.signature.s());
                }

                for seed_byte in [0x00u8, 0x42, 0xff] {
                    assert!(
                        verify_batch(&cancelling, &[seed_byte; $len]).is_err(),
                        "size {size}: errors that cancel without randomizers must be rejected"
                    );
                    assert!(
                        verify_batch(&negated, &[seed_byte; $len]).is_err(),
                        "size {size}: a batch with every `s` negated must be rejected"
                    );
                }
            }

            // 4. Negative verification edge cases:
            //    - r >= p, s >= n
            //    - off-curve / quadratic-twist VerifyingKey
            //    - signature crafted for negated nonce point `-R` (right R.x, ODD R.y!)
            let vk1 = sk1.verifying_key();
            let valid_bytes = sk1.sign_deterministic(b"edge check").unwrap().to_bytes();

            let mut r_eq_p = valid_bytes;
            r_eq_p[..$len].copy_from_slice(&big_to_be::<$len>(&p));
            assert!(Signature::from_bytes(&r_eq_p).is_err());

            let mut s_eq_n = valid_bytes;
            s_eq_n[$len..].copy_from_slice(&big_to_be::<$len>(&n));
            assert!(Signature::from_bytes(&s_eq_n).is_err());

            // Find first quadratic-twist x (non-square x^3 + b) and ensure VerifyingKey rejects it
            let b_eq = BigUint::from_bytes_be($m::EQUATION_B.to_bytes().as_slice());
            for cand_x in 1u32..40 {
                let cx = BigUint::from(cand_x);
                let rhs = (&cx * &cx * &cx + &b_eq) % &p;
                if mod_sqrt_3mod4(&rhs, &p).is_none() {
                    assert!(VerifyingKey::from_bytes(&big_to_be::<$len>(&cx)).is_err());
                    break;
                }
            }

            // Craft signature whose nonce point is odd-y: find k_odd where (k_odd * G).y is odd,
            // do NOT negate k_odd, and compute s_bad = k_odd + e * d'. Then s_bad * G - e * P = k_odd * G
            // has matching X == r * Z^2, but odd Y -> MUST be rejected after parity inversion!
            let mut k_cand = $m::Scalar::ONE;
            loop {
                let r_pt = $m::mul_base_ct(&k_cand).to_affine();
                if bool::from(r_pt.y_is_odd()) {
                    let mut r_b = [0u8; $len];
                    r_b.copy_from_slice(r_pt.x().as_slice());
                    let mut h = $m::schnorr::tagged_hash_new($m::schnorr::CHALLENGE_TAG.as_bytes());
                    h.update(&r_b);
                    h.update(vk1.as_bytes());
                    h.update(b"negated-R attack");
                    let ed: $m::FieldBytes = h.finalize();
                    let e = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&ed);
                    let s_bad = k_cand + e * (**sk1.signing_scalar());
                    let mut raw_bad = [0u8; $sig_len];
                    raw_bad[..$len].copy_from_slice(&r_b);
                    raw_bad[$len..].copy_from_slice(s_bad.to_repr().as_slice());
                    let sig_odd_r = Signature::from_bytes(&raw_bad).unwrap();
                    assert!(
                        vk1.verify(b"negated-R attack", &sig_odd_r).is_err(),
                        "verifier must reject signature for odd-y nonce point -R"
                    );
                    let bad_batch = [
                        batch[0],
                        BatchItem::new(*vk1, b"negated-R attack", sig_odd_r),
                    ];
                    assert!(verify_batch(&bad_batch, &seed).is_err());
                    break;
                }
                k_cand += $m::Scalar::ONE;
            }

            // 5. Taproot x-only key tweaking (both parity outcomes + cancellation error)
            // Note: on Finney-384, `d = 1` parity-adjusts to `d' = -1`, so `tweak = +1` cancels `-G + G = O`!
            for tweak_u64 in [2u64, 3, 5, 7, 42, 999] {
                let t = $m::Scalar::from_u64(tweak_u64);
                let tweaked_sk = sk1.tweak_add(&t).unwrap();
                let (tweaked_vk, y_odd) = vk1.tweak_add(&t).unwrap();
                assert_eq!(tweaked_sk.verifying_key(), &tweaked_vk);
                assert!(tweaked_vk.check_tweaked(vk1, &t, y_odd));
                assert!(!tweaked_vk.check_tweaked(vk1, &t, !y_odd));

                let sig_tw = tweaked_sk.sign_deterministic(b"taproot tweaked").unwrap();
                tweaked_vk.verify(b"taproot tweaked", &sig_tw).unwrap();
            }
            let cancel_tweak = -(**sk1.signing_scalar());
            assert!(sk1.tweak_add(&cancel_tweak).is_err());
            assert!(vk1.tweak_add(&cancel_tweak).is_err());

            // 5b. `tweak_add` reports the parity of `P + t*G` (recomputed here with the generic
            //     group law), and `check_tweaked` binds the output key, the base key and the
            //     tweak: changing any one of them must fail for either parity.
            let unrelated_vk = *SigningKey::from_bytes(&[0x07u8; $len])
                .unwrap()
                .verifying_key();
            let mut parities_seen = [false; 2];
            for tweak_u64 in 2u64..=17 {
                let t = $m::Scalar::from_u64(tweak_u64);
                let (tweaked_vk, y_odd) = vk1.tweak_add(&t).unwrap();
                let sum = ($m::ProjectivePoint::from(*vk1.as_affine())
                    + $m::ProjectivePoint::GENERATOR * t)
                    .to_affine();
                assert_eq!(bool::from(y_odd), bool::from(sum.y_is_odd()));
                assert_eq!(tweaked_vk.as_bytes().as_slice(), sum.x().as_slice());
                parities_seen[usize::from(bool::from(y_odd))] = true;

                let other_t = t + $m::Scalar::ONE;
                let (other_vk, _) = vk1.tweak_add(&other_t).unwrap();
                assert_ne!(other_vk, tweaked_vk);
                for parity in [y_odd, !y_odd] {
                    assert!(!other_vk.check_tweaked(vk1, &t, parity));
                    assert!(!unrelated_vk.check_tweaked(vk1, &t, parity));
                    assert!(!tweaked_vk.check_tweaked(vk1, &other_t, parity));
                    assert!(!tweaked_vk.check_tweaked(&unrelated_vk, &t, parity));
                    assert!(!tweaked_vk.check_tweaked(vk1, &cancel_tweak, parity));
                }
            }
            assert_eq!(
                parities_seen,
                [true, true],
                "both parities must be exercised"
            );
        }

        #[test]
        fn $fn_ecdh() {
            let a = $m::NonZeroScalar::new($m::Scalar::from_u64(0x1234_5678_9abc)).unwrap();
            let b = $m::NonZeroScalar::new($m::LAMBDA + $m::Scalar::from_u64(77)).unwrap();
            let pk_a = $m::mul_base_ct(&a).to_affine();
            let pk_b = $m::mul_base_ct(&b).to_affine();

            let s_ab = $m::ecdh::diffie_hellman(&a, &pk_b).unwrap();
            let s_ba = $m::ecdh::diffie_hellman(&b, &pk_a).unwrap();
            assert_eq!(s_ab, s_ba);

            let pt_ab = $m::ecdh::diffie_hellman_point(&a, &pk_b).unwrap();
            let pt_ba = $m::ecdh::diffie_hellman_point(&b, &pk_a).unwrap();
            assert_eq!(pt_ab, pt_ba);

            // Reject IDENTITY peer key
            assert!(bool::from(
                $m::ecdh::diffie_hellman(&a, &$m::AffinePoint::IDENTITY).is_none()
            ));
            assert!(bool::from(
                $m::ecdh::diffie_hellman_point(&a, &$m::AffinePoint::IDENTITY).is_none()
            ));
            let mut kdf_ran = false;
            let custom_none =
                $m::ecdh::diffie_hellman_custom(&a, &$m::AffinePoint::IDENTITY, |_x, _y| {
                    kdf_ran = true;
                });
            assert!(custom_none.is_none());
            assert!(!kdf_ran, "the KDF must not run for an invalid peer key");

            // Custom callback receives (x, y)
            let (custom_x, custom_y) =
                $m::ecdh::diffie_hellman_custom(&a, &pk_b, |x, y| (*x, *y)).unwrap();
            assert_eq!(custom_x.as_slice(), pt_ab.x().as_slice());
            assert_eq!(custom_y.as_slice(), pt_ab.y().as_slice());
        }

        #[test]
        fn $fn_ellswift() {
            use $m::ellswift::{EllSwiftPubKey, bip324_ecdh_xonly, ecdh_xonly_raw, xswiftec_inv};

            let p = parse_hex($m::MODULUS_HEX);
            let b = BigUint::from_bytes_be($m::EQUATION_B.to_bytes().as_slice());
            let neg3 = &p - 3u32;
            let c0_ref = mod_sqrt_3mod4(&neg3, &p).unwrap();

            // Verify MINUS_3_SQRT matches principal (-3)^((p+1)/4) mod p
            assert_eq!(
                $m::MINUS_3_SQRT.to_bytes().as_slice(),
                big_to_be::<$len>(&c0_ref).as_slice()
            );
            assert_eq!($m::MINUS_3_SQRT.square(), -$m::FieldElement::from_u64(3));

            // 1. Differential test XSwiftEC decoding against num-bigint on extreme & degenerate inputs:
            //    - all-zero (u = 0, t = 0)
            //    - all-0xff (u >= p, t >= p)
            //    - u = p, t = p + 1
            //    - crafted u^3 + t^2 + 7 == 0 (mod p) hitting the `t = 2*t` degenerate branch!
            let mut deg_ell = None;
            for cand_u in 1u64..100 {
                let u_fe = $m::FieldElement::from_u64(cand_u);
                let neg_rhs = -(u_fe.square() * u_fe + $m::EQUATION_B);
                if let Some(t_fe) = neg_rhs.sqrt().into_option()
                    && !bool::from(t_fe.is_zero())
                {
                    let mut raw = [0u8; $ell_len];
                    raw[..$len].copy_from_slice(u_fe.to_bytes().as_slice());
                    raw[$len..].copy_from_slice(t_fe.to_bytes().as_slice());
                    deg_ell = Some(raw);
                    break;
                }
            }
            let deg_ell = deg_ell.expect("must find (u, t) with u^3 + t^2 + 7 == 0");

            let mut u_eq_p = [0u8; $ell_len];
            u_eq_p[..$len].copy_from_slice(&big_to_be::<$len>(&p));
            u_eq_p[$len..].copy_from_slice(&big_to_be::<$len>(&(&p + 1u32)));

            for raw in [[0u8; $ell_len], [0xffu8; $ell_len], u_eq_p, deg_ell] {
                let mut ub = [0u8; $len];
                let mut tb = [0u8; $len];
                ub.copy_from_slice(&raw[..$len]);
                tb.copy_from_slice(&raw[$len..]);

                let expected_x = ref_xswiftec::<$len>(&ub, &tb, &p, &b, &c0_ref);
                let ell = EllSwiftPubKey::from_bytes(raw);
                assert_eq!(ell.decode_xonly(), expected_x);
                let pt = ell.decode_point();
                assert!(!bool::from(pt.is_identity()));
                assert!(!bool::from(pt.y_is_odd()));
                assert_eq!(pt.x().as_slice(), expected_x.as_slice());
            }

            // 2. Test all 8 cases of xswiftec_inv round-trip on multiple points & u values
            let mut case_hits = [0usize; 8];
            for k_u64 in 1u64..=12 {
                let pt = $m::mul_base_ct(&$m::Scalar::from_u64(k_u64)).to_affine();
                let x = $m::FieldElement::from_bytes(&pt.x()).unwrap();
                for u_seed in 1u64..=16 {
                    let u = $m::FieldElement::from_u64(u_seed * 97 + k_u64 * 13) + $m::BETA;
                    for case in 0u8..8 {
                        if let Some(t) = xswiftec_inv(&x, &u, case) {
                            case_hits[case as usize] += 1;
                            let mut raw = [0u8; $ell_len];
                            raw[..$len].copy_from_slice(u.to_bytes().as_slice());
                            raw[$len..].copy_from_slice(t.to_bytes().as_slice());
                            let ell = EllSwiftPubKey::from_bytes(raw);
                            assert_eq!(
                                ell.decode_xonly().as_slice(),
                                x.to_bytes().as_slice(),
                                "xswiftec_inv failed round-trip at case={case}"
                            );
                        }
                    }
                }
            }
            for (c, &count) in case_hits.iter().enumerate() {
                assert!(count > 0, "xswiftec_inv case {c} was never exercised");
            }

            // 3. Full 2-party BIP-324 v2 handshake (Alice initiator, Bob responder)
            let alice_sk = $m::NonZeroScalar::new($m::Scalar::from_u64(101)).unwrap();
            let bob_sk = $m::NonZeroScalar::new($m::LAMBDA + $m::Scalar::from_u64(202)).unwrap();
            let alice_pt = $m::mul_base_ct(&alice_sk).to_affine();
            let bob_pt = $m::mul_base_ct(&bob_sk).to_affine();

            let alice_ell = EllSwiftPubKey::create_from_secret_with_aux(&alice_sk, &[0x11u8; $len]);
            let bob_ell = EllSwiftPubKey::create_from_secret_with_aux(&bob_sk, &[0x22u8; $len]);
            assert_eq!(alice_ell.decode_xonly().as_slice(), alice_pt.x().as_slice());
            assert_eq!(bob_ell.decode_xonly().as_slice(), bob_pt.x().as_slice());

            assert_eq!(
                ecdh_xonly_raw(&bob_ell, &alice_sk),
                ecdh_xonly_raw(&alice_ell, &bob_sk)
            );
            let k_alice = bip324_ecdh_xonly(&bob_ell, &alice_ell, &alice_sk, true);
            let k_bob = bip324_ecdh_xonly(&alice_ell, &bob_ell, &bob_sk, false);
            assert_eq!(k_alice, k_bob);
            // Reversing role changes transcript order (ours || theirs vs theirs || ours)
            let k_wrong_role = bip324_ecdh_xonly(&bob_ell, &alice_ell, &alice_sk, false);
            assert_ne!(k_alice, k_wrong_role);
        }

        #[test]
        fn $fn_musig2() {
            use $m::musig2::{
                AggNonce, KeyAggContext, MusigError, PubNonce, Session, deterministic_sign,
                key_sort, nonce_agg, nonce_gen_internal,
            };

            let make_sk_pk = |val: u64| -> ([u8; $len], [u8; $comp_len]) {
                let sc = $m::Scalar::from_u64(val);
                let mut sk = [0u8; $len];
                sk.copy_from_slice(sc.to_repr().as_slice());
                let pt = $m::mul_base_ct(&sc).to_affine();
                let pk = $m::encode_compressed(&pt).unwrap();
                (sk, pk)
            };

            let (sk1, pk1) = make_sk_pk(1); // Note: on Finney-384, pk1 = 1*G has odd y (0x03)!
            let (sk2, pk2) = make_sk_pk(2);
            let (sk3, pk3) = make_sk_pk(3333);

            // 1. 3-of-3 sorted session with chained plain + x-only tweaks
            let mut pubkeys = [pk3, pk1, pk2];
            key_sort(&mut pubkeys);
            assert!(pubkeys[0] <= pubkeys[1] && pubkeys[1] <= pubkeys[2]);

            let mut keyagg = KeyAggContext::new(&pubkeys).unwrap();
            let mut plain_tweak = [0u8; $len];
            plain_tweak[$len - 1] = 19;
            keyagg = keyagg.apply_tweak(&plain_tweak, false).unwrap();

            let mut xonly_tweak = [0u8; $len];
            xonly_tweak[$len - 1] = 47;
            keyagg = keyagg.apply_tweak(&xonly_tweak, true).unwrap();

            let agg_vk = keyagg.xonly_pubkey();
            let agg_xbytes = agg_vk.to_bytes();
            let msg = b"MuSig2 multi-party tweaked message";

            let (sec1, pub1) = nonce_gen_internal(
                &[0x11u8; $len],
                Some(&sk1),
                &pk1,
                Some(&agg_xbytes),
                Some(msg),
                Some(b"extra1"),
            )
            .unwrap();
            let (sec2, pub2) = nonce_gen_internal(
                &[0x22u8; $len],
                Some(&sk2),
                &pk2,
                Some(&agg_xbytes),
                Some(msg),
                None,
            )
            .unwrap();
            let (sec3, pub3) =
                nonce_gen_internal(&[0x33u8; $len], None, &pk3, None, None, None).unwrap();

            let aggnonce = nonce_agg(&[pub1, pub2, pub3]).unwrap();
            let session = Session::new(keyagg, &aggnonce, msg);

            let psig1 = session.sign(sec1, &sk1, &pubkeys).unwrap();
            let psig2 = session.sign(sec2, &sk2, &pubkeys).unwrap();
            let psig3 = session.sign(sec3, &sk3, &pubkeys).unwrap();

            assert!(session.partial_sig_verify(&psig1, &pub1, &pk1, &pubkeys));
            assert!(session.partial_sig_verify(&psig2, &pub2, &pk2, &pubkeys));
            assert!(session.partial_sig_verify(&psig3, &pub3, &pk3, &pubkeys));

            // Swapping pubnonce or flipping a bit must fail partial_sig_verify
            assert!(!session.partial_sig_verify(&psig1, &pub2, &pk1, &pubkeys));
            let mut bad_psig = psig1;
            bad_psig[$len - 1] ^= 1;
            assert!(!session.partial_sig_verify(&bad_psig, &pub1, &pk1, &pubkeys));

            // Final aggregate signature MUST verify as a standard Finney Schnorr signature!
            let final_sig = session.partial_sig_agg(&[psig1, psig2, psig3]).unwrap();
            agg_vk.verify(msg, &final_sig).unwrap();

            // With no second distinct key, the repeated key gets its hash coefficient.
            let same = [pk1, pk1];
            let mut list_hash =
                $m::schnorr::tagged_hash_new($m::musig2::KEYAGG_LIST_TAG_DRAFT.as_bytes());
            list_hash.update(pk1);
            list_hash.update(pk1);
            let mut coeff_hash =
                $m::schnorr::tagged_hash_new($m::musig2::KEYAGG_COEFF_TAG_DRAFT.as_bytes());
            coeff_hash.update(list_hash.finalize());
            coeff_hash.update(pk1);
            let digest: $m::FieldBytes = coeff_hash.finalize();
            assert_eq!(
                KeyAggContext::new(&same)
                    .unwrap()
                    .key_agg_coeff(&pk1, &same)
                    .unwrap(),
                <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&digest)
            );

            // A distinct final signer follows the duplicated first key.
            let dup_pks = [pk1, pk1, pk2];
            let dup_keyagg = KeyAggContext::new(&dup_pks).unwrap();
            let (s1_a, p1_a) =
                nonce_gen_internal(&[0x41u8; $len], Some(&sk1), &pk1, None, None, None).unwrap();
            let (s1_b, p1_b) =
                nonce_gen_internal(&[0x42u8; $len], Some(&sk1), &pk1, None, None, None).unwrap();
            let other_agg = nonce_agg(&[p1_a, p1_b]).unwrap();

            let (p2_det, psig2_det) = deterministic_sign(
                &sk2,
                &other_agg,
                dup_keyagg,
                &dup_pks,
                b"stateless final signer",
                Some(&[0x99u8; $len]),
            )
            .unwrap();

            let full_agg = nonce_agg(&[p1_a, p1_b, p2_det]).unwrap();
            let dup_sess = Session::new(dup_keyagg, &full_agg, b"stateless final signer");
            let psig1_a = dup_sess.sign(s1_a, &sk1, &dup_pks).unwrap();
            let psig1_b = dup_sess.sign(s1_b, &sk1, &dup_pks).unwrap();
            assert!(dup_sess.partial_sig_verify(&psig2_det, &p2_det, &pk2, &dup_pks));

            let dup_final = dup_sess
                .partial_sig_agg(&[psig1_a, psig1_b, psig2_det])
                .unwrap();
            dup_keyagg
                .xonly_pubkey()
                .verify(b"stateless final signer", &dup_final)
                .unwrap();

            // 3. Individual PubNonce rejects all-zero infinity encoding, while AggNonce accepts it
            assert_eq!(
                PubNonce::from_bytes(&[0u8; $pn_len]),
                Err(MusigError::InvalidNonce)
            );
            let inf_agg = AggNonce::from_bytes(&[0u8; $pn_len]).unwrap();
            assert_eq!(inf_agg.to_bytes(), [0u8; $pn_len]);

            // 4. `NonceGen` recomputed from its BIP-327 definition for every combination of the
            //    optional inputs: the secret key is XORed into the hashed randomness, each
            //    input is framed with its length, and an absent message differs from an empty
            //    one.
            let ref_nonce_gen = |rand: &[u8; $len],
                                 sk: Option<&[u8; $len]>,
                                 pk: &[u8; $comp_len],
                                 aggpk: Option<&[u8; $len]>,
                                 msg: Option<&[u8]>,
                                 extra: Option<&[u8]>|
             -> [u8; $pn_len] {
                let mut seed = *rand;
                if let Some(sk) = sk {
                    let mut h = $m::schnorr::tagged_hash_new($m::musig2::AUX_TAG_DRAFT.as_bytes());
                    h.update(rand);
                    let mask = h.finalize();
                    for (byte, (s, m)) in seed.iter_mut().zip(sk.iter().zip(mask.iter())) {
                        *byte = s ^ m;
                    }
                }
                let mut out = [0u8; $pn_len];
                for index in 0u8..2 {
                    let mut h =
                        $m::schnorr::tagged_hash_new($m::musig2::NONCE_TAG_DRAFT.as_bytes());
                    h.update(&seed);
                    h.update(&[$comp_len]);
                    h.update(pk);
                    if let Some(aggpk) = aggpk {
                        h.update(&[$len]);
                        h.update(aggpk);
                    } else {
                        h.update(&[0u8]);
                    }
                    if let Some(msg) = msg {
                        h.update(&[1u8]);
                        h.update(&(msg.len() as u64).to_be_bytes());
                        h.update(msg);
                    } else {
                        h.update(&[0u8]);
                    }
                    let extra = extra.unwrap_or(&[]);
                    h.update(&(extra.len() as u32).to_be_bytes());
                    h.update(extra);
                    h.update(&[index]);
                    let digest: $m::FieldBytes = h.finalize();
                    let k = <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&digest);
                    let start = usize::from(index) * $comp_len;
                    out[start..start + $comp_len].copy_from_slice(
                        &$m::encode_compressed(&$m::mul_base_ct_affine(&k)).unwrap(),
                    );
                }
                out
            };
            let rand = [0x5au8; $len];
            let aggpk_opts: [Option<&[u8; $len]>; 2] = [None, Some(&agg_xbytes)];
            let msg_opts: [Option<&[u8]>; 3] = [None, Some(b""), Some(msg)];
            let extra_opts: [Option<&[u8]>; 3] = [None, Some(b""), Some(b"extra1")];
            let mut distinct_nonces: Vec<[u8; $pn_len]> = Vec::new();
            for sk_opt in [None, Some(&sk1), Some(&sk2)] {
                for aggpk_opt in aggpk_opts {
                    for msg_opt in msg_opts {
                        for extra_opt in extra_opts {
                            let (_, pubnonce) = nonce_gen_internal(
                                &rand, sk_opt, &pk1, aggpk_opt, msg_opt, extra_opt,
                            )
                            .unwrap();
                            let expected =
                                ref_nonce_gen(&rand, sk_opt, &pk1, aggpk_opt, msg_opt, extra_opt);
                            assert_eq!(pubnonce.to_bytes(), expected);
                            // An absent `extra_in` is the empty string; any other difference
                            // between two sets of inputs must change the nonce.
                            if extra_opt != Some(b"".as_slice()) {
                                assert!(!distinct_nonces.contains(&expected));
                                distinct_nonces.push(expected);
                            }
                        }
                    }
                }
            }
            assert_eq!(distinct_nonces.len(), 3 * 2 * 3 * 2);

            // 5. Both signs of the tweak accumulator and both parities of the final key. `gacc`
            //    changes sign whenever an x-only tweak meets an aggregate key with odd `y`, and
            //    the parity of the final key contributes one more sign: each of the four
            //    combinations must sign, verify partially and aggregate to a valid signature.
            let chain_msg = b"MuSig2 tweak sign combinations";
            let signers = [(&sk1, &pk1), (&sk2, &pk2), (&sk3, &pk3)];
            let mut combos_seen = [[false; 2]; 2];
            let mut chain = 0u8;
            while combos_seen != [[true; 2]; 2] {
                chain += 1;
                assert!(
                    chain < 64,
                    "tweak chains must reach all four sign combinations"
                );
                let mut ctx = KeyAggContext::new(&pubkeys).unwrap();
                let mut gacc_negative = false;
                for step in 0u8..3 {
                    let mut tweak = [0u8; $len];
                    tweak[$len - 1] = chain;
                    tweak[$len - 2] = step;
                    let is_xonly = step != 0;
                    if is_xonly && bool::from(ctx.aggregated_point().y_is_odd()) {
                        gacc_negative = !gacc_negative;
                    }
                    ctx = ctx.apply_tweak(&tweak, is_xonly).unwrap();
                }
                let q_odd = bool::from(ctx.aggregated_point().y_is_odd());
                let seen = &mut combos_seen[usize::from(gacc_negative)][usize::from(q_odd)];
                if *seen {
                    continue;
                }
                *seen = true;

                let agg_x = ctx.xonly_pubkey().to_bytes();
                let mut secnonces = Vec::new();
                let mut pubnonces = Vec::new();
                for (i, (sk, pk)) in signers.iter().enumerate() {
                    let mut rand = [chain; $len];
                    rand[0] = i as u8;
                    let (secnonce, pubnonce) = nonce_gen_internal(
                        &rand,
                        Some(*sk),
                        pk,
                        Some(&agg_x),
                        Some(chain_msg),
                        None,
                    )
                    .unwrap();
                    secnonces.push(secnonce);
                    pubnonces.push(pubnonce);
                }
                let chain_agg = nonce_agg(&pubnonces).unwrap();
                let chain_session = Session::new(ctx, &chain_agg, chain_msg);
                let mut psigs = Vec::new();
                for ((secnonce, pubnonce), (sk, pk)) in
                    secnonces.into_iter().zip(&pubnonces).zip(signers)
                {
                    let psig = chain_session.sign(secnonce, sk, &pubkeys).unwrap();
                    assert!(chain_session.partial_sig_verify(&psig, pubnonce, pk, &pubkeys));
                    psigs.push(psig);
                }
                let chain_sig = chain_session.partial_sig_agg(&psigs).unwrap();
                ctx.xonly_pubkey().verify(chain_msg, &chain_sig).unwrap();
            }
        }

        /// Regression tests for the MuSig2 hardening changes: the key list is bound to the
        /// `KeyAggContext`, `deterministic_sign` follows BIP-327 on infinite nonce halves,
        /// `Session::sign` no longer self-verifies while `Session::sign_verified` does, and
        /// over-long `extra_in` is rejected instead of having its length prefix truncated.
        #[test]
        fn $fn_musig2_hardening() {
            use $m::musig2::{
                AggNonce, KeyAggContext, MusigError, PubNonce, Session, deterministic_sign,
                nonce_agg, nonce_gen_internal,
            };

            let sk_bytes = |sc: &$m::Scalar| -> [u8; $len] {
                let mut sk = [0u8; $len];
                sk.copy_from_slice(sc.to_repr().as_slice());
                sk
            };
            let make_sk_pk = |val: u64| -> ($m::Scalar, [u8; $len], [u8; $comp_len]) {
                let sc = $m::Scalar::from_u64(val);
                let pt = $m::mul_base_ct_affine(&sc);
                (sc, sk_bytes(&sc), $m::encode_compressed(&pt).unwrap())
            };

            let (d1, sk1, pk1) = make_sk_pk(0x1111);
            let (d2, sk2, pk2) = make_sk_pk(0x2222);
            let (_d3, sk3, pk3) = make_sk_pk(0x3333);
            let msg = b"MuSig2 key-list binding";

            // --- A. One key list per context -------------------------------------------------
            let list = [pk1, pk2];
            let ctx = KeyAggContext::new(&list).unwrap();
            let nonce1 =
                || nonce_gen_internal(&[0x51u8; $len], Some(&sk1), &pk1, None, None, None).unwrap();
            let nonce2 =
                || nonce_gen_internal(&[0x52u8; $len], Some(&sk2), &pk2, None, None, None).unwrap();
            let (sec1, pub1) = nonce1();
            let (sec2, pub2) = nonce2();
            let aggnonce = nonce_agg(&[pub1, pub2]).unwrap();
            let session = Session::new(ctx, &aggnonce, msg);

            // The right list works, and a signer that is not in it is reported as such.
            assert!(ctx.key_agg_coeff(&pk1, &list).is_ok());
            assert_eq!(
                ctx.key_agg_coeff(&pk3, &list),
                Err(MusigError::SignerNotInPubkeys)
            );

            // Any other slice is rejected before the membership test: a permutation, a
            // superset, a subset, the empty slice, a repeated key, and an unrelated list.
            let wrong_lists: [&[[u8; $comp_len]]; 6] = [
                &[pk2, pk1],
                &[pk1, pk2, pk3],
                &[pk1],
                &[],
                &[pk1, pk2, pk2],
                &[pk3],
            ];
            for wrong in wrong_lists {
                for pk in [&pk1, &pk2, &pk3] {
                    assert_eq!(
                        ctx.key_agg_coeff(pk, wrong),
                        Err(MusigError::PubkeysMismatch)
                    );
                }
                let (sec, _) = nonce1();
                assert_eq!(
                    session.sign(sec, &sk1, wrong),
                    Err(MusigError::PubkeysMismatch)
                );
                let (sec, _) = nonce1();
                assert_eq!(
                    session.sign_verified(sec, &sk1, wrong, &pub1),
                    Err(MusigError::PubkeysMismatch)
                );
                assert_eq!(
                    deterministic_sign(&sk1, &aggnonce, ctx, wrong, msg, None),
                    Err(MusigError::PubkeysMismatch)
                );
            }

            let psig1 = session.sign(sec1, &sk1, &list).unwrap();
            let psig2 = session.sign(sec2, &sk2, &list).unwrap();
            assert!(session.partial_sig_verify(&psig1, &pub1, &pk1, &list));
            assert!(session.partial_sig_verify(&psig2, &pub2, &pk2, &list));
            for wrong in wrong_lists {
                assert!(!session.partial_sig_verify(&psig1, &pub1, &pk1, wrong));
            }
            let sig = session.partial_sig_agg(&[psig1, psig2]).unwrap();
            ctx.xonly_pubkey().verify(msg, &sig).unwrap();

            // --- B. The two-context key-recovery scenario is refused -------------------------
            //
            // A coordinator builds two contexts that do NOT contain the victim's key `pk3`,
            // from different lists, and tweaks both to the same aggregate key `q* * G`. The
            // deterministic nonce depends only on (sk, aggothernonce, aggregate key, msg), so
            // it is identical in both contexts while the victim's coefficient is not: two such
            // partial signatures reveal the secret key. Before the fix the victim's signer
            // accepted this as long as the slice it was handed contained its own key.
            let n_minus = |a: &$m::Scalar, b: &$m::Scalar| *a - *b;
            let q_star = $m::Scalar::from_u64(0x7777_7777);
            let ctx_a0 = KeyAggContext::new(&[pk1]).unwrap();
            let ctx_b0 = KeyAggContext::new(&[pk2]).unwrap();
            let a1 = ctx_a0.key_agg_coeff(&pk1, &[pk1]).unwrap();
            let a2 = ctx_b0.key_agg_coeff(&pk2, &[pk2]).unwrap();
            let ctx_a = ctx_a0
                .apply_tweak(&sk_bytes(&n_minus(&q_star, &(a1 * d1))), false)
                .unwrap();
            let ctx_b = ctx_b0
                .apply_tweak(&sk_bytes(&n_minus(&q_star, &(a2 * d2))), false)
                .unwrap();
            assert_eq!(
                ctx_a.xonly_pubkey().to_bytes(),
                ctx_b.xonly_pubkey().to_bytes(),
                "both attacker contexts must present the same aggregate key"
            );
            let other_agg = nonce_agg(&[pub1]).unwrap();
            for (ctx_x, own_list) in [(ctx_a, [pk1]), (ctx_b, [pk2])] {
                // The slice the attacker wants the victim to use: contains the victim's key.
                assert_eq!(
                    deterministic_sign(&sk3, &other_agg, ctx_x, &[pk3], msg, None),
                    Err(MusigError::PubkeysMismatch)
                );
                assert_eq!(
                    deterministic_sign(&sk3, &other_agg, ctx_x, &[own_list[0], pk3], msg, None),
                    Err(MusigError::PubkeysMismatch)
                );
                // The context's real list: the victim is simply not a participant.
                assert_eq!(
                    deterministic_sign(&sk3, &other_agg, ctx_x, &own_list, msg, None),
                    Err(MusigError::SignerNotInPubkeys)
                );
            }

            // --- C. `sign` vs `sign_verified` ------------------------------------------------
            let (sec_a, pub_a) = nonce2();
            let (sec_b, pub_b) = nonce2();
            let (sec_c, _) = nonce2();
            assert_eq!(pub_a, pub_b);
            let plain = session.sign(sec_a, &sk2, &list).unwrap();
            let verified = session.sign_verified(sec_b, &sk2, &list, &pub_a).unwrap();
            assert_eq!(plain, verified);
            assert_eq!(plain, psig2);
            // A public nonce that does not belong to the secret nonce is a failed self-check.
            assert_eq!(
                session.sign_verified(sec_c, &sk2, &list, &pub1),
                Err(MusigError::InvalidPartialSignature(0))
            );

            // --- D. BIP-327 `DeterministicSign` rejects infinite aggothernonce halves --------
            let mut first_inf = [0u8; $pn_len];
            first_inf[$comp_len..].copy_from_slice(&pk1);
            let mut second_inf = [0u8; $pn_len];
            second_inf[..$comp_len].copy_from_slice(&pk1);
            for bytes in [[0u8; $pn_len], first_inf, second_inf] {
                let agg_other = AggNonce::from_bytes(&bytes).unwrap();
                assert_eq!(
                    deterministic_sign(&sk2, &agg_other, ctx, &list, msg, None),
                    Err(MusigError::InvalidNonce)
                );
            }
            // A finite aggothernonce still works and its partial signature aggregates.
            let (pub2_det, psig2_det) =
                deterministic_sign(&sk2, &other_agg, ctx, &list, msg, Some(&[0x77u8; $len]))
                    .unwrap();
            let det_agg = nonce_agg(&[pub1, pub2_det]).unwrap();
            let det_session = Session::new(ctx, &det_agg, msg);
            let (sec1_det, _) = nonce1();
            let psig1_det = det_session.sign(sec1_det, &sk1, &list).unwrap();
            let det_sig = det_session
                .partial_sig_agg(&[psig1_det, psig2_det])
                .unwrap();
            ctx.xonly_pubkey().verify(msg, &det_sig).unwrap();

            // --- F. A secret nonce only signs for the key it was generated for ----------------
            //
            // BIP-327 `Sign` fails when the signer's key is not the one stored in the secret
            // nonce; a secret key outside `[1, n - 1]` is refused the same way.
            let (sec_for_1, pub_for_1) = nonce1();
            assert_eq!(
                session.sign(sec_for_1, &sk2, &list),
                Err(MusigError::InvalidSecretKey)
            );
            let (sec_for_1, _) = nonce1();
            assert_eq!(
                session.sign_verified(sec_for_1, &sk2, &list, &pub_for_1),
                Err(MusigError::InvalidSecretKey)
            );
            for bad_sk in [[0u8; $len], [0xffu8; $len]] {
                let (sec_for_1, _) = nonce1();
                assert_eq!(
                    session.sign(sec_for_1, &bad_sk, &list),
                    Err(MusigError::InvalidSecretKey)
                );
            }

            // --- G. BIP-327: a final nonce at infinity is replaced by the generator ----------
            //
            // Both halves of this aggregate nonce are the point at infinity (the all-zero
            // encoding), so `R' = R_1 + b * R_2` is infinite whatever `b` is. Signing and
            // partial verification must agree on the substitute `R = G`, including its
            // parity, and the aggregated signature must carry `x(G)` as its `r`.
            let inf_agg = AggNonce::from_bytes(&[0u8; $pn_len]).unwrap();
            let inf_session = Session::new(ctx, &inf_agg, msg);
            let (sec_inf, pub_inf) = nonce1();
            let psig_inf = inf_session.sign(sec_inf, &sk1, &list).unwrap();
            assert!(inf_session.partial_sig_verify(&psig_inf, &pub_inf, &pk1, &list));
            let sig_inf = inf_session.partial_sig_agg(&[psig_inf]).unwrap();
            assert_eq!(
                sig_inf.r_bytes(),
                &$m::encode_xonly(&$m::GENERATOR).unwrap()
            );

            // --- H. Range and validity checks on tweaks, partial signatures and keys ---------
            let order = parse_hex($m::ORDER_HEX);
            let order_bytes = big_to_be::<$len>(&order);
            let above_order = big_to_be::<$len>(&(&order + 1u32));

            // A tweak must be below the group order, for plain and x-only tweaks alike.
            for bad_tweak in [order_bytes, above_order, [0xffu8; $len]] {
                for is_xonly in [false, true] {
                    assert_eq!(
                        ctx.apply_tweak(&bad_tweak, is_xonly),
                        Err(MusigError::InvalidTweak)
                    );
                }
            }
            // A tweak that cancels the aggregate key is refused. Its discrete logarithm is
            // known here: `Q = (a_1*d_1 + a_2*d_2)*G`. An x-only tweak is added to the
            // even-`y` one of `Q` and `-Q`, so the cancelling tweak depends on the parity.
            let coeff1 = ctx.key_agg_coeff(&pk1, &list).unwrap();
            let coeff2 = ctx.key_agg_coeff(&pk2, &list).unwrap();
            let q_log = coeff1 * d1 + coeff2 * d2;
            assert_eq!(&$m::mul_base_ct_affine(&q_log), ctx.aggregated_point());
            let xonly_cancel = if bool::from(ctx.aggregated_point().y_is_odd()) {
                q_log
            } else {
                -q_log
            };
            assert_eq!(
                ctx.apply_tweak(&sk_bytes(&-q_log), false),
                Err(MusigError::InvalidTweak)
            );
            assert_eq!(
                ctx.apply_tweak(&sk_bytes(&xonly_cancel), true),
                Err(MusigError::InvalidTweak)
            );
            assert!(ctx.apply_tweak(&sk_bytes(&q_log), false).is_ok());
            assert!(ctx.apply_tweak(&sk_bytes(&-xonly_cancel), true).is_ok());

            // A partial signature must be below the group order: aggregation names the
            // offending index, and partial verification fails.
            assert_eq!(
                session.partial_sig_agg(&[psig1, order_bytes]),
                Err(MusigError::InvalidPartialSignature(1))
            );
            assert_eq!(
                session.partial_sig_agg(&[[0xffu8; $len], psig2]),
                Err(MusigError::InvalidPartialSignature(0))
            );
            for bad_psig in [order_bytes, above_order, [0xffu8; $len]] {
                assert!(!session.partial_sig_verify(&bad_psig, &pub1, &pk1, &list));
            }

            // Empty inputs are refused everywhere.
            assert_eq!(session.partial_sig_agg(&[]), Err(MusigError::EmptyInputs));
            assert_eq!(nonce_agg(&[]), Err(MusigError::EmptyInputs));
            assert_eq!(KeyAggContext::new(&[]), Err(MusigError::EmptyInputs));

            // Only a valid compressed public key is accepted: by `NonceGen`, by key
            // aggregation (which names the offending index) and by partial verification.
            let twist_x = (1u64..64)
                .map($m::FieldElement::from_u64)
                .find(|x| bool::from((x.square() * *x + $m::EQUATION_B).sqrt().is_none()))
                .expect("a small x that is not on the curve");
            let mut off_curve = [0x02u8; $comp_len];
            off_curve[1..].copy_from_slice(twist_x.to_bytes().as_slice());
            let mut bad_tag = pk1;
            bad_tag[0] = 0x04;
            let mut x_not_reduced = [0xffu8; $comp_len];
            x_not_reduced[0] = 0x02;
            for bad_pk in [[0u8; $comp_len], bad_tag, off_curve, x_not_reduced] {
                assert_eq!(
                    nonce_gen_internal(&[0x61u8; $len], None, &bad_pk, None, None, None).err(),
                    Some(MusigError::InvalidPublicKey(0))
                );
                assert_eq!(
                    KeyAggContext::new(&[bad_pk, pk1]),
                    Err(MusigError::InvalidPublicKey(0))
                );
                assert_eq!(
                    KeyAggContext::new(&[pk1, bad_pk]),
                    Err(MusigError::InvalidPublicKey(1))
                );
                assert!(!session.partial_sig_verify(&psig1, &pub1, &bad_pk, &list));
            }

            // --- I. Partial verification recomputed from its BIP-327 definition ---------------
            //
            // `PartialSigVerify` accepts `s` iff `s*G == Re + e*a*g*P`, where `Re` is
            // `R_1 + b*R_2` of the signer's public nonce, negated when the session nonce `R`
            // has odd `y`. Nothing ties that public nonce to the aggregate nonce, so with
            // `R_2 = G` and `R_1` chosen to make `Re = -e*a*g*P`, the partial signature `s = 0`
            // is valid. Building that nonce needs `b`, `e` and both signs, all recomputed here
            // from their definitions. The same scalar written as `n` (that is, `0 + n`) must
            // then be refused, because it is not canonical.
            {
                let hash_scalar = |tag: &str, parts: [&[u8]; 3]| -> $m::Scalar {
                    let mut h = $m::schnorr::tagged_hash_new(tag.as_bytes());
                    for part in parts {
                        h.update(part);
                    }
                    let digest: $m::FieldBytes = h.finalize();
                    <$m::Scalar as Reduce<$m::FieldBytes>>::reduce(&digest)
                };
                let sign = |negative: bool| {
                    if negative {
                        -$m::Scalar::ONE
                    } else {
                        $m::Scalar::ONE
                    }
                };
                let half = |bytes: &[u8]| -> $m::ProjectivePoint {
                    let arr: [u8; $comp_len] = bytes.try_into().unwrap();
                    $m::ProjectivePoint::from($m::decode_compressed(&arr).unwrap())
                };

                let agg_bytes = aggnonce.to_bytes();
                let q_x = ctx.xonly_pubkey().to_bytes();
                let b = hash_scalar($m::musig2::NONCECOEF_TAG_DRAFT, [&agg_bytes, &q_x, msg]);
                let r =
                    (half(&agg_bytes[..$comp_len]) + half(&agg_bytes[$comp_len..]) * b).to_affine();
                assert!(!bool::from(r.is_identity()));
                let e = hash_scalar($m::schnorr::CHALLENGE_TAG, [r.x().as_slice(), &q_x, msg]);
                let g = sign(bool::from(ctx.aggregated_point().y_is_odd()));
                let r_sign = sign(bool::from(r.y_is_odd()));

                // `r_sign * (R_1 + b*G) == -e*a*g*d_1*G`; this context carries no tweak, so
                // `gacc == 1`.
                let re_log = -(r_sign * e * coeff1 * g * d1);
                let mut crafted = [0u8; $pn_len];
                crafted[..$comp_len].copy_from_slice(
                    &$m::encode_compressed(&$m::mul_base_ct_affine(&(re_log - b))).unwrap(),
                );
                crafted[$comp_len..]
                    .copy_from_slice(&$m::encode_compressed(&$m::GENERATOR).unwrap());
                let crafted = PubNonce::from_bytes(&crafted).unwrap();

                let zero_psig = [0u8; $len];
                let mut one_psig = [0u8; $len];
                one_psig[$len - 1] = 1;
                assert!(session.partial_sig_verify(&zero_psig, &crafted, &pk1, &list));
                assert!(!session.partial_sig_verify(&one_psig, &crafted, &pk1, &list));
                assert!(!session.partial_sig_verify(&zero_psig, &crafted, &pk2, &list));
                assert!(!session.partial_sig_verify(&zero_psig, &pub1, &pk1, &list));
                assert!(!session.partial_sig_verify(&order_bytes, &crafted, &pk1, &list));
            }

            // --- E. `extra_in` longer than the 4-byte BIP-327 length prefix can express ------
            //
            // The buffer is 4 GiB of untouched zero pages: the length check runs before
            // anything is hashed, so no page is ever read.
            #[cfg(target_pointer_width = "64")]
            {
                let huge = vec![0u8; (u32::MAX as usize) + 1];
                assert_eq!(
                    nonce_gen_internal(&[0x61u8; $len], None, &pk1, None, None, Some(&huge)).err(),
                    Some(MusigError::ExtraInputTooLong)
                );
                // The largest framable length class is still accepted (checked on a small
                // input: the boundary itself would mean hashing 4 GiB).
                assert!(
                    nonce_gen_internal(&[0x61u8; $len], None, &pk1, None, None, Some(&huge[..8]))
                        .is_ok()
                );
            }
        }
    };
}

impl_protocol_suite!(
    mod_name: secp384k1,
    field_len: 48,
    comp_len: 49,
    sig_len: 96,
    ell_len: 96,
    pubnonce_len: 98,
    gy_is_odd: false,
    fn_schnorr: secp384k1_schnorr_and_tweaking,
    fn_ecdh: secp384k1_ecdh,
    fn_ellswift: secp384k1_ellswift,
    fn_musig2: secp384k1_musig2,
    fn_musig2_hardening: secp384k1_musig2_hardening
);

impl_protocol_suite!(
    mod_name: secp512k1,
    field_len: 64,
    comp_len: 65,
    sig_len: 128,
    ell_len: 128,
    pubnonce_len: 130,
    gy_is_odd: false,
    fn_schnorr: secp512k1_schnorr_and_tweaking,
    fn_ecdh: secp512k1_ecdh,
    fn_ellswift: secp512k1_ellswift,
    fn_musig2: secp512k1_musig2,
    fn_musig2_hardening: secp512k1_musig2_hardening
);

#[cfg(feature = "finney")]
impl_protocol_suite!(
    mod_name: finney384,
    field_len: 48,
    comp_len: 49,
    sig_len: 96,
    ell_len: 96,
    pubnonce_len: 98,
    gy_is_odd: true,
    fn_schnorr: finney384_schnorr_and_tweaking,
    fn_ecdh: finney384_ecdh,
    fn_ellswift: finney384_ellswift,
    fn_musig2: finney384_musig2,
    fn_musig2_hardening: finney384_musig2_hardening
);

#[cfg(feature = "finney")]
impl_protocol_suite!(
    mod_name: finney512,
    field_len: 64,
    comp_len: 65,
    sig_len: 128,
    ell_len: 128,
    pubnonce_len: 130,
    gy_is_odd: false,
    fn_schnorr: finney512_schnorr_and_tweaking,
    fn_ecdh: finney512_ecdh,
    fn_ellswift: finney512_ellswift,
    fn_musig2: finney512_musig2,
    fn_musig2_hardening: finney512_musig2_hardening
);
