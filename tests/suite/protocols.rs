//! Comprehensive unit, property, and `num-bigint` differential tests for:
//! - Milestone A: `schnorr` (BIP-340 signing, zero-inversion Jacobian verify, zero-`alloc` batch
//!   verify, Taproot x-only tweaking) & `ecdh`
//! - Milestone B: `ellswift` (BIP-324 `XSwiftEC` / `XSwiftECInv` all 8 cases, degenerate inputs,
//!   and directional v2 transport XDH)
//! - Milestone C: `musig2` (BIP-327 KeyAgg, plain & x-only chained tweaks, single-use `SecNonce`,
//!   `AggNonce` infinity cancellation, `deterministic_sign`, and standard Schnorr verification)

use elliptic_curve::{ff::PrimeField, ops::Reduce, point::AffineCoordinates};
use finneycurves::{
    finney384, finney512,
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
        fn_musig2: $fn_musig2:ident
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

            // Find first quadratic-twist x (non-square x^3 + 7) and ensure VerifyingKey rejects it
            for cand_x in 1u32..40 {
                let cx = BigUint::from(cand_x);
                let rhs = (&cx * &cx * &cx + 7u32) % &p;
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
                    let bad_batch = [BatchItem::new(*vk1, b"negated-R attack", sig_odd_r)];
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

            // Custom callback receives (x, y)
            let custom_x = $m::ecdh::diffie_hellman_custom(&a, &pk_b, |x, _y| *x).unwrap();
            assert_eq!(custom_x.as_slice(), pt_ab.x().as_slice());
        }

        #[test]
        fn $fn_ellswift() {
            use $m::ellswift::{EllSwiftPubKey, bip324_ecdh_xonly, ecdh_xonly_raw, xswiftec_inv};

            let p = parse_hex($m::MODULUS_HEX);
            let b = BigUint::from(7u32);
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

            // 2. Duplicate participant keys [pk1, pk1] (second_key == [0; comp_len] edge case)
            //    + stateless `deterministic_sign` for signer 2!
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
        }
    };
}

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
    fn_musig2: finney384_musig2
);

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
    fn_musig2: finney512_musig2
);
