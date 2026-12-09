//! Criterion micro-benchmarks for Finney-384 (`secp384k1`) and Finney-512 (`secp512k1` candidate)
//! field, scalar, GLV split, constant-time scalar multiplication, and variable-time
//! 4-stream GLV + w-NAF + Strauss `double_mul_vartime`.
//!
//! Run the default backend (`solinas` on 64-bit targets, `bigint` elsewhere):
//!   cargo bench --bench curves
//!
//! Run another backend (`bigint`, `fiat` or `solinas`):
//!   RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo bench --bench curves

#![allow(missing_docs)]

use core::hint::black_box;
use std::time::Duration;

use criterion::{Criterion, criterion_group, criterion_main};
use elliptic_curve::{
    ff::{Field, PrimeField},
    ops::MulVartime,
};
use finneycurves::{finney384, finney512};

fn bench_finney384(c: &mut Criterion) {
    let mut group = c.benchmark_group("finney384");
    group.warm_up_time(Duration::from_millis(250));
    group.measurement_time(Duration::from_millis(600));
    group.sample_size(30);

    let fe_a = finney384::GENERATOR_Y;
    let fe_b = finney384::BETA;
    let fe_sq = fe_a.square();

    let sc_a = finney384::Scalar::from_repr(
        [
            0x7a, 0x3b, 0x91, 0xd4, 0xe2, 0x18, 0x55, 0xc7, 0x09, 0x4f, 0x62, 0xa8, 0xd1, 0x33,
            0xbe, 0x71, 0x4c, 0x89, 0x20, 0xf6, 0x1b, 0xe5, 0x93, 0x47, 0x68, 0xaa, 0x12, 0xdf,
            0x50, 0x7c, 0x3e, 0x9b, 0x84, 0x15, 0x6d, 0xc2, 0x29, 0xf0, 0x41, 0x77, 0xb3, 0x58,
            0x0e, 0x96, 0xda, 0x2f, 0x63, 0xbd,
        ]
        .into(),
    )
    .unwrap();
    let sc_b = finney384::LAMBDA + sc_a;
    let pt_p = finney384::mul_base_ct(&sc_a);
    let pt_p_aff = pt_p.to_affine();

    group.bench_function("field/mul", |b| {
        b.iter(|| black_box(fe_a) * black_box(fe_b));
    });
    group.bench_function("field/square", |b| {
        b.iter(|| black_box(fe_a).square());
    });
    group.bench_function("field/invert", |b| {
        b.iter(|| Field::invert(&black_box(fe_a)));
    });
    group.bench_function("field/sqrt", |b| {
        b.iter(|| black_box(fe_sq).sqrt());
    });

    group.bench_function("scalar/mul", |b| {
        b.iter(|| black_box(sc_a) * black_box(sc_b));
    });
    group.bench_function("scalar/invert", |b| {
        b.iter(|| Field::invert(&black_box(sc_a)));
    });
    group.bench_function("scalar/split_glv", |b| {
        b.iter(|| finney384::split_scalar_glv(black_box(&sc_a)));
    });

    group.bench_function("group/mul_base_ct", |b| {
        b.iter(|| finney384::mul_base_ct(black_box(&sc_a)));
    });
    group.bench_function("group/mul_ct_glv", |b| {
        b.iter(|| finney384::mul_ct(black_box(&pt_p), black_box(&sc_b)));
    });
    group.bench_function("group/mul_ct_no_glv", |b| {
        b.iter(|| black_box(pt_p) * black_box(sc_b));
    });
    group.bench_function("group/mul_vartime", |b| {
        b.iter(|| black_box(pt_p).mul_vartime(black_box(&sc_b)));
    });
    group.bench_function("group/double_mul_vartime", |b| {
        b.iter(|| {
            finney384::double_mul_vartime(black_box(&sc_a), black_box(&pt_p), black_box(&sc_b))
        });
    });
    group.bench_function("group/double_mul_affine_vartime", |b| {
        b.iter(|| {
            finney384::double_mul_affine_vartime(
                black_box(&sc_a),
                black_box(&pt_p_aff),
                black_box(&sc_b),
            )
        });
    });

    let nz_a = finney384::NonZeroScalar::new(sc_a).unwrap();
    let sk = finney384::schnorr::SigningKey::from(nz_a);
    let vk = *sk.verifying_key();
    let msg = b"Criterion benchmark payload for Finney-384 Schnorr & MuSig2";
    let aux = [0x5au8; 48];
    let sig = sk.sign_with_aux(msg, &aux).unwrap();
    let ell = finney384::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&nz_a, &aux);

    group.bench_function("schnorr/sign", |b| {
        b.iter(|| sk.sign_with_aux(black_box(msg), black_box(&aux)).unwrap());
    });
    group.bench_function("schnorr/verify", |b| {
        b.iter(|| vk.verify(black_box(msg), black_box(&sig)).unwrap());
    });
    // 64 distinct (key, message, signature) triples; the batch benchmarks report the time
    // for the whole batch, so divide by the batch size to compare with `schnorr/verify`.
    let batch_keys: Vec<finney384::schnorr::SigningKey> = (1u64..=64)
        .map(|i| {
            let d = finney384::NonZeroScalar::new(sc_a + finney384::Scalar::from(i)).unwrap();
            finney384::schnorr::SigningKey::from(d)
        })
        .collect();
    let batch_msgs: Vec<[u8; 32]> = (0u8..64).map(|i| [i; 32]).collect();
    let batch_sigs: Vec<finney384::schnorr::Signature> = batch_keys
        .iter()
        .zip(&batch_msgs)
        .map(|(k, m)| k.sign_with_aux(m, &aux).unwrap())
        .collect();
    let batch: Vec<finney384::schnorr::BatchItem<'_>> = (0..64)
        .map(|i| {
            finney384::schnorr::BatchItem::new(
                *batch_keys[i].verifying_key(),
                &batch_msgs[i],
                batch_sigs[i],
            )
        })
        .collect();
    let batch_seed = [0x42u8; 48];
    for size in [4usize, 16, 64] {
        group.bench_function(format!("schnorr/verify_batch_{size}"), |b| {
            b.iter(|| {
                finney384::schnorr::verify_batch(black_box(&batch[..size]), &batch_seed).unwrap();
            });
        });
    }

    group.bench_function("ellswift/decode", |b| {
        b.iter(|| black_box(ell).decode_xonly());
    });
    group.bench_function("ellswift/create", |b| {
        b.iter(|| {
            finney384::ellswift::EllSwiftPubKey::create_from_secret_with_aux(
                black_box(&nz_a),
                black_box(&aux),
            )
        });
    });

    group.finish();
}

fn bench_finney512(c: &mut Criterion) {
    let mut group = c.benchmark_group("finney512");
    group.warm_up_time(Duration::from_millis(250));
    group.measurement_time(Duration::from_millis(600));
    group.sample_size(30);

    let fe_a = finney512::GENERATOR_Y;
    let fe_b = finney512::BETA;
    let fe_sq = fe_a.square();

    let sc_a = finney512::Scalar::from_repr(
        [
            0x6c, 0x91, 0x2f, 0xa4, 0xd8, 0x0b, 0x73, 0xe5, 0x19, 0x5c, 0x82, 0xf7, 0x3e, 0x64,
            0xab, 0x10, 0x9d, 0x46, 0xc3, 0x28, 0x7f, 0xe1, 0x54, 0x8a, 0xb2, 0x07, 0x39, 0xd6,
            0x6e, 0x95, 0x1c, 0xf0, 0x43, 0x88, 0xad, 0x21, 0x76, 0xcb, 0x5e, 0x93, 0x0f, 0x62,
            0xb7, 0x34, 0xde, 0x81, 0x4a, 0x99, 0x2c, 0x75, 0xe8, 0x13, 0x5b, 0xa0, 0xf4, 0x69,
            0x38, 0xcd, 0x72, 0x1e, 0x87, 0xb5, 0x4d, 0x9f,
        ]
        .into(),
    )
    .unwrap();
    let sc_b = finney512::LAMBDA + sc_a;
    let pt_p = finney512::mul_base_ct(&sc_a);
    let pt_p_aff = pt_p.to_affine();

    group.bench_function("field/mul", |b| {
        b.iter(|| black_box(fe_a) * black_box(fe_b));
    });
    group.bench_function("field/square", |b| {
        b.iter(|| black_box(fe_a).square());
    });
    group.bench_function("field/invert", |b| {
        b.iter(|| Field::invert(&black_box(fe_a)));
    });
    group.bench_function("field/sqrt", |b| {
        b.iter(|| black_box(fe_sq).sqrt());
    });

    group.bench_function("scalar/mul", |b| {
        b.iter(|| black_box(sc_a) * black_box(sc_b));
    });
    group.bench_function("scalar/invert", |b| {
        b.iter(|| Field::invert(&black_box(sc_a)));
    });
    group.bench_function("scalar/split_glv", |b| {
        b.iter(|| finney512::split_scalar_glv(black_box(&sc_a)));
    });

    group.bench_function("group/mul_base_ct", |b| {
        b.iter(|| finney512::mul_base_ct(black_box(&sc_a)));
    });
    group.bench_function("group/mul_ct_glv", |b| {
        b.iter(|| finney512::mul_ct(black_box(&pt_p), black_box(&sc_b)));
    });
    group.bench_function("group/mul_ct_no_glv", |b| {
        b.iter(|| black_box(pt_p) * black_box(sc_b));
    });
    group.bench_function("group/mul_vartime", |b| {
        b.iter(|| black_box(pt_p).mul_vartime(black_box(&sc_b)));
    });
    group.bench_function("group/double_mul_vartime", |b| {
        b.iter(|| {
            finney512::double_mul_vartime(black_box(&sc_a), black_box(&pt_p), black_box(&sc_b))
        });
    });
    group.bench_function("group/double_mul_affine_vartime", |b| {
        b.iter(|| {
            finney512::double_mul_affine_vartime(
                black_box(&sc_a),
                black_box(&pt_p_aff),
                black_box(&sc_b),
            )
        });
    });

    let nz_a = finney512::NonZeroScalar::new(sc_a).unwrap();
    let sk = finney512::schnorr::SigningKey::from(nz_a);
    let vk = *sk.verifying_key();
    let msg = b"Criterion benchmark payload for Finney-512 Schnorr & MuSig2";
    let aux = [0x5au8; 64];
    let sig = sk.sign_with_aux(msg, &aux).unwrap();
    let ell = finney512::ellswift::EllSwiftPubKey::create_from_secret_with_aux(&nz_a, &aux);

    group.bench_function("schnorr/sign", |b| {
        b.iter(|| sk.sign_with_aux(black_box(msg), black_box(&aux)).unwrap());
    });
    group.bench_function("schnorr/verify", |b| {
        b.iter(|| vk.verify(black_box(msg), black_box(&sig)).unwrap());
    });
    // 64 distinct (key, message, signature) triples; the batch benchmarks report the time
    // for the whole batch, so divide by the batch size to compare with `schnorr/verify`.
    let batch_keys: Vec<finney512::schnorr::SigningKey> = (1u64..=64)
        .map(|i| {
            let d = finney512::NonZeroScalar::new(sc_a + finney512::Scalar::from(i)).unwrap();
            finney512::schnorr::SigningKey::from(d)
        })
        .collect();
    let batch_msgs: Vec<[u8; 32]> = (0u8..64).map(|i| [i; 32]).collect();
    let batch_sigs: Vec<finney512::schnorr::Signature> = batch_keys
        .iter()
        .zip(&batch_msgs)
        .map(|(k, m)| k.sign_with_aux(m, &aux).unwrap())
        .collect();
    let batch: Vec<finney512::schnorr::BatchItem<'_>> = (0..64)
        .map(|i| {
            finney512::schnorr::BatchItem::new(
                *batch_keys[i].verifying_key(),
                &batch_msgs[i],
                batch_sigs[i],
            )
        })
        .collect();
    let batch_seed = [0x42u8; 64];
    for size in [4usize, 16, 64] {
        group.bench_function(format!("schnorr/verify_batch_{size}"), |b| {
            b.iter(|| {
                finney512::schnorr::verify_batch(black_box(&batch[..size]), &batch_seed).unwrap();
            });
        });
    }

    group.bench_function("ellswift/decode", |b| {
        b.iter(|| black_box(ell).decode_xonly());
    });
    group.bench_function("ellswift/create", |b| {
        b.iter(|| {
            finney512::ellswift::EllSwiftPubKey::create_from_secret_with_aux(
                black_box(&nz_a),
                black_box(&aux),
            )
        });
    });

    group.finish();
}

criterion_group!(benches, bench_finney384, bench_finney512);
criterion_main!(benches);
