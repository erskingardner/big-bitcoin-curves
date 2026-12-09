//! Empirical constant-time statistical harness (`dudect` / Welch's two-sample t-test
//! with multi-percentile tail cropping, Reparaz-Balasch-Verbauwhede, DATE 2017).
//!
//! All input preparation and class selection occur strictly *outside* `Instant::now()`
//! so the timed region executes only the target function on an opaque `black_box` input
//! at a fixed stack slot.
//!
//! This measures *time*, so it also sees what the Valgrind check (`scripts/ctgrind.sh`)
//! cannot: data-dependent instruction latency such as early-terminating multipliers
//! (Apple Silicon without `PSTATE.DIT`). It is a statistical test on a noisy quantity, so a
//! clean run is evidence, not proof, and a single outlier is not a finding; the deterministic
//! gate for secret-dependent branches and table indices is the Valgrind check.
//!
//! Run on the default backend (`solinas` on 64-bit targets, `bigint` elsewhere):
//!   cargo run --release --example ct_dudect
//!
//! Run on another backend:
//!   RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo run --release --example ct_dudect
//!   RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo run --release --example ct_dudect
//!
//! Pass `--scale <factor>` (e.g. `--scale 5`) to multiply trial counts for longer soak runs.
//! Pass `--strict` to exit non-zero on any `MAX|t| > 4.5` (including hardware-level
//! Apple Silicon `PSTATE.DIT=0` zero-limb multiplier effects).
//! Pass `--retries <n>` to re-measure a check that exceeded the threshold up to `n` more
//! times, each time with a fresh seed and twice the trials; it then fails only if *every*
//! measurement exceeded the threshold. A real leak grows with the sample size and
//! reproduces, scheduler noise does not, so this is what makes `--strict` usable as a gate
//! on shared CI runners.

#![allow(missing_docs)]

use core::hint::black_box;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use finneycurves::{
    elliptic_curve::{
        ff::{Field, PrimeField},
        ops::Reduce,
        point::AffineCoordinates,
    },
    finney384, finney512,
};

const NUM_PERCENTILES: usize = 20;
const NUM_TESTS: usize = 1 + NUM_PERCENTILES;
const POOL_LEN: usize = 256;

const T_THRESHOLD_PASS: f64 = 4.5;
const T_THRESHOLD_CONTROL_LEAK: f64 = 15.0;

/// Extra measurements granted to a constant-time check that exceeded the threshold
/// (`--retries`).
static RETRIES: AtomicUsize = AtomicUsize::new(0);

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}

#[derive(Copy, Clone, Default)]
struct WelchTest {
    n: [u64; 2],
    mean: [f64; 2],
    m2: [f64; 2],
}

impl WelchTest {
    #[inline]
    fn push(&mut self, class: usize, x: f64) {
        self.n[class] += 1;
        let n = self.n[class] as f64;
        let delta = x - self.mean[class];
        self.mean[class] += delta / n;
        let delta2 = x - self.mean[class];
        self.m2[class] += delta * delta2;
    }

    fn t_value(&self) -> f64 {
        if self.n[0] < 30 || self.n[1] < 30 {
            return 0.0;
        }
        let var0 = self.m2[0] / ((self.n[0] - 1) as f64);
        let var1 = self.m2[1] / ((self.n[1] - 1) as f64);
        let denom = (var0 / (self.n[0] as f64) + var1 / (self.n[1] as f64)).sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (self.mean[0] - self.mean[1]) / denom
        }
    }
}

struct DudectResult {
    name: &'static str,
    trials: usize,
    attempts: usize,
    mean0_ns: f64,
    mean1_ns: f64,
    uncropped_t: f64,
    max_abs_t: f64,
}

fn compute_percentiles(samples: &mut [f64]) -> [f64; NUM_PERCENTILES] {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mut out = [0.0f64; NUM_PERCENTILES];
    let len = samples.len();
    for (i, slot) in out.iter_mut().enumerate() {
        let exp = 10.0 * ((i + 1) as f64) / (NUM_PERCENTILES as f64);
        let q = 1.0 - 0.5f64.powf(exp);
        let idx = ((q * (len as f64)) as usize).min(len - 1);
        *slot = samples[idx];
    }
    out
}

/// Constant-time check: one measurement, plus up to `--retries` re-measurements (fresh seed,
/// doubled trials) while the result exceeds [`T_THRESHOLD_PASS`]. The last measurement is
/// reported, so a check is flagged only if every measurement exceeded the threshold.
fn run_dudect_pool<T, F>(
    name: &'static str,
    trials: usize,
    seed: u64,
    pool0: &[T; POOL_LEN],
    pool1: &[T; POOL_LEN],
    mut op: F,
) -> DudectResult
where
    T: Copy,
    F: FnMut(T),
{
    let retries = RETRIES.load(Ordering::Relaxed);
    let mut attempt = 0usize;
    loop {
        let mut res = measure_dudect_pool(
            name,
            trials << attempt,
            seed.wrapping_add(0x1000 * attempt as u64),
            pool0,
            pool1,
            &mut op,
        );
        res.attempts = attempt + 1;
        if res.max_abs_t <= T_THRESHOLD_PASS || attempt >= retries {
            return res;
        }
        attempt += 1;
    }
}

/// Pure `dudect` runner: selects `inp = class_pools[class][idx]` *before* `Instant::now()`,
/// passes `black_box(inp)` to `op` with zero class branching inside the timed region.
fn measure_dudect_pool<T, F>(
    name: &'static str,
    trials: usize,
    seed: u64,
    pool0: &[T; POOL_LEN],
    pool1: &[T; POOL_LEN],
    mut op: F,
) -> DudectResult
where
    T: Copy,
    F: FnMut(T),
{
    let pools = [pool0, pool1];
    let mut rng = Rng::new(seed);
    let warmup = (trials / 4).clamp(500, 4_000);
    let mut calib = Vec::with_capacity(warmup);

    for _ in 0..warmup {
        let r = rng.next_u64();
        let class = (r & 1) as usize;
        let idx = ((r >> 8) as usize) & (POOL_LEN - 1);
        let inp = black_box(pools[class][idx]);

        let t0 = Instant::now();
        op(inp);
        let dt = t0.elapsed().as_nanos() as f64;
        calib.push(dt);
    }

    let crops = compute_percentiles(&mut calib);
    let mut tests = [WelchTest::default(); NUM_TESTS];

    for _ in 0..trials {
        let r = rng.next_u64();
        let class = (r & 1) as usize;
        let idx = ((r >> 8) as usize) & (POOL_LEN - 1);
        let inp = black_box(pools[class][idx]);

        let t0 = Instant::now();
        op(inp);
        let dt = t0.elapsed().as_nanos() as f64;

        tests[0].push(class, dt);
        for i in 0..NUM_PERCENTILES {
            if dt <= crops[i] {
                tests[i + 1].push(class, dt);
            }
        }
    }

    let uncropped_t = tests[0].t_value();
    let mut max_abs_t = uncropped_t.abs();
    for t in &tests[1..] {
        let v = t.t_value().abs();
        if v > max_abs_t {
            max_abs_t = v;
        }
    }

    DudectResult {
        name,
        trials,
        attempts: 1,
        mean0_ns: tests[0].mean[0],
        mean1_ns: tests[0].mean[1],
        uncropped_t,
        max_abs_t,
    }
}

/// Base-field backend this binary was built with (mirrors the selection in `src/lib.rs`).
fn active_backend() -> &'static str {
    if cfg!(finneycurves_backend = "fiat") {
        "fiat"
    } else if cfg!(finneycurves_backend = "bigint") {
        "bigint"
    } else if cfg!(any(
        finneycurves_backend = "solinas",
        target_pointer_width = "64"
    )) {
        "solinas"
    } else {
        "bigint"
    }
}

fn parse_args() -> (usize, bool, bool) {
    let mut scale = 1usize;
    let mut strict = false;
    let mut enable_dit = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scale" => {
                scale = args
                    .next()
                    .and_then(|val| val.parse::<usize>().ok())
                    .expect("--scale needs a positive integer")
                    .max(1);
            }
            "--retries" => {
                let retries = args
                    .next()
                    .and_then(|val| val.parse::<usize>().ok())
                    .expect("--retries needs a non-negative integer");
                RETRIES.store(retries.min(8), Ordering::Relaxed);
            }
            "--strict" => strict = true,
            "--enable-dit" => enable_dit = true,
            other => {
                // An ignored typo would silently turn a gate into a no-op.
                eprintln!(
                    "unknown argument `{other}` (supported: --scale <n>, --retries <n>, --strict, --enable-dit)"
                );
                std::process::exit(64);
            }
        }
    }
    (scale, strict, enable_dit)
}

#[cfg(target_arch = "aarch64")]
fn set_arm64_dit(enable: bool) -> &'static str {
    if enable {
        // ARMv8.4-A Data Independent Timing (`PSTATE.DIT = 1`), disabling Apple M3/M4
        // zero-operand hardware multiplier / execution fast-paths.
        // Note: the `finneycurves` library crate itself remains `#![forbid(unsafe_code)]`.
        unsafe {
            let dit_bit: u64 = 1 << 24;
            let readback: u64;
            core::arch::asm!(
                "msr s3_3_c4_c2_5, {val}",
                "isb",
                "mrs {out}, s3_3_c4_c2_5",
                val = in(reg) dit_bit,
                out = out(reg) readback,
                options(nomem, nostack),
            );
            assert_eq!((readback >> 24) & 1, 1, "failed to set ARM64 PSTATE.DIT");
        }
        "ON (PSTATE.DIT=1)"
    } else {
        "OFF (OS default PSTATE.DIT=0)"
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn set_arm64_dit(_enable: bool) -> &'static str {
    "N/A (non-aarch64)"
}

#[allow(clippy::too_many_lines)]
fn main() {
    let (scale, strict, enable_dit) = parse_args();
    let dit_status = set_arm64_dit(enable_dit);
    let fast_trials = 20_000 * scale;
    let med_trials = 8_000 * scale;
    let ec_trials = 3_000 * scale;

    println!(
        "=== dudect empirical timing analysis (backend = {}, scale = {}, retries = {}, ARM64 DIT = {}) ===",
        active_backend(),
        scale,
        RETRIES.load(Ordering::Relaxed),
        dit_status
    );
    println!(
        "{:<48} {:>8} {:>11} {:>11} {:>9} {:>9}  STATUS",
        "OPERATION", "TRIALS", "MEAN_C0(ns)", "MEAN_C1(ns)", "t_RAW", "MAX|t|"
    );
    println!("{}", "-".repeat(110));

    let mut setup_rng = Rng::new(0xF14E_E384_0512_C0DE);

    // Precompute Finney-384 input pools
    let mut fe384_small = [finney384::FieldElement::ONE; POOL_LEN];
    let mut fe384_qr = [finney384::FieldElement::ONE; POOL_LEN];
    let mut fe384_qnr = [finney384::FieldElement::ONE; POOL_LEN];
    let mut bytes384_valid = [[0u8; 48]; POOL_LEN];
    let mut bytes384_invalid = [[0xffu8; 48]; POOL_LEN];
    let mut sc384_small = [finney384::Scalar::ONE; POOL_LEN];
    let mut sc384_rand = [finney384::Scalar::ONE; POOL_LEN];
    let mut sc384_pos_digits = [finney384::Scalar::ONE; POOL_LEN];
    let mut sc384_neg_digits = [finney384::Scalar::ONE; POOL_LEN];
    let mut sc384_vt_sparse = [finney384::Scalar::ONE; POOL_LEN];

    for i in 0..POOL_LEN {
        fe384_small[i] = finney384::FieldElement::from_u64((i as u64) + 1);
        sc384_small[i] = finney384::Scalar::from_u64((i as u64) + 1);

        let mut raw = [0u8; 48];
        setup_rng.fill_bytes(&mut raw);
        sc384_rand[i] = <finney384::Scalar as Reduce<finney384::FieldBytes>>::reduce(&raw.into());

        raw[0] &= 0x7f;
        bytes384_valid[i] = raw;
        bytes384_invalid[i][47] = i as u8;

        let x = finney384::FieldElement::from_bytes(&raw.into())
            .into_option()
            .unwrap_or(finney384::GENERATOR_Y);
        let sq = if bool::from(x.is_zero()) {
            finney384::FieldElement::ONE
        } else {
            x.square()
        };
        fe384_qr[i] = sq;
        fe384_qnr[i] = sq * finney384::FieldElement::MULTIPLICATIVE_GENERATOR;

        let mut pos = [0x11u8; 48];
        pos[0] = 0x01;
        pos[47] ^= (i as u8) & 0x07;
        sc384_pos_digits[i] = finney384::Scalar::from_repr(pos.into()).unwrap();

        let mut neg = [0x99u8; 48];
        neg[0] = 0x09;
        neg[47] ^= (i as u8) & 0x07;
        sc384_neg_digits[i] = finney384::Scalar::from_repr(neg.into()).unwrap();

        let mut sp = [0u8; 48];
        sp[25] = 0x40;
        sp[47] = (i as u8) | 1;
        sc384_vt_sparse[i] = finney384::Scalar::from_repr(sp.into()).unwrap();
    }
    let pt384 = finney384::mul_base_ct(&sc384_rand[0]);

    // Precompute Finney-512 input pools
    let mut fe512_small = [finney512::FieldElement::ONE; POOL_LEN];
    let mut fe512_qr = [finney512::FieldElement::ONE; POOL_LEN];
    let mut fe512_qnr = [finney512::FieldElement::ONE; POOL_LEN];
    let mut bytes512_valid = [[0u8; 64]; POOL_LEN];
    let mut bytes512_invalid = [[0xffu8; 64]; POOL_LEN];
    let mut sc512_small = [finney512::Scalar::ONE; POOL_LEN];
    let mut sc512_rand = [finney512::Scalar::ONE; POOL_LEN];
    let mut sc512_pos_digits = [finney512::Scalar::ONE; POOL_LEN];
    let mut sc512_neg_digits = [finney512::Scalar::ONE; POOL_LEN];
    let mut sc512_vt_sparse = [finney512::Scalar::ONE; POOL_LEN];

    for i in 0..POOL_LEN {
        fe512_small[i] = finney512::FieldElement::from_u64((i as u64) + 1);
        sc512_small[i] = finney512::Scalar::from_u64((i as u64) + 1);

        let mut raw = [0u8; 64];
        setup_rng.fill_bytes(&mut raw);
        sc512_rand[i] = <finney512::Scalar as Reduce<finney512::FieldBytes>>::reduce(&raw.into());

        raw[0] &= 0x7f;
        bytes512_valid[i] = raw;
        bytes512_invalid[i][63] = i as u8;

        let x = finney512::FieldElement::from_bytes(&raw.into())
            .into_option()
            .unwrap_or(finney512::GENERATOR_Y);
        let sq = if bool::from(x.is_zero()) {
            finney512::FieldElement::ONE
        } else {
            x.square()
        };
        fe512_qr[i] = sq;
        fe512_qnr[i] = sq * finney512::FieldElement::MULTIPLICATIVE_GENERATOR;

        let mut pos = [0x11u8; 64];
        pos[0] = 0x01;
        pos[63] ^= (i as u8) & 0x07;
        sc512_pos_digits[i] = finney512::Scalar::from_repr(pos.into()).unwrap();

        let mut neg = [0x99u8; 64];
        neg[0] = 0x09;
        neg[63] ^= (i as u8) & 0x07;
        sc512_neg_digits[i] = finney512::Scalar::from_repr(neg.into()).unwrap();

        let mut sp = [0u8; 64];
        sp[33] = 0x40;
        sp[63] = (i as u8) | 1;
        sc512_vt_sparse[i] = finney512::Scalar::from_repr(sp.into()).unwrap();
    }
    let pt512 = finney512::mul_base_ct(&sc512_rand[0]);

    // Precompute protocol-level constant-time pools (Schnorr parity/signing, ECDH, ElligatorSwift)
    let mut sk384_even_y = [[0u8; 48]; POOL_LEN];
    let mut sk384_odd_y = [[0u8; 48]; POOL_LEN];
    let mut even384_n = 0usize;
    let mut odd384_n = 0usize;
    while even384_n < POOL_LEN || odd384_n < POOL_LEN {
        let mut raw = [0u8; 48];
        setup_rng.fill_bytes(&mut raw);
        let sc = <finney384::Scalar as Reduce<finney384::FieldBytes>>::reduce(&raw.into());
        if bool::from(sc.is_zero()) {
            continue;
        }
        let pt = finney384::mul_base_ct(&sc).to_affine();
        let mut b = [0u8; 48];
        b.copy_from_slice(sc.to_repr().as_slice());
        if bool::from(pt.y_is_odd()) {
            if odd384_n < POOL_LEN {
                sk384_odd_y[odd384_n] = b;
                odd384_n += 1;
            }
        } else if even384_n < POOL_LEN {
            sk384_even_y[even384_n] = b;
            even384_n += 1;
        }
    }

    let mut sk512_even_y = [[0u8; 64]; POOL_LEN];
    let mut sk512_odd_y = [[0u8; 64]; POOL_LEN];
    let mut even512_n = 0usize;
    let mut odd512_n = 0usize;
    while even512_n < POOL_LEN || odd512_n < POOL_LEN {
        let mut raw = [0u8; 64];
        setup_rng.fill_bytes(&mut raw);
        let sc = <finney512::Scalar as Reduce<finney512::FieldBytes>>::reduce(&raw.into());
        if bool::from(sc.is_zero()) {
            continue;
        }
        let pt = finney512::mul_base_ct(&sc).to_affine();
        let mut b = [0u8; 64];
        b.copy_from_slice(sc.to_repr().as_slice());
        if bool::from(pt.y_is_odd()) {
            if odd512_n < POOL_LEN {
                sk512_odd_y[odd512_n] = b;
                odd512_n += 1;
            }
        } else if even512_n < POOL_LEN {
            sk512_even_y[even512_n] = b;
            even512_n += 1;
        }
    }

    let nz384_one = finney384::NonZeroScalar::new(finney384::Scalar::ONE).unwrap();
    let nz512_one = finney512::NonZeroScalar::new(finney512::Scalar::ONE).unwrap();
    let mut nz384_small = [nz384_one; POOL_LEN];
    let mut nz384_rand = [nz384_one; POOL_LEN];
    let mut nz512_small = [nz512_one; POOL_LEN];
    let mut nz512_rand = [nz512_one; POOL_LEN];
    let mut ell384_case0 = [finney384::ellswift::EllSwiftPubKey::from_bytes([0u8; 96]); POOL_LEN];
    let mut ell384_case2 = [finney384::ellswift::EllSwiftPubKey::from_bytes([0u8; 96]); POOL_LEN];
    let gx384 = finney384::GENERATOR_X;
    let mut c0_idx = 0usize;
    let mut c2_idx = 0usize;
    while c0_idx < POOL_LEN || c2_idx < POOL_LEN {
        let mut raw = [0u8; 48];
        setup_rng.fill_bytes(&mut raw);
        let u = finney384::FieldElement::reduce_bytes(&raw);
        if c0_idx < POOL_LEN
            && let Some(t) = finney384::ellswift::xswiftec_inv(&gx384, &u, 0)
        {
            let mut buf = [0u8; 96];
            buf[..48].copy_from_slice(u.to_bytes().as_slice());
            buf[48..].copy_from_slice(t.to_bytes().as_slice());
            ell384_case0[c0_idx] = finney384::ellswift::EllSwiftPubKey::from_bytes(buf);
            c0_idx += 1;
        }
        if c2_idx < POOL_LEN
            && let Some(t) = finney384::ellswift::xswiftec_inv(&gx384, &u, 2)
        {
            let mut buf = [0u8; 96];
            buf[..48].copy_from_slice(u.to_bytes().as_slice());
            buf[48..].copy_from_slice(t.to_bytes().as_slice());
            ell384_case2[c2_idx] = finney384::ellswift::EllSwiftPubKey::from_bytes(buf);
            c2_idx += 1;
        }
    }
    for i in 0..POOL_LEN {
        nz384_small[i] = finney384::NonZeroScalar::new(sc384_small[i]).unwrap();
        nz384_rand[i] = finney384::NonZeroScalar::new(if bool::from(sc384_rand[i].is_zero()) {
            finney384::Scalar::ONE
        } else {
            sc384_rand[i]
        })
        .unwrap();
        nz512_small[i] = finney512::NonZeroScalar::new(sc512_small[i]).unwrap();
        nz512_rand[i] = finney512::NonZeroScalar::new(if bool::from(sc512_rand[i].is_zero()) {
            finney512::Scalar::ONE
        } else {
            sc512_rand[i]
        })
        .unwrap();
    }
    let pt384_aff = pt384.to_affine();
    let aux384_fixed = [0x3cu8; 48];
    let aux512_fixed = [0x3cu8; 64];

    // -------------------------------------------------------------------------
    // 1. Positive controls (variable-time functions MUST leak!)
    // -------------------------------------------------------------------------
    let controls = [
        measure_dudect_pool(
            "CONTROL_VARTIME finney384::double_mul_vartime",
            ec_trials,
            101,
            &sc384_vt_sparse,
            &sc384_rand,
            |k| {
                black_box(finney384::double_mul_vartime(&k, black_box(&pt384), &k));
            },
        ),
        measure_dudect_pool(
            "CONTROL_VARTIME finney512::double_mul_vartime",
            ec_trials,
            102,
            &sc512_vt_sparse,
            &sc512_rand,
            |k| {
                black_box(finney512::double_mul_vartime(&k, black_box(&pt512), &k));
            },
        ),
    ];

    let mut control_failed = false;
    for res in &controls {
        let ok = res.max_abs_t >= T_THRESHOLD_CONTROL_LEAK;
        if !ok {
            control_failed = true;
        }
        println!(
            "{:<48} {:>8} {:>11.1} {:>11.1} {:>+9.2} {:>9.2}  {}",
            res.name,
            res.trials,
            res.mean0_ns,
            res.mean1_ns,
            res.uncropped_t,
            res.max_abs_t,
            if ok {
                "LEAK_DETECTED (expected)"
            } else {
                "FAIL (control missed leak!)"
            }
        );
    }

    println!("{}", "-".repeat(110));

    // -------------------------------------------------------------------------
    // 2. Constant-time target operations (zero class branching inside timed op)
    // -------------------------------------------------------------------------
    let ct_results = [
        // --- Finney-384 ---
        run_dudect_pool(
            "finney384::field::mul (x32 chain, small vs rand)",
            fast_trials,
            201,
            &fe384_small,
            &fe384_qr,
            |x| {
                let mut acc = x;
                for _ in 0..32 {
                    acc = black_box(acc) * black_box(x);
                }
                black_box(acc);
            },
        ),
        run_dudect_pool(
            "finney384::field::mul (x32 chain, QR vs QNR)",
            fast_trials,
            202,
            &fe384_qr,
            &fe384_qnr,
            |x| {
                let mut acc = x;
                for _ in 0..32 {
                    acc = black_box(acc) * black_box(x);
                }
                black_box(acc);
            },
        ),
        run_dudect_pool(
            "finney384::field::invert (small vs rand)",
            med_trials,
            203,
            &fe384_small,
            &fe384_qr,
            |x| {
                black_box(x.invert());
            },
        ),
        run_dudect_pool(
            "finney384::field::sqrt (QR vs QNR)",
            med_trials,
            204,
            &fe384_qr,
            &fe384_qnr,
            |x| {
                black_box(x.sqrt());
            },
        ),
        run_dudect_pool(
            "finney384::scalar::from_repr (x32 <n vs >=n)",
            fast_trials,
            205,
            &bytes384_valid,
            &bytes384_invalid,
            |mut raw| {
                for i in 0..32u8 {
                    raw[47] = raw[47].wrapping_add(i);
                    black_box(finney384::Scalar::from_repr(black_box(raw.into())));
                }
            },
        ),
        run_dudect_pool(
            "finney384::scalar::invert (small vs rand)",
            med_trials,
            206,
            &sc384_small,
            &sc384_rand,
            |k| {
                black_box(Field::invert(&k));
            },
        ),
        run_dudect_pool(
            "finney384::split_scalar_glv (x16, small vs rand)",
            fast_trials,
            207,
            &sc384_small,
            &sc384_rand,
            |k| {
                for _ in 0..16 {
                    black_box(finney384::split_scalar_glv(black_box(&k)));
                }
            },
        ),
        run_dudect_pool(
            "finney384::split_scalar_glv (x16, pos vs neg)",
            fast_trials,
            208,
            &sc384_pos_digits,
            &sc384_neg_digits,
            |k| {
                for _ in 0..16 {
                    black_box(finney384::split_scalar_glv(black_box(&k)));
                }
            },
        ),
        run_dudect_pool(
            "finney384::mul_base_ct (small vs rand)",
            ec_trials,
            209,
            &sc384_small,
            &sc384_rand,
            |k| {
                black_box(finney384::mul_base_ct(&k));
            },
        ),
        run_dudect_pool(
            "finney384::mul_base_ct (pos vs neg digits)",
            ec_trials,
            210,
            &sc384_pos_digits,
            &sc384_neg_digits,
            |k| {
                black_box(finney384::mul_base_ct(&k));
            },
        ),
        run_dudect_pool(
            "finney384::mul_ct (small vs rand)",
            ec_trials,
            211,
            &sc384_small,
            &sc384_rand,
            |k| {
                black_box(finney384::mul_ct(black_box(&pt384), &k));
            },
        ),
        // --- Finney-512 ---
        run_dudect_pool(
            "finney512::field::mul (x32 chain, small vs rand)",
            fast_trials,
            301,
            &fe512_small,
            &fe512_qr,
            |x| {
                let mut acc = x;
                for _ in 0..32 {
                    acc = black_box(acc) * black_box(x);
                }
                black_box(acc);
            },
        ),
        run_dudect_pool(
            "finney512::field::mul (x32 chain, QR vs QNR)",
            fast_trials,
            302,
            &fe512_qr,
            &fe512_qnr,
            |x| {
                let mut acc = x;
                for _ in 0..32 {
                    acc = black_box(acc) * black_box(x);
                }
                black_box(acc);
            },
        ),
        run_dudect_pool(
            "finney512::field::invert (small vs rand)",
            med_trials,
            303,
            &fe512_small,
            &fe512_qr,
            |x| {
                black_box(x.invert());
            },
        ),
        run_dudect_pool(
            "finney512::field::sqrt (QR vs QNR)",
            med_trials,
            304,
            &fe512_qr,
            &fe512_qnr,
            |x| {
                black_box(x.sqrt());
            },
        ),
        run_dudect_pool(
            "finney512::scalar::from_repr (x32 <n vs >=n)",
            fast_trials,
            305,
            &bytes512_valid,
            &bytes512_invalid,
            |mut raw| {
                for i in 0..32u8 {
                    raw[63] = raw[63].wrapping_add(i);
                    black_box(finney512::Scalar::from_repr(black_box(raw.into())));
                }
            },
        ),
        run_dudect_pool(
            "finney512::scalar::invert (small vs rand)",
            med_trials,
            306,
            &sc512_small,
            &sc512_rand,
            |k| {
                black_box(Field::invert(&k));
            },
        ),
        run_dudect_pool(
            "finney512::split_scalar_glv (x16, small vs rand)",
            fast_trials,
            307,
            &sc512_small,
            &sc512_rand,
            |k| {
                for _ in 0..16 {
                    black_box(finney512::split_scalar_glv(black_box(&k)));
                }
            },
        ),
        run_dudect_pool(
            "finney512::split_scalar_glv (x16, pos vs neg)",
            fast_trials,
            308,
            &sc512_pos_digits,
            &sc512_neg_digits,
            |k| {
                for _ in 0..16 {
                    black_box(finney512::split_scalar_glv(black_box(&k)));
                }
            },
        ),
        run_dudect_pool(
            "finney512::mul_base_ct (small vs rand)",
            ec_trials,
            309,
            &sc512_small,
            &sc512_rand,
            |k| {
                black_box(finney512::mul_base_ct(&k));
            },
        ),
        run_dudect_pool(
            "finney512::mul_base_ct (pos vs neg digits)",
            ec_trials,
            310,
            &sc512_pos_digits,
            &sc512_neg_digits,
            |k| {
                black_box(finney512::mul_base_ct(&k));
            },
        ),
        run_dudect_pool(
            "finney512::mul_ct (small vs rand)",
            ec_trials,
            311,
            &sc512_small,
            &sc512_rand,
            |k| {
                black_box(finney512::mul_ct(black_box(&pt512), &k));
            },
        ),
        // Protocol constant-time checks (Schnorr keygen/sign, ECDH, ElligatorSwift decode)
        run_dudect_pool(
            "finney384::schnorr::keygen (even vs odd y)",
            ec_trials,
            401,
            &sk384_even_y,
            &sk384_odd_y,
            |skb| {
                let _ = black_box(finney384::schnorr::SigningKey::from_bytes(&skb));
            },
        ),
        run_dudect_pool(
            "finney384::schnorr::sign (small vs rand sk)",
            ec_trials,
            402,
            &nz384_small,
            &nz384_rand,
            |nz| {
                let sk = finney384::schnorr::SigningKey::from(nz);
                let _ = black_box(
                    sk.sign_with_aux(black_box(b"dudect schnorr msg"), black_box(&aux384_fixed)),
                );
            },
        ),
        run_dudect_pool(
            "finney384::ecdh::diffie_hellman (small vs rand)",
            ec_trials,
            403,
            &nz384_small,
            &nz384_rand,
            |nz| {
                black_box(finney384::ecdh::diffie_hellman(&nz, black_box(&pt384_aff)));
            },
        ),
        run_dudect_pool(
            "finney384::ellswift::decode (case0 vs case2)",
            ec_trials,
            404,
            &ell384_case0,
            &ell384_case2,
            |ell| {
                black_box(ell.decode_xonly());
            },
        ),
        run_dudect_pool(
            "finney512::schnorr::keygen (even vs odd y)",
            ec_trials,
            405,
            &sk512_even_y,
            &sk512_odd_y,
            |skb| {
                let _ = black_box(finney512::schnorr::SigningKey::from_bytes(&skb));
            },
        ),
        run_dudect_pool(
            "finney512::schnorr::sign (small vs rand sk)",
            ec_trials,
            406,
            &nz512_small,
            &nz512_rand,
            |nz| {
                let sk = finney512::schnorr::SigningKey::from(nz);
                let _ = black_box(
                    sk.sign_with_aux(black_box(b"dudect schnorr msg"), black_box(&aux512_fixed)),
                );
            },
        ),
    ];

    let mut warn_count = 0usize;
    for res in &ct_results {
        let ok = res.max_abs_t <= T_THRESHOLD_PASS;
        if !ok {
            warn_count += 1;
        }
        println!(
            "{:<48} {:>8} {:>11.1} {:>11.1} {:>+9.2} {:>9.2}  {}",
            res.name,
            res.trials,
            res.mean0_ns,
            res.mean1_ns,
            res.uncropped_t,
            res.max_abs_t,
            match (ok, res.attempts) {
                (true, 1) => "PASS (<= 4.50)",
                (true, _) => "PASS (<= 4.50 on re-measurement)",
                (false, 1) => "WARN (> 4.50)",
                (false, _) => "WARN (> 4.50 in every measurement)",
            }
        );
    }

    println!("{}", "-".repeat(110));
    if control_failed {
        eprintln!(
            "ERROR: positive vartime control failed to exceed |t| >= {T_THRESHOLD_CONTROL_LEAK:.1}."
        );
        std::process::exit(2);
    }
    println!(
        "Summary (backend = {}): 2/2 positive vartime controls leaked as expected; {}/{} CT checks <= {T_THRESHOLD_PASS:.1} ({} warnings).",
        active_backend(),
        ct_results.len() - warn_count,
        ct_results.len(),
        warn_count
    );
    if strict && warn_count > 0 {
        std::process::exit(1);
    }
}
