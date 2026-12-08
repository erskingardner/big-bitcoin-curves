//! Empirical constant-time statistical harness (`dudect` / Welch's two-sample t-test
//! with multi-percentile tail cropping, Reparaz-Balasch-Verbauwhede, DATE 2017).
//!
//! All input preparation and class selection occur strictly *outside* `Instant::now()`
//! so the timed region executes only the target function on an opaque `black_box` input
//! at a fixed stack slot.
//!
//! Run on default (`bigint`) backend:
//!   cargo run --release --example ct_dudect
//!
//! Run on `fiat-crypto` backend:
//!   RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo run --release --example ct_dudect
//!
//! Pass `--scale <factor>` (e.g. `--scale 5`) to multiply trial counts for longer soak runs.
//! Pass `--strict` to exit non-zero on any `MAX|t| > 4.5` (including hardware-level
//! Apple Silicon `PSTATE.DIT=0` zero-limb multiplier effects).

#![allow(missing_docs)]

use core::hint::black_box;
use std::time::Instant;

use finneycurves::{
    elliptic_curve::{
        ff::{Field, PrimeField},
        ops::Reduce,
    },
    finney384, finney512,
};

const NUM_PERCENTILES: usize = 20;
const NUM_TESTS: usize = 1 + NUM_PERCENTILES;
const POOL_LEN: usize = 256;

const T_THRESHOLD_PASS: f64 = 4.5;
const T_THRESHOLD_CONTROL_LEAK: f64 = 15.0;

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

/// Pure `dudect` runner: selects `inp = class_pools[class][idx]` *before* `Instant::now()`,
/// passes `black_box(inp)` to `op` with zero class branching inside the timed region.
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
        mean0_ns: tests[0].mean[0],
        mean1_ns: tests[0].mean[1],
        uncropped_t,
        max_abs_t,
    }
}

fn active_backend() -> &'static str {
    if cfg!(finneycurves_backend = "fiat") {
        "fiat"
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
        if arg == "--scale"
            && let Some(val) = args.next()
        {
            scale = val
                .parse::<usize>()
                .expect("--scale must be a positive integer")
                .max(1);
        } else if arg == "--strict" {
            strict = true;
        } else if arg == "--enable-dit" {
            enable_dit = true;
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
        "=== dudect empirical timing analysis (backend = {}, scale = {}, ARM64 DIT = {}) ===",
        active_backend(),
        scale,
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

    // -------------------------------------------------------------------------
    // 1. Positive controls (variable-time functions MUST leak!)
    // -------------------------------------------------------------------------
    let controls = [
        run_dudect_pool(
            "CONTROL_VARTIME finney384::double_mul_vartime",
            ec_trials,
            101,
            &sc384_vt_sparse,
            &sc384_rand,
            |k| {
                black_box(finney384::double_mul_vartime(&k, black_box(&pt384), &k));
            },
        ),
        run_dudect_pool(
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
            if ok {
                "PASS (<= 4.50)"
            } else {
                "WARN (> 4.50)"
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
