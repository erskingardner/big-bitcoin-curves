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
//! Apple Silicon `PSTATE.DIT=0` zero-limb multiplier effects, and the operand-dependent
//! timing of AMD Zen 3 and Zen 4 described in `docs/CONSTANT_TIME.md`, section 4).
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
    secp384k1, secp512k1,
};
#[cfg(feature = "finney")]
use finneycurves::{finney384, finney512};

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

    fn t_value(&self) -> Option<f64> {
        if self.n[0] < 30 || self.n[1] < 30 {
            return None;
        }
        let var0 = self.m2[0] / ((self.n[0] - 1) as f64);
        let var1 = self.m2[1] / ((self.n[1] - 1) as f64);
        let denom = (var0 / (self.n[0] as f64) + var1 / (self.n[1] as f64)).sqrt();
        let delta = self.mean[0] - self.mean[1];
        if denom == 0.0 && delta == 0.0 {
            Some(0.0)
        } else {
            // Distinct constant classes give a signed infinity and cross every threshold.
            Some(delta / denom)
        }
    }
}

struct Scores {
    raw: f64,
    max_abs: f64,
}

impl Scores {
    fn from_classes(tests: &[WelchTest; NUM_TESTS]) -> Option<Self> {
        let raw = tests[0].t_value()?;
        let max_abs = tests[1..]
            .iter()
            .filter_map(WelchTest::t_value)
            .map(f64::abs)
            .fold(raw.abs(), f64::max);
        Some(Self { raw, max_abs })
    }
}

struct DudectResult {
    name: &'static str,
    trials: usize,
    attempts: usize,
    mean0_ns: f64,
    mean1_ns: f64,
    scores: Option<Scores>,
}

impl DudectResult {
    fn passed(&self) -> bool {
        self.scores
            .as_ref()
            .is_some_and(|s| s.max_abs <= T_THRESHOLD_PASS)
    }

    fn report(&self, status: &str) {
        let (raw, max_abs) = self.scores.as_ref().map_or_else(
            || ("n/a".to_string(), "n/a".to_string()),
            |s| (format!("{:+.2}", s.raw), format!("{:.2}", s.max_abs)),
        );
        println!(
            "{:<48} {:>8} {:>11.1} {:>11.1} {:>9} {:>9}  {status}",
            self.name, self.trials, self.mean0_ns, self.mean1_ns, raw, max_abs
        );
    }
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
    op: F,
) -> DudectResult
where
    T: Copy,
    F: FnMut(T),
{
    run_with_setup(name, trials, seed, [pool0, pool1], |input, _| input, op)
}

fn run_with_setup<T: Copy, U>(
    name: &'static str,
    trials: usize,
    seed: u64,
    pools: [&[T; POOL_LEN]; 2],
    mut prepare: impl FnMut(T, &mut Rng) -> U,
    mut op: impl FnMut(U),
) -> DudectResult {
    let retries = RETRIES.load(Ordering::Relaxed);
    let mut attempt = 0usize;
    loop {
        let mut res = measure_dudect_pool(
            name,
            trials << attempt,
            seed.wrapping_add(0x1000 * attempt as u64),
            pools,
            &mut prepare,
            &mut op,
        );
        res.attempts = attempt + 1;
        if res.passed() || attempt >= retries {
            return res;
        }
        attempt += 1;
    }
}

/// Pure `dudect` runner: selects `inp = class_pools[class][idx]` *before* `Instant::now()`,
/// passes `black_box(inp)` to `op` with zero class branching inside the timed region.
fn measure_dudect_pool<T: Copy, U>(
    name: &'static str,
    trials: usize,
    seed: u64,
    pools: [&[T; POOL_LEN]; 2],
    mut prepare: impl FnMut(T, &mut Rng) -> U,
    mut op: impl FnMut(U),
) -> DudectResult {
    let mut classes = Rng::new(seed);
    let mut inputs = Rng::new(!seed);
    let mut sample = || {
        let r = classes.next_u64();
        let class = (r & 1) as usize;
        let idx = ((r >> 8) as usize) & (POOL_LEN - 1);
        let inp = black_box(prepare(pools[class][idx], &mut inputs));
        let t0 = Instant::now();
        op(inp);
        (class, t0.elapsed().as_nanos() as f64)
    };
    let warmup = (trials / 4).clamp(500, 4_000);
    let mut calib = Vec::with_capacity(warmup);

    for _ in 0..warmup {
        let (_, dt) = sample();
        calib.push(dt);
    }

    let crops = compute_percentiles(&mut calib);
    let mut tests = [WelchTest::default(); NUM_TESTS];

    for _ in 0..trials {
        let (class, dt) = sample();

        tests[0].push(class, dt);
        for i in 0..NUM_PERCENTILES {
            if dt <= crops[i] {
                tests[i + 1].push(class, dt);
            }
        }
    }

    DudectResult {
        name,
        trials,
        attempts: 1,
        mean0_ns: tests[0].mean[0],
        mean1_ns: tests[0].mean[1],
        scores: Scores::from_classes(&tests),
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
    if !std::arch::is_aarch64_feature_detected!("dit") {
        assert!(
            !enable,
            "--enable-dit requested but FEAT_DIT is unavailable"
        );
        return "unavailable";
    }
    let readback: u64;
    // SAFETY: the OS reports FEAT_DIT. Both instructions access only this thread's PSTATE.
    unsafe {
        if enable {
            core::arch::asm!(
                "msr s3_3_c4_c2_5, {val}",
                "isb",
                val = in(reg) 1u64 << 24,
                options(nomem, nostack),
            );
        }
        core::arch::asm!("mrs {out}, s3_3_c4_c2_5", out = out(reg) readback, options(nomem, nostack));
    }
    let active = readback & (1 << 24) != 0;
    assert!(!enable || active, "failed to set ARM64 PSTATE.DIT");
    if active {
        "ON (PSTATE.DIT=1)"
    } else {
        "OFF (PSTATE.DIT=0)"
    }
}

#[cfg(not(target_arch = "aarch64"))]
fn set_arm64_dit(_enable: bool) -> &'static str {
    "N/A (non-aarch64)"
}

// Each partial signing measurement consumes a fresh SecNonce. Its generation, the public
// key list and session setup stay outside the measured interval. Fresh auxiliary bytes keep
// EllSwift rejection sampling from repeatedly timing a fixed set of rejection counts.
macro_rules! protocol_timings {
    ($name:ident, $curve:ident, $width:literal, $encoded:literal) => {
        fn $name(
            trials: usize,
            seed: u64,
            small: &[$curve::NonZeroScalar; POOL_LEN],
            random: &[$curve::NonZeroScalar; POOL_LEN],
        ) -> [DudectResult; 4] {
            use $curve::{
                ellswift::EllSwiftPubKey,
                musig2::{KeyAggContext, Session, nonce_agg, nonce_gen_internal},
            };
            let peer = EllSwiftPubKey::from_bytes([0x42; $encoded]);
            let keys = |pool: &[$curve::NonZeroScalar; POOL_LEN]| {
                pool.map(|key| {
                    let sk: [u8; $width] = key.to_bytes().into();
                    let pk = $curve::encode_compressed(&$curve::mul_base_ct_affine(&key)).unwrap();
                    let ctx = KeyAggContext::new(&[pk]).unwrap();
                    (sk, pk, ctx)
                })
            };
            let small_keys = keys(small);
            let random_keys = keys(random);
            let keys = [&small_keys, &random_keys];
            let aux = |rng: &mut Rng| {
                let mut bytes = [0; $width];
                rng.fill_bytes(&mut bytes);
                bytes
            };
            const MSG: &[u8] = b"dudect MuSig2";
            [
                run_dudect_pool(
                    concat!(stringify!($curve), "::ellswift::ecdh_xonly_raw"),
                    trials,
                    seed,
                    small,
                    random,
                    |key| {
                        black_box($curve::ellswift::ecdh_xonly_raw(&peer, &key));
                    },
                ),
                run_with_setup(
                    concat!(
                        stringify!($curve),
                        "::ellswift::create_from_secret_with_aux"
                    ),
                    trials,
                    seed + 1,
                    [small, random],
                    |key, rng| (key, aux(rng)),
                    |(key, aux)| {
                        black_box(EllSwiftPubKey::create_from_secret_with_aux(&key, &aux));
                    },
                ),
                run_with_setup(
                    concat!(stringify!($curve), "::musig2::nonce_gen_internal"),
                    trials,
                    seed + 2,
                    keys,
                    |(sk, pk, _), rng| (sk, pk, aux(rng)),
                    |(sk, pk, rand)| {
                        black_box(
                            nonce_gen_internal(&rand, Some(&sk), &pk, None, Some(MSG), None)
                                .unwrap(),
                        );
                    },
                ),
                run_with_setup(
                    concat!(stringify!($curve), "::musig2::Session::sign"),
                    trials,
                    seed + 3,
                    keys,
                    |(sk, pk, ctx), rng| {
                        let (sec, public) =
                            nonce_gen_internal(&aux(rng), Some(&sk), &pk, None, Some(MSG), None)
                                .unwrap();
                        let session = Session::new(ctx, &nonce_agg(&[public]).unwrap(), MSG);
                        (sk, pk, session, sec)
                    },
                    |(sk, pk, session, sec)| {
                        black_box(session.sign(sec, &sk, &[pk]).unwrap());
                    },
                ),
            ]
        }
    };
}
protocol_timings!(protocols_secp384, secp384k1, 48, 96);
protocol_timings!(protocols_secp512, secp512k1, 64, 128);
#[cfg(feature = "finney")]
protocol_timings!(protocols_finney384, finney384, 48, 96);
#[cfg(feature = "finney")]
protocol_timings!(protocols_finney512, finney512, 64, 128);

macro_rules! pair_timings {
    ($fn_name:ident, $c384:ident, $c512:ident, $p384:ident, $p512:ident) => {
        #[allow(clippy::too_many_lines)]
        fn $fn_name(
            fast_trials: usize,
            med_trials: usize,
            ec_trials: usize,
        ) -> ([DudectResult; 2], Vec<DudectResult>) {
            let mut setup_rng = Rng::new(0xF14E_E384_0512_C0DE);

            // Precompute $c384 input pools
            let mut fe384_small = [$c384::FieldElement::ONE; POOL_LEN];
            let mut fe384_qr = [$c384::FieldElement::ONE; POOL_LEN];
            let mut fe384_qnr = [$c384::FieldElement::ONE; POOL_LEN];
            let mut bytes384_valid = [[0u8; 48]; POOL_LEN];
            let mut bytes384_invalid = [[0xffu8; 48]; POOL_LEN];
            let mut sc384_small = [$c384::Scalar::ONE; POOL_LEN];
            let mut sc384_rand = [$c384::Scalar::ONE; POOL_LEN];
            let mut sc384_pos_digits = [$c384::Scalar::ONE; POOL_LEN];
            let mut sc384_neg_digits = [$c384::Scalar::ONE; POOL_LEN];
            let mut sc384_vt_sparse = [$c384::Scalar::ONE; POOL_LEN];

            for i in 0..POOL_LEN {
                fe384_small[i] = $c384::FieldElement::from_u64((i as u64) + 1);
                sc384_small[i] = $c384::Scalar::from_u64((i as u64) + 1);

                let mut raw = [0u8; 48];
                setup_rng.fill_bytes(&mut raw);
                sc384_rand[i] = <$c384::Scalar as Reduce<$c384::FieldBytes>>::reduce(&raw.into());

                raw[0] &= 0x7f;
                bytes384_valid[i] = raw;
                bytes384_invalid[i][47] = i as u8;

                let x = $c384::FieldElement::from_bytes(&raw.into())
                    .into_option()
                    .unwrap_or($c384::GENERATOR_Y);
                let sq = if bool::from(x.is_zero()) {
                    $c384::FieldElement::ONE
                } else {
                    x.square()
                };
                fe384_qr[i] = sq;
                fe384_qnr[i] = sq * $c384::FieldElement::MULTIPLICATIVE_GENERATOR;

                let mut pos = [0x11u8; 48];
                pos[0] = 0x01;
                pos[47] ^= (i as u8) & 0x07;
                sc384_pos_digits[i] = $c384::Scalar::from_repr(pos.into()).unwrap();

                let mut neg = [0x99u8; 48];
                neg[0] = 0x09;
                neg[47] ^= (i as u8) & 0x07;
                sc384_neg_digits[i] = $c384::Scalar::from_repr(neg.into()).unwrap();

                let mut sp = [0u8; 48];
                sp[25] = 0x40;
                sp[47] = (i as u8) | 1;
                sc384_vt_sparse[i] = $c384::Scalar::from_repr(sp.into()).unwrap();
            }
            let pt384 = $c384::mul_base_ct(&sc384_rand[0]);

            // Precompute $c512 input pools
            let mut fe512_small = [$c512::FieldElement::ONE; POOL_LEN];
            let mut fe512_qr = [$c512::FieldElement::ONE; POOL_LEN];
            let mut fe512_qnr = [$c512::FieldElement::ONE; POOL_LEN];
            let mut bytes512_valid = [[0u8; 64]; POOL_LEN];
            let mut bytes512_invalid = [[0xffu8; 64]; POOL_LEN];
            let mut sc512_small = [$c512::Scalar::ONE; POOL_LEN];
            let mut sc512_rand = [$c512::Scalar::ONE; POOL_LEN];
            let mut sc512_pos_digits = [$c512::Scalar::ONE; POOL_LEN];
            let mut sc512_neg_digits = [$c512::Scalar::ONE; POOL_LEN];
            let mut sc512_vt_sparse = [$c512::Scalar::ONE; POOL_LEN];

            for i in 0..POOL_LEN {
                fe512_small[i] = $c512::FieldElement::from_u64((i as u64) + 1);
                sc512_small[i] = $c512::Scalar::from_u64((i as u64) + 1);

                let mut raw = [0u8; 64];
                setup_rng.fill_bytes(&mut raw);
                sc512_rand[i] = <$c512::Scalar as Reduce<$c512::FieldBytes>>::reduce(&raw.into());

                raw[0] &= 0x7f;
                bytes512_valid[i] = raw;
                bytes512_invalid[i][63] = i as u8;

                let x = $c512::FieldElement::from_bytes(&raw.into())
                    .into_option()
                    .unwrap_or($c512::GENERATOR_Y);
                let sq = if bool::from(x.is_zero()) {
                    $c512::FieldElement::ONE
                } else {
                    x.square()
                };
                fe512_qr[i] = sq;
                fe512_qnr[i] = sq * $c512::FieldElement::MULTIPLICATIVE_GENERATOR;

                let mut pos = [0x11u8; 64];
                pos[0] = 0x01;
                pos[63] ^= (i as u8) & 0x07;
                sc512_pos_digits[i] = $c512::Scalar::from_repr(pos.into()).unwrap();

                let mut neg = [0x99u8; 64];
                neg[0] = 0x09;
                neg[63] ^= (i as u8) & 0x07;
                sc512_neg_digits[i] = $c512::Scalar::from_repr(neg.into()).unwrap();

                let mut sp = [0u8; 64];
                sp[33] = 0x40;
                sp[63] = (i as u8) | 1;
                sc512_vt_sparse[i] = $c512::Scalar::from_repr(sp.into()).unwrap();
            }
            let pt512 = $c512::mul_base_ct(&sc512_rand[0]);

            // Precompute protocol-level constant-time pools (Schnorr parity/signing, ECDH, ElligatorSwift)
            let mut sk384_even_y = [[0u8; 48]; POOL_LEN];
            let mut sk384_odd_y = [[0u8; 48]; POOL_LEN];
            let mut even384_n = 0usize;
            let mut odd384_n = 0usize;
            while even384_n < POOL_LEN || odd384_n < POOL_LEN {
                let mut raw = [0u8; 48];
                setup_rng.fill_bytes(&mut raw);
                let sc = <$c384::Scalar as Reduce<$c384::FieldBytes>>::reduce(&raw.into());
                if bool::from(sc.is_zero()) {
                    continue;
                }
                let pt = $c384::mul_base_ct(&sc).to_affine();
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
                let sc = <$c512::Scalar as Reduce<$c512::FieldBytes>>::reduce(&raw.into());
                if bool::from(sc.is_zero()) {
                    continue;
                }
                let pt = $c512::mul_base_ct(&sc).to_affine();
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

            let nz384_one = $c384::NonZeroScalar::new($c384::Scalar::ONE).unwrap();
            let nz512_one = $c512::NonZeroScalar::new($c512::Scalar::ONE).unwrap();
            let mut nz384_small = [nz384_one; POOL_LEN];
            let mut nz384_rand = [nz384_one; POOL_LEN];
            let mut nz512_small = [nz512_one; POOL_LEN];
            let mut nz512_rand = [nz512_one; POOL_LEN];
            let mut ell384_case0 =
                [$c384::ellswift::EllSwiftPubKey::from_bytes([0u8; 96]); POOL_LEN];
            let mut ell384_case2 =
                [$c384::ellswift::EllSwiftPubKey::from_bytes([0u8; 96]); POOL_LEN];
            let gx384 = $c384::GENERATOR_X;
            let mut c0_idx = 0usize;
            let mut c2_idx = 0usize;
            while c0_idx < POOL_LEN || c2_idx < POOL_LEN {
                let mut raw = [0u8; 48];
                setup_rng.fill_bytes(&mut raw);
                let u = $c384::FieldElement::reduce_bytes(&raw);
                if c0_idx < POOL_LEN
                    && let Some(t) = $c384::ellswift::xswiftec_inv(&gx384, &u, 0)
                {
                    let mut buf = [0u8; 96];
                    buf[..48].copy_from_slice(u.to_bytes().as_slice());
                    buf[48..].copy_from_slice(t.to_bytes().as_slice());
                    ell384_case0[c0_idx] = $c384::ellswift::EllSwiftPubKey::from_bytes(buf);
                    c0_idx += 1;
                }
                if c2_idx < POOL_LEN
                    && let Some(t) = $c384::ellswift::xswiftec_inv(&gx384, &u, 2)
                {
                    let mut buf = [0u8; 96];
                    buf[..48].copy_from_slice(u.to_bytes().as_slice());
                    buf[48..].copy_from_slice(t.to_bytes().as_slice());
                    ell384_case2[c2_idx] = $c384::ellswift::EllSwiftPubKey::from_bytes(buf);
                    c2_idx += 1;
                }
            }
            for i in 0..POOL_LEN {
                nz384_small[i] = $c384::NonZeroScalar::new(sc384_small[i]).unwrap();
                nz384_rand[i] = $c384::NonZeroScalar::new(if bool::from(sc384_rand[i].is_zero()) {
                    $c384::Scalar::ONE
                } else {
                    sc384_rand[i]
                })
                .unwrap();
                nz512_small[i] = $c512::NonZeroScalar::new(sc512_small[i]).unwrap();
                nz512_rand[i] = $c512::NonZeroScalar::new(if bool::from(sc512_rand[i].is_zero()) {
                    $c512::Scalar::ONE
                } else {
                    sc512_rand[i]
                })
                .unwrap();
            }
            let pt384_aff = pt384.to_affine();
            let pt512_aff = pt512.to_affine();
            let aux384_fixed = [0x3cu8; 48];
            let aux512_fixed = [0x3cu8; 64];

            // -------------------------------------------------------------------------
            // 1. Positive controls (variable-time functions MUST leak!)
            // -------------------------------------------------------------------------
            let controls = [
                measure_dudect_pool(
                    concat!(
                        "CONTROL_VARTIME ",
                        stringify!($c384),
                        "::double_mul_vartime"
                    ),
                    ec_trials,
                    101,
                    [&sc384_vt_sparse, &sc384_rand],
                    |k, _| k,
                    |k| {
                        black_box($c384::double_mul_vartime(&k, black_box(&pt384), &k));
                    },
                ),
                measure_dudect_pool(
                    concat!(
                        "CONTROL_VARTIME ",
                        stringify!($c512),
                        "::double_mul_vartime"
                    ),
                    ec_trials,
                    102,
                    [&sc512_vt_sparse, &sc512_rand],
                    |k, _| k,
                    |k| {
                        black_box($c512::double_mul_vartime(&k, black_box(&pt512), &k));
                    },
                ),
            ];

            // -------------------------------------------------------------------------
            // 2. Constant-time target operations (zero class branching inside timed op)
            // -------------------------------------------------------------------------
            let mut ct_results = vec![
                // --- $c384 ---
                run_dudect_pool(
                    concat!(stringify!($c384), "::field::mul (x32 chain, small vs rand)"),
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
                    concat!(stringify!($c384), "::field::mul (x32 chain, QR vs QNR)"),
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
                    concat!(stringify!($c384), "::field::invert (small vs rand)"),
                    med_trials,
                    203,
                    &fe384_small,
                    &fe384_qr,
                    |x| {
                        black_box(x.invert());
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::field::sqrt (QR vs QNR)"),
                    med_trials,
                    204,
                    &fe384_qr,
                    &fe384_qnr,
                    |x| {
                        black_box(x.sqrt());
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::scalar::from_repr (x32 <n vs >=n)"),
                    fast_trials,
                    205,
                    &bytes384_valid,
                    &bytes384_invalid,
                    |mut raw| {
                        for i in 0..32u8 {
                            raw[47] = raw[47].wrapping_add(i);
                            black_box($c384::Scalar::from_repr(black_box(raw.into())));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::scalar::invert (small vs rand)"),
                    med_trials,
                    206,
                    &sc384_small,
                    &sc384_rand,
                    |k| {
                        black_box(Field::invert(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::split_scalar_glv (x16, small vs rand)"),
                    fast_trials,
                    207,
                    &sc384_small,
                    &sc384_rand,
                    |k| {
                        for _ in 0..16 {
                            black_box($c384::split_scalar_glv(black_box(&k)));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::split_scalar_glv (x16, pos vs neg)"),
                    fast_trials,
                    208,
                    &sc384_pos_digits,
                    &sc384_neg_digits,
                    |k| {
                        for _ in 0..16 {
                            black_box($c384::split_scalar_glv(black_box(&k)));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::mul_base_ct (small vs rand)"),
                    ec_trials,
                    209,
                    &sc384_small,
                    &sc384_rand,
                    |k| {
                        black_box($c384::mul_base_ct(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::mul_base_ct (pos vs neg digits)"),
                    ec_trials,
                    210,
                    &sc384_pos_digits,
                    &sc384_neg_digits,
                    |k| {
                        black_box($c384::mul_base_ct(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::mul_ct (small vs rand)"),
                    ec_trials,
                    211,
                    &sc384_small,
                    &sc384_rand,
                    |k| {
                        black_box($c384::mul_ct(black_box(&pt384), &k));
                    },
                ),
                // --- $c512 ---
                run_dudect_pool(
                    concat!(stringify!($c512), "::field::mul (x32 chain, small vs rand)"),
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
                    concat!(stringify!($c512), "::field::mul (x32 chain, QR vs QNR)"),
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
                    concat!(stringify!($c512), "::field::invert (small vs rand)"),
                    med_trials,
                    303,
                    &fe512_small,
                    &fe512_qr,
                    |x| {
                        black_box(x.invert());
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::field::sqrt (QR vs QNR)"),
                    med_trials,
                    304,
                    &fe512_qr,
                    &fe512_qnr,
                    |x| {
                        black_box(x.sqrt());
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::scalar::from_repr (x32 <n vs >=n)"),
                    fast_trials,
                    305,
                    &bytes512_valid,
                    &bytes512_invalid,
                    |mut raw| {
                        for i in 0..32u8 {
                            raw[63] = raw[63].wrapping_add(i);
                            black_box($c512::Scalar::from_repr(black_box(raw.into())));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::scalar::invert (small vs rand)"),
                    med_trials,
                    306,
                    &sc512_small,
                    &sc512_rand,
                    |k| {
                        black_box(Field::invert(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::split_scalar_glv (x16, small vs rand)"),
                    fast_trials,
                    307,
                    &sc512_small,
                    &sc512_rand,
                    |k| {
                        for _ in 0..16 {
                            black_box($c512::split_scalar_glv(black_box(&k)));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::split_scalar_glv (x16, pos vs neg)"),
                    fast_trials,
                    308,
                    &sc512_pos_digits,
                    &sc512_neg_digits,
                    |k| {
                        for _ in 0..16 {
                            black_box($c512::split_scalar_glv(black_box(&k)));
                        }
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::mul_base_ct (small vs rand)"),
                    ec_trials,
                    309,
                    &sc512_small,
                    &sc512_rand,
                    |k| {
                        black_box($c512::mul_base_ct(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::mul_base_ct (pos vs neg digits)"),
                    ec_trials,
                    310,
                    &sc512_pos_digits,
                    &sc512_neg_digits,
                    |k| {
                        black_box($c512::mul_base_ct(&k));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::mul_ct (small vs rand)"),
                    ec_trials,
                    311,
                    &sc512_small,
                    &sc512_rand,
                    |k| {
                        black_box($c512::mul_ct(black_box(&pt512), &k));
                    },
                ),
                // Protocol constant-time checks (Schnorr keygen/sign, ECDH, ElligatorSwift decode)
                run_dudect_pool(
                    concat!(stringify!($c384), "::schnorr::keygen (even vs odd y)"),
                    ec_trials,
                    401,
                    &sk384_even_y,
                    &sk384_odd_y,
                    |skb| {
                        let _ = black_box($c384::schnorr::SigningKey::from_bytes(&skb));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::schnorr::sign (small vs rand sk)"),
                    ec_trials,
                    402,
                    &nz384_small,
                    &nz384_rand,
                    |nz| {
                        let sk = $c384::schnorr::SigningKey::from(nz);
                        let _ = black_box(sk.sign_with_aux(
                            black_box(b"dudect schnorr msg"),
                            black_box(&aux384_fixed),
                        ));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::ecdh::diffie_hellman (small vs rand)"),
                    ec_trials,
                    403,
                    &nz384_small,
                    &nz384_rand,
                    |nz| {
                        black_box($c384::ecdh::diffie_hellman(&nz, black_box(&pt384_aff)));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c384), "::ellswift::decode (case0 vs case2)"),
                    ec_trials,
                    404,
                    &ell384_case0,
                    &ell384_case2,
                    |ell| {
                        black_box(ell.decode_xonly());
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::schnorr::keygen (even vs odd y)"),
                    ec_trials,
                    405,
                    &sk512_even_y,
                    &sk512_odd_y,
                    |skb| {
                        let _ = black_box($c512::schnorr::SigningKey::from_bytes(&skb));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::schnorr::sign (small vs rand sk)"),
                    ec_trials,
                    406,
                    &nz512_small,
                    &nz512_rand,
                    |nz| {
                        let sk = $c512::schnorr::SigningKey::from(nz);
                        let _ = black_box(sk.sign_with_aux(
                            black_box(b"dudect schnorr msg"),
                            black_box(&aux512_fixed),
                        ));
                    },
                ),
                run_dudect_pool(
                    concat!(stringify!($c512), "::ecdh::diffie_hellman (small vs rand)"),
                    ec_trials,
                    407,
                    &nz512_small,
                    &nz512_rand,
                    |nz| {
                        black_box($c512::ecdh::diffie_hellman(&nz, black_box(&pt512_aff)));
                    },
                ),
            ];
            ct_results.extend($p384(ec_trials, 410, &nz384_small, &nz384_rand));
            ct_results.extend($p512(ec_trials, 420, &nz512_small, &nz512_rand));
            (controls, ct_results)
        }
    };
}
pair_timings!(
    run_secp_pair,
    secp384k1,
    secp512k1,
    protocols_secp384,
    protocols_secp512
);
#[cfg(feature = "finney")]
pair_timings!(
    run_finney_pair,
    finney384,
    finney512,
    protocols_finney384,
    protocols_finney512
);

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

    let (controls, ct_results) = {
        let (secp_controls, secp_results) = run_secp_pair(fast_trials, med_trials, ec_trials);
        #[cfg(not(feature = "finney"))]
        {
            (Vec::from(secp_controls), secp_results)
        }
        #[cfg(feature = "finney")]
        {
            let mut controls = Vec::from(secp_controls);
            let mut results = secp_results;
            let (finney_controls, finney_results) =
                run_finney_pair(fast_trials, med_trials, ec_trials);
            controls.extend(finney_controls);
            results.extend(finney_results);
            (controls, results)
        }
    };

    let mut control_failed = false;
    for res in &controls {
        let ok = res
            .scores
            .as_ref()
            .is_some_and(|s| s.max_abs >= T_THRESHOLD_CONTROL_LEAK);
        if !ok {
            control_failed = true;
        }
        res.report(if res.scores.is_none() {
            "INCONCLUSIVE (insufficient samples)"
        } else if ok {
            "LEAK_DETECTED (expected)"
        } else {
            "FAIL (control missed leak!)"
        });
    }

    println!("{}", "-".repeat(110));

    let mut warn_count = 0usize;
    for res in &ct_results {
        let ok = res.passed();
        if !ok {
            warn_count += 1;
        }
        res.report(if res.scores.is_none() {
            "INCONCLUSIVE (insufficient samples)"
        } else {
            match (ok, res.attempts) {
                (true, 1) => "PASS (<= 4.50)",
                (true, _) => "PASS (<= 4.50 on re-measurement)",
                (false, 1) => "WARN (> 4.50)",
                (false, _) => "WARN (> 4.50 in every measurement)",
            }
        });
    }

    println!("{}", "-".repeat(110));
    if control_failed {
        eprintln!(
            "ERROR: positive vartime control failed to exceed |t| >= {T_THRESHOLD_CONTROL_LEAK:.1}."
        );
        std::process::exit(2);
    }
    println!(
        "Summary (backend = {}): {}/{} positive vartime controls leaked as expected; {}/{} CT checks <= {T_THRESHOLD_PASS:.1} ({} warnings).",
        active_backend(),
        controls.len(),
        controls.len(),
        ct_results.len() - warn_count,
        ct_results.len(),
        warn_count
    );
    if strict && warn_count > 0 {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welch_distinguishes_under_sampled_and_constant_classes() {
        let mut equal = WelchTest::default();
        let mut separated = WelchTest::default();
        for _ in 0..30 {
            equal.push(0, 10.0);
            equal.push(1, 10.0);
            separated.push(0, 10.0);
            separated.push(1, 20.0);
        }
        assert_eq!(separated.t_value(), Some(f64::NEG_INFINITY));
        assert_eq!(equal.t_value(), Some(0.0));

        let mut classes = [WelchTest::default(); NUM_TESTS];
        for _ in 0..29 {
            classes[0].push(0, 10.0);
        }
        for _ in 0..30 {
            classes[0].push(1, 10.0);
        }
        assert!(Scores::from_classes(&classes).is_none());
        classes[0].push(0, 10.0);
        assert_eq!(Scores::from_classes(&classes).unwrap().max_abs, 0.0);
        classes[1] = separated;
        assert_eq!(
            Scores::from_classes(&classes).unwrap().max_abs,
            f64::INFINITY
        );
    }
}
