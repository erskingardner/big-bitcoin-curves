//! Time keygen / sign / verify for every scheme and print Markdown tables.
//!
//! ```text
//! cargo run --release --bin report                     # default finneycurves backend
//! RUSTFLAGS='--cfg finneycurves_backend="fiat"' \
//!     cargo run --release --bin report                 # every curve on Montgomery fields
//! ```
//!
//! Each figure is the best of three medians of `ROUNDS` rounds; a round times a batch sized to
//! last about 20 ms. Taking the best of three keeps background load on a desktop machine out of
//! the tables. The Criterion bench (`cargo bench`) measures the same closures with confidence
//! intervals.
//!
//! Tables, in order: sizes; keygen / sign / verify / public-key decoding; batch verification
//! per signature; field multiplication and squaring.

use curve_compare::{BACKEND, DynScheme, Op, all, decaf448::field::Fe};
use std::time::{Duration, Instant};

const ROUNDS: usize = 31;
const TARGET: Duration = Duration::from_millis(20);

fn median_us(mut f: Box<dyn FnMut()>) -> f64 {
    for _ in 0..20 {
        f();
    }
    let start = Instant::now();
    let mut calib = 0u32;
    while start.elapsed() < Duration::from_millis(5) {
        f();
        calib += 1;
    }
    let per = start.elapsed().as_secs_f64() / f64::from(calib);
    let batch = ((TARGET.as_secs_f64() / per) as u32).max(1);
    let mut samples: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let t = Instant::now();
            for _ in 0..batch {
                f();
            }
            t.elapsed().as_secs_f64() * 1e6 / f64::from(batch)
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[ROUNDS / 2]
}

/// The best of three [`median_us`] runs, each on freshly prepared inputs.
fn best_of_3(mut prepare: impl FnMut() -> Box<dyn FnMut()>) -> f64 {
    (0..3)
        .map(|_| median_us(prepare()))
        .fold(f64::INFINITY, f64::min)
}

fn cpu() -> String {
    std::process::Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::fs::read_to_string("/proc/cpuinfo").ok().and_then(|c| {
                c.lines()
                    .find(|l| l.starts_with("model name"))
                    .and_then(|l| l.split(':').nth(1))
                    .map(|s| s.trim().to_owned())
            })
        })
        .unwrap_or_else(|| "unknown CPU".into())
}

fn main() {
    let schemes = all();
    for s in &schemes {
        s.self_test().unwrap_or_else(|e| panic!("{}: {e}", s.id()));
    }

    println!(
        "CPU: {}; finneycurves field backend: `{BACKEND}`; best of three medians of {ROUNDS} rounds.\n",
        cpu()
    );

    println!("| curve | scheme | secret key | public key | signature | implementation |");
    println!("|---|---|--:|--:|--:|---|");
    for s in &schemes {
        let (sk, pk, sig) = s.sizes();
        println!(
            "| {} | {} | {sk} B | {pk} B | {sig} B | {} |",
            s.id(),
            s.scheme(),
            s.implementation()
        );
    }
    println!();

    let rows: Vec<(&dyn DynScheme, [f64; 4])> = schemes
        .iter()
        .map(|s| {
            let t = [Op::Keygen, Op::Sign, Op::Verify, Op::ParsePublicKey]
                .map(|op| best_of_3(|| s.prepare(op)));
            eprintln!(
                "{:>22}: keygen {:8.1} us, sign {:8.1} us, verify {:8.1} us, parse pk {:6.2} us",
                s.id(),
                t[0],
                t[1],
                t[2],
                t[3]
            );
            (s.as_ref(), t)
        })
        .collect();
    // Row 0 is libsecp256k1, row 1 is k256 (see `curve_compare::all`).
    let (c, r) = (rows[0].1, rows[1].1);

    println!(
        "| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode public key (µs) |"
    );
    println!("|---|--:|--:|--:|--:|--:|--:|--:|--:|");
    for (s, t) in &rows {
        println!(
            "| {} | {:.1} | {:.1} | {:.1} | {:.2}× | {:.2}× | {:.2}× | {:.2}× | {:.2} |",
            s.id(),
            t[0],
            t[1],
            t[2],
            t[1] / c[1],
            t[2] / c[2],
            t[1] / r[1],
            t[2] / r[2],
            t[3]
        );
    }
    println!();

    batch_table(&rows);
    println!();
    field_table();
    println!();
    decaf_variants();
}

/// decaf448 verification with the wider table of `G`, next to the default.
fn decaf_variants() {
    use curve_compare::{
        MESSAGE,
        decaf448::{SigningKey, VerifyingKey, group::Fiat},
    };
    let mut secret = [0u8; 56];
    secret[0] = 9;
    let sk = SigningKey::<Fiat>::from_bytes(&secret).expect("valid key");
    let sig = sk.sign(&MESSAGE, &[0; 32]);
    let pk = sk.public_key();
    let narrow = best_of_3(|| {
        Box::new(move || {
            let vk = VerifyingKey::<Fiat>::from_bytes(std::hint::black_box(&pk)).unwrap();
            assert!(vk.verify(&MESSAGE, std::hint::black_box(&sig)));
        })
    });
    let wide = best_of_3(|| {
        Box::new(move || {
            let vk = VerifyingKey::<Fiat>::from_bytes(std::hint::black_box(&pk)).unwrap();
            assert!(vk.verify_wide_g(&MESSAGE, std::hint::black_box(&sig)));
        })
    });
    println!("| decaf448 verify, table of `G` | µs |");
    println!("|---|--:|");
    println!("| width 5, 8 odd multiples (the `decaf448` row) | {narrow:.1} |");
    println!("| width 8, 64 odd multiples (16 KiB) | {wide:.1} |");
}

/// Batch sizes for the batch-verification table.
const BATCH_SIZES: [usize; 4] = [4, 16, 64, 256];

fn batch_table(rows: &[(&dyn DynScheme, [f64; 4])]) {
    print!("| curve | single verify (µs) |");
    for n in BATCH_SIZES {
        print!(" batch of {n} (µs per signature) |");
    }
    println!(
        " batch of {} ÷ single |",
        BATCH_SIZES[BATCH_SIZES.len() - 1]
    );
    print!("|---|--:|");
    for _ in BATCH_SIZES {
        print!("--:|");
    }
    println!("--:|");
    for (s, t) in rows {
        let Some(per_sig): Option<Vec<f64>> = BATCH_SIZES
            .iter()
            .map(|&n| {
                let first = s.prepare_batch(n)?;
                drop(first);
                Some(best_of_3(|| s.prepare_batch(n).expect("batch")) / n as f64)
            })
            .collect()
        else {
            continue;
        };
        eprintln!("{:>22}: batch {per_sig:.1?} us per signature", s.id());
        print!("| {} | {:.1} |", s.id(), t[2]);
        for v in &per_sig {
            print!(" {v:.1} |");
        }
        println!(" {:.2}× |", per_sig[per_sig.len() - 1] / t[2]);
    }
}

/// Chained multiplications (`x = x * y`) and squarings per call of the timed closure.
const CHAIN: usize = 1000;

fn time_field<F: Copy + 'static>(
    x: F,
    y: F,
    mul: fn(&F, &F) -> F,
    square: fn(&F) -> F,
) -> (f64, f64) {
    let m = best_of_3(|| {
        let mut a = x;
        Box::new(move || {
            for _ in 0..CHAIN {
                a = mul(&std::hint::black_box(a), &y);
            }
            std::hint::black_box(a);
        })
    });
    let s = best_of_3(|| {
        let mut b = x;
        Box::new(move || {
            for _ in 0..CHAIN {
                b = square(&std::hint::black_box(b));
            }
            std::hint::black_box(b);
        })
    });
    (m * 1e3 / CHAIN as f64, s * 1e3 / CHAIN as f64)
}

macro_rules! fc_field {
    ($m:ident) => {{
        use finneycurves::$m::FieldElement as F;
        let x = F::ONE.double().double() + F::ONE;
        time_field::<F>(x, x.square() + F::ONE, |a, b| *a * *b, |a| a.square())
    }};
}

fn field_table() {
    let p448 = {
        let x = Fe::from_u64(5);
        time_field::<Fe>(x, Fe::from_u64(77), Fe::mul, Fe::square)
    };
    let rows = [
        (
            "secp384k1 / Finney-384 field (finneycurves)",
            fc_field!(secp384k1),
        ),
        ("bk383 field (finneycurves)", fc_field!(bk383)),
        ("p448 (fiat-crypto `p448_solinas_64`, decaf448 row)", p448),
        (
            "secp512k1 / Finney-512 field (finneycurves)",
            fc_field!(secp512k1),
        ),
        ("bk511 field (finneycurves)", fc_field!(bk511)),
    ];
    let base = rows[0].1;
    println!("| field | multiply (ns) | square (ns) | multiply ÷ 384-bit |");
    println!("|---|--:|--:|--:|");
    for (name, (m, s)) in rows {
        println!("| {name} | {m:.1} | {s:.1} | {:.2}× |", m / base.0);
    }
}
