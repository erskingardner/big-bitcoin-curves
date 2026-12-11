//! Time keygen / sign / verify for every scheme and print Markdown tables.
//!
//! ```text
//! cargo run --release --bin report                     # default finneycurves backend
//! RUSTFLAGS='--cfg finneycurves_backend="fiat"' \
//!     cargo run --release --bin report                 # every curve on Montgomery fields
//! ```
//!
//! Each figure is the median of `ROUNDS` rounds; a round times a batch sized to last about
//! 20 ms. The Criterion bench (`cargo bench`) measures the same closures with confidence
//! intervals.

use curve_compare::{BACKEND, DynScheme, Op, all};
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
        "CPU: {}; finneycurves field backend: `{BACKEND}`; median of {ROUNDS} rounds.\n",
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

    let rows: Vec<(&dyn DynScheme, [f64; 3])> = schemes
        .iter()
        .map(|s| {
            let t = [Op::Keygen, Op::Sign, Op::Verify].map(|op| median_us(s.prepare(op)));
            eprintln!(
                "{:>10}: keygen {:8.1} us, sign {:8.1} us, verify {:8.1} us",
                s.id(),
                t[0],
                t[1],
                t[2]
            );
            (s.as_ref(), t)
        })
        .collect();
    // Row 0 is libsecp256k1, row 1 is k256 (see `curve_compare::all`).
    let (c, r) = (rows[0].1, rows[1].1);

    println!(
        "| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 |"
    );
    println!("|---|--:|--:|--:|--:|--:|--:|--:|");
    for (s, t) in &rows {
        println!(
            "| {} | {:.1} | {:.1} | {:.1} | {:.2}× | {:.2}× | {:.2}× | {:.2}× |",
            s.id(),
            t[0],
            t[1],
            t[2],
            t[1] / c[1],
            t[2] / c[2],
            t[1] / r[1],
            t[2] / r[2]
        );
    }
}
