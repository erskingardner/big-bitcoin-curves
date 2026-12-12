//! Criterion version of `src/bin/report.rs`: `cargo bench` (add
//! `RUSTFLAGS='--cfg finneycurves_backend="fiat"'` to put every finneycurves curve on the
//! same Montgomery field backend).

use criterion::{Criterion, criterion_group, criterion_main};
use curve_compare::{Op, all};

fn bench(c: &mut Criterion) {
    for (op, name) in [
        (Op::Keygen, "keygen"),
        (Op::Sign, "sign"),
        (Op::Verify, "verify"),
        (Op::ParsePublicKey, "parse_public_key"),
    ] {
        let mut g = c.benchmark_group(name);
        for s in all() {
            let mut f = s.prepare(op);
            g.bench_function(s.id(), |b| b.iter(&mut f));
        }
        g.finish();
    }
}

criterion_group!(benches, bench);
criterion_main!(benches);
