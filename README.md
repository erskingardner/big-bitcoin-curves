# big-bitcoin-curves

A side-by-side comparison repository and benchmark harness for the larger elliptic curve proposals in Bitcoin's cryptography-upgrade discussion.

Instead of re-implementing every proposal from scratch, the harness pulls in the **canonical upstream implementations** (pinned to exact commits) and runs every candidate through one common interface ([`crates/harness/src/lib.rs`](crates/harness/src/lib.rs)): same message, same timing loop, same self-tests.

| Candidate | Proposed by | Canonical implementation in harness |
|---|---|---|
| **secp384k1**, **secp512k1** | Calle (`callebtc`) | [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1) (C), [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1) (C) — plus local Rust (`crates/finneycurves`) |
| **Finney-384**, **Finney-512** | roasbeef | Local Rust (`crates/finneycurves`), cross-checked bit-for-bit against [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) (Go) |
| **bk383**, **bk511** | Brandon Black | [`rbitcoin-org/libbkcurves`](https://github.com/rbitcoin-org/libbkcurves) (C) |
| **Decaf448** | Mike Hamburg / CFRG | [`erskingardner/bitcoin-decaf-rs`](https://github.com/erskingardner/bitcoin-decaf-rs) (Rust) |
| **P-521 Schnorr** | NIST / Delving Bitcoin | [`erskingardner/p521-schnorr`](https://github.com/erskingardner/p521-schnorr) (C) |
| **Baselines** | — | `libsecp256k1` (C, `secp256k1-sys`), RustCrypto `k256`, `ed448-goldilocks`, `p521` ECDSA |

All of these curves fall to Shor's algorithm. Each proposal uses a larger curve as a classical security hedge, typically alongside a hash-based post-quantum signature.

---

## Parameters at a glance

| | secp384k1 | Finney-384 | bk383 | Decaf448 | secp512k1 | Finney-512 | bk511 | P-521 Schnorr |
|---|---|---|---|---|---|---|---|---|
| Curve | `y² = x³ + 10` | `y² = x³ + 7` | `y² = x³ + 14` | Edwards, `d = −39081` | `y² = x³ + 3` | `y² = x³ + 7` | `y² = x³ + 3` | `y² = x³ − 3x + b` |
| Field prime | `2^384 − 25454517` | `2^384 − 225114369` | `2^383 − 1694677` | `2^448 − 2^224 − 1` | `2^512 − 115401765` | `2^512 − 314258493` | `2^511 − 66464101` | `2^521 − 1` |
| Prime group order | 384 bits | 384 bits | 383 bits | 446 bits | 512 bits | 512 bits | 511 bits | 521 bits |
| Rho security | `2^191.0` | `2^191.0` | `2^190.5` | `2^222.8` | `2^255.0` | `2^255.0` | `2^254.5` | `2^260.3` |
| GLV endomorphism | yes | yes | yes | no | yes | yes | yes | no |
| Public key | 48 B (x-only) | 48 B (x-only) | 48 B (x + parity bit) | 56 B | 64 B (x-only) | 64 B (x-only) | 64 B (x + parity bit) | 66 B (x-only) |
| Signature | 96 B | 96 B | 96 B | 112 B | 128 B | 128 B | 128 B | 132 B |
| Signature hash | SHA-384 | SHA-384 | Paired SHA-256 | SHAKE256 | SHA-512 | SHA-512 | Paired SHA-256 | SHAKE256 |

---

## Benchmarks (Apple M4 Max)

Measured with `cargo run --release --bin report` (best of three medians of 31 rounds; `finneycurves` on its default `solinas` field backend; full snapshot in [`results/apple-m4-max-canonical.md`](results/apple-m4-max-canonical.md)).

### Single operations

| curve | implementation | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | decode pk (µs) |
|---|---|--:|--:|--:|--:|--:|--:|
| secp256k1 | `libsecp256k1` (C) | 8.0 | 8.6 | 16.5 | 1.00× | 1.00× | 2.45 |
| secp256k1 (k256) | RustCrypto `k256` (Rust) | 25.4 | 25.7 | 28.8 | 2.98× | 1.74× | 3.33 |
| **secp384k1 (C)** | `callebtc/secp384k1` (C) | 17.6 | 18.3 | 40.2 | 2.12× | 2.44× | 5.49 |
| secp384k1 (Rust) | `finneycurves` (Rust) | 38.7 | 39.3 | 78.0 | 4.56× | 4.73× | 5.47 |
| **finney384** | `finneycurves` (Rust) | 38.8 | 39.1 | 78.1 | 4.54× | 4.74× | 5.36 |
| **bk383** | `rbitcoin-org/libbkcurves` (C) | 18.1 | 21.1 | 33.9 | 2.44× | 2.05× | 4.28 |
| **decaf448** | `erskingardner/bitcoin-decaf-rs` (Rust) | 49.7 | 51.3 | 79.2 | 5.95× | 4.80× | 7.10 |
| ed448 | RustCrypto `ed448-goldilocks` (Rust) | 265.2 | 276.7 | 715.2 | 32.08× | 43.37× | 95.69 |
| **secp512k1 (C)** | `callebtc/libsecp512k1` (C) | 31.2 | 31.9 | 72.4 | 3.70× | 4.39× | 8.08 |
| secp512k1 (Rust) | `finneycurves` (Rust) | 70.8 | 69.1 | 134.1 | 8.01× | 8.13× | 10.74 |
| **finney512** | `finneycurves` (Rust) | 68.1 | 69.0 | 135.1 | 8.01× | 8.19× | 10.65 |
| **bk511** | `rbitcoin-org/libbkcurves` (C) | 34.6 | 37.9 | 57.6 | 4.39× | 3.49× | 6.99 |
| **p521-schnorr** | `erskingardner/p521-schnorr` (C) | 63.4 | 66.9 | 251.2 | 7.75× | 15.24× | 6.46 |
| p521 | RustCrypto `p521` ECDSA (Rust) | 247.6 | 261.5 | 270.2 | 30.32× | 16.39× | 10.05 |

### Batch verification (µs per signature)

| curve | single verify | batch 4 | batch 16 | batch 64 | batch 256 | batch 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 78.0 | 69.0 | 66.4 | 66.7 | 67.0 | 0.86× |
| finney384 | 78.1 | 67.9 | 66.3 | 66.9 | 67.4 | 0.86× |
| **decaf448** | 79.2 | 106.1 | 70.8 | 53.0 | **44.2** | **0.56×** |
| secp512k1 (Rust) | 134.1 | 119.7 | 116.6 | 117.2 | 116.2 | 0.87× |
| finney512 | 135.1 | 116.9 | 115.7 | 114.8 | 115.8 | 0.86× |
| **p521-schnorr** | 251.2 | 248.4 | 137.6 | 87.5 | **64.6** | **0.26×** |

---

## Repository layout

```text
.
├── Cargo.toml                 # Workspace root (default-members = ["crates/harness"])
├── extern/
│   └── PINS                   # Pinned commit SHAs for C upstreams (fetched by scripts/fetch-extern.sh)
├── crates/
│   ├── harness/               # Comparison harness (`curve-compare`): Scheme trait, report bin, Criterion bench
│   ├── bkcurves-sys/          # C FFI bindings to rbitcoin-org/libbkcurves (bk383, bk511)
│   ├── calle-sys/             # C FFI bindings to callebtc/secp384k1 & callebtc/libsecp512k1
│   ├── p521-schnorr-sys/      # C FFI bindings to erskingardner/p521-schnorr
│   └── finneycurves/          # Pure-Rust #![no_std] implementation of secp384k1, secp512k1, Finney-384, Finney-512
├── results/                   # Machine-tagged benchmark snapshots
├── docs/                      # Detailed curve comparison, security analysis, and protocol specs
├── vectors/                   # Cross-implementation test vectors
└── verification/              # Primality certificates, Lean proofs, and parameter scripts
```

### Pinned upstreams

C upstreams are pinned in [`extern/PINS`](extern/PINS) and fetched into gitignored `extern/<name>/` directories via [`scripts/fetch-extern.sh`](scripts/fetch-extern.sh) (this repository uses SHA-256 Git objects, so Git cannot attach SHA-1 submodules directly). Rust upstreams are pinned in [`crates/harness/Cargo.toml`](crates/harness/Cargo.toml) and [`Cargo.lock`](Cargo.lock).

| Upstream | Pinned commit |
|---|---|
| `callebtc/secp384k1` | `5ec157929d09` |
| `callebtc/libsecp512k1` | `640118faa3d8` |
| `rbitcoin-org/libbkcurves` | `f32d7f9060f5` |
| `erskingardner/bitcoin-decaf-rs` | `a70676330fb8` |
| `erskingardner/p521-schnorr` | `71ab69b14483` |

---

## Running the harness

Prerequisites: Rust toolchain (see [`rust-toolchain.toml`](rust-toolchain.toml)), C compiler, `cmake`, and OpenSSL `libcrypto` (for `p521-schnorr`).

```sh
# 1. Fetch pinned C upstream repositories into extern/
./scripts/fetch-extern.sh

# 2. Run self-tests and Calle C <-> Rust interop tests
cargo test --release

# 3. Generate Markdown benchmark tables
cargo run --release --bin report

# 4. Run Criterion benchmarks (with confidence intervals)
cargo bench

# 5. Run the local finneycurves crate integration & vector test suite
cargo test -p finneycurves --features finney --release --test suite
```

Individual backends can be toggled via Cargo features on `curve-compare` (`baselines`, `bk`, `calle-c`, `decaf`, `finney`, `p521-schnorr` — all enabled by default). For example, to benchmark without CMake/OpenSSL dependencies:

```sh
cargo run --release --no-default-features --features "baselines,bk,decaf,finney" --bin report
```

To run the local `finneycurves` rows on a different field backend (`solinas`, `fiat`, or `bigint`):

```sh
RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo run --release --bin report
```

---

## Documentation

- [`docs/CURVE_COMPARISON.md`](docs/CURVE_COMPARISON.md): detailed parameter, rationale, security, and size comparison.
- [`docs/IMPLEMENTATION.md`](docs/IMPLEMENTATION.md): architecture and verification details for the local `finneycurves` crate.
- [`docs/SAFECURVES_AND_ECOSYSTEM.md`](docs/SAFECURVES_AND_ECOSYSTEM.md): SafeCurves scorecard and ecosystem positions.
- [`verification/README.md`](verification/README.md): primality certificates, Lean proofs, and independent parameter scripts.

> **Experimental cryptography.** None of these curves is standardized for Bitcoin. Do not use any of these implementations with real funds or production keys.

## License

Licensed under either of **Apache License, Version 2.0** or **MIT License**, at your option (`Apache-2.0 OR MIT`).
