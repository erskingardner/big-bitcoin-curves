# big-bitcoin-curves

A side-by-side comparison repository and benchmark harness for the larger elliptic curve and post-quantum signature proposals in Bitcoin's cryptography-upgrade discussion.

Instead of re-implementing every proposal from scratch, the harness pulls in the **canonical upstream implementations** (pinned to exact commits) and runs every candidate through one common interface ([`crates/harness/src/lib.rs`](crates/harness/src/lib.rs)): same message, same timing loop, same self-tests.

A standalone visual overview comparing all curves, Koblitz trade-offs, sizes, and multi-machine timings is in [`docs/index.html`](docs/index.html).

| Candidate | Proposed by | Canonical implementation in harness |
|---|---|---|
| **secp384k1**, **secp512k1** | Calle (`callebtc`) | [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1) (C), [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1) (C) — plus local Rust (`crates/finneycurves`) |
| **Finney-384**, **Finney-512** | roasbeef | Local Rust (`crates/finneycurves`), cross-checked bit-for-bit against [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) (Go) |
| **bk383**, **bk511** | Brandon Black | [`rbitcoin-org/libbkcurves`](https://github.com/rbitcoin-org/libbkcurves) (C) |
| **Decaf448** | Mike Hamburg / CFRG | [`erskingardner/bitcoin-decaf-rs`](https://github.com/erskingardner/bitcoin-decaf-rs) (Rust) |
| **P-521 Schnorr** | NIST / Delving Bitcoin | [`erskingardner/p521-schnorr`](https://github.com/erskingardner/p521-schnorr) (C) |
| **SHRINCS** (stateful & stateless) | Jonas Nick / Tim Ruffing (Blockstream) | [`BlockstreamResearch/shrincs-cpp`](https://github.com/BlockstreamResearch/shrincs-cpp) (C++, `SHRINCS_B32`) |
| **Baselines** | — | `libsecp256k1` (C, `secp256k1-sys`), RustCrypto `k256`, `ed448-goldilocks`, AWS-LC `p521` ECDSA (C + `s2n-bignum` asm) |

All of the elliptic-curve candidates fall to Shor's algorithm and are proposed as classical security hedges (typically alongside a hash-based post-quantum scheme like SHRINCS).

---

## Sizes & parameters at a glance

| | secp256k1 | secp384k1 | Finney-384 | bk383 | Decaf448 | secp512k1 | Finney-512 | bk511 | P-521 Schnorr | SHRINCS (stateful q=0) | SHRINCS (stateless) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Family | `j=0` Koblitz | `j=0` Koblitz | `j=0` Koblitz | `j=0` Koblitz | Edwards (Decaf) | `j=0` Koblitz | `j=0` Koblitz | `j=0` Koblitz | Prime Weierstrass | Hash-based PQ | Hash-based PQ |
| Security | ~128-bit | ~191-bit | ~191-bit | ~190.5-bit | ~223-bit | ~255-bit | ~255-bit | ~254.5-bit | ~260-bit | 128-bit PQ | 128-bit PQ |
| Public key | 32 B | 48 B | 48 B | 48 B | 56 B | 64 B | 64 B | 64 B | 66 B | 32 B | 32 B |
| Signature | 64 B | 96 B | 96 B | 96 B | 112 B | 128 B | 128 B | 128 B | 132 B | 324 B (+16 B/q) | 3,680 B |
| Hash | SHA-256 | SHA-384 | SHA-384 | Paired SHA-256 | SHAKE256 | SHA-512 | SHA-512 | Paired SHA-256 | SHA-512 | SHA-256 | SHA-256 |

---

## Benchmarks (Apple M4 Max vs. Intel Core i9-10850K)

Measured with `cargo run --release --bin report` on both machines:
- **Apple M4 Max** (ARM64, macOS, hardware SHA-256) — [`results/apple-m4-max-canonical.md`](results/apple-m4-max-canonical.md)
- **Intel Core i9-10850K @ 3.60 GHz** (x86_64, Debian 13 Linux, no SHA-NI) — [`results/intel-i9-10850k-canonical.md`](results/intel-i9-10850k-canonical.md)

### Single operations (sizes + timings side by side)

| scheme | impl | pk / sig | M4 Max sign | M4 Max verify | M4 ÷ secp256k1 | M4 verify / sig B | i9-10850K sign | i9-10850K verify | i9 ÷ secp256k1 | i9 verify / sig B |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 | `libsecp256k1` (C) | 32 / 64 B | 8.6 µs | 16.4 µs | 1.00× | 256 ns (1.00×) | 14.4 µs | 29.7 µs | 1.00× | 464 ns (1.00×) |
| secp256k1 (k256) | `k256` (Rust) | 32 / 64 B | 25.3 µs | 28.2 µs | 1.72× | 441 ns (1.72×) | 48.2 µs | 54.9 µs | 1.85× | 858 ns (1.85×) |
| **secp384k1 (C)** | `callebtc` (C) | 48 / 96 B | 17.9 µs | 40.0 µs | 2.44× | 417 ns (1.63×) | 34.9 µs | 78.2 µs | 2.63× | 815 ns (1.76×) |
| secp384k1 (Rust) | `finneycurves` (Rust) | 48 / 96 B | 38.9 µs | 77.0 µs | 4.69× | 802 ns (3.13×) | 69.6 µs | 115.2 µs | 3.87× | 1,200 ns (2.59×) |
| **finney384** | `finneycurves` (Rust) | 48 / 96 B | 38.9 µs | 77.2 µs | 4.71× | 804 ns (3.14×) | 69.4 µs | 115.6 µs | 3.89× | 1,204 ns (2.59×) |
| **bk383** | `libbkcurves` (C) | 48 / 96 B | 20.8 µs | 33.2 µs | 2.02× | 346 ns (1.35×) | 37.0 µs | 63.5 µs | 2.13× | 661 ns (1.43×) |
| **decaf448** | `bitcoin-decaf` (Rust) | 56 / 112 B | 50.7 µs | 78.2 µs | 4.76× | 698 ns (2.72×) | 102.7 µs | 183.0 µs | 6.16× | 1,634 ns (3.52×) |
| ed448 | `ed448-goldilocks` (Rust) | 57 / 114 B | 281.4 µs | 706.9 µs | 43.08× | 6,201 ns (24.20×) | 443.9 µs | 1,119.0 µs | 37.63× | 9,816 ns (21.15×) |
| **secp512k1 (C)** | `callebtc` (C) | 64 / 128 B | 31.6 µs | 71.6 µs | 4.36× | 559 ns (2.18×) | 61.8 µs | 145.4 µs | 4.89× | 1,136 ns (2.45×) |
| secp512k1 (Rust) | `finneycurves` (Rust) | 64 / 128 B | 68.9 µs | 133.0 µs | 8.11× | 1,039 ns (4.05×) | 131.6 µs | 223.2 µs | 7.51× | 1,744 ns (3.76×) |
| **finney512** | `finneycurves` (Rust) | 64 / 128 B | 68.8 µs | 134.8 µs | 8.22× | 1,053 ns (4.11×) | 131.8 µs | 225.2 µs | 7.57× | 1,759 ns (3.79×) |
| **bk511** | `libbkcurves` (C) | 64 / 128 B | 37.4 µs | 57.9 µs | 3.53× | 452 ns (1.77×) | 64.4 µs | 115.2 µs | 3.87× | 900 ns (1.94×) |
| **p521-schnorr** | `p521-schnorr` (C) | 66 / 132 B | 31.5 µs | 86.1 µs | 5.25× | 652 ns (2.55×) | 130.6 µs¹ | 510.3 µs¹ | 17.16×¹ | 3,866 ns (8.33×)¹ |
| p521 (ECDSA) | `aws-lc-rs` (C + asm) | 67* / 132 B | 85.4 µs | 169.7 µs | 10.34× | 1,286 ns (5.02×) | 556.1 µs¹ | 581.0 µs¹ | 19.54×¹ | 4,402 ns (9.48×)¹ |
| **shrincs (stateful, q=0)** | `shrincs-cpp` (C++) | 32 / 324 B | 31.9 ms | 75.3 µs | 4.59× | 232 ns (0.91×) | 124.0 ms | 291.6 µs | 9.81× | 900 ns (1.94×) |
| **shrincs (stateless)** | `shrincs-cpp` (C++) | 32 / 3,680 B | 310.0 ms | 316.9 µs | 19.32× | 86 ns (0.34×) | 1,142.7 ms | 1,222.8 µs | 41.12× | 332 ns (0.72×) |

> **Verify / sig B** measures worst-case block-validation CPU density (nanoseconds per signature byte, with ratio vs. `libsecp256k1` in parentheses): because Bitcoin blocks are weight-capped rather than sigop-capped, larger signatures limit how many verifications fit in a 4 MB block. For every Schnorr curve (`sig = 2 × pk`), the relative ratio vs. `secp256k1` is identical per sig byte, per `pk + sig` byte, or per key-path weight unit; only SHRINCS differs because of its 32 B public key.

### Batch verification (µs per signature, batch of 256)

| scheme | M4 Max single | M4 Max batch 256 | M4 speedup | i9-10850K single | i9-10850K batch 256 | i9 speedup |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 (Rust) | 77.0 µs | 67.9 µs | 0.88× | 115.2 µs | 104.7 µs | 0.91× |
| finney384 | 77.2 µs | 65.6 µs | 0.85× | 115.6 µs | 104.2 µs | 0.90× |
| **decaf448** | 78.2 µs | **43.3 µs** | **0.55×** | 183.0 µs | **101.4 µs** | **0.55×** |
| secp512k1 (Rust) | 133.0 µs | 114.3 µs | 0.86× | 223.2 µs | 198.3 µs | 0.89× |
| finney512 | 134.8 µs | 114.2 µs | 0.85× | 225.2 µs | 198.4 µs | 0.88× |
| **p521-schnorr** | 86.1 µs | **41.7 µs** | **0.48×** | 510.3 µs¹ | **127.9 µs¹** | **0.25×** |

---

## Repository layout

```text
.
├── Cargo.toml                 # Workspace root (default-members = ["crates/harness"])
├── extern/
│   └── PINS                   # Pinned commit SHAs for C/C++ upstreams (fetched by scripts/fetch-extern.sh)
├── crates/
│   ├── harness/               # Comparison harness (`curve-compare`): Scheme trait, report bin, Criterion bench
│   ├── bkcurves-sys/          # C FFI bindings to rbitcoin-org/libbkcurves (bk383, bk511)
│   ├── calle-sys/             # C FFI bindings to callebtc/secp384k1 & callebtc/libsecp512k1
│   ├── p521-schnorr-sys/      # C FFI bindings to erskingardner/p521-schnorr
│   ├── shrincs-sys/           # C++ FFI bindings to BlockstreamResearch/shrincs-cpp (SHRINCS_B32)
│   └── finneycurves/          # Pure-Rust #![no_std] implementation of secp384k1, secp512k1, Finney-384, Finney-512
├── results/                   # Machine-tagged benchmark snapshots
├── docs/                      # Standalone HTML comparison (docs/index.html) + deep-dive docs
├── vectors/                   # Cross-implementation test vectors
└── verification/              # Primality certificates, Lean proofs, and parameter scripts
```

### Pinned upstreams

C/C++ upstreams are pinned in [`extern/PINS`](extern/PINS) and fetched into gitignored `extern/<name>/` directories via [`scripts/fetch-extern.sh`](scripts/fetch-extern.sh). Rust upstreams are pinned in [`crates/harness/Cargo.toml`](crates/harness/Cargo.toml) and [`Cargo.lock`](Cargo.lock).

| Upstream | Pinned commit |
|---|---|
| `callebtc/secp384k1` | `5ec157929d09` |
| `callebtc/libsecp512k1` | `640118faa3d8` |
| `rbitcoin-org/libbkcurves` | `f32d7f9060f5` |
| `erskingardner/bitcoin-decaf-rs` | `bbca7f9b7119` |
| `erskingardner/p521-schnorr` | `41a307767c94` |
| `BlockstreamResearch/shrincs-cpp` | `7643d9530c56` |

---

## Running the harness

Prerequisites: Rust toolchain (see [`rust-toolchain.toml`](rust-toolchain.toml)), C/C++ compiler, `cmake`, and OpenSSL `libcrypto` (for `shrincs-cpp`).

```sh
# 1. Fetch pinned C/C++ upstream repositories into extern/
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

Individual backends can be toggled via Cargo features on `curve-compare` (`baselines`, `bk`, `calle-c`, `decaf`, `finney`, `p521-schnorr`, `shrincs` — all enabled by default).

> **Experimental cryptography.** None of these curves is standardized for Bitcoin. Do not use any of these implementations with real funds or production keys.

## License

Licensed under either of **Apache License, Version 2.0** or **MIT License**, at your option (`Apache-2.0 OR MIT`).
