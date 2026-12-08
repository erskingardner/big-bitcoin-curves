# `finneycurves-rs`

Independent, pure-Rust (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation) implementation of the **Finney** Koblitz-style elliptic curves (`y² = x³ + 7` over pseudo-Mersenne primes):

- **Finney-384 (`secp384k1`):** `p = 2^384 − 225,114,369`, prime group order `n` (cofactor `1`), generator `G = (1, Gy)`, 48-byte field/scalar encoding (~192-bit classical security).
- **Finney-512 (`secp512k1` candidate):** `p = 2^512 − 314,258,493`, prime group order `n` (cofactor `1`), generator `G = (2, Gy)`, 64-byte field/scalar encoding (~256-bit classical security).

> **Experimental Cryptography Warning**
>
> - **Not standardized:** Neither Finney-384 nor Finney-512 is a SECG curve, and neither has received formal third-party cryptographic review. Like all elliptic curves, both fall to Shor's algorithm on a cryptographically relevant quantum computer. **Do not use with real funds or production keys.**
> - **Mandatory point validation:** Curves of `j`-invariant `0` (`y² = x³ + b`) over `p ≡ 1 (mod 3)` admit six twist isomorphism classes, several of which contain small prime factors. Because `b` does not appear in short-Weierstrass Jacobian doubling, **every untrusted encoded point must be validated on-curve** via `decode_compressed`, `decode_xonly`, or `AffinePoint::from_sec1_point` to prevent invalid-curve attacks.
> - **Constant-time hardware note (Apple Silicon `FEAT_DIT`):** Compiled ARM64 machine code has `0` secret-dependent branches and passes **28/28** empirical [`dudect`](docs/CONSTANT_TIME.md) timing checks (`max |t| ≤ 3.22`, threshold `4.50`) on Apple M4 Max when ARMv8.4-A Data Independent Timing (`PSTATE.DIT = 1`) is enabled. Callers executing secret-key operations on Apple M3/M4+ CPUs should enable `PSTATE.DIT = 1` at their application boundary to disable silicon zero-operand multiplier shortcuts (see [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)).

---

## Motivation: What We Are Trying to Do Here

Larger Koblitz-style siblings of Bitcoin's `secp256k1`—preserving the curve equation `y² = x³ + 7`, prime group order, and the efficiently computable cube-root endomorphism `φ(x, y) = (β·x, y) = λ·(x, y)` popularized for Bitcoin verification by [Hal Finney in February 2011](https://bitcointalk.org/index.php?topic=3238.0)—are being evaluated in Bitcoin's cryptography-upgrade and post-quantum transition discussions.

Cryptographic confidence in new curve parameters and arithmetic comes from **implementation diversity**:

1. **Clean-room independence:** `finneycurves-rs` was built from scratch in safe `#![no_std]` Rust using **only the published domain parameters** from [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves). No upstream Go or Lean implementation source code was read or ported.
2. **Independent parameter & proof stack:** Every curve constant (`p`, `n`, `G`, `(β, λ)`, quadratic twist order `3 × prime`, and universal GLV split bounds `< 2^192` / `< 2^256`) is independently verified from first principles in Rust against an arbitrary-precision `num-bigint` oracle, backed by **two** cross-checked runtime arithmetic engines (`crypto-bigint` and Coq-verified `fiat-crypto v0.1.6`) and exhaustive prime-order small-curve group tests.
3. **Bit-for-bit cross-implementation equivalence:** Through language-neutral JSON test-vector suites ([`vectors/`](vectors/SCHEMA.md), **428 multi-assertion records**: 340 core arithmetic/group records + 88 protocol records across Finney-384 and Finney-512) and a black-box Go runner ([`scripts/crosscheck-go.sh`](scripts/crosscheck-go.sh)), we verify that `roasbeef/finneycurves` (Go) and `finneycurves-rs` (Rust, both `bigint` and `fiat` backends) agree bit-for-bit on canonical/non-canonical encodings, field/scalar arithmetic, square roots, twist rejections, group law edge cases, GLV rounding cliffs, multi-scalar multiplications, BIP-340-style Schnorr signing & verification, Taproot x-only key tweaking, raw ECDH points, and final MuSig2 aggregate signatures.

### Current Scope & Protocol Interoperability

- **Core Arithmetic & Group Layer (`--no-default-features` compatible):** `F_p` and `F_n` arithmetic (`bigint` + `fiat-crypto`), complete Renes–Costello–Batina `a = 0` projective group operations on all secret-handling paths, L1-resident compile-time fixed-base `mul_base_ct`, 2-stream constant-time GLV `mul_ct`, fast Jacobian (`2M + 5S` / `8M + 3S`) 4-stream GLV + width-5 w-NAF + Strauss `double_mul_affine_vartime` / `double_mul_vartime`, and compressed SEC 1 & BIP-340 even-`y` x-only point codecs.
- **Protocol Suite (default features: `schnorr`, `ecdh`, `ellswift`, `musig2` — all `#![no_std]` & zero-`alloc`):**
  - `schnorr`: BIP-340-style signing & zero-inversion fast-reject verification (`SHA-384` / `SHA-512`), zero-`alloc` `verify_batch`, and BIP-341 x-only `tweak_add` / `check_tweaked` (**upstream-verified** against `roasbeef/finneycurves`).
  - `ecdh`: Constant-time `diffie_hellman_point` (**upstream-verified**), `diffie_hellman` (**draft** compressed-point SHA-384/512 KDF), and `diffie_hellman_custom`.
  - `ellswift`: BIP-324 ElligatorSwift (`96`-byte / `128`-byte uniform public keys, constant-time `XSwiftEC`, 8-case `XSwiftECInv`, deterministic/RNG encoding, and v2 transport XDH).
  - `musig2`: BIP-327 two-nonce multi-signatures (`key_sort`, `KeyAggContext` with chained plain & x-only tweaks, compile-time single-use non-`Clone` `SecNonce`, `PubNonce`, `AggNonce`, `Session`, `deterministic_sign`, `partial_sig_verify`, and `partial_sig_agg` producing standard upstream-verifiable Schnorr `Signature`s).
  - See **[`docs/PROTOCOL_SPECS.md`](docs/PROTOCOL_SPECS.md)** for the full table calling out which domain-separation tags are **upstream-verified (`roasbeef/finneycurves`)** vs **`draft-finneycurves-rs`** values that a Go implementation must match. (Silent Payments / BIP-352 is deferred to transaction-layer crates; Hal-384 / Hal-512 2-cycle partner curves remain future work.)

---

## Related Projects & Ecosystem Call-Outs

This crate sits alongside several active projects and verification efforts exploring 384-bit and 512-bit Koblitz/GLV curves:

- **[`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves)** *(Olaoluwa Osuntokun / Roasbeef)* — Upstream specification and Go + Lean 4 repository defining **Finney-384** (`secp384k1`), the **Finney-512** (`secp512k1`) candidate, and their 2-cycle partners (**Hal-384** / **Hal-512**), complete with Lean 4 parameter proofs, Goose/Perennial Go-limb proofs, and PARI/GP checks. `finneycurves-rs` targets **exact mathematical equivalence** with `roasbeef/finneycurves` and cross-checks against it via [`scripts/crosscheck-go.sh`](scripts/crosscheck-go.sh).
- **[`callebtc/secp384k1`](https://github.com/callebtc/secp384k1)** *(Calle)* — A C89/`__int128` port of `libsecp256k1` (including ECDSA, BIP-340-style Schnorr, MuSig2, ElligatorSwift, and Silent Payments over `SHA-384`). **Important note:** despite sharing the systematic working name `secp384k1`, Calle's library and Roasbeef's Finney-384 define **two different elliptic curves** over different primes because their deterministic NUMS search rules prioritized different constraints (see table below and [`docs/PARAMETERS.md`](docs/PARAMETERS.md)).
- **[`mjamiv`'s GLV `ReciprocalSplit` Review Bundle](https://gist.github.com/mjamiv/7ff4b7d640fffabbd15e00a7d67a60fc)** — Generalizes the rounded `2^S`-shifted Babai GLV split proof in Lean 4 across both `roasbeef/finneycurves` and `callebtc/secp384k1`, paired with deterministic rounding-transition boundary vectors. We adapted its exact integer triangle-inequality budget certificate and clamped rounding-cliff witness tests in [`tests/suite/scalar_mul_encoding.rs`](tests/suite/scalar_mul_encoding.rs) for both Finney-384 (`S = 2^575`) and Finney-512 (`S = 2^768`).
- **[`RustCrypto/elliptic-curves`](https://github.com/RustCrypto/elliptic-curves)** & **[`mit-plv/fiat-crypto`](https://github.com/mit-plv/fiat-crypto)** — `finneycurves-rs` mirrors the dual-backend architecture of RustCrypto's `p384` crate (`primefield` + `primeorder` complete `EquationAIsZero` formulas) and adapts `k256`'s GLV decomposition approach (`Apache-2.0 OR MIT`), pairing `crypto-bigint` with Coq-proven 64-bit `word-by-word-montgomery` + `divstep` code synthesized by `fiat-crypto v0.1.6`.
- **[`bitcoin-core/secp256k1`](https://github.com/bitcoin-core/secp256k1)** — Algorithmic inspiration for Koblitz GLV + w-NAF + Strauss verification, Bernstein–Yang `safegcd` constant-time inversion, and exhaustive small-curve prime-order group-law testing.

### Why Roasbeef's `Finney-384` and Calle's `callebtc/secp384k1` Are Different Curves

Both curves scan `p = 2^384 − c` requiring `p ≡ 7 (mod 12)`, prime order `n < 2^384` (cofactor `1`), optimal quadratic twist order `3 × prime`, and large MOV embedding degree—but differ in `(p, b, G)`:

| Property | Roasbeef **Finney-384** (implemented here) | Calle **`callebtc/secp384k1`** |
|---|---|---|
| **Base-field prime `p`** | `2^384 − 225,114,369` (`c` = 28 bits) | `2^384 − 25,454,517` (`c` = 25 bits, `< 2^26` for 15×26-bit C limbs) |
| **Curve equation** | `y² = x³ + 7` (`b = 7` pinned to match Bitcoin) | `y² = x³ + 10` (`b = 10`, smallest `b ≥ 1` at minimal `c`) |
| **GLV multiplier width** | `t ≈ 1.85√p`, conjugate `λ` (`G1` is 385 bits at `2^576`; 384 bits at `2^575`) | Enforced `t > ⌊√p⌋ + 2` + smaller-multiplier `λ` so `G1, G2 < 2^384` at `2^576` |
| **Generator `G`** | Minimal `Gx = 1`, principal root `Gy` (**odd**, `0x03`) | `Gx = SHA-384("secp384k1 generator:2")`, **even** `Gy` (`0x02`) |

---

## Architecture & Dual Backends

### 1. Selectable Field & Scalar Engines (`bigint` vs `fiat`)

- **`bigint` (default):** `primefield::monty_field_arithmetic!` over `crypto-bigint::U384` (`6 × u64`) and `U512` (`8 × u64`), featuring fast batched 62-bit `safegcd` inversion.
- **`fiat` (`RUSTFLAGS='--cfg finneycurves_backend="fiat"'`):** `primefield::fiat_monty_field_arithmetic!` wired to committed `fiat-crypto v0.1.6` 64-bit `word-by-word-montgomery` Rust synthesis ([`src/fiat/`](src/fiat/mod.rs)), including synthesized Bernstein–Yang `divstep` constant-time inversion (`1,110` steps for 384-bit; `1,479` steps for 512-bit). Every `cargo test` run also cross-checks `bigint` vs `fiat` side-by-side on edge cases and `proptest` inputs.

### 2. Group Law, GLV & Point Encodings

- **Complete `a = 0` formulas:** `primeorder::point_arithmetic::EquationAIsZero` (Renes–Costello–Batina EUROCRYPT 2016, Algorithms 7–9) eliminates exceptional-point branches across all constant-time paths.
- **L1-resident `const` basepoint tables:** 8-accumulator (32-bit window spacing) signed radix-16 affine tables (`9.9 KiB` for Finney-384; `17.4 KiB` for Finney-512) constructed at compile time via Montgomery batch inversion—zero `std` or runtime `OnceLock` initialization required.
- **GLV scalar multiplication:**
  - `mul_base_ct(&k)`: constant-time fixed-base `k · G` with linear 8-entry masked window scans and `core::hint::black_box` sign-mask barriers.
  - `mul_ct(&P, &k)`: constant-time variable-base `k · P` using 2-stream GLV decomposition (`|k1|, |k2| < 2^192` or `< 2^256`) and two 8-point `LookupTable`s, halving curve doublings.
  - `double_mul_affine_vartime(&a, &P_aff, &b)` & `double_mul_vartime(&a, &P, &b)`: **variable-time (public verification inputs only)** `a · P + b · G` using 4-stream GLV decomposition, width-5 w-NAF recoding, compile-time `G`/`φ(G)` affine odd tables, single-inversion batch-normalized `P`/`φ(P)` affine odd tables, and `2M + 5S` / `8M + 3S` Jacobian Strauss interleaved doubling.
- **Canonical point codecs:** Fixed-width compressed SEC 1 (`49` / `65` bytes), BIP-340 even-`y` x-only (`48` / `64` bytes), and `Sec1Point`, enforcing canonical `< p` coordinates and `y² ≡ x³ + 7 (mod p)`.

### Apple M4 Max Performance Snapshot (`rustc 1.100.1 --release`, `#![forbid(unsafe_code)]`)

Full methodology and 34-benchmark breakdown in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md):

| Operation | Finney-384 (`bigint`) | Finney-384 (`fiat`) | Finney-512 (`bigint`) | Finney-512 (`fiat`) |
|---|---:|---:|---:|---:|
| `field/mul` | `34.55 ns` | **`26.21 ns`** | `57.49 ns` | **`42.41 ns`** |
| `field/invert` (CT `safegcd`) | **`6.19 µs`** | `19.26 µs` | **`9.73 µs`** | `37.01 µs` |
| `field/sqrt` (`a^((p+1)/4)`) | `32.39 µs` | **`26.81 µs`** | `66.69 µs` | **`54.88 µs`** |
| `scalar/split_glv` (CT) | **`367.83 ns`** | `368.71 ns` | `583.16 ns` | **`575.93 ns`** |
| `group/mul_base_ct` (`k · G`) | `122.47 µs` | **`94.72 µs`** | `243.68 µs` | **`184.97 µs`** |
| `group/mul_ct_glv` (`k · P`) | `211.01 µs` | **`176.08 µs`** | `415.53 µs` | **`337.82 µs`** |
| `group/double_mul_affine_vartime` (`a · P_aff + b · G`) | `175.95 µs` | **`139.17 µs`** | `352.23 µs` | **`277.76 µs`** |
| `schnorr/sign` (CT `sign_with_aux`) | `130.22 µs` | **`114.19 µs`** | `253.66 µs` | **`220.79 µs`** |
| `schnorr/verify` (Jacobian `X == r · Z²`) | `174.16 µs` | **`139.24 µs`** | `344.00 µs` | **`270.43 µs`** |
| `ellswift/decode` (CT `XSwiftEC`) | **`109.30 µs`** | `118.04 µs` | **`217.89 µs`** | `240.90 µs` |
| `ellswift/create` (`create_from_secret_with_aux`) | `198.40 µs` | **`172.78 µs`** | `460.21 µs` | **`393.98 µs`** |

---

## Verification, Cross-Checking & Supply-Chain Hygiene

Pinned toolchain: **Rust `1.100`** ([`rust-toolchain.toml`](rust-toolchain.toml), Edition `2024`).

```sh
# 1. Format and lint both arithmetic backends
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo clippy --all-targets -- -D warnings

# 2. Run all 79 tests (Baillie-PSW parameters, exhaustive small curves, GLV certificates,
#    side-by-side backend cross-checks, Schnorr/Taproot/ECDH/EllSwift/MuSig2, and 428 JSON vectors)
cargo nextest run --release
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo nextest run --release

# 3. Verify committed fiat-crypto files match fresh v0.1.6 synthesis
./scripts/regen-fiat.sh --check

# 4. Verify deterministic v1 JSON vectors and cross-check live against roasbeef/finneycurves (Go)
cargo run --release --example gen_vectors -- --check
./scripts/crosscheck-go.sh

# 5. Empirical constant-time Welch's t-test suite (dudect, ARM64 PSTATE.DIT = 1)
cargo run --release --example ct_dudect -- --enable-dit --strict
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo run --release --example ct_dudect -- --enable-dit --strict

# 6. Supply-chain hygiene (licenses, advisories, bans, sources, crate audits)
cargo deny check
cargo vet

# 7. Criterion benchmarks & cargo-fuzz target check
cargo bench --bench curves
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo bench --bench curves
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
```

---

## Repository Map & Documentation

- [`src/`](src/lib.rs) — `#![no_std]` library (`finney384`, `finney512`, `curve_ops`, `schnorr_ops`, `ecdh_ops`, `ellswift_ops`, `musig2_ops`, and committed `fiat/` synthesis).
- [`vectors/`](vectors/SCHEMA.md) — Language-neutral `finneycurves-vectors-v1` (340 core records) and `finneycurves-protocols-v1` (88 protocol records) JSON suites.
- [`examples/`](examples/) — Deterministic vector generator ([`gen_vectors.rs`](examples/gen_vectors.rs)) and empirical `dudect` timing harness ([`ct_dudect.rs`](examples/ct_dudect.rs)).
- [`scripts/`](scripts/) — `fiat-crypto v0.1.6` regeneration ([`regen-fiat.sh`](scripts/regen-fiat.sh)) and black-box Go equivalence check ([`crosscheck-go.sh`](scripts/crosscheck-go.sh)).
- [`tests/suite/`](tests/suite/main.rs) — Single-binary integration suite (`ref_math`, `parameters`, `field_scalar`, `exhaustive`, `scalar_mul_encoding`, `protocols`, `vectors`).
- [`fuzz/`](fuzz/Cargo.toml) — `cargo-fuzz` targets for untrusted byte decoding and differential arithmetic.
- [`docs/PROTOCOL_SPECS.md`](docs/PROTOCOL_SPECS.md) — **Schnorr, Taproot tweaking, ECDH, ElligatorSwift & MuSig2 specs, with the upstream-verified vs `draft-finneycurves-rs` domain-tag contract for Go interoperability.**
- [`docs/PARAMETERS.md`](docs/PARAMETERS.md) — Independent Baillie-PSW primality, twist order, `(β, λ)` pairing verification, and Finney-384 vs `callebtc/secp384k1` comparison.
- [`docs/PROVENANCE.md`](docs/PROVENANCE.md) — `fiat-crypto v0.1.6` digests, exact commands, and `word-by-word-montgomery` vs `unsaturated-solinas` limb analysis.
- [`docs/DECISIONS.md`](docs/DECISIONS.md) — Dependency inventory, complete `EquationAIsZero` group law, L1-resident 8-accumulator `BASEPOINT_TABLE`, and GLV shift bounds.
- [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md) — Function-by-function constant-time audit, ARM64 disassembly check, and Apple M4 Max `dudect` (`PSTATE.DIT`) results.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — Criterion micro-benchmark tables and `bigint` vs `fiat` trade-offs.
- [`docs/SCHNORR_DESIGN.md`](docs/SCHNORR_DESIGN.md) — Phase 2 Schnorr signature ecosystem survey, subtle implementation traps, and recommended Rust architecture.
- [`docs/REFERENCES.md`](docs/REFERENCES.md) — Complete bibliography of papers, standards, tools, and repositories consulted.

## License

Licensed under either of **Apache License, Version 2.0** or **MIT License**, at your option (`Apache-2.0 OR MIT`).
