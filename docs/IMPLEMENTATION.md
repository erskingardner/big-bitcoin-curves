# Implementation: the `finneycurves` crate

This page describes the Rust crate in this repository: its scope, architecture, field backends, benchmarks, verification commands and file layout. The comparison of the curves themselves is in [`CURVE_COMPARISON.md`](CURVE_COMPARISON.md), and the summary is in the [README](../README.md).

Brandon Black's bk383 and bk511 curves are available behind `--features bk` (`finneycurves::bk383`, `finneycurves::bk511`). That module provides the curve arithmetic and `bip-bk-schnorr` signing, verification and batch verification, checked against all 32 of the spec's vectors. Its special-form field uses fiat-crypto multiplication with hand-written limb helpers; [`DECISIONS.md`](DECISIONS.md#12-bk383-and-bk511) explains why. The rest of this page covers the four curves that have the full protocol stack.

Independent, pure-Rust (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap allocation) implementation of the **`secp384k1`** and **`secp512k1`** Koblitz-style elliptic curves (`j = 0` over pseudo-Mersenne primes), with optional **`--features finney`** support for **Finney-384** and **Finney-512**:

- **`secp384k1` (default):** `y² = x³ + 10` over `p = 2^384 − 25,454,517`, prime group order `n` (cofactor `1`), NUMS generator `Gx = SHA-384("secp384k1 generator:2")` with even `Gy`, 48-byte field/scalar encoding (~192-bit classical security), cross-checked live against [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1).
- **`secp512k1` (default):** `y² = x³ + 3` over `p = 2^512 − 115,401,765`, prime group order `n` (cofactor `1`), NUMS generator `Gx = SHA-512("secp512k1 generator:0")` with even `Gy`, 64-byte field/scalar encoding (~256-bit classical security), cross-checked live against [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1).
- **Opt-in `--features finney` (`finney384`, `finney512`):** Exposes the Finney `y² = x³ + 7` curve pair (`p = 2^384 − 225,114,369` and `p = 2^512 − 314,258,493`) over the exact same three verified/cross-checked field backends and protocol stack, cross-checked live against [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) ([`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh)); see **[`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md)** for the full SafeCurves scorecard and ecosystem comparison.

> **Experimental Cryptography Warning**
>
> - **Not standardized, not audited:** Neither `secp384k1` / `secp512k1` nor Finney-384 / Finney-512 is a SECG curve, and neither the curves, this implementation, nor the versions of the cryptographic dependencies it pins have received third-party review (`cargo vet` passes through exemptions; see [`docs/DECISIONS.md`](DECISIONS.md)). Like all elliptic curves, all four fall to Shor's algorithm on a cryptographically relevant quantum computer. **Do not use with real funds or production keys.**
> - **Mandatory point validation:** Curves of `j`-invariant `0` (`y² = x³ + b`) over `p ≡ 1 (mod 3)` admit six twist isomorphism classes, several of which contain small prime factors. Because `b` does not appear in short-Weierstrass Jacobian doubling, **every untrusted encoded point must be validated on-curve** via `decode_compressed`, `decode_xonly`, or `AffinePoint::from_sec1_point` to prevent invalid-curve attacks.
> - **One key, one encoding, with the strict decoders only:** `decode_compressed` and `decode_xonly` accept exactly one byte string per point, and every protocol in this crate reads keys through them. The generic RustCrypto parsers (`AffinePoint::from_sec1_point`, `PublicKey::from_sec1_bytes`) validate the same way but also accept the uncompressed and compact SEC 1 forms, and at the `AffinePoint` level the identity. Do not hash, sign, compare or deduplicate bytes that were only checked by those parsers; re-encode the point first.
> - **Signing fault checks.** Use `SigningKey::sign_with_aux_verified` or `Session::sign_verified` to verify before returning a signature. Callers migrating from the original release-mode `Session::sign` must retain their own public nonce and pass it to `sign_verified` to preserve the previous fault check. MuSig2's `deterministic_sign` checks its partial internally.
> - **Constant-time evidence.** The Valgrind harness checks secret-dependent branches and memory accesses in specific compiled binaries (`388` checks across `secp384k1`, `secp512k1`, `finney384`, and `finney512`). The timing harness also measures complete MuSig2 nonce generation, partial signing and ElligatorSwift key creation; its strict run passed `74` checks (`37` per curve family across all four curves) on each field backend on Apple M4 Max with DIT enabled. See the [coverage, hardware settings and positive controls](CONSTANT_TIME.md).
> - **Enable `PSTATE.DIT` on Apple Silicon:** with `PSTATE.DIT` at its default of `0`, the same binaries show a large, reproducible operand-dependent timing difference in scalar arithmetic on two of the three backends, although the machine code has no secret-dependent branch. A `#![forbid(unsafe_code)]` library cannot set the bit, so callers that handle secret keys should set `PSTATE.DIT = 1` at their application boundary. See [`docs/CONSTANT_TIME.md`](CONSTANT_TIME.md).
> - **AMD Zen 3 and Zen 4 show operand-dependent timing too:** on GitHub's Linux runners with these CPUs the same measurement finds a small, reproducible difference between small and random operands in the `fiat` backend's field inversion, although the machine code has no secret-dependent branch and the same inversion measures clean on the Zen 5 and Intel runners. Single checks on all three backends cross the threshold on AMD runners as well, in some runs and not in others. The mechanism is not identified, and unlike on Apple Silicon this project knows of no switch that turns it off. CI therefore fails on this measurement on macOS and only reports it on Linux. See [`docs/CONSTANT_TIME.md`](CONSTANT_TIME.md#x86-64-runners).

---

## Motivation: What We Are Trying to Do Here

Larger Koblitz-style siblings of Bitcoin's `secp256k1`—preserving the curve equation `y² = x³ + 7`, prime group order, and the efficiently computable cube-root endomorphism `φ(x, y) = (β·x, y) = λ·(x, y)` popularized for Bitcoin verification by [Hal Finney in February 2011](https://bitcointalk.org/index.php?topic=3238.0)—are being evaluated in Bitcoin's cryptography-upgrade and post-quantum transition discussions.

Cryptographic confidence in new curve parameters and arithmetic comes from **implementation diversity**:

1. **Clean-room independence:** `finneycurves-rs` was built from scratch in safe `#![no_std]` Rust using **only the published domain parameters and public API specifications** from [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1), [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1), and [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves). No upstream C, Go, or Lean implementation source code was read or ported.
2. **Independent parameter & proof stack:** Every curve constant (`p`, `n`, `G`, `(β, λ)`, quadratic twist order `3 × prime`, and universal GLV split bounds `< 2^192` / `< 2^256`) is independently verified from first principles in Rust against an arbitrary-precision `num-bigint` oracle, backed by **three** cross-checked base-field implementations (special-form and Montgomery code synthesized by `fiat-crypto v0.1.6`, and `crypto-bigint`) and exhaustive prime-order small-curve group tests.
3. **Bit-for-bit cross-implementation equivalence:** Through language-neutral JSON test-vector suites ([`vectors/`](../vectors/SCHEMA.md)) and live black-box C and Go runners ([`scripts/crosscheck-c.sh`](../scripts/crosscheck-c.sh) against `callebtc/secp384k1` & `callebtc/libsecp512k1`, and [`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh) against `roasbeef/finneycurves`), we verify bit-for-bit agreement across canonical/non-canonical encodings, field/scalar arithmetic, square roots, twist rejections, group law edge cases, GLV rounding cliffs, multi-scalar multiplications, BIP-340-style Schnorr signing & verification, Taproot x-only key tweaking, ECDH, BIP-324 ElligatorSwift, and BIP-327 MuSig2.

### Current Scope & Protocol Interoperability

- **Core Arithmetic & Group Layer (`--no-default-features` compatible):** `F_p` arithmetic on three interchangeable backends (`solinas`, `bigint`, `fiat`) and Montgomery `F_n` arithmetic, complete Renes–Costello–Batina `a = 0` projective group operations on all secret-handling paths, L1-resident compile-time fixed-base `mul_base_ct` / `mul_base_ct_affine`, 2-stream constant-time GLV `mul_ct` / `mul_ct_affine`, fast Jacobian (`2M + 5S` / `8M + 3S`) 4-stream GLV + width-5 w-NAF + Strauss `double_mul_affine_vartime` / `double_mul_vartime`, and compressed SEC 1 & BIP-340 even-`y` x-only point codecs.
- **Protocol Suite (default features: `schnorr`, `ecdh`, `ellswift`, `musig2` — all `#![no_std]` & zero-`alloc`):**
  - `schnorr`: BIP-340-style signing & zero-inversion fast-reject verification (`SHA-384` / `SHA-512`), zero-`alloc` Strauss `verify_batch` on shared doublings, opt-in `sign_with_aux_verified`, and BIP-341 x-only `tweak_add` / `check_tweaked` (**upstream-verified** against C on `secp384k1`/`secp512k1` and against Go on `finney384`/`finney512`).
  - `ecdh`: Constant-time `diffie_hellman_point`, `diffie_hellman` (compressed-point SHA-384/512 KDF, **upstream-verified** against C), and `diffie_hellman_custom`.
  - `ellswift`: BIP-324 ElligatorSwift (`96`-byte / `128`-byte uniform public keys, constant-time `XSwiftEC`, 8-case `XSwiftECInv`, deterministic/RNG encoding, and v2 transport XDH — **upstream-verified** against C on `secp384k1`/`secp512k1`).
  - `musig2`: BIP-327 two-nonce multi-signatures (`key_sort`, `KeyAggContext` with chained plain & x-only tweaks, compile-time single-use non-`Clone` `SecNonce`, `PubNonce`, `AggNonce`, `Session`, `deterministic_sign`, `partial_sig_verify`, and `partial_sig_agg` — **upstream-verified** end-to-end against C on `secp384k1`/`secp512k1`).
  - See **[`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md)** and **[`docs/PROTOCOL_SPECS.md`](PROTOCOL_SPECS.md)** for full domain-separation tag tables across both curve pairs. (Silent Payments / BIP-352 is deferred to transaction-layer crates.)

---

## Related Projects & Ecosystem Call-Outs

This crate sits alongside several active projects and verification efforts exploring 384-bit and 512-bit Koblitz/GLV curves:

- **[`callebtc/secp384k1`](https://github.com/callebtc/secp384k1) & [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1)** — Upstream C89/`__int128` + portable 32-bit (`15×26` / `20×26` limb) ports of `libsecp256k1` defining this crate's **default `secp384k1` and `secp512k1` curves** and their protocol tags (`BIP0340-{384,512}/*`, `bip324_ellswift_xonly_ecdh_{384,512}`, `KeyAgg-{384,512}*`, `MuSig-{384,512}/*`). Cross-checked bit-for-bit against this crate via [`scripts/crosscheck-c.sh`](../scripts/crosscheck-c.sh).
- **[`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves)** *(Olaoluwa Osuntokun / Roasbeef)* — Go + Lean 4 repository defining **Finney-384** and **Finney-512** (`y² = x³ + 7`) and their 2-cycle partners (**Hal-384** / **Hal-512**), complete with Lean 4 parameter proofs, Goose/Perennial Go-limb proofs, and PARI/GP checks. Available in this crate via **`--features finney`** (`finneycurves::finney384`, `finneycurves::finney512`) and cross-checked live via [`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh); see [`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md).
- **[`mjamiv`'s GLV `ReciprocalSplit` Review Bundle](https://gist.github.com/mjamiv/7ff4b7d640fffabbd15e00a7d67a60fc)** — Generalizes the rounded `2^S`-shifted Babai GLV split proof in Lean 4 across both `roasbeef/finneycurves` and `callebtc/secp384k1`, paired with deterministic rounding-transition boundary vectors. We adapted its exact integer triangle-inequality budget certificate and clamped rounding-cliff witness tests in [`tests/suite/scalar_mul_encoding.rs`](../tests/suite/scalar_mul_encoding.rs) for both Finney-384 (`S = 2^575`) and Finney-512 (`S = 2^768`).
- **[`RustCrypto/elliptic-curves`](https://github.com/RustCrypto/elliptic-curves)** & **[`mit-plv/fiat-crypto`](https://github.com/mit-plv/fiat-crypto)** — `finneycurves-rs` builds on RustCrypto's `primefield` + `primeorder` (complete `EquationAIsZero` formulas, as in the `p384` crate) and adapts `k256`'s GLV decomposition approach (`Apache-2.0 OR MIT`). The field code synthesized by `fiat-crypto v0.1.6` comes from three of its generators: `dettman-multiplication` and `unsaturated-solinas` for the default special-form field, and `word-by-word-montgomery` (with `divstep`) for the `fiat` backend. What those proofs cover, and what they do not, is spelled out in [`docs/PROVENANCE.md`](PROVENANCE.md).
- **[`bitcoin-core/secp256k1`](https://github.com/bitcoin-core/secp256k1)** — The reference this crate follows wherever it had a choice: a special-form field on unsaturated limbs (its 5x52 field), Koblitz GLV + w-NAF + Strauss verification, fixed-base table accumulation without per-lookup re-validation (`ecmult_gen`), signing without self-verification, Valgrind-based constant-time testing (`ctime_tests`), Bernstein–Yang `safegcd` inversion (scalar field and variable-time paths; the default field inverts in constant time with a fixed addition chain instead), and exhaustive small-curve prime-order group-law testing. [`docs/DECISIONS.md`](DECISIONS.md) records each of these choices.

### Why `secp384k1` (`callebtc/secp384k1`) and `Finney-384` (`roasbeef/finneycurves`) Are Different Curves

Both curves scan `p = 2^384 − c` requiring `p ≡ 7 (mod 12)`, prime order `n < 2^384` (cofactor `1`), optimal quadratic twist order `3 × prime`, and large MOV embedding degree—but differ in `(p, b, G)` (and similarly at 512 bits between `secp512k1` and `Finney-512`):

| Property | **`secp384k1`** (Default) | **Finney-384** (`--features finney`) |
|---|---|---|
| **Base-field prime `p`** | `2^384 − 25,454,517` (`c` = 25 bits, `< 2^26` for 15×26-bit C limbs) | `2^384 − 225,114,369` (`c` = 28 bits) |
| **Curve equation** | `y² = x³ + 10` (`b = 10`, smallest `b ≥ 1` at minimal `c`) | `y² = x³ + 7` (`b = 7` pinned to match Bitcoin) |
| **GLV multiplier width** | Enforced `t > ⌊√p⌋ + 2` + smaller-multiplier `λ` so `G1, G2 < 2^384` at `2^576` | `t ≈ 1.85√p`, conjugate `λ` (`G1` is 385 bits at `2^576`; 384 bits at `2^575`) |
| **Generator `G`** | `Gx = SHA-384("secp384k1 generator:2")`, **even** `Gy` (`0x02`) | Minimal `Gx = 1`, `Gy` the smaller of the two roots (**odd**, `0x03`) |

---

## Architecture & Field Backends

### 1. Three Interchangeable Base-Field Implementations

Selected at build time with `RUSTFLAGS='--cfg finneycurves_backend="<name>"'`. Whichever one is selected, every `cargo test` run compiles all three and cross-checks them against each other on edge cases and `proptest` inputs.

- **`solinas` (default on 64-bit targets):** special-form arithmetic for `p = 2^k − c` on unsaturated limbs (`7` limbs for Finney-384, `9` for Finney-512), the approach of libsecp256k1's 5x52 field. Multiplication, squaring, carrying, addition, subtraction, negation and byte conversion are synthesized by `fiat-crypto v0.1.6` (`dettman-multiplication` + `unsaturated-solinas`, [`src/fiat/`](../src/fiat/mod.rs)); inversion and square roots are fixed addition chains over them.
- **`bigint` (default on every other target):** `primefield::monty_field_arithmetic!` over `crypto-bigint::U384` (`6 × u64`) and `U512` (`8 × u64`) Montgomery arithmetic, with 62-bit `safegcd` inversion.
- **`fiat` (64-bit targets only):** `primefield::fiat_monty_field_arithmetic!` wired to committed `fiat-crypto v0.1.6` 64-bit `word-by-word-montgomery` synthesis, including Bernstein–Yang `divstep` constant-time inversion (`1,110` steps for 384-bit; `1,479` steps for 512-bit).

The scalar field `F_n` uses Montgomery arithmetic on every backend: `fiat-crypto` code under `fiat`, `crypto-bigint` otherwise.

**What "formally verified" covers.** The `fiat-crypto` proofs cover the limb-level field functions of the `solinas` and `fiat` backends, for inputs inside stated bounds. They do not cover the Rust wrappers that call those functions (including the argument that the bounds always hold), the zero test and equality, the addition chains, the `bigint` backend, the scalar field outside `fiat`, point arithmetic, scalar multiplication, encodings, or any protocol. Those rest on tests, differential fuzzing against an arbitrary-precision oracle, and cross-implementation vectors. See [`docs/PROVENANCE.md`](PROVENANCE.md).

### 2. Group Law, GLV & Point Encodings

- **Complete `a = 0` formulas:** `primeorder::point_arithmetic::EquationAIsZero` (Renes–Costello–Batina EUROCRYPT 2016, Algorithms 7–9) eliminates exceptional-point branches across all constant-time paths.
- **L1-resident `const` basepoint tables:** 8-accumulator (32-bit window spacing) signed radix-16 affine tables (`11.4 KiB` for Finney-384 and `19.1 KiB` for Finney-512 on the default field) constructed at compile time via Montgomery batch inversion—zero `std` or runtime `OnceLock` initialization required.
- **GLV scalar multiplication:**
  - `mul_base_ct(&k)` / `mul_base_ct_affine(&k)`: constant-time fixed-base `k · G` with linear 8-entry masked window scans and `core::hint::black_box` sign-mask barriers. Table entries are accumulated straight from their coordinates, as libsecp256k1's `ecmult_gen` does, and the result is validated once.
  - `mul_ct(&P, &k)` / `mul_ct_affine(&P_aff, &k)`: constant-time variable-base `k · P` using 2-stream GLV decomposition (`|k1|, |k2| < 2^192` or `< 2^256`) and two 8-point `LookupTable`s, halving curve doublings. The affine form skips the field inversion the projective form needs before it can apply the endomorphism.
  - **The `*` operator is not the fast path.** `ProjectivePoint * Scalar` is constant-time and correct, but it is `primeorder`'s generic ladder, which a curve cannot replace: no endomorphism, and no basepoint table for `ProjectivePoint::GENERATOR * k`. It takes `1.3` to `1.5` times as long as `mul_ct` and `2.6` to `3.6` times as long as `mul_base_ct`. The protocols in this crate never use it.
  - `double_mul_affine_vartime(&a, &P_aff, &b)` & `double_mul_vartime(&a, &P, &b)`: **variable-time (public verification inputs only)** `a · P + b · G` using 4-stream GLV decomposition, width-5 w-NAF recoding, compile-time `G`/`φ(G)` affine odd tables, single-inversion batch-normalized `P`/`φ(P)` affine odd tables, and `2M + 5S` / `8M + 3S` Jacobian Strauss interleaved doubling.
  - `schnorr::verify_batch`: Strauss multi-scalar multiplication over the whole batch, four signatures (eight points) per pass on one shared doubling chain, on a fixed stack buffer. In a batch of 64, a signature costs `16%` to `21%` less than a single verification.
- **Canonical point codecs:** Fixed-width compressed SEC 1 (`49` / `65` bytes) and BIP-340 even-`y` x-only (`48` / `64` bytes), enforcing canonical `< p` coordinates and `y² ≡ x³ + 7 (mod p)`, with exactly one encoding per point. The generic `Sec1Point` parsers validate the same way but accept more than one encoding per key (see the warning at the top).

### Apple M4 Max Performance Snapshot (`rustc 1.100.1 --release`, `#![forbid(unsafe_code)]`)

Fastest backend per curve in bold. Methodology, all 40 benchmarks and the before/after comparison are in [`docs/BENCHMARKS.md`](BENCHMARKS.md).

| Operation | Finney-384 `solinas` (default) | Finney-384 `bigint` | Finney-384 `fiat` | Finney-512 `solinas` (default) | Finney-512 `bigint` | Finney-512 `fiat` |
|---|---:|---:|---:|---:|---:|---:|
| `field/mul` | **`18.59 ns`** | `33.54 ns` | `26.08 ns` | **`25.16 ns`** | `57.04 ns` | `42.01 ns` |
| `field/square` | **`9.24 ns`** | `33.57 ns` | `28.14 ns` | **`13.11 ns`** | `56.65 ns` | `48.49 ns` |
| `field/invert` (constant-time) | **`5.13 µs`** | `6.15 µs` | `18.98 µs` | **`10.35 µs`** | `10.42 µs` | `36.58 µs` |
| `field/sqrt` (`a^((p+1)/4)`) | **`5.02 µs`** | `16.83 µs` | `14.73 µs` | **`10.33 µs`** | `34.99 µs` | `29.87 µs` |
| `group/mul_base_ct` (`k · G`) | **`40.87 µs`** | `90.02 µs` | `85.95 µs` | **`71.14 µs`** | `171.70 µs` | `154.96 µs` |
| `group/mul_ct_glv` (`k · P`) | **`82.23 µs`** | `209.76 µs` | `172.39 µs` | **`142.87 µs`** | `413.50 µs` | `332.94 µs` |
| `group/double_mul_affine_vartime` (`a · P + b · G`) | **`72.00 µs`** | `174.28 µs` | `138.04 µs` | **`126.29 µs`** | `350.83 µs` | `275.69 µs` |
| `schnorr/sign` | **`41.83 µs`** | `91.20 µs` | `80.79 µs` | **`72.16 µs`** | `172.50 µs` | `156.47 µs` |
| `schnorr/verify` | **`73.12 µs`** | `174.55 µs` | `138.93 µs` | **`124.29 µs`** | `343.84 µs` | `270.42 µs` |
| `schnorr/verify_batch`, per signature in a batch of 64 | **`61.21 µs`** | `140.28 µs` | `113.51 µs` | **`104.13 µs`** | `271.64 µs` | `215.66 µs` |
| `ellswift/decode` (constant-time `XSwiftEC`) | **`26.09 µs`** | `64.03 µs` | `83.57 µs` | **`52.20 µs`** | `126.47 µs` | `164.50 µs` |
| `ellswift/create` | **`55.94 µs`** | `128.24 µs` | `115.32 µs` | **`109.56 µs`** | `285.21 µs` | `253.14 µs` |

Against the previous default (`bigint` at commit `00e82e2`), on the same machine: Schnorr signing went from `130.3 µs` to `41.8 µs` (Finney-384) and from `251.1 µs` to `72.2 µs` (Finney-512), verification from `175.1 µs` to `73.1 µs` and from `342.7 µs` to `124.3 µs`.

---

## Verification, Cross-Checking & Supply-Chain Hygiene

Pinned toolchain: **Rust `1.100`** ([`rust-toolchain.toml`](../rust-toolchain.toml), Edition `2024`).

```sh
# 1. Format and lint: library on every field backend, fuzz targets, constant-time harness
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo clippy --all-targets -- -D warnings
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo clippy --all-targets -- -D warnings
cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
cargo clippy --manifest-path ctgrind/Cargo.toml --all-targets -- -D warnings

# 2. Run the full suite (Baillie-PSW parameters, exhaustive small curves, GLV certificates,
#    three-way field cross-checks, Schnorr/Taproot/ECDH/EllSwift/MuSig2, and JSON vectors):
#    first in the dev profile, which keeps overflow checks and debug assertions, then optimized
#    on the default backend (`solinas` on 64-bit targets), on `bigint` and on `fiat`
cargo nextest run
cargo nextest run --release
cargo nextest run --release --features finney
cargo nextest run --release --features bk
RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo nextest run --release
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo nextest run --release
#    and the core arithmetic tests with every protocol module switched off
cargo nextest run --release --no-default-features

# 3. Verify committed fiat-crypto files match fresh v0.1.6 synthesis
./scripts/regen-fiat.sh --check

# 4. Verify deterministic v1 JSON vectors and cross-check live against C (secp384k1/secp512k1) and Go (Finney)
cargo run --release --features finney --example gen_vectors -- --check
./scripts/crosscheck-c.sh
./scripts/crosscheck-go.sh

# 5. Constant-time, deterministic: Valgrind memcheck with the secrets marked undefined
#    (Linux with valgrind installed; `--docker` runs it in a container from anywhere)
./scripts/ctgrind.sh --docker
RUSTFLAGS='--cfg finneycurves_backend="bigint"' ./scripts/ctgrind.sh --docker
RUSTFLAGS='--cfg finneycurves_backend="fiat"' ./scripts/ctgrind.sh --docker

# 6. Constant-time, statistical: Welch's t-test on execution time (dudect, ARM64 PSTATE.DIT = 1)
#    The result depends on the CPU: on AMD Zen 3 and Zen 4 some checks stay over the threshold
#    (docs/CONSTANT_TIME.md, section 4, "x86-64 runners"), so CI runs it without --strict on Linux
cargo run --release --features finney --example ct_dudect -- --enable-dit --scale 4 --strict --retries 2

# 7. Fuzzing: every cargo-fuzz target from the committed seed corpus, 60 s each
./scripts/fuzz-smoke.sh

# 8. Supply chain: licenses, advisories, yanked versions and sources (cargo-deny); change
#    detection for the dependency set (cargo-vet passes through exemptions: the cryptographic
#    dependencies are unaudited, see docs/DECISIONS.md); consistent lockfiles
cargo deny check
cargo vet
python3 scripts/check-lockfiles.py

# 9. Criterion benchmarks
cargo bench --bench curves
```

CI runs steps 1 to 8 on every pull request, with native tests and timing checks on Linux and macOS. It also executes the unit and integration suites and reproduces all eight vector files as 32-bit WebAssembly under Wasmtime on the default and Solinas backends. The parameter job replays the certificates and Lean proofs. A weekly soak repeats fuzzing for 30 minutes per target and increases the timing sample size. [CI](../.github/workflows/ci.yml) · [Soak](../.github/workflows/soak.yml)

---

## Repository Map & Documentation

- [`src/`](../src/lib.rs) — `#![no_std]` library (`secp384k1`, `secp512k1`, optional `finney384` / `finney512` and `bk383` / `bk511` with `bk_schnorr_ops`, `bk_limbs`, `curve_ops`, `field_solinas`, `pow_chain`, `schnorr_ops`, `ecdh_ops`, `ellswift_ops`, `musig2_ops`, and committed `fiat/` synthesis).
- [`vectors/`](../vectors/SCHEMA.md) — Language-neutral `finneycurves-vectors-v1` and `finneycurves-protocols-v1` JSON suites for `secp384k1` / `secp512k1` (410 records) and `finney384` / `finney512` (428 records).
- [`examples/`](../examples/) — Deterministic vector generator ([`gen_vectors.rs`](../examples/gen_vectors.rs)) and empirical `dudect` timing harness ([`ct_dudect.rs`](../examples/ct_dudect.rs)).
- [`scripts/`](../scripts/) — `fiat-crypto v0.1.6` regeneration ([`regen-fiat.sh`](../scripts/regen-fiat.sh)), black-box C equivalence check ([`crosscheck-c.sh`](../scripts/crosscheck-c.sh)), black-box Go equivalence check ([`crosscheck-go.sh`](../scripts/crosscheck-go.sh)), Valgrind constant-time check ([`ctgrind.sh`](../scripts/ctgrind.sh)), bounded fuzzing run ([`fuzz-smoke.sh`](../scripts/fuzz-smoke.sh)) and its seed generator ([`gen-fuzz-seeds.py`](../scripts/gen-fuzz-seeds.py)), and the lockfile consistency check ([`check-lockfiles.py`](../scripts/check-lockfiles.py)).
- [`ctgrind/`](../ctgrind/src/main.rs) — Stand-alone harness crate for the Valgrind check. It issues the memcheck client requests itself, so the library needs no hooks and stays `#![forbid(unsafe_code)]`.
- [`tests/suite/`](../tests/suite/main.rs) — Single-binary integration suite (`ref_math`, `parameters`, `field_scalar`, `exhaustive`, `scalar_mul_encoding`, `protocols`, `vectors`, and `bk_vectors` for the upstream `bip-bk-schnorr` vectors).
- [`compare/`](../compare/src/lib.rs) — Stand-alone crate that measures every candidate curve through one `Scheme` trait, including libsecp256k1, `k256`, `p521`, `ed448-goldilocks`, and a measurement-only Decaf448 Schnorr. Results are in [`CURVE_COMPARISON.md`](CURVE_COMPARISON.md).
- [`fuzz/`](../fuzz/Cargo.toml) — `cargo-fuzz` targets for untrusted byte decoding and differential arithmetic, with a committed seed corpus ([`fuzz/seeds/`](../fuzz/seeds/)).
- [`.github/workflows/`](../.github/workflows/ci.yml) — CI gates ([`ci.yml`](../.github/workflows/ci.yml)) and the weekly soak run ([`soak.yml`](../.github/workflows/soak.yml)).
- [`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md) — **11-criterion SafeCurves scorecard, Bitcoin ecosystem comparison (`SHRINCS` + `P-521`, `Decaf448`, `secp384k1`/`secp512k1` vs Finney), 32-bit hardware-wallet & GLV analysis, and `--features finney` guide.**
- [`docs/PROTOCOL_SPECS.md`](PROTOCOL_SPECS.md) — **Schnorr, Taproot tweaking, ECDH, ElligatorSwift & MuSig2 specs, with the upstream-verified vs `draft-finneycurves-rs` domain-tag contract for Go interoperability.**
- [`docs/PARAMETERS.md`](PARAMETERS.md) — Independent Baillie-PSW primality, twist order, `(β, λ)` pairing verification, and Finney-384 vs `callebtc/secp384k1` comparison.
- [`docs/PROVENANCE.md`](PROVENANCE.md) — What the `fiat-crypto` proofs cover and what they do not, tool and file digests, exact synthesis commands, and the limb bounds the wrappers rely on.
- [`docs/DECISIONS.md`](DECISIONS.md) — Dependency inventory, the three field backends, complete `EquationAIsZero` group law, L1-resident 8-accumulator `BASEPOINT_TABLE`, GLV shift bounds, signing without self-verification, and the constant-time and fuzzing gates.
- [`docs/CONSTANT_TIME.md`](CONSTANT_TIME.md) — The constant-time claim, the Valgrind check and its results, declassification points, `dudect` measurements on Apple silicon with `PSTATE.DIT` on and off and on GitHub's x86-64 runners, the function inventory, and what neither check covers.
- [`docs/BENCHMARKS.md`](BENCHMARKS.md) — Criterion tables for all three backends, the before/after comparison, batch verification, and the headroom not taken.
- [`docs/SCHNORR_DESIGN.md`](SCHNORR_DESIGN.md) — Phase 2 Schnorr signature ecosystem survey, subtle implementation traps, and recommended Rust architecture.
- [`docs/REFERENCES.md`](REFERENCES.md) — Complete bibliography of papers, standards, tools, and repositories consulted.
- [Verification evidence and replay instructions](../verification/README.md) cover the parameter certificates, pinned Lean parameter proofs, Rust GLV schedule, Solinas limb bounds, and BIP-327 transcript checks.
