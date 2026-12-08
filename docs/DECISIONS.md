# Design Decisions

This document records the architectural, algorithmic, and dependency decisions made in `finneycurves-rs`, along with the alternatives considered.

## 1. Crate Constraints & Toolchain

- **Toolchain & Edition:** Rust `1.100` (`rustc 1.100.1`, pinned in `rust-toolchain.toml`, `rust-version = "1.100"`), Edition `2024`.
- **Safety & Portability:** `#![no_std]`, zero heap allocations in the library (`default-features = false` on every dependency), and `#![forbid(unsafe_code)]` at the crate root.
- **Ecosystem Alignment:** Rather than hand-rolling constant-time primitives or big integers, the crate builds directly on the RustCrypto `0.14` elliptic-curve stack (`p384`-style generic `primefield`/`primeorder` layers + `k256`-style GLV endomorphism decomposition).

## 2. Dependency Inventory & Justification

All runtime dependencies use `default-features = false` (`no_std`) and belong strictly to the RustCrypto, zkcrypto (`ff`/`group`), dalek (`subtle`), and `rust-random` (`rand_core`) ecosystems. Supply-chain hygiene is enforced via committed `Cargo.lock`, `deny.toml` (`cargo deny check`), and `supply-chain/` (`cargo vet`).

### Runtime Dependencies

| Crate | Exact Version (`Cargo.lock`) | Features | Why Needed |
|---|---|---|---|
| `subtle` | `2.6.1` | *(none)* | `Choice`, `CtOption`, `ConditionallySelectable`, `ConstantTimeEq`, `ConstantTimeGreater`/`Less` constant-time primitives. |
| `zeroize` | `1.9.2` | *(none)* | `DefaultIsZeroes` / secret-wiping trait bounds required by RustCrypto field, scalar, and key types. |
| `rand_core` | `0.10.1` | *(none)* | `TryRng` / `TryCryptoRng` traits used by `ff::Field::try_random` and `elliptic_curve::Generate`. |
| `ff` | `0.14.0` | *(none)* | `Field` and `PrimeField` traits implemented by `FieldElement` and `Scalar`. |
| `group` | `0.14.0` | *(none)* | `Group`, `Curve`, `GroupEncoding`, and `prime::PrimeGroup` traits implemented by curve points. |
| `crypto-bigint` | `0.7.12` | *(none)* | Constant-time `U384`, `U512`, `U768`, `U1024`, and Montgomery arithmetic backing the default `bigint` backend and wide GLV products. |
| `primefield` | `0.14.0` | *(none)* | `monty_field_params!`, `monty_field_element!`, `monty_field_arithmetic!` (default backend), and `fiat_monty_field_arithmetic!` (verified `fiat` backend). |
| `primeorder` | `0.14.0` | *(none)* | Complete Renes-Costello-Batina (`EquationAIsZero`) projective/affine curve arithmetic, `LookupTable`, `Radix16Decomposition`, and re-exported `wnaf`. |
| `elliptic-curve` | `0.14.3` | `arithmetic`, `sec1` | `Curve`, `PrimeCurve`, `CurveArithmetic`, `ScalarPrimitive`, `NonZeroScalar`, SEC1 `Sec1Point` / `FromEncodedPoint` / `ToEncodedPoint`. |
| `sha2` *(optional)* | `0.11.3` | *(none)* | `#![no_std]` `Sha384` and `Sha512` implementations backing tagged hashes and KDFs in `schnorr`, `ecdh`, `ellswift`, and `musig2`. |
| `signature` *(optional)* | `3.0.0` | `rand_core` | `#![no_std]` `Signer`, `RandomizedSigner`, `MultipartSigner`, `Verifier`, `MultipartVerifier`, and `KeypairRef` traits for `schnorr`. |

### Dev-Dependencies

| Crate | Exact Version (`Cargo.lock`) | Why Needed |
|---|---|---|
| `num-bigint` | `0.4.8` | Independent arbitrary-precision reference oracle (`BigUint`, `BigInt`) for Baillie-PSW primality checks, textbook affine curve arithmetic, and differential tests. |
| `proptest` | `1.11.0` | Property-based differential testing across random 384-bit and 512-bit field elements, scalars, and points. |
| `criterion` | `0.7.0` | Statistical micro-benchmarking harness for `benches/`. |

## 3. Dual Field & Scalar Arithmetic Backends (`bigint` vs `fiat`)

Following `p384`, `finneycurves` provides two compile-time-selectable backends controlled by `--cfg finneycurves_backend="..."`:

1. **`bigint` (default):** `primefield::monty_field_arithmetic!` backed by `crypto-bigint` (`U384` = `6 x u64` limbs; `U512` = `8 x u64` limbs). Portable across word sizes with compact code size.
2. **`fiat` (`RUSTFLAGS='--cfg finneycurves_backend="fiat"'`):** `primefield::fiat_monty_field_arithmetic!` backed by committed `fiat-crypto v0.1.6` 64-bit `word-by-word-montgomery` modules (`src/fiat/{fp384_64,fn384_64,fp512_64,fn512_64}.rs`), including synthesized Bernstein-Yang `divstep` constant-time inversion.

### Why `word-by-word-montgomery` Instead of `unsaturated-solinas` for `F_p`?

We tested `fiat-crypto`'s `unsaturated-solinas` backend on `p_384 = 2^384 - 225114369` and `p_512 = 2^512 - 314258493` first:
- Because `c` is 28–29 bits wide, `unsaturated-solinas` with 7 or 8 limbs (384-bit) or 9–11 limbs (512-bit) overflows 128-bit intermediate accumulators and emits uncompilable 256-bit Rust types (`fiat_*_u256`), forcing `(auto)` to 9 and 12 mixed 43/43/42-bit limbs without `divstep`.
- `primefield::fiat_monty_field_arithmetic!` requires saturated Montgomery limbs matching `U384` (`[u64; 6]`) and `U512` (`[u64; 8]`), and provides `divstep` constant-time inversion plus `test_fiat_monty_field_arithmetic!` invariant checks (`R` and `msat` agreement).

In addition to running the integration differential suite under both `--cfg` flags, `field::tests::cross_backend` and `scalar::tests::cross_backend` instantiate both backends side-by-side in every `cargo test` run and cross-check every operation on edge cases and `proptest` inputs without exposing any test-only public seams.

## 4. Curve Arithmetic & Exhaustive Small-Curve Verification

- **Complete `a = 0` Formulas (`primeorder::point_arithmetic::EquationAIsZero`):** Both Finney-384 and Finney-512 satisfy `y^2 = x^3 + 7` (`a = 0, b = 7`). Mirroring RustCrypto's `p384`, we instantiate `primeorder::PrimeCurveParams` with `PointArithmetic = EquationAIsZero`, which uses the complete homogeneous projective formulas of Renes, Costello, and Batina (EUROCRYPT 2016, Algorithms 7–9: projective addition, mixed addition, and exception-free doubling). Using complete formulas eliminates secret-dependent point-at-infinity or point-doubling branches on all constant-time paths.
- **Exhaustive Small-Curve Instantiation (`tests/suite/exhaustive.rs`):** Because `primefield::MontyFieldElement` statically asserts `modulus.bits() > 64`, we implemented a minimal test-only 1-byte `PrimeFieldExt` macro (`define_tiny_prime_field!`) so `primeorder::PrimeCurveParams` (`EquationAIsZero`) itself is instantiated directly on four tiny prime-order `y^2 = x^3 + b` curves (`(p=13, b=7, n=7)`, `(p=19, b=2, n=13)`, `(p=43, b=7, n=31)`, and `(p=67, b=7, n=79)` where `n > p`), exhaustively checking all `256^2` byte pairs, `O(n^2)` group law pairs, SEC1 encodings, and all `k in 0..n` scalar multiplications against `RefCurve`.

## 5. Fixed-Base Table, GLV Decomposition, and Multi-Scalar Multiplication

- **Compile-Time L1-Resident 8-Accumulator `BASEPOINT_TABLE` (`src/curve_ops.rs`):**
  - *Alternative considered:* `primeorder`'s `basepoint-table` feature (`BasepointTableVartime`), which requires `std` (`OnceLock`) or `once_cell` (`critical-section`), or a 2-accumulator table (`49 x 8` / `65 x 8` affine points = `37.6 KiB` / `66.5 KiB`, spilling L1D cache and slowing `const` evaluation).
  - *Choice:* An 8-accumulator (32-bit window spacing) signed radix-16 (`[-8, 8]`) affine table built entirely in `const fn` using `a = 0` Jacobian coordinates (`dbl-2009-l` 2M + 5S, `add-2007-bl` 11M + 5S) and normalized with a single `const_invert` via Montgomery's simultaneous batch-inversion trick.
  - *Size & CT Lookup:* `13 x 8 = 104` affine points (`9.9 KiB`) for Finney-384 and `17 x 8 = 136` affine points (`17.4 KiB`) for Finney-512 — both fit inside a 32 KiB L1 data cache. `select_window_ct` scans all 8 entries of each window unconditionally using `subtle::ConstantTimeEq` / `ConditionallySelectable`, with `core::hint::black_box` wrapping the two's-complement sign mask (`digit >> 7`) so LLVM cannot lower magnitude/sign extraction into a branch.
- **GLV Lattice Basis & Shifted Reciprocal Bounds (`src/finney384/glv.rs`, `src/finney512/glv.rs`):**
  - Extended Euclid on `(n, lambda)` yields short bases with `a1 * b2 - b1 * a2 = n`.
  - *Finney-384:* Shift `S = 575 = 384 + 191` was chosen over `S = 576` because `b2` is 193 bits (`b2 / n > 0.5`), making `round(2^576 * b2 / n)` 385 bits (`> U384::MAX`), whereas at `S = 575` both `G1 = round(2^575 * b2 / n)` (384 bits) and `G2 = round(2^575 * (-b1) / n)` (382 bits) fit in `U384`, and `|k1|, |k2| < 2^192 - 1.30e57 < 2^192` strictly for all `0 <= k < n`.
  - *Finney-512:* Shift `S = 768 = 512 + 256` fits both `G1` (509 bits) and `G2` (512 bits) in `U512`, with `|k1|, |k2| < 2^256 - 5.00e76 < 2^256` strictly for all `0 <= k < n`.
- **Constant-Time Variable-Base `mul_ct`:** Splits `k -> (r1, r2)` via `decompose_scalar` in constant time, folds signs into `P` and `phi(P)` using `ConditionallySelectable`, builds two 8-entry `primeorder::LookupTable`s, and executes `48` (Finney-384) or `64` (Finney-512) 4-doubling signed radix-16 rounds — halving the curve doublings compared to standard single-stream `ProjectivePoint * Scalar`.
- **Variable-Time Verification `double_mul_affine_vartime` & `double_mul_vartime` (`a * P + b * G`):**
  - While all constant-time paths remain strictly on `primeorder`'s complete Renes-Costello-Batina formulas, variable-time public verification uses a dedicated internal `a = 0` Jacobian coordinate engine (`VartimeJac`: `dbl-2009-l` `2M + 5S` doubling, `madd-2007-bl` variant `8M + 3S` mixed Jacobian+affine addition, and `add-2007-bl` `11M + 5S` full addition, with exact degenerate fallback when `P == +/-Q`).
  - Precomputes affine odd-multiple tables `ODD_G_TABLE` (`[1G, 3G, ..., 15G]`) and `ODD_PHI_G_TABLE` (`[1*phi(G), ..., 15*phi(G)]`) at **compile time** (`1.5 KiB` for Finney-384, `2.0 KiB` for Finney-512 — zero runtime setup for `G`/`phi(G)`).
  - For variable public key `P`, computes `[3P, 5P, ..., 15P]` in Jacobian coordinates, normalizes all 7 `Z` coordinates in **one** word-batched variable-time inversion (`FieldElement::invert_vartime_fast`), and derives `[1*phi(P), ..., 15*phi(P)]` via 8 single `BETA * x` multiplications (`0` extra EC operations or inversions).
  - Splits both `a` and `b` via GLV into four half-width unsigned scalars (`< 2^192` or `< 2^256`), recodes each with width-5 w-NAF (`odd digits in {-15, ..., 15}`, average density `1/6`), and runs a single shared half-width Jacobian Strauss loop (~192 or ~256 `2M + 5S` doublings total). Explicitly documented as variable-time for public inputs only.

## 6. Point Encoding & Mandatory Validation

- Field elements and scalars serialize as canonical fixed-width big-endian byte arrays (`48` bytes for Finney-384, `64` bytes for Finney-512); values `>= p` or `>= n` are rejected in constant time (`CtOption`).
- Points support compressed SEC 1 (`0x02`/`0x03 || x`, `49` or `65` bytes) and BIP-340 x-only (`x` lifted to even `y`, `48` or `64` bytes), plus `elliptic_curve::sec1::Sec1Point` (which also supports `0x00` for `IDENTITY` and uncompressed `0x04 || x || y`).
- Because `p == 3 (mod 4)` for both curves, `FieldElement::sqrt` computes `a^((p + 1) / 4)` and verifies `cand^2 == a` in constant time. Every decoding entry point rejects non-canonical coordinates and off-curve inputs (`y^2 != x^3 + 7`), preventing invalid-curve / small-subgroup twist attacks on `j = 0` curves.

## 7. Single Integration Test Binary (`tests/suite/main.rs`)

Integration tests are organized as submodules under `tests/suite/main.rs` rather than separate top-level `tests/*.rs` binaries, compiling and linking the dependency graph once and sharing `tests/suite/ref_math.rs`.

## 8. Phase 2 Protocol Layer (`schnorr`, `ecdh`, `ellswift`, `musig2`)

- **Feature Flags & `#![no_std]` Zero-`alloc` Invariant:** All four protocol modules (`schnorr`, `ecdh`, `ellswift`, `musig2`) are enabled by default and depend solely on `#![no_std]` `sha2 0.11.3` (`Sha384`, `Sha512`) and `signature 3.0.0`. None of the four modules requires `alloc` (even `schnorr::verify_batch` and `musig2::KeyAggContext` / `nonce_agg` / `partial_sig_agg` operate purely on caller slices in stack memory). Core-only builds remain available via `--no-default-features`.
- **Direct Raw-Message Tagged Hashing (`schnorr`):** Unlike `k256::schnorr` (whose `Signer` trait pre-hashes messages with un-tagged `SHA-256` before calling BIP-340), `finney{384,512}::schnorr` streams raw arbitrary-length `&[u8]` (and `&[&[u8]]` via `MultipartSigner` / `MultipartVerifier`) directly into `"secp{384,512}k1/nonce"` and `"secp{384,512}k1/challenge"`, and permits `s == 0` in `Signature`, matching `roasbeef/finneycurves` bit-for-bit.
- **Zero-Inversion Invalid-Signature Rejection:** `verify_schnorr_lincomb_vartime` evaluates `R = (−e) · P + s · G` in `VartimeJac` and checks `R.X == r · R.Z²` *before* inverting `R.Z`, rejecting invalid signatures with zero final field inversions.
- **Explicit `FieldElement::reduce_bytes` for ElligatorSwift:** Under `primefield 0.14.0`, `from_uint_unchecked` reduces `w >= p` on `bigint` (`from_uint_reduced`) whereas on `fiat` (`fiat_*_to_montgomery`) its precondition requires `w < p`. We added explicit constant-time single-subtraction `FieldElement::reduce_bytes` (`2^k < 2p`) so `ellswift` decodes non-canonical `u, t ∈ [p, 2^k)` identically on both backends.
- **Compile-Time Nonce-Reuse Prevention (`musig2::SecNonce`):** `SecNonce` omits `Copy` and `Clone`, implements `ZeroizeOnDrop`, binds the signer's compressed public key, and is consumed **by value** in `Session::sign` (which also self-verifies the partial signature before returning).
- **Upstream vs Draft Tag Separation:** Every protocol module and JSON vector explicitly labels upstream-verified rules (`"secp{384,512}k1/{aux,nonce,challenge}"`, zero-aux masking, MuSig2 final `Signature`) vs `draft-finneycurves-rs` domain tags chosen for `ecdh`, `ellswift`, and `musig2` internals (see [`docs/PROTOCOL_SPECS.md`](PROTOCOL_SPECS.md)). Silent Payments (BIP-352) was explicitly deferred because its input-hash step depends on transaction outpoint widths (`36 B` vs `52 B`).
