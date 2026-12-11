# Design Decisions

This document records the architectural, algorithmic, and dependency decisions made in `finneycurves-rs`, along with the alternatives considered.

## 1. Crate Constraints & Toolchain

- **Toolchain & Edition:** Rust `1.100` (`rustc 1.100.1`, pinned in `rust-toolchain.toml`, `rust-version = "1.100"`), Edition `2024`.
- **Safety & Portability:** `#![no_std]`, zero heap allocations in the library (`default-features = false` on every dependency), and `#![forbid(unsafe_code)]` at the crate root.
- **Ecosystem Alignment:** Rather than hand-rolling constant-time primitives or big integers, the crate builds directly on the RustCrypto `0.14` elliptic-curve stack (`p384`-style generic `primefield`/`primeorder` layers + `k256`-style GLV endomorphism decomposition).

## 2. Dependency Inventory & Justification

All runtime dependencies use `default-features = false` (`no_std`) and belong strictly to the RustCrypto, zkcrypto (`ff`/`group`), dalek (`subtle`), and `rust-random` (`rand_core`) ecosystems. The dependency set is pinned and policed by the committed `Cargo.lock`, `deny.toml` (`cargo deny check`) and `supply-chain/` (`cargo vet`); what those checks establish, and what they do not, is set out [below](#what-the-supply-chain-checks-establish-and-what-they-do-not).

### Runtime Dependencies

| Crate | Exact Version (`Cargo.lock`) | Features | Why Needed |
|---|---|---|---|
| `subtle` | `2.6.1` | *(none)* | `Choice`, `CtOption`, `ConditionallySelectable`, `ConstantTimeEq`, `ConstantTimeGreater`/`Less` constant-time primitives. |
| `zeroize` | `1.9.2` | *(none)* | `DefaultIsZeroes` / secret-wiping trait bounds required by RustCrypto field, scalar, and key types. |
| `rand_core` | `0.10.1` | *(none)* | `TryRng` / `TryCryptoRng` traits used by `ff::Field::try_random` and `elliptic_curve::Generate`. |
| `ff` | `0.14.0` | *(none)* | `Field` and `PrimeField` traits implemented by `FieldElement` and `Scalar`. |
| `group` | `0.14.0` | *(none)* | `Group`, `Curve`, `GroupEncoding`, and `prime::PrimeGroup` traits implemented by curve points. |
| `crypto-bigint` | `0.7.12` | *(none)* | Constant-time `U384`, `U512`, `U768`, `U1024`; Montgomery arithmetic for the scalar field (on every backend except `fiat`) and for the `bigint` base field; `safegcd` for variable-time inversion; wide GLV products. |
| `primefield` | `0.14.0` | *(none)* | `monty_field_params!`, `monty_field_element!`, `monty_field_arithmetic!` (scalar field, and the base field of the `bigint` backend), and `fiat_monty_field_arithmetic!` (`fiat` backend). |
| `primeorder` | `0.14.0` | *(none)* | Complete Renes-Costello-Batina (`EquationAIsZero`) projective/affine curve arithmetic, `LookupTable`, `Radix16Decomposition`, and re-exported `wnaf`. |
| `elliptic-curve` | `0.14.3` | `arithmetic`, `sec1` | `Curve`, `PrimeCurve`, `CurveArithmetic`, `ScalarPrimitive`, `NonZeroScalar`, SEC1 `Sec1Point` / `FromEncodedPoint` / `ToEncodedPoint`. |
| `sha2` *(optional)* | `0.11.3` | `zeroize` | `#![no_std]` `Sha384` and `Sha512` implementations backing tagged hashes and KDFs in `schnorr`, `ecdh`, `ellswift`, and `musig2`. The `zeroize` feature makes the hasher wipe its state on drop, which matters because several hashes absorb secret keys and nonces. |
| `signature` *(optional)* | `3.0.0` | `rand_core` | `#![no_std]` `Signer`, `RandomizedSigner`, `MultipartSigner`, `Verifier`, `MultipartVerifier`, and `KeypairRef` traits for `schnorr`. |

### Dev-Dependencies

| Crate | Exact Version (`Cargo.lock`) | Why Needed |
|---|---|---|
| `num-bigint` | `0.4.8` | Independent arbitrary-precision reference oracle (`BigUint`, `BigInt`) for Baillie-PSW primality checks, textbook affine curve arithmetic, and differential tests. |
| `proptest` | `1.11.0` | Property-based differential testing across random 384-bit and 512-bit field elements, scalars, and points. |
| `criterion` | `0.7.0` | Statistical micro-benchmarking harness for `benches/`. |

### What the Supply-Chain Checks Establish, and What They Do Not

- **`Cargo.lock` pins every dependency to a version and a checksum.** CI passes `--locked` to every cargo command that builds code, so a lockfile that no longer matches `Cargo.toml` fails the job instead of being re-resolved. `fuzz/` and `ctgrind/` are separate workspaces with their own lockfiles; `scripts/check-lockfiles.py` (run in CI) requires every package they share with `Cargo.lock` to have the same version and checksum, so the fuzzers and the Valgrind check exercise the dependency code the tests do.
- **`cargo deny check`** enforces the license allow-list, restricts sources to crates.io, and fails on a known advisory or a yanked version.
- **`cargo vet` passes by exemption, not by review.** Of the `122` crates in the full dependency graph (development tools included), `33` are covered by audits imported from the Bytecode Alliance, Google, ISRG and Mozilla; the other `89` are *exempted*, which records that nobody reviewed them. Of the `28` crates the library links at run time, `24` are exempted. Only `subtle`, `rand_core`, `cpufeatures` and `num-traits` are audited. The exempted ones include every other cryptographic dependency: `crypto-bigint`, `primefield`, `primeorder`, `elliptic-curve`, `ff`, `group`, `wnaf`, `sha2`, `digest`, `ctutils`, `cmov`, `zeroize`, `hybrid-array` and `sec1`.
  - *What the check does establish* is change detection: a new crate or a new version cannot enter the build without an explicit edit to `supply-chain/config.toml` that shows up in review.
  - *No published audit covers the gap.* `cargo vet prune` removes nothing, so the exemptions are minimal for the four imported audit sets. Importing four more public sets (`zcash`, `fermyon`, `ariel-os`, `embark-studios`) would remove `4` exemptions, all of them development tools (checked 2026-12-08).
- **What stands in for a review today** is this repository's own evidence about the dependency code it calls:
  - *Correctness.* `crypto-bigint` / `primefield` base-field arithmetic is one of three implementations cross-checked on every test run (the other two are synthesized by `fiat-crypto`), and the selected base field and the scalar field are checked against a `num-bigint` oracle on every backend in CI. `primeorder`'s group law is instantiated on four tiny curves and checked exhaustively (§4), and group-law and protocol results are compared with the Go implementation through the `428` vector records.
  - *Constant time.* The Valgrind check (§9) runs the compiled dependency code as well: a secret-dependent branch or table index inside `primeorder`, `crypto-bigint`, `subtle` or `sha2` on a checked path would be reported.
  - *Build-time code.* None of the `28` run-time crates is a procedural macro, and two run a build script: `libc` (reached from `sha2` through `cpufeatures`) and `num-traits` (from `crypto-bigint`).
  - None of this is a review for deliberately malicious code, and it says nothing about code paths this crate does not exercise.
- **What would close the gap.** Either reviews recorded with `cargo vet certify`, or an explicit decision to rely on the publishers (`cargo vet trust`), which replaces "not reviewed" with "we trust the RustCrypto release pipelines" without anyone reading the code. The sizes `cargo vet suggest` reports for the crates that carry this crate's security: `primeorder` `3,566` lines, `primefield` `2,949`, `elliptic-curve` `6,947`, `ff` + `group` + `wnaf` `4,693`, `ctutils` + `cmov` `7,968`, `digest` `3,747`, `sha2` a diff of `2,489` added lines against the audited `0.10.9`, `zeroize` a diff of `248` added lines against the audited `1.9.1`, and `crypto-bigint` `54,676` lines.
- **Decision (2026-12-09): the exemptions are accepted as they stand, for now.** No review has been recorded and no publisher has been declared trusted, so everything above still applies and the "not audited" warning in the README stays. Either option above remains available when that changes.

## 3. Base-Field Backends (`solinas`, `bigint`, `fiat`)

The base field `F_p` has three compile-time-selectable implementations, chosen with `--cfg finneycurves_backend="..."`. With the flag unset the crate uses `solinas` on 64-bit targets and `bigint` everywhere else.

1. **`solinas` (default on 64-bit targets):** `FieldElement` is a crate-local type ([`src/field_solinas.rs`](../src/field_solinas.rs)) over an unsaturated radix: `7` limbs of `55`/`54` bits for Finney-384 and `9` limbs of `57`/`56` bits for Finney-512. Multiplication folds the high half back with the small constant `c` of `p = 2^k - c` instead of doing a Montgomery reduction. This is the representation libsecp256k1 uses for its own prime (`field_5x52`). Every limb operation is generated by `fiat-crypto v0.1.6`: `mul` and `square` by `dettman-multiplication`, and `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes` by `unsaturated-solinas`.
2. **`bigint` (default on other targets):** `primefield::monty_field_arithmetic!` backed by `crypto-bigint` (`U384` = `6 x u64` limbs; `U512` = `8 x u64` limbs). Portable across word sizes with compact code size.
3. **`fiat` (64-bit only):** `primefield::fiat_monty_field_arithmetic!` backed by committed `fiat-crypto v0.1.6` 64-bit `word-by-word-montgomery` modules (`src/fiat/{fp384_64,fn384_64,fp512_64,fn512_64}.rs`), including synthesized Bernstein-Yang `divstep` constant-time inversion.

The scalar field `F_n` is Montgomery arithmetic on every backend (`crypto-bigint` under `solinas` and `bigint`, fiat-crypto word-by-word under `fiat`): the group order `n` has no special form, so there is nothing for a special-form reduction to exploit.

### Why a special-form field, and why it is the default

- **It is what libsecp256k1 does, and it is the largest single speedup available.** Field multiplication and squaring dominate every operation in the crate. On Apple M4 Max the `solinas` multiplication takes roughly half the time of the Montgomery one, and that carries through to signing, verification and ECDH (see [`BENCHMARKS.md`](BENCHMARKS.md)).
- **Additions do not ripple carries.** With `9`/`7` spare bits per limb, `add`/`sub`/`neg` are limb-wise and cheap; the complete point formulas use many of them.
- **Why only on 64-bit targets by default:** the limb arithmetic needs `64 x 64 -> 128` products. On 32-bit targets those are library calls whose timing behaviour has not been measured, so `bigint` (which uses 32-bit limbs there) stays the default. `solinas` still compiles and is selectable on those targets.

### Why `solinas` combines two fiat-crypto generators

With `c` of 28 / 29 bits, plain `unsaturated-solinas` multiplication at 7 or 8 limbs (384-bit) or 9 to 11 limbs (512-bit) overflows 128-bit accumulators and emits 256-bit integer types that Rust does not have; it only fits at 9 / 12 limbs of about 43 bits, which costs many more limb products. `dettman-multiplication` interleaves reduction with accumulation, stays within 128 bits at 7 / 9 limbs, and is the algorithm of libsecp256k1's 5x52 field. It only generates `mul` and `square`, so the helpers come from `unsaturated-solinas` over the same limb weights. The bounds argument that makes the two fit together is in [`PROVENANCE.md`](PROVENANCE.md).

- *Alternative considered:* hand-writing the limb arithmetic the way libsecp256k1 does. Rejected: generated code with a machine-checked proof per function is exactly the kind of evidence a new curve needs, and the hand-written remainder (composition, zero test, exponent chains) is small enough to test exhaustively against two other implementations.

### Representation: tight, not canonical

A `solinas` field element keeps its limbs inside fiat-crypto's tight bounds but is not reduced to the canonical residue after every operation (again as in libsecp256k1, where this is called *normalization*). Consequences, all handled inside `field_solinas.rs`:

- Encoding always goes through the canonicalizing `to_bytes`, so byte encodings are unique.
- The residue zero has exactly two tight limb patterns (all-zero limbs, and the limbs of `p`). The zero test checks for both, and equality is "the difference is zero".
- `FieldElement` on this backend is a different type from the `primefield` one: it has no Montgomery-form conversions and no `Ord`. Code that is generic over the backend should stick to the `ff::Field` / `ff::PrimeField` traits and byte encodings.

### Inversion: fixed addition chain when constant-time, `safegcd` when not

- **Constant-time `invert`** on `solinas` is Fermat's `x^(p-2)` evaluated with a fixed addition chain ([`src/pow_chain.rs`](../src/pow_chain.rs)). The exponent is public and is a long run of one bits followed by a short tail, so the chain is `k` squarings plus a few dozen multiplications, with no data-dependent control flow by construction. With the fast squaring it costs about the same as `crypto-bigint`'s constant-time `safegcd` and adds no new algorithm to audit.
- **Variable-time inversion** (public data only: batch normalization in verification, ElligatorSwift encoding of a public `x`) canonicalizes and uses `crypto-bigint`'s `safegcd`, which is faster.
- The same chain routine computes square roots (`x^((p+1)/4)`) on all three backends, replacing `primefield`'s generic exponentiation. On an unchanged backend that makes a square root about `1.9x` faster; together with the faster squaring of `solinas`, a Finney-384 square root went from `31.7 µs` to `5.0 µs`. It matters because every point decompression and every ElligatorSwift decoding takes square roots.

### Why the `fiat` backend stays word-by-word Montgomery

`primefield::fiat_monty_field_arithmetic!` requires saturated Montgomery limbs matching `U384` (`[u64; 6]`) and `U512` (`[u64; 8]`), provides `divstep` constant-time inversion, and comes with `test_fiat_monty_field_arithmetic!` invariant checks (`R` and `msat` agreement). Keeping it unchanged gives a third, structurally different implementation of the same field to test against.

### Cross-checking the backends

- `field::tests::cross_backend` instantiates **all three** base-field implementations side by side in every `cargo test` run on 64-bit targets and compares every operation on edge cases and `proptest` inputs, without exposing any test-only public seam. `scalar::tests::cross_backend` does the same for the two scalar-field implementations.
- CI runs the whole suite, the vector check, the timing check and the Valgrind check once per backend.
- The committed JSON vectors are byte-identical under all three.

## 4. Curve Arithmetic & Exhaustive Small-Curve Verification

- **Complete `a = 0` Formulas (`primeorder::point_arithmetic::EquationAIsZero`):** Both Finney-384 and Finney-512 satisfy `y^2 = x^3 + 7` (`a = 0, b = 7`). Mirroring RustCrypto's `p384`, we instantiate `primeorder::PrimeCurveParams` with `PointArithmetic = EquationAIsZero`, which uses the complete homogeneous projective formulas of Renes, Costello, and Batina (EUROCRYPT 2016, Algorithms 7–9: projective addition, mixed addition, and exception-free doubling). Using complete formulas eliminates secret-dependent point-at-infinity or point-doubling branches on all constant-time paths.
- **Exhaustive Small-Curve Instantiation (`tests/suite/exhaustive.rs`):** Because `primefield::MontyFieldElement` statically asserts `modulus.bits() > 64`, we implemented a minimal test-only 1-byte `PrimeFieldExt` macro (`define_tiny_prime_field!`) so `primeorder::PrimeCurveParams` (`EquationAIsZero`) itself is instantiated directly on four tiny prime-order `y^2 = x^3 + b` curves (`(p=13, b=7, n=7)`, `(p=19, b=2, n=13)`, `(p=43, b=7, n=31)`, and `(p=67, b=7, n=79)` where `n > p`), exhaustively checking all `256^2` byte pairs, `O(n^2)` group law pairs, SEC1 encodings, and all `k in 0..n` scalar multiplications against `RefCurve`.

## 5. Fixed-Base Table, GLV Decomposition, and Multi-Scalar Multiplication

- **Compile-Time L1-Resident 8-Accumulator `BASEPOINT_TABLE` (`src/curve_ops.rs`):**
  - *Alternative considered:* `primeorder`'s `basepoint-table` feature (`BasepointTableVartime`), which requires `std` (`OnceLock`) or `once_cell` (`critical-section`), or a 2-accumulator table (`49 x 8` / `65 x 8` affine points = `42.9 KiB` / `73.1 KiB` with the default field, spilling a 32 KiB L1D cache and slowing `const` evaluation).
  - *Choice:* An 8-accumulator (32-bit window spacing) signed radix-16 (`[-8, 8]`) affine table built entirely in `const fn` using `a = 0` Jacobian coordinates (`dbl-2009-l` 2M + 5S, `add-2007-bl` 11M + 5S) and normalized with a single `const_invert` via Montgomery's simultaneous batch-inversion trick.
  - *Size & CT Lookup:* `13 x 8 = 104` affine points for Finney-384 and `17 x 8 = 136` for Finney-512. A coordinate is `7` / `9` 64-bit limbs on the default `solinas` field and `6` / `8` on the Montgomery backends, so the tables are `11.4 KiB` / `19.1 KiB` by default and `9.75 KiB` / `17.0 KiB` on `bigint` and `fiat` — all inside a 32 KiB L1 data cache. `select_window_ct` scans all 8 entries of each window unconditionally using `subtle::ConstantTimeEq` / `ConditionallySelectable`, with `core::hint::black_box` wrapping the two's-complement sign mask (`digit >> 7`) so LLVM cannot lower magnitude/sign extraction into a branch.
- **GLV Lattice Basis & Shifted Reciprocal Bounds (`src/finney384/glv.rs`, `src/finney512/glv.rs`):**
  - Extended Euclid on `(n, lambda)` yields short bases with `a1 * b2 - b1 * a2 = n`.
  - *Finney-384:* Shift `S = 575 = 384 + 191` was chosen over `S = 576` because `b2` is 193 bits (`b2 / n > 0.5`), making `round(2^576 * b2 / n)` 385 bits (`> U384::MAX`), whereas at `S = 575` both `G1 = round(2^575 * b2 / n)` (384 bits) and `G2 = round(2^575 * (-b1) / n)` (382 bits) fit in `U384`, and `|k1|, |k2| < 2^192 - 1.30e57 < 2^192` strictly for all `0 <= k < n`.
  - *Finney-512:* Shift `S = 768 = 512 + 256` fits both `G1` (509 bits) and `G2` (512 bits) in `U512`, with `|k1|, |k2| < 2^256 - 5.00e76 < 2^256` strictly for all `0 <= k < n`.
- **Fixed-Base Accumulators Without Re-Validation (`CtProj`):**
  - *Problem:* `primeorder` has no constructor that builds a point from coordinates without re-checking the curve equation. Going through it, each of the `97` / `129` constant-time table lookups of a fixed-base multiplication paid two field decodings and an on-curve check for a point that came out of a compile-time table.
  - *Choice:* `mul_base_ct` accumulates in a crate-local projective type, `CtProj`, which is a line-by-line port of the same complete Renes-Costello-Batina formulas (Algorithms 7-9). Table entries are added straight from their coordinates and the result is validated once, when it is normalized. This is how libsecp256k1's `ecmult_gen` treats its table. The unit tests compare every `CtProj` operation with `primeorder`, including the identity and doubling cases.
  - `mul_base_ct_affine` returns the normalized point directly (public keys and nonce points are needed in affine form anyway), and `mul_base_ct` wraps it.
- **Constant-Time Variable-Base `mul_ct`:** Splits `k -> (r1, r2)` via `decompose_scalar` in constant time, folds signs into `P` and `phi(P)` using `ConditionallySelectable`, builds two 8-entry `primeorder::LookupTable`s, and executes `48` (Finney-384) or `64` (Finney-512) 4-doubling signed radix-16 rounds — halving the curve doublings compared to standard single-stream `ProjectivePoint * Scalar`.
  - **`mul_ct_affine`:** the endomorphism `phi(x, y) = (beta * x, y)` needs affine coordinates. `mul_ct` takes a projective point and therefore spends one field inversion normalizing it; `mul_ct_affine` takes the affine point the protocol code already holds and skips that inversion. ECDH and ElligatorSwift use it.
- **The `*` Operator Does Not Use the Endomorphism:** `ProjectivePoint * Scalar` is implemented inside `primeorder` (a single-stream fixed-window ladder). `primeorder::MulBackend` lets a curve replace multiplication *by the generator* (`mul_by_generator`, `mul_by_generator_vartime`, `mul_by_generator_and_mul_add_vartime`, which this crate routes to its table and Strauss engines), but not variable-base multiplication. So `P * k` is constant-time and correct, but does about twice the doublings of `mul_ct(&P, &k)`, and `ProjectivePoint::GENERATOR * k` does not use the basepoint table (`ProjectivePoint::mul_by_generator(&k)` and `mul_base_ct(&k)` do).
  - *Alternative considered:* wrapping `ProjectivePoint` in a crate-local type to override `Mul`. Rejected: it would give up the RustCrypto trait integration (`CurveArithmetic`, `PublicKey`, `NonZeroScalar`) for the sake of an operator. The crate's own protocols never use the operator: they call `mul_base_ct_affine`, `mul_ct_affine` and the Strauss routines directly. The documentation of `mul_ct` points this out for callers.
- **Variable-Time Verification `double_mul_affine_vartime` & `double_mul_vartime` (`a * P + b * G`):**
  - While all constant-time paths remain strictly on `primeorder`'s complete Renes-Costello-Batina formulas, variable-time public verification uses a dedicated internal `a = 0` Jacobian coordinate engine (`VartimeJac`: `dbl-2009-l` `2M + 5S` doubling, `madd-2007-bl` variant `8M + 3S` mixed Jacobian+affine addition, and `add-2007-bl` `11M + 5S` full addition, with exact degenerate fallback when `P == +/-Q`).
  - Precomputes affine odd-multiple tables `ODD_G_TABLE` (`[1G, 3G, ..., 15G]`) and `ODD_PHI_G_TABLE` (`[1*phi(G), ..., 15*phi(G)]`) at **compile time** (`1.75 KiB` for Finney-384, `2.25 KiB` for Finney-512 on the default field — zero runtime setup for `G`/`phi(G)`).
  - For variable public key `P`, computes `[3P, 5P, ..., 15P]` in Jacobian coordinates, normalizes all 7 `Z` coordinates in **one** word-batched variable-time inversion (`FieldElement::invert_vartime_fast`), and derives `[1*phi(P), ..., 15*phi(P)]` via 8 single `BETA * x` multiplications (`0` extra EC operations or inversions).
  - Splits both `a` and `b` via GLV into four half-width unsigned scalars (`< 2^192` or `< 2^256`), recodes each with width-5 w-NAF (`odd digits in {-15, ..., 15}`, average density `1/6`), and runs a single shared half-width Jacobian Strauss loop (~192 or ~256 `2M + 5S` doublings total). Explicitly documented as variable-time for public inputs only.
- **Batch Verification Shares Its Doublings (`lincomb_multi_affine_vartime_jac`):**
  - *Before:* `verify_batch` evaluated each `u_i * R_i + (u_i * e_i) * P_i` as its own two-point multiplication and added the results, so a batch cost slightly *more* per signature than verifying one at a time.
  - *Choice:* Strauss's algorithm over groups of up to `STRAUSS_POINTS = 8` points (four signatures): every point contributes two GLV half-width w-NAF streams, and all sixteen streams of a group share one doubling chain. This is the shape of libsecp256k1's `ecmult_multi_var` Strauss path. A batch now costs clearly less per signature than single verification (see [`BENCHMARKS.md`](BENCHMARKS.md)).
  - *Why groups of 8 and not the whole batch:* the per-point odd-multiple tables live on the stack (the crate allocates nothing), so the group size bounds stack use. Larger groups gain little: the doubling chain is already shared 16 ways.
  - *Not done:* Pippenger's bucket method (what libsecp256k1 switches to for large batches) needs scratch memory proportional to the batch, i.e. an allocator. A shared batch inversion across the tables of a group is estimated (not measured) to save another 5-10% for several kilobytes of extra stack.

## 6. Point Encoding & Mandatory Validation

- Field elements and scalars serialize as canonical fixed-width big-endian byte arrays (`48` bytes for Finney-384, `64` bytes for Finney-512); values `>= p` or `>= n` are rejected in constant time (`CtOption`).
- Points support compressed SEC 1 (`0x02`/`0x03 || x`, `49` or `65` bytes) and BIP-340 x-only (`x` lifted to even `y`, `48` or `64` bytes), plus `elliptic_curve::sec1::Sec1Point` (which also supports `0x00` for `IDENTITY` and uncompressed `0x04 || x || y`).
- **Two parser families with different acceptance sets.** The crate's own decoders (`decode_compressed`, `decode_xonly`, and everything in the protocol modules) accept exactly one encoding per point. The generic RustCrypto entry points (`PublicKey::from_sec1_bytes`, `AffinePoint::from_sec1_point`) come from `sec1` / `elliptic-curve` and additionally accept the uncompressed form and the SEC 1 *compact* form (tag `0x05`, `x` only), so they accept up to three encodings of one key; they reject the hybrid tags `0x06` / `0x07`. (libsecp256k1's `ec_pubkey_parse` accepts compressed, uncompressed and hybrid.) Protocols that hash or compare encoded keys must therefore re-encode with `encode_compressed` rather than keep the bytes they received. `tests/suite/scalar_mul_encoding.rs` pins the exact acceptance set of each parser, so a dependency upgrade that widens it fails a test.
- Because `p == 3 (mod 4)` for both curves, `FieldElement::sqrt` computes `a^((p + 1) / 4)` and verifies `cand^2 == a` in constant time. Every decoding entry point rejects non-canonical coordinates and off-curve inputs (`y^2 != x^3 + 7`), preventing invalid-curve / small-subgroup twist attacks on `j = 0` curves.

## 7. Single Integration Test Binary (`tests/suite/main.rs`)

Integration tests are organized as submodules under `tests/suite/main.rs` rather than separate top-level `tests/*.rs` binaries, compiling and linking the dependency graph once and sharing `tests/suite/ref_math.rs`.

## 8. Phase 2 Protocol Layer (`schnorr`, `ecdh`, `ellswift`, `musig2`)

- **Feature Flags & `#![no_std]` Zero-`alloc` Invariant:** All four protocol modules (`schnorr`, `ecdh`, `ellswift`, `musig2`) are enabled by default and depend solely on `#![no_std]` `sha2 0.11.3` (`Sha384`, `Sha512`) and `signature 3.0.0`. None of the four modules requires `alloc` (even `schnorr::verify_batch` and `musig2::KeyAggContext` / `nonce_agg` / `partial_sig_agg` operate purely on caller slices in stack memory). Core-only builds remain available via `--no-default-features`.
- **Direct Raw-Message Tagged Hashing (`schnorr`):** Unlike `k256::schnorr` (whose `Signer` trait pre-hashes messages with un-tagged `SHA-256` before calling BIP-340), `finney{384,512}::schnorr` streams raw arbitrary-length `&[u8]` (and `&[&[u8]]` via `MultipartSigner` / `MultipartVerifier`) directly into `"secp{384,512}k1/nonce"` and `"secp{384,512}k1/challenge"`, and permits `s == 0` in `Signature`, matching `roasbeef/finneycurves` bit-for-bit.
- **Schnorr verification.** The Jacobian infinity and x-coordinate checks reject without a final field inversion. A matching x-coordinate requires one inversion to check y parity, including when that check rejects the signature.
- **Explicit `FieldElement::reduce_bytes` for ElligatorSwift:** Under `primefield 0.14.0`, `from_uint_unchecked` reduces `w >= p` on `bigint` (`from_uint_reduced`) whereas on `fiat` (`fiat_*_to_montgomery`) its precondition requires `w < p`. We added explicit constant-time single-subtraction `FieldElement::reduce_bytes` (`2^k < 2p`) so `ellswift` decodes non-canonical `u, t ∈ [p, 2^k)` identically on both backends.
- **Signing Does Not Verify Its Own Output (libsecp256k1 parity):** `secp256k1_schnorrsig_sign32` and `secp256k1_musig_partial_sign` return the signature without verifying it, and so do `SigningKey::sign*`, `RandomizedSigner` and `musig2::Session::sign`, in every build profile. (Before, debug builds verified and release builds did not, while the documentation said both did.) BIP-340 and BIP-327 recommend verification as a countermeasure against computation faults, so it is available as an explicit opt-in: `sign_with_aux_verified` and `Session::sign_verified`. `musig2::deterministic_sign` has no counterpart in libsecp256k1, so there is nothing to match; it keeps the self-check it always had. The public nonce is at hand there, and deterministic nonces are the setting in which one faulty signature next to a correct one for the same inputs reveals the key.
- **Branch-Free Signing Core:** every Schnorr signing method goes through `sign_multipart_with_aux_ct`, which returns a `CtOption<Signature>`. The zero-nonce case (probability about `2^-384`) is carried as a flag to the end, as in `secp256k1_schnorrsig_sign_internal`: the nonce is replaced by `1`, the computation runs to completion, and the output is wiped. The `Result`-returning methods are thin wrappers that turn the flag into an error, which is the only secret-derived branch in signing.
- **MuSig2 Binds the Key List to the Context:** `Session::sign`, `sign_verified`, `partial_sig_verify` and `deterministic_sign` take the `pubkeys` slice the caller believes was aggregated. They now require it to hash to the `KeyAggContext`'s own key-list hash (`PubkeysMismatch`) before looking the signer up in it. Previously membership was checked against whatever list the caller passed, so a signer could be made to sign under an aggregate key that did not contain their key.
- **Compile-Time Nonce-Reuse Prevention (`musig2::SecNonce`):** `SecNonce` omits `Copy` and `Clone`, implements `ZeroizeOnDrop`, binds the signer's compressed public key, and is consumed **by value** in `Session::sign` and `Session::sign_verified`.
- **Upstream vs Draft Tag Separation:** Every protocol module and JSON vector explicitly labels upstream-verified rules (`"secp{384,512}k1/{aux,nonce,challenge}"`, zero-aux masking, MuSig2 final `Signature`) vs `draft-finneycurves-rs` domain tags chosen for `ecdh`, `ellswift`, and `musig2` internals (see [`docs/PROTOCOL_SPECS.md`](PROTOCOL_SPECS.md)). Silent Payments (BIP-352) was explicitly deferred because its input-hash step depends on transaction outpoint widths (`36 B` vs `52 B`).

## 9. Constant-Time Evidence That Gates Merges

Constant-time behaviour is a property of the compiled code, so it is checked on the compiled code, two ways, both in CI on every backend (details and results in [`CONSTANT_TIME.md`](CONSTANT_TIME.md)).

- **Valgrind memcheck with secret inputs marked undefined (`ctgrind/`, `scripts/ctgrind.sh`).** This is the technique of libsecp256k1's `ctime_tests`: memcheck reports every conditional jump and every memory access that depends on undefined data. The verdict is deterministic and does not depend on machine load, so it can fail a build. It replaces the earlier claim of "0 secret-dependent branches", which rested on reading a disassembly by hand once.
  - *The harness is a separate crate and the library has no hooks.* libsecp256k1 compiles `VALGRIND_MAKE_MEM_DEFINED` calls into the library at its declassification points. Doing the same here would need an `unsafe extern` block or inline assembly in a crate that is `#![forbid(unsafe_code)]`. Instead `ctgrind/` issues the client requests itself (a few lines of inline assembly) and tests the library exactly as shipped.
  - Valgrind can check a whole operation when it has no internal declassification point. Schnorr signing exposes a branch-free core returning `CtOption`. For MuSig2 nonce generation and partial signing, ElligatorSwift key creation and the `Result`-returning wrappers, Valgrind checks the constituent operations. The timing harness also measures complete MuSig2 nonce generation, partial signing and ElligatorSwift creation. [Coverage by function](CONSTANT_TIME.md)
  - *Positive controls:* a loop bounded by a secret byte and `double_mul_vartime` on a secret scalar must be reported, and every check must return the same bytes on secret inputs as on public ones. A harness that silently stopped instrumenting would fail rather than pass.
- **`dudect` timing measurements (`examples/ct_dudect.rs --strict`).** Memcheck cannot see data-dependent *instruction* timing (early-terminating multipliers, `PSTATE.DIT`); a timing measurement can. It is statistical, so the CI gate re-measures an outlier with a fresh seed and twice the trials and fails only if every measurement is over the threshold: a real leak stays over it, a scheduling artifact does not. A weekly scheduled workflow (`.github/workflows/soak.yml`) runs the same measurement with many more samples, and longer fuzzing, outside the merge path.
  - *It is a gate on macOS and a report on Linux.* GitHub's Linux runners are a mix of CPU models, and on the AMD ones branch-free code can measure as operand-dependent: in most runs for the `fiat` backend's field inversion on Zen 3 and Zen 4, and in some runs for single checks on each of the three backends (`CONSTANT_TIME.md` §4). A job that fails or passes according to the machine it lands on says nothing about the change under test, so the Linux jobs of `ci.yml` and `soak.yml` run without `--strict`: they print the measurement and fail only if a positive control does not leak. The macOS jobs, on one CPU model with `PSTATE.DIT` on, stay strict, and Valgrind remains the deterministic gate on Linux.
  - *Alternatives not taken:* keeping the Linux jobs of the default and `bigint` backends strict, which were clean in a first set of measurements and failed on Zen 4 runners in a second; and teaching the harness which CPU models and checks to excuse. The affected checks differed between the two sets, with the sample size and with the compiler flags, so such a list would need the same upkeep as the failures it hides.

## 10. Fuzzing on the Pinned Toolchain

- The two `cargo-fuzz` targets run for a minute each on every pull request (`scripts/fuzz-smoke.sh`) from a committed seed corpus (`fuzz/seeds/`, generated by `scripts/gen-fuzz-seeds.py`, which `--check` keeps reproducible), and for much longer in the weekly workflow, which keeps its corpus between runs.
- *No nightly toolchain:* the targets are built with the toolchain pinned in `rust-toolchain.toml`, with `RUSTC_BOOTSTRAP=1` so that it accepts the coverage flags `cargo-fuzz` passes, and with `-s none` (no sanitizer runtime). A nightly older than the crate's MSRV cannot build the crate at all, which is how the fuzzers had silently stopped being runnable. The library is `#![forbid(unsafe_code)]`, so the fuzzers look for panics and failed differential assertions, not memory errors, and lose nothing without AddressSanitizer.
- `fuzz_diff_arith` compares the active base-field backend with an independent `num-bigint` oracle on operation sequences, so it exercises the non-canonical representations of the `solinas` backend that single operations rarely reach.

## 11. `secp384k1` & `secp512k1` Default Curves and Opt-In `--features finney` (`finney384` & `finney512`)

- **`secp384k1` & `secp512k1` are the default curves:** `default = ["schnorr", "ecdh", "ellswift", "musig2"]` compiles `secp384k1` (`p = 2^384 - 25,454,517`, `y^2 = x^3 + 10`) and `secp512k1` (`p = 2^512 - 115,401,765`, `y^2 = x^3 + 3`) unconditionally (even under `--no-default-features`), skipping `src/finney{384,512}` and `src/fiat/{fp,fn}{384,512}_*.rs` unless `--features finney` is enabled. Every default protocol module (`schnorr`, `ecdh`, `ellswift`, `musig2`) uses the domain-separation tags published in `callebtc/secp384k1` and `callebtc/libsecp512k1` and is cross-checked live against those C libraries via `scripts/crosscheck-c.sh`.
- **`--features finney` reuses the entire verified/tested engine:** Enabling `--features finney` exposes `finney384` (`p = 2^384 - 225,114,369`, `y^2 = x^3 + 7`) and `finney512` (`p = 2^512 - 314,258,493`, `y^2 = x^3 + 7`) over the exact same three base-field backends (`solinas`, `bigint`, `fiat`), complete Renes-Costello-Batina formulas (`B3 = 3 * EQUATION_B`), GLV decomposition, and `#![no_std]` protocol macros, cross-checked live against `roasbeef/finneycurves` via `scripts/crosscheck-go.sh` and under Valgrind memcheck in `ctgrind/`. See [`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md).

## 12. bk383 and bk511

`--features bk` adds Brandon Black's curves from [`bip-bk-curves`](https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-curves.md) (`finneycurves::bk383`, `finneycurves::bk511`), with [`bip-bk-schnorr`](https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-schnorr.md) behind `schnorr`. They are there for comparison, and they reuse the curve engine of the other four curves (`impl_curve_ops!`).

- **The field is special-form, with hand-written limb helpers.** The backends are the same three as for the other curves: `solinas` by default on 64-bit targets, `fiat` and `bigint` Montgomery on request. The special-form field uses libbkcurves' layout, 7×55-bit limbs (last limb 53 bits) and 9×57-bit limbs (last limb 55 bits).
  - `mul` and `square` are fiat-crypto `dettman-multiplication` output (`src/fiat/bk*_fp_dettman.rs`), like the other curves'. Their output bounds are inside their input bounds, so the multiplication chains of `field_solinas` work unchanged.
  - `carry`, `add`, `sub`, `opp`, `to_bytes` and `from_bytes` are hand-written ([`src/bk_limbs.rs`](../src/bk_limbs.rs)). fiat-crypto v0.1.6 has no `unsaturated-solinas` layout that matches Dettman's for these primes. `unsaturated-solinas` puts limb `i` at bit `⌈k·i/n⌉`, which gives equal limbs plus a narrower last one only when `k` is `n·w` or `n·w − 1`. 383 and 511 are neither, for 7 and 9 limbs. Its own `carry_mul` would also need 256-bit intermediates (`fiat_*_u256`) here.
  - The only layout fiat-crypto can generate completely is 8×48 bits for bk383. It needs 64 partial products per multiplication instead of 49, and there is none for bk511. Hand-writing six linear helpers was the smaller departure.
  - The helpers keep the contract that `field_solinas` documents for fiat-crypto's: tight limbs `≤ 2^w`, loose limbs `< 2^62`, and canonical `to_bytes`. `from_bytes` also folds the spare top bit in as `c`, so `reduce_bytes` needs no separate path. Compile-time assertions check the layout and the bound on `c`.
  - They are tested against crypto-bigint and fiat-crypto Montgomery: on random and edge-case inputs, on arbitrary tight limb patterns including values in `[p, 2p)` and limbs equal to `2^w`, on the largest tight pattern, and on 2,000-step operation chains. They are not formally verified, and `verification/arithmetic.py` does not cover them.
  - Without them, bk ran on Montgomery only and was about 2× slower than secp384k1 and secp512k1. With them, the curves of each size are within 5% of each other ([`CURVE_COMPARISON.md`](CURVE_COMPARISON.md#6-performance)).
- **Reduction.** `n < p < 2^k` with one spare bit, so byte-to-field and byte-to-scalar reduction of a 48- or 64-byte value needs up to two conditional subtractions, not one. `Reduce`, `ReduceNonZero` and `reduce_bytes` loop twice, and a test checks them against the integer remainder.
- **GLV.** The basis is the one in the spec, but the rounding shift is `2^575` for bk383 and `2^767` for bk511, not the `2^576` and `2^768` of the other curves, so that `g1` and `g2` fit in 384 and 512 bits. The split is not normative, and the bounds in `src/bk*/glv.rs` hold for the shift used.
- **Encoding.** bk uses its own encoding, not SEC 1 or x-only: `x` in `L` bytes with the `y` parity in the top bit. `decode_point` clears that bit, requires a canonical `x < p`, takes the square root and selects `y` by parity. It accepts exactly one encoding per point and rejects the identity.
- **Schnorr** (`src/bk_schnorr_ops.rs`).
  - Hashing is RFC 9380 `expand_message_xmd` with SHA-256 and the spec's DSTs; the root module tests it against the RFC's test vectors.
  - Verification uses the same 4-stream GLV Strauss double multiplication as the other curves, and compares `X == x_r·Z²` before it inverts `Z` to check the parity.
  - `verify_batch` shares one doubling chain across the batch. Its batch randomizers are derived with a `BK*/batch` DST chosen here; the spec defines no batch verification.
  - The signing API mirrors the BIP-340-style curves, but auxiliary randomness is always 32 bytes, as the spec requires.
- **Not done.**
  - bk has no ECDH, ElligatorSwift or MuSig2. The drafts do not specify them.
  - bk is not in the JSON vector files, the Lean arithmetic-bounds replay (`verification/arithmetic.py`) or the constant-time harnesses.
  - Its correctness evidence is the 32 upstream vectors ([`tests/suite/bk_vectors.rs`](../tests/suite/bk_vectors.rs)), the field and scalar unit and property tests (the special-form field against bigint and fiat), and the independent parameter checks in [`verification/compare_curves.py`](../verification/compare_curves.py) and [`verification/bk_selection.py`](../verification/bk_selection.py).

## 13. The comparison harness is a separate crate

[`compare/`](../compare/) benchmarks every curve, including libsecp256k1, `k256`, `p521` and `ed448-goldilocks`, through one `Scheme` trait. It has its own `[workspace]` and is excluded from the root package, so those dependencies never enter the library's lockfile or its `cargo deny` / `cargo vet` scope. The Decaf448 Schnorr signature in `compare/src/decaf448.rs` exists only to measure Decaf448 on an equal footing. No Decaf448 Schnorr scheme has been specified, and it is not part of the library.
