# Constant-Time Hygiene, Machine-Code Audit & Empirical `dudect` Measurements

## Executive Summary

1. **Software / Machine-Code Constant-Time Verification (`PASS`):**
   - Disassembly of compiled `rustc 1.100.1 --release` ARM64 machine code (`objdump -d`) confirms **`0` secret-dependent conditional branches** in `split_scalar_glv`, `decompose_scalar`, `select_window_ct`, `mul_base_ct`, and `mul_ct` (the only conditional branches in `mul_base_ct` and `mul_ct` are fixed-iteration loop counters).
   - Under empirical Welch's two-sample `t`-test measurement ([`examples/ct_dudect.rs`](../examples/ct_dudect.rs), Reparaz–Balasch–Verbauwhede `dudect`, DATE 2017) on Apple M4 Max with **ARMv8.4-A Data Independent Timing enabled (`PSTATE.DIT = 1`, `--enable-dit`)**, **all 28/28 constant-time checks pass** (covering core field/scalar/GLV/group arithmetic plus `schnorr::keygen` even-vs-odd `y`, `schnorr::sign`, `ecdh::diffie_hellman`, and `ellswift::decode`, with `max |t| <= 2.92` on `bigint` and `max |t| <= 3.22` on `fiat`, well below the `4.50` threshold), while both positive `double_mul_vartime` controls trigger unmistakable leak detection (`max |t| = 301–440`).
2. **Hardware Silicon Finding (`Apple M4 Max` with `PSTATE.DIT = 0`):**
   - When `PSTATE.DIT` is left at the macOS user-space default (`0`), Apple M4 Max's hardware `64 × 64 → 128` multiplier fast-paths exact `0x0000_0000_0000_0000` word operands! Our `ct_dudect` harness directly detects this silicon behavior on zero-limb vs full-limb inputs (`~29 ns` in `bigint` `split_scalar_glv`, `max |t| = 177.2`; `~650 ns` = `0.35%` in `finney512::mul_base_ct`, `max |t| = 10.0`), while non-zero positive-vs-negative digit classes show zero leak (`max |t| <= 2.41`) even with `DIT = 0` — and enabling `PSTATE.DIT = 1` eliminates all three hardware zero-limb anomalies immediately (`max |t| <= 1.90`) with zero library code changes.
   - **Deployment Requirement on Apple Silicon (`M3`/`M4`+):** Because `#![forbid(unsafe_code)]` prevents the pure-Rust library crate from issuing `msr dit, #1` inline, callers performing secret-key operations on `aarch64` CPUs with `FEAT_DIT` should wrap signing/ECDH calls in a `PSTATE.DIT = 1` guard (matching Go 1.24's `crypto/subtle.WithDataIndependentTiming` and BoringSSL). Measurements on `x86_64` and `32-bit` targets remain recommended before production deployment.

---

## 1. Constant-Time Building Blocks & Optimization Barriers

1. **Boolean & Conditional Masks (`subtle 2.6.1` + `core::hint::black_box`):**
   - Comparisons (`ConstantTimeEq`, `ConstantTimeGreater`, `ConstantTimeLess`) and selections (`ConditionallySelectable`, `CtOption`) route through `subtle::Choice`, which places `core::hint::black_box` optimization barriers on mask bytes before bitwise selection so LLVM does not lower `conditional_select` into branch instructions.
   - In `src/curve_ops.rs` (`select_window_ct`), extracting the magnitude and sign of a signed radix-16 digit `digit in -8..=8` additionally wraps `core::hint::black_box(digit >> 7)` before computing `abs_digit = ((digit + sign_mask) ^ sign_mask) as u8`, preventing LLVM from replacing two's-complement magnitude extraction with a branch (`0` conditional branches verified in `objdump -d`).
2. **Complete Curve Formulas (`primeorder::point_arithmetic::EquationAIsZero`):**
   - Every constant-time point operation on `ProjectivePoint` uses the **complete** homogeneous projective `a = 0` formulas of Renes, Costello, and Batina (EUROCRYPT 2016, Algorithms 7–9), handling general addition, doubling, cancellation (`P + (-P) = O`), and identity (`P + O = P`) in one straight-line instruction sequence.
3. **Fixed-Iteration Modular Inversion (`safegcd` / `divstep`):**
   - **`fiat` backend:** Synthesized Bernstein–Yang `divstep` with fixed iteration count (`1,110` for 384-bit; `1,479` for 512-bit) and branchless `selectznz`.
   - **`bigint` backend:** `crypto-bigint`'s constant-time `ConstMontyForm::invert` (fixed-iteration batched 62-bit `safegcd`).

---

## 2. Empirical `dudect` Results on Apple M4 Max (`rustc 1.100.1 --release`)

Reproduce with:
```sh
# With ARMv8.4-A Data Independent Timing enabled (PSTATE.DIT = 1):
cargo run --release --example ct_dudect -- --enable-dit --strict
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo run --release --example ct_dudect -- --enable-dit --strict

# Without DIT (OS default PSTATE.DIT = 0, exposing Apple M4 zero-word multiplier shortcut):
cargo run --release --example ct_dudect
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo run --release --example ct_dudect
```

Harness design (`examples/ct_dudect.rs`):
- Precomputes 256-element Class 0 and Class 1 pools and selects `inp = black_box(pools[class][idx])` strictly **before** `Instant::now()` so zero class branching occurs inside the timed region.
- Evaluates Welford online Welch's `t`-statistics across 1 uncropped accumulator + 20 exponentially-spaced upper-tail percentile-cropped accumulators (`50% .. 99.99%`), reporting `MAX|t| = max_i |t_i|`. Pass criterion: `MAX|t| <= 4.50` (`p < 10^-5` two-sided); positive control criterion: `MAX|t| >= 15.0`.

| Operation & Input Classes | Trials | `bigint` `MAX\|t\|` (`DIT=1`) | `fiat` `MAX\|t\|` (`DIT=1`) | `bigint` `MAX\|t\|` (`DIT=0`) | `fiat` `MAX\|t\|` (`DIT=0`) | Verdict (`DIT=1`) |
|---|---:|---:|---:|---:|---:|---|
| `CONTROL_VARTIME finney384::double_mul_vartime` | 3,000 | `301.04` | `440.40` | `357.42` | `643.28` | **LEAK_DETECTED** |
| `CONTROL_VARTIME finney512::double_mul_vartime` | 3,000 | `395.82` | `406.86` | `547.41` | `334.98` | **LEAK_DETECTED** |
| `finney384::field::mul` (`x32`, small vs rand) | 20,000 | `1.99` | `1.71` | `1.13` | `1.69` | **PASS** |
| `finney384::field::mul` (`x32`, QR vs QNR) | 20,000 | `1.10` | `0.59` | `0.70` | `3.47` | **PASS** |
| `finney384::field::invert` (small vs rand) | 8,000 | `2.26` | `1.93` | `1.02` | `1.95` | **PASS** |
| `finney384::field::sqrt` (QR vs QNR) | 8,000 | `2.34` | `1.66` | `1.34` | `1.63` | **PASS** |
| `finney384::scalar::from_repr` (`x32`, `<n` vs `>=n`) | 20,000 | `2.55` | `1.78` | `1.21` | `2.14` | **PASS** |
| `finney384::scalar::invert` (small vs rand) | 8,000 | `1.26` | `1.68` | `1.60` | `1.74` | **PASS** |
| `finney384::split_scalar_glv` (`x16`, small vs rand) | 20,000 | **`1.01`** | **`2.10`** | `177.22`* | `2.41` | **PASS** |
| `finney384::split_scalar_glv` (`x16`, pos vs neg) | 20,000 | `2.20` | `1.45` | `2.00` | `1.68` | **PASS** |
| `finney384::mul_base_ct` (small vs rand) | 3,000 | `1.41` | `2.06` | `2.52` | `2.48` | **PASS** |
| `finney384::mul_base_ct` (pos vs neg digits) | 3,000 | `1.05` | `1.29` | `1.81` | `1.59` | **PASS** |
| `finney384::mul_ct` (small vs rand) | 3,000 | `1.18` | `1.86` | `2.38` | `1.03` | **PASS** |
| `finney512::field::mul` (`x32`, small vs rand) | 20,000 | `2.07` | `2.45` | `1.90` | `1.54` | **PASS** |
| `finney512::field::mul` (`x32`, QR vs QNR) | 20,000 | `2.02` | `1.55` | `1.27` | `2.26` | **PASS** |
| `finney512::field::invert` (small vs rand) | 8,000 | `1.95` | `2.36` | `1.56` | `1.88` | **PASS** |
| `finney512::field::sqrt` (QR vs QNR) | 8,000 | `1.17` | `1.19` | `1.50` | `1.38` | **PASS** |
| `finney512::scalar::from_repr` (`x32`, `<n` vs `>=n`) | 20,000 | `0.96` | `1.15` | `1.30` | `1.25` | **PASS** |
| `finney512::scalar::invert` (small vs rand) | 8,000 | `0.90` | `1.56` | `1.77` | `1.19` | **PASS** |
| `finney512::split_scalar_glv` (`x16`, small vs rand) | 20,000 | **`0.81`** | **`1.48`** | `92.49`* | `1.07` | **PASS** |
| `finney512::split_scalar_glv` (`x16`, pos vs neg) | 20,000 | `1.29` | `0.85` | `1.22` | `1.36` | **PASS** |
| `finney512::mul_base_ct` (small vs rand) | 3,000 | **`1.90`** | **`1.67`** | `9.46`* | `10.04`* | **PASS** |
| `finney512::mul_base_ct` (pos vs neg digits) | 3,000 | `2.12` | `1.20` | `2.41` | `1.42` | **PASS** |
| `finney512::mul_ct` (small vs rand) | 3,000 | `2.31` | `1.12` | `0.90` | `1.24` | **PASS** |
| `finney384::schnorr::keygen` (even vs odd `y`) | 3,000 | `0.88` | `1.80` | — | — | **PASS** |
| `finney384::schnorr::sign` (small vs rand `sk`) | 3,000 | `1.24` | `1.52` | — | — | **PASS** |
| `finney384::ecdh::diffie_hellman` (small vs rand) | 3,000 | `2.92` | `1.50` | — | — | **PASS** |
| `finney384::ellswift::decode` (`case0` vs `case2`) | 3,000 | `1.87` | `1.57` | — | — | **PASS** |
| `finney512::schnorr::keygen` (even vs odd `y`) | 3,000 | `1.12` | `1.51` | — | — | **PASS** |
| `finney512::schnorr::sign` (small vs rand `sk`) | 3,000 | `1.72` | `1.63` | — | — | **PASS** |

*\*Hardware `DIT=0` zero-word `mul`/`umulh` fast-path on Apple M4 Max (`0` conditional branches in disassembly; vanishes completely when `PSTATE.DIT = 1`).*

---

## 3. Function-by-Function Constant-Time Inventory

Identical guarantees hold for `finneycurves::finney384::*` and `finneycurves::finney512::*`.

| Function / Trait Impl | Timing Class | Mechanism |
|---|---|---|
| `FieldElement` / `Scalar`: `+`, `-`, `*`, `Neg`, `double`, `square` | **Constant-Time** | Straight-line limb carry/borrow chains + masked modulus subtraction (`crypto-bigint` or `fiat_*` + `selectznz`). |
| `FieldElement` / `Scalar`: `invert`, `BatchInvert` | **Constant-Time** | Fixed-iteration Bernstein–Yang `safegcd` / `divstep`; `0` masks `CtOption::none()` without early exit. |
| `FieldElement::sqrt` | **Constant-Time** | Fixed-schedule exponentiation by public `(p + 1) / 4` + `cand.square().ct_eq(self)`. |
| `from_bytes`, `from_repr`, `to_bytes`, `to_repr` | **Constant-Time** | Fixed-width big-endian conversion + CT `borrowing_sub` canonical bounds check. |
| `Scalar::is_high`, `Reduce`, `ReduceNonZero` | **Constant-Time** | Limb-wise `ct_gt(&(n >> 1))` and single `borrowing_sub` + `conditional_select`. |
| `split_scalar_glv` | **Constant-Time** | Straight-line `widening_mul` (`G1`, `G2`), constant-offset shifts, CT `Scalar` ops, and `is_high` + `conditional_select` sign extraction (`0` conditional branches). |
| `ProjectivePoint` `+`, `-`, `double`, `to_affine`, `is_on_curve`, `endomorphism_*` | **Constant-Time** | Complete RCB `EquationAIsZero` formulas, unconditional `Z.invert()` + `ConditionallySelectable`. |
| `mul_base_ct` | **Constant-Time** | Fixed-length signed radix-16 digits, unconditional 8-entry linear window scan (`black_box` sign mask + `subtle`), 8 projective accumulators + 7 fixed 4-doubling Horner steps. |
| `mul_ct` | **Constant-Time** | CT `decompose_scalar`, `ConditionallySelectable` sign folding into `P` and `phi(P)`, two 8-point `LookupTable`s, fixed `48` / `64` 4-doubling complete RCB rounds. |
| `encode_compressed`, `decode_compressed`, `encode_xonly`, `decode_xonly`, `from_sec1_point` | **Constant-Time** | `u8::ct_eq` tag checks, CT `from_bytes` + `sqrt` + parity `ConditionallySelectable` (note `Sec1Point` branches only on public slice length). |
| `schnorr::SigningKey`: `from_bytes`, `sign_with_aux`, `sign_deterministic`, `tweak_add` | **Constant-Time** | CT `mul_base_ct`, `ConditionallySelectable` even-`y` negation of `d'` and `k`, `SHA-384`/`SHA-512` straight-line compression, and `ZeroizeOnDrop`. (`sign_with_aux_verified` / `RandomizedSigner` append public-output signature verification.) |
| `ecdh`: `diffie_hellman_point`, `diffie_hellman` | **Constant-Time** | Substitutes `GENERATOR` via `ConditionallySelectable` on `IDENTITY` input, runs CT `mul_ct` + `to_affine`, and masks return via `CtOption`. |
| `ellswift`: `EllSwiftPubKey::decode_xonly`, `decode_point`, `ecdh_xonly_raw`, `bip324_ecdh_xonly` | **Constant-Time** | CT `reduce_bytes`, masked `0` / degenerate `u³ + t² + 7 == 0` adjustments, simultaneous CT `invert`, unconditional 3-candidate `lift_even_ct` + reverse-priority `ConditionallySelectable`. |
| `musig2`: `nonce_gen_*`, `Session::sign` (secret scalar/nonce path) | **Constant-Time (Secret Path)** | CT `mul_base_ct`, `ConditionallySelectable` parity adjustments on `k_1, k_2, d`, `ZeroizeOnDrop` non-`Clone` `SecNonce`, followed by public-output `partial_sig_verify` fault check. |
| `from_hex_vartime` (`const fn`) | **Variable-Time (Compile-Time Constants Only)** | Used solely for public curve parameter constants. |
| **`double_mul_vartime`**, `schnorr::VerifyingKey::verify`, `verify_batch`, `ellswift::xswiftec_inv`, `musig2::partial_sig_verify` | **VARIABLE-TIME (Public Inputs Only!)** | Branches on public w-NAF digits, odd-table indices, Jacobian `X == r · Z²` fast reject, and public `XSwiftECInv` rejection sampling (after secret seed is finalized/zeroized). **Never pass secret scalars to variable-time verification routines.** |
