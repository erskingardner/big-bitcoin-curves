# Criterion Benchmark Results

## Machine & Test Conditions

- **Hardware:** Apple M4 Max (`arm64`, 14 cores: 10 performance + 4 efficiency, 36 GiB unified memory)
- **Operating System:** macOS `27.2.1` (Build `26B131`)
- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`, Edition `2024`
- **Build Profile & Flags:** Standard Cargo `bench` (`--release`, `opt-level = 3`), `#![forbid(unsafe_code)]`, portable code generation (no `-C target-cpu=native` and no `unsafe` SIMD intrinsics)
- **Harness:** Criterion `0.7.0` (`benches/curves.rs`, 250 ms warm-up, 600 ms measurement window, 30 samples per benchmark, single-threaded sequential execution)
- **Commands:**
  ```sh
  cargo bench --bench curves -- --noplot
  RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo bench --bench curves -- --noplot
  ```

---

## Finney-384 (`secp384k1`, `p = 2^384 − 225,114,369`)

| Benchmark | `bigint` Backend (mean) | `fiat` Backend (mean) | `fiat` vs `bigint` |
|---|---:|---:|---:|
| `field/mul` | `34.55 ns` | `26.21 ns` | **−24.1%** |
| `field/square` | `33.70 ns` | `28.23 ns` | **−16.2%** |
| `field/invert` (CT `safegcd`) | `6.19 µs` | `19.26 µs` | +211.1% |
| `field/sqrt` (`a^((p+1)/4)`) | `32.39 µs` | `26.81 µs` | **−17.2%** |
| `scalar/mul` | `34.05 ns` | `26.96 ns` | **−20.8%** |
| `scalar/invert` (CT `safegcd`) | `6.34 µs` | `20.04 µs` | +216.1% |
| `scalar/split_glv` (CT) | `367.83 ns` | `368.71 ns` | +0.2% |
| `group/mul_base_ct` (`k · G`) | `122.47 µs` | `94.72 µs` | **−22.7%** |
| `group/mul_ct_glv` (`k · P`, 2-stream GLV) | `211.01 µs` | `176.08 µs` | **−16.6%** |
| `group/mul_ct_no_glv` (`P * k`, 1-stream) | `305.76 µs` | `229.39 µs` | **−25.0%** |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | `276.01 µs` | `203.47 µs` | **−26.3%** |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | `182.90 µs` | `158.28 µs` | **−13.5%** |
| `group/double_mul_affine_vartime` (`a · P_aff + b · G`, affine `P`) | `175.95 µs` | `139.17 µs` | **−20.9%** |
| `schnorr/sign` (CT `sign_with_aux`, `SHA-384`) | `130.22 µs` | `114.19 µs` | **−12.3%** |
| `schnorr/verify` (Jacobian `X == r · Z²` + `SHA-384`) | `174.16 µs` | `139.24 µs` | **−20.1%** |
| `ellswift/decode` (CT `XSwiftEC`: 2 CT `inv` + 3 CT `sqrt`) | `109.30 µs` | `118.04 µs` | +8.0% |
| `ellswift/create` (`create_from_secret_with_aux`) | `198.40 µs` | `172.78 µs` | **−12.9%** |

---

## Finney-512 (`secp512k1` candidate, `p = 2^512 − 314,258,493`)

| Benchmark | `bigint` Backend (mean) | `fiat` Backend (mean) | `fiat` vs `bigint` |
|---|---:|---:|---:|
| `field/mul` | `57.49 ns` | `42.41 ns` | **−26.2%** |
| `field/square` | `56.55 ns` | `48.68 ns` | **−13.9%** |
| `field/invert` (CT `safegcd`) | `9.73 µs` | `37.01 µs` | +280.4% |
| `field/sqrt` (`a^((p+1)/4)`) | `66.69 µs` | `54.88 µs` | **−17.7%** |
| `scalar/mul` | `57.65 ns` | `43.34 ns` | **−24.8%** |
| `scalar/invert` (CT `safegcd`) | `9.83 µs` | `37.07 µs` | +277.1% |
| `scalar/split_glv` (CT) | `583.16 ns` | `575.93 ns` | −1.2% |
| `group/mul_base_ct` (`k · G`) | `243.68 µs` | `184.97 µs` | **−24.1%** |
| `group/mul_ct_glv` (`k · P`, 2-stream GLV) | `415.53 µs` | `337.82 µs` | **−18.7%** |
| `group/mul_ct_no_glv` (`P * k`, 1-stream) | `613.35 µs` | `453.58 µs` | **−26.0%** |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | `563.65 µs` | `406.16 µs` | **−27.9%** |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | `364.80 µs` | `314.01 µs` | **−13.9%** |
| `group/double_mul_affine_vartime` (`a · P_aff + b · G`, affine `P`) | `352.23 µs` | `277.76 µs` | **−21.1%** |
| `schnorr/sign` (CT `sign_with_aux`, `SHA-512`) | `253.66 µs` | `220.79 µs` | **−13.0%** |
| `schnorr/verify` (Jacobian `X == r · Z²` + `SHA-512`) | `344.00 µs` | `270.43 µs` | **−21.4%** |
| `ellswift/decode` (CT `XSwiftEC`: 2 CT `inv` + 3 CT `sqrt`) | `217.89 µs` | `240.90 µs` | +10.6% |
| `ellswift/create` (`create_from_secret_with_aux`) | `460.21 µs` | `393.98 µs` | **−14.4%** |

---

## Observations

1. **`fiat` vs `bigint` trade-off:** Unrolled `fiat-crypto` `word-by-word-montgomery` multiplication and squaring outperform generic `crypto-bigint` Montgomery loops by **14%–26%**, carrying directly into **17%–26% faster** scalar multiplications across both curves. Conversely, `crypto-bigint` inversion is **3.1×–3.8× faster** than `primefield::fiat_monty_field_arithmetic!`'s `invert`, because `crypto-bigint` batches 62 `divsteps` into word-sized `2×2` transition matrices (`jumpdivsteps`), whereas `fiat_monty_field_arithmetic!` executes `1,110` / `1,479` full multi-limb `fiat_*_divstep` iterations one step at a time.
2. **GLV Speedups:**
   - Constant-time `mul_ct` (`2`-stream GLV) cuts single-stream constant-time variable-base multiplication from `305.8 µs → 211.0 µs` (`bigint`, **1.45×**) and `229.4 µs → 176.1 µs` (`fiat`, **1.30×**) on Finney-384, and from `613.4 µs → 415.5 µs` (`bigint`, **1.48×**) and `453.6 µs → 337.8 µs` (`fiat`, **1.34×**) on Finney-512 (note `endomorphism_projective` pays one CT affine normalization `invert`, which costs `19 µs` / `37 µs` under `fiat`).
   - Variable-time `double_mul_affine_vartime` (`a · P_aff + b · G` via 4-stream GLV + width-5 w-NAF + compile-time `G`/`φ(G)` affine odd tables + 1-inversion batch-normalized `P`/`φ(P)` affine odd tables + `2M + 5S` / `8M + 3S` Jacobian Strauss doubling) computes a **two-point linear combination 1.46× faster than a single non-GLV `P.mul_vartime(&k)`** (`139.2 µs` vs `203.5 µs` on Finney-384 `fiat`; `277.8 µs` vs `406.2 µs` on Finney-512 `fiat`), cutting the earlier complete-RCB projective verification loop (`198.8 µs` / `393.1 µs`) by **30%**. When `P` starts unnormalized (`double_mul_vartime`), `p.to_affine()` adds one base-field normalization (`158.3 µs` / `314.0 µs` on `fiat`; `182.9 µs` / `364.8 µs` on `bigint`).
3. **Protocol Layer (`schnorr` & `ellswift`) Efficiency:**
   - **Zero-overhead Schnorr verification:** Full end-to-end `schnorr/verify` (`139.24 µs` on Finney-384 `fiat`; `270.43 µs` on Finney-512 `fiat`, including `SHA-384`/`SHA-512` challenge hashing and scalar reduction) matches or beats raw `double_mul_affine_vartime` (`139.17 µs` / `277.76 µs`) because `VerifyingKey` caches the validated even-`y` affine point + `x_bytes` and `verify_schnorr_lincomb_vartime` checks `R.X == r · R.Z²` directly in `VartimeJac` (requiring **zero final inversions** on invalid signatures and skipping redundant `AffinePoint::from_coordinates` re-validation on valid ones).
   - **Constant-time `ellswift/decode`:** Evaluates 3 constant-time square roots (`3 × 26.8 µs` / `3 × 54.9 µs`) plus 2 constant-time inversions (`2 × 6.2 µs` on `bigint` vs `2 × 19.3 µs` on `fiat`), making `bigint` slightly faster for pure `XSwiftEC` decoding (`109.3 µs` vs `118.0 µs` on Finney-384; `217.9 µs` vs `240.9 µs` on Finney-512) while `fiat` leads on `ellswift/create` (`172.8 µs` vs `198.4 µs`; `394.0 µs` vs `460.2 µs`).
4. **512-bit / 384-bit Scaling Ratio:** Under `fiat`, Finney-512 costs **1.93×** Finney-384 for `schnorr/sign` (`220.8 µs` vs `114.2 µs`), **1.94×** for `schnorr/verify` (`270.4 µs` vs `139.2 µs`), **1.95×** for `mul_base_ct` (`185.0 µs` vs `94.7 µs`), and **1.92×** for `mul_ct_glv` (`337.8 µs` vs `176.1 µs`).
5. **Further Optimization Headroom:** All field arithmetic remains 100% safe portable Montgomery arithmetic (`#![forbid(unsafe_code)]`, `word-by-word-montgomery`). Specializing pseudo-Mersenne `2^k − c` reduction for `F_p` and batching `divsteps` inside the `fiat` backend's `invert` remain the largest remaining pure-arithmetic speedups.
