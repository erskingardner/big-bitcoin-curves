# Criterion Benchmark Results

## Machine & Test Conditions

- **Hardware:** Apple M4 Max (`arm64`, 14 cores: 10 performance + 4 efficiency, 36 GiB unified memory)
- **Operating System:** macOS `27.2.1` (Build `26B131`)
- **Toolchain:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1`, Edition `2024`
- **Build Profile & Flags:** Standard Cargo `bench` (`--release`, `opt-level = 3`), `#![forbid(unsafe_code)]`, portable code generation (no `-C target-cpu=native` and no `unsafe` SIMD intrinsics)
- **Harness:** Criterion `0.7.0` (`benches/curves.rs`, 250 ms warm-up, 600 ms measurement window, 30 samples per benchmark, single-threaded sequential execution)
- **Commands:**
  ```sh
  cargo bench --bench curves -- --noplot                                                   # default backend
  RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo bench --bench curves -- --noplot
  RUSTFLAGS='--cfg finneycurves_backend="fiat"'   cargo bench --bench curves -- --noplot
  ```
- **Procedure:** All numbers on this page were recorded on 2026-12-08 in one session, on an otherwise idle machine. Five configurations were measured: the current tree on each of its three backends, and the previous revision (`00e82e2`, where `bigint` was the default and there was no `solinas` backend) on `bigint` and `fiat`. The five were run one after another, and then the whole sequence was run a second time. Each cell is the **lower** of the two Criterion point estimates. The two passes agree within 1% for 179 of 200 measurements, and within 6.6% for all of them.
- **"Before" for batch verification:** the previous revision had no batch benchmark, so the current `benches/curves.rs` was compiled against the previous library to obtain those rows.

Numbers from one laptop-class CPU are a guide to ratios, not a specification. Rerun the commands above on the hardware that matters to you.

---

## Before and After, Default Configuration

What a user who does not select a backend gets: `bigint` before, `solinas` now (on 64-bit targets).

### Finney-384 (`secp384k1`, `p = 2^384 − 225,114,369`)

| Benchmark | Before (`bigint`, the old default) | After (`solinas`, the new default) | Speedup |
|---|---:|---:|---:|
| `field/mul` | `33.58 ns` | `18.59 ns` | **1.81x** |
| `field/square` | `33.60 ns` | `9.24 ns` | **3.64x** |
| `field/invert` (constant-time) | `6.11 µs` | `5.13 µs` | **1.19x** |
| `field/sqrt` (`a^((p+1)/4)`) | `31.73 µs` | `5.02 µs` | **6.33x** |
| `scalar/mul` | `33.95 ns` | `33.52 ns` | 1.01x |
| `scalar/invert` (constant-time) | `6.12 µs` | `6.07 µs` | 1.01x |
| `scalar/split_glv` (constant-time) | `373.12 ns` | `353.56 ns` | 1.06x |
| `group/mul_base_ct` (`k · G`) | `122.60 µs` | `40.87 µs` | **3.00x** |
| `group/mul_ct_glv` (`mul_ct(&P, &k)`, projective `P`) | `210.15 µs` | `82.23 µs` | **2.56x** |
| `group/mul_ct_no_glv` (`P * k` operator) | `306.42 µs` | `109.64 µs` | **2.79x** |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | `273.92 µs` | `94.91 µs` | **2.89x** |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | `181.16 µs` | `77.31 µs` | **2.34x** |
| `group/double_mul_affine_vartime` (`a · P + b · G`, affine `P`) | `177.16 µs` | `72.00 µs` | **2.46x** |
| `schnorr/sign` (`sign_with_aux`) | `130.28 µs` | `41.83 µs` | **3.11x** |
| `schnorr/verify` | `175.12 µs` | `73.12 µs` | **2.39x** |
| `schnorr/verify_batch_4` (whole batch) | `852.97 µs` | `252.48 µs` | **3.38x** |
| `schnorr/verify_batch_16` (whole batch) | `3.32 ms` | `972.95 µs` | **3.41x** |
| `schnorr/verify_batch_64` (whole batch) | `13.19 ms` | `3.92 ms` | **3.37x** |
| `ellswift/decode` (constant-time `XSwiftEC`) | `109.27 µs` | `26.09 µs` | **4.19x** |
| `ellswift/create` (`create_from_secret_with_aux`) | `197.95 µs` | `55.94 µs` | **3.54x** |

### Finney-512 (`secp512k1` candidate, `p = 2^512 − 314,258,493`)

| Benchmark | Before (`bigint`, the old default) | After (`solinas`, the new default) | Speedup |
|---|---:|---:|---:|
| `field/mul` | `57.04 ns` | `25.16 ns` | **2.27x** |
| `field/square` | `56.40 ns` | `13.11 ns` | **4.30x** |
| `field/invert` (constant-time) | `9.72 µs` | `10.35 µs` | 0.94x |
| `field/sqrt` (`a^((p+1)/4)`) | `65.62 µs` | `10.33 µs` | **6.35x** |
| `scalar/mul` | `56.80 ns` | `56.82 ns` | 1.00x |
| `scalar/invert` (constant-time) | `9.72 µs` | `9.75 µs` | 1.00x |
| `scalar/split_glv` (constant-time) | `581.72 ns` | `568.43 ns` | 1.02x |
| `group/mul_base_ct` (`k · G`) | `239.13 µs` | `71.14 µs` | **3.36x** |
| `group/mul_ct_glv` (`mul_ct(&P, &k)`, projective `P`) | `412.72 µs` | `142.87 µs` | **2.89x** |
| `group/mul_ct_no_glv` (`P * k` operator) | `618.34 µs` | `196.81 µs` | **3.14x** |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | `558.95 µs` | `178.06 µs` | **3.14x** |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | `360.07 µs` | `140.66 µs` | **2.56x** |
| `group/double_mul_affine_vartime` (`a · P + b · G`, affine `P`) | `350.14 µs` | `126.29 µs` | **2.77x** |
| `schnorr/sign` (`sign_with_aux`) | `251.07 µs` | `72.16 µs` | **3.48x** |
| `schnorr/verify` | `342.66 µs` | `124.29 µs` | **2.76x** |
| `schnorr/verify_batch_4` (whole batch) | `1.65 ms` | `431.71 µs` | **3.81x** |
| `schnorr/verify_batch_16` (whole batch) | `6.39 ms` | `1.66 ms` | **3.85x** |
| `schnorr/verify_batch_64` (whole batch) | `25.48 ms` | `6.66 ms` | **3.82x** |
| `ellswift/decode` (constant-time `XSwiftEC`) | `217.43 µs` | `52.20 µs` | **4.17x** |
| `ellswift/create` (`create_from_secret_with_aux`) | `455.04 µs` | `109.56 µs` | **4.15x** |

---

## All Three Backends, Current Tree

The fastest backend in each row is in bold.

### Finney-384

| Benchmark | `solinas` (default) | `bigint` | `fiat` |
|---|---:|---:|---:|
| `field/mul` | **`18.59 ns`** | `33.54 ns` | `26.08 ns` |
| `field/square` | **`9.24 ns`** | `33.57 ns` | `28.14 ns` |
| `field/invert` (constant-time) | **`5.13 µs`** | `6.15 µs` | `18.98 µs` |
| `field/sqrt` (`a^((p+1)/4)`) | **`5.02 µs`** | `16.83 µs` | `14.73 µs` |
| `scalar/mul` | `33.52 ns` | `33.73 ns` | **`26.75 ns`** |
| `scalar/invert` (constant-time) | **`6.07 µs`** | `6.12 µs` | `19.63 µs` |
| `scalar/split_glv` (constant-time) | **`353.56 ns`** | `369.29 ns` | `355.71 ns` |
| `group/mul_base_ct` (`k · G`) | **`40.87 µs`** | `90.02 µs` | `85.95 µs` |
| `group/mul_ct_glv` (`mul_ct(&P, &k)`, projective `P`) | **`82.23 µs`** | `209.76 µs` | `172.39 µs` |
| `group/mul_ct_no_glv` (`P * k` operator) | **`109.64 µs`** | `304.57 µs` | `227.75 µs` |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | **`94.91 µs`** | `274.51 µs` | `199.85 µs` |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | **`77.31 µs`** | `180.94 µs` | `157.80 µs` |
| `group/double_mul_affine_vartime` (`a · P + b · G`, affine `P`) | **`72.00 µs`** | `174.28 µs` | `138.04 µs` |
| `schnorr/sign` (`sign_with_aux`) | **`41.83 µs`** | `91.20 µs` | `80.79 µs` |
| `schnorr/verify` | **`73.12 µs`** | `174.55 µs` | `138.93 µs` |
| `schnorr/verify_batch_4` (whole batch) | **`252.48 µs`** | `587.17 µs` | `472.18 µs` |
| `schnorr/verify_batch_16` (whole batch) | **`972.95 µs`** | `2.26 ms` | `1.83 ms` |
| `schnorr/verify_batch_64` (whole batch) | **`3.92 ms`** | `8.98 ms` | `7.26 ms` |
| `ellswift/decode` (constant-time `XSwiftEC`) | **`26.09 µs`** | `64.03 µs` | `83.57 µs` |
| `ellswift/create` (`create_from_secret_with_aux`) | **`55.94 µs`** | `128.24 µs` | `115.32 µs` |

### Finney-512

| Benchmark | `solinas` (default) | `bigint` | `fiat` |
|---|---:|---:|---:|
| `field/mul` | **`25.16 ns`** | `57.04 ns` | `42.01 ns` |
| `field/square` | **`13.11 ns`** | `56.65 ns` | `48.49 ns` |
| `field/invert` (constant-time) | **`10.35 µs`** | `10.42 µs` | `36.58 µs` |
| `field/sqrt` (`a^((p+1)/4)`) | **`10.33 µs`** | `34.99 µs` | `29.87 µs` |
| `scalar/mul` | `56.82 ns` | `56.76 ns` | **`42.43 ns`** |
| `scalar/invert` (constant-time) | **`9.75 µs`** | `9.76 µs` | `36.31 µs` |
| `scalar/split_glv` (constant-time) | **`568.43 ns`** | `577.82 ns` | `568.98 ns` |
| `group/mul_base_ct` (`k · G`) | **`71.14 µs`** | `171.70 µs` | `154.96 µs` |
| `group/mul_ct_glv` (`mul_ct(&P, &k)`, projective `P`) | **`142.87 µs`** | `413.50 µs` | `332.94 µs` |
| `group/mul_ct_no_glv` (`P * k` operator) | **`196.81 µs`** | `618.94 µs` | `448.51 µs` |
| `group/mul_vartime` (`P.mul_vartime(&k)`) | **`178.06 µs`** | `560.49 µs` | `406.62 µs` |
| `group/double_mul_vartime` (`a · P + b · G`, projective `P`) | **`140.66 µs`** | `360.65 µs` | `310.89 µs` |
| `group/double_mul_affine_vartime` (`a · P + b · G`, affine `P`) | **`126.29 µs`** | `350.83 µs` | `275.69 µs` |
| `schnorr/sign` (`sign_with_aux`) | **`72.16 µs`** | `172.50 µs` | `156.47 µs` |
| `schnorr/verify` | **`124.29 µs`** | `343.84 µs` | `270.42 µs` |
| `schnorr/verify_batch_4` (whole batch) | **`431.71 µs`** | `1.14 ms` | `904.22 µs` |
| `schnorr/verify_batch_16` (whole batch) | **`1.66 ms`** | `4.35 ms` | `3.48 ms` |
| `schnorr/verify_batch_64` (whole batch) | **`6.66 ms`** | `17.39 ms` | `13.80 ms` |
| `ellswift/decode` (constant-time `XSwiftEC`) | **`52.20 µs`** | `126.47 µs` | `164.50 µs` |
| `ellswift/create` (`create_from_secret_with_aux`) | **`109.56 µs`** | `285.21 µs` | `253.14 µs` |

---

## What Changed Without the New Field

The same comparison on an unchanged field backend isolates the gains that do not come from the special-form field: the addition chain for square roots, the fixed-base accumulators without per-lookup validation, `mul_ct_affine` in the protocols, and the shared doubling chain in batch verification. Rows that moved by less than 5% on both backends are omitted (field and scalar multiplication, inversion, GLV split, `mul_ct` on a projective point, the `*` operator, the variable-time multiplications, and single-signature verification).

| Benchmark | `bigint` before | `bigint` after | | `fiat` before | `fiat` after | |
|---|---:|---:|---:|---:|---:|---:|
| `finney384` `field/sqrt` | `31.73 µs` | `16.83 µs` | 1.89x | `26.37 µs` | `14.73 µs` | 1.79x |
| `finney384` `group/mul_base_ct` | `122.60 µs` | `90.02 µs` | 1.36x | `93.64 µs` | `85.95 µs` | 1.09x |
| `finney384` `schnorr/sign` | `130.28 µs` | `91.20 µs` | 1.43x | `113.81 µs` | `80.79 µs` | 1.41x |
| `finney384` `schnorr/verify_batch_4` | `852.97 µs` | `587.17 µs` | 1.45x | `687.87 µs` | `472.18 µs` | 1.46x |
| `finney384` `schnorr/verify_batch_16` | `3.32 ms` | `2.26 ms` | 1.47x | `2.69 ms` | `1.83 ms` | 1.47x |
| `finney384` `schnorr/verify_batch_64` | `13.19 ms` | `8.98 ms` | 1.47x | `10.72 ms` | `7.26 ms` | 1.48x |
| `finney384` `ellswift/decode` | `109.27 µs` | `64.03 µs` | 1.71x | `118.89 µs` | `83.57 µs` | 1.42x |
| `finney384` `ellswift/create` | `197.95 µs` | `128.24 µs` | 1.54x | `169.70 µs` | `115.32 µs` | 1.47x |
| `finney512` `field/invert` | `9.72 µs` | `10.42 µs` | 0.93x | `38.79 µs` | `36.58 µs` | 1.06x |
| `finney512` `field/sqrt` | `65.62 µs` | `34.99 µs` | 1.88x | `54.34 µs` | `29.87 µs` | 1.82x |
| `finney512` `group/mul_base_ct` | `239.13 µs` | `171.70 µs` | 1.39x | `182.14 µs` | `154.96 µs` | 1.18x |
| `finney512` `schnorr/sign` | `251.07 µs` | `172.50 µs` | 1.46x | `219.43 µs` | `156.47 µs` | 1.40x |
| `finney512` `schnorr/verify_batch_4` | `1.65 ms` | `1.14 ms` | 1.45x | `1.33 ms` | `904.22 µs` | 1.47x |
| `finney512` `schnorr/verify_batch_16` | `6.39 ms` | `4.35 ms` | 1.47x | `5.16 ms` | `3.48 ms` | 1.48x |
| `finney512` `schnorr/verify_batch_64` | `25.48 ms` | `17.39 ms` | 1.47x | `20.57 ms` | `13.80 ms` | 1.49x |
| `finney512` `ellswift/decode` | `217.43 µs` | `126.47 µs` | 1.72x | `237.74 µs` | `164.50 µs` | 1.45x |
| `finney512` `ellswift/create` | `455.04 µs` | `285.21 µs` | 1.60x | `390.58 µs` | `253.14 µs` | 1.54x |

The `field/invert` row for Finney-512 moved by 6% to 7% in opposite directions on the two backends, although the inversion code on those backends is the unchanged `primefield` one and the scalar-field inversion of the same width did not move. Read differences of that size as code-layout effects, not as changes.

---

## Batch Verification

Per-signature cost of `verify_batch` against verifying one signature at a time.

| Curve, backend | Single `verify` | Per signature in a batch of 4 | of 16 | of 64 | Batch of 64 vs single |
|---|---:|---:|---:|---:|---:|
| `finney384`, `bigint`, before | `175.12 µs` | `213.24 µs` | `207.65 µs` | `206.08 µs` | +18% |
| `finney384`, `bigint`, after | `174.55 µs` | `146.79 µs` | `141.46 µs` | `140.28 µs` | -20% |
| `finney384`, `fiat`, before | `138.91 µs` | `171.97 µs` | `167.89 µs` | `167.45 µs` | +21% |
| `finney384`, `fiat`, after | `138.93 µs` | `118.05 µs` | `114.16 µs` | `113.51 µs` | -18% |
| `finney384`, `solinas`, after | `73.12 µs` | `63.12 µs` | `60.81 µs` | `61.21 µs` | -16% |
| `finney512`, `bigint`, before | `342.66 µs` | `411.25 µs` | `399.50 µs` | `398.20 µs` | +16% |
| `finney512`, `bigint`, after | `343.84 µs` | `284.57 µs` | `272.04 µs` | `271.64 µs` | -21% |
| `finney512`, `fiat`, before | `269.98 µs` | `331.93 µs` | `322.73 µs` | `321.34 µs` | +19% |
| `finney512`, `fiat`, after | `270.42 µs` | `226.06 µs` | `217.70 µs` | `215.66 µs` | -20% |
| `finney512`, `solinas`, after | `124.29 µs` | `107.93 µs` | `103.66 µs` | `104.13 µs` | -16% |

Before, a batch cost 16% to 21% **more** per signature than single verification, because each signature was still its own two-point multiplication. Now all signatures of a group of four share one doubling chain, and a batch costs 16% to 21% **less** per signature (16% on `solinas`, 18% to 21% on the Montgomery backends).

---

## Observations

1. **The special-form field is the big lever.** `solinas` multiplies `1.8x` (Finney-384) and `2.3x` (Finney-512) faster than Montgomery multiplication on `crypto-bigint`, and squares `3.6x` / `4.3x` faster. Squarings dominate doublings, exponentiations and square roots, so the gain compounds: `2.4x` to `2.8x` on verification, `3.1x` to `3.5x` on signing, about `4.2x` on ElligatorSwift decoding.
2. **Square roots.** `x^((p+1)/4)` with a fixed addition chain needs only a few dozen multiplications on top of the squarings. On an unchanged backend that is `1.9x` faster than the generic exponentiation used before; combined with the faster squaring a square root went from `31.7 µs` to `5.0 µs` (Finney-384) and from `65.6 µs` to `10.3 µs` (Finney-512). ElligatorSwift decoding takes three of them.
3. **Fixed-base multiplication.** Skipping the per-lookup validation of table entries is worth `1.36x` on `bigint` (`122.6 µs` to `90.0 µs`) before any field speedup. Signing inherits it.
4. **Inversion.** Constant-time inversion on `solinas` is Fermat's `x^(p-2)` with a fixed chain: `5.1 µs` / `10.4 µs`, against `6.1 µs` / `9.7 µs` for `crypto-bigint`'s constant-time `safegcd` and `19 µs` / `37 µs` for the one-step-at-a-time `divstep` loop of the `fiat` backend. Scalar-field inversion is unchanged.
5. **`mul_ct` versus the `*` operator.** `mul_ct(&P, &k)` uses the endomorphism and half-length scalars; `P * k` is `primeorder`'s single-stream ladder. On `solinas`: `82.2 µs` against `109.6 µs` (Finney-384) and `142.9 µs` against `196.8 µs` (Finney-512). `mul_ct` on a projective point still pays one inversion to normalize it; `mul_ct_affine` (used by ECDH and ElligatorSwift) does not.
6. **Variable-time verification.** `double_mul_affine_vartime` computes a two-point combination in less time than the constant-time `mul_ct` computes one multiplication (`72.0 µs` against `82.2 µs` on Finney-384).
7. **512-bit against 384-bit.** On `solinas` Finney-512 costs `1.70x` to `1.74x` Finney-384 for signing, verification and scalar multiplication. A scalar is `1.33x` longer and a field multiplication costs `1.35x`.
8. **Which backend.** `solinas` is the fastest in every row that involves the base field. `fiat` remains faster than `bigint` except where inversion dominates. `bigint` is the only one for targets without 64-bit limbs.

## Headroom Not Taken

- **Lazy reduction inside the point formulas.** Every field addition is followed by a carry pass so that elements stay within tight bounds. libsecp256k1 tracks magnitudes and skips most of those passes. The generated `mul` accepts limbs up to `2^(w+1) - 2`, which is just short of an uncarried sum of two tight elements (`2^(w+1)`), so doing the same here needs either a synthesis with wider input bounds or a finer bounds argument than the one in [`PROVENANCE.md`](PROVENANCE.md).
- **Shared batch inversion across the tables of a Strauss group**, estimated at another 5% to 10% for batch verification, for several kilobytes of extra stack.
- **MuSig2 key aggregation** uses the constant-time multiplication on public keys; a variable-time multi-scalar multiplication would be faster and is what libsecp256k1 does.
- **32-bit targets** still use `bigint`; a special-form field with 32-bit limbs would need its own synthesis and its own timing evidence.
