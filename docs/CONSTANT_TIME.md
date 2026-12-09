# Constant-Time Behaviour

What the crate claims about secret-dependent execution, which checks back the claim, what they found, and what they cannot see.

## Summary

- **The claim.** Code that handles secret keys, nonces and shared secrets executes no branch and makes no memory access whose direction or address depends on those secrets. The exceptions are the *declassification points* listed in [§3](#3-declassification-points): places where a value that is public by design (a validity flag, a public key, a public nonce) is branched on although it was computed from a secret.
- **Deterministic check: Valgrind memcheck.** [`scripts/ctgrind.sh`](../scripts/ctgrind.sh) runs the compiled library with its secret inputs marked *undefined*; memcheck then reports every conditional jump and every memory access that depends on them. This is the technique of libsecp256k1's `ctime_tests`. Result: **194 checks per backend, no report, on each of the three backends, for both `aarch64` and `x86_64` builds**, with all three positive controls reported. CI runs it for every backend on every change. ([§2](#2-the-valgrind-check))
- **Statistical timing check.** The strict harness compares two input classes with Welch's t-test, including effects from operand-dependent instruction timing. On Apple M4 Max with DIT enabled, all 37 operations on each backend passed and both positive controls were detected. [Harness](../examples/ct_dudect.rs)
- **Hardware caveat (Apple Silicon).** With `PSTATE.DIT` left at the operating-system default of `0`, the same binaries show a large, reproducible timing difference between small and random scalars in `split_scalar_glv` on the `solinas` and `bigint` backends. Memcheck finds no secret-dependent branch there, and the difference disappears when `PSTATE.DIT = 1` is set, with no change to the code. Callers that handle secrets on CPUs with `FEAT_DIT` should enable it; a `#![forbid(unsafe_code)]` library cannot. ([§4](#4-timing-measurements-dudect))
- **Neither check is a proof**, and some protocol functions are covered only through their building blocks. [§7](#7-limits) says exactly what is not covered.

---

## 1. Scope

**Secret:** secret keys; nonces and the auxiliary randomness they are derived from; every scalar derived from those; ECDH shared points; hash states that have absorbed any of the above.

**Public:** messages, public keys, signatures, public nonces, tweaks, lengths, and the outcome of validity checks.

**Variable-time on purpose, public inputs only:** signature verification (`verify`, `verify_batch`, `musig2::partial_sig_verify`), `double_mul_vartime`, `double_mul_affine_vartime`, `ProjectivePoint::mul_vartime`, `invert_vartime`, and ElligatorSwift *encoding* (`xswiftec_inv` rejection sampling on a public `x`). Never pass a secret scalar to these.

The threat model is a remote or co-located attacker who observes execution time or cache behaviour. Power analysis, electromagnetic emanation and fault injection are out of scope (the opt-in `sign_with_aux_verified` / `Session::sign_verified` exist for the last).

---

## 2. The Valgrind Check

### How it works

Memcheck tracks, bit by bit, which data is *undefined*, and reports when undefined data decides a conditional jump or forms a memory address. Mark a secret as undefined, run the operation, mark the outputs as defined again: any report in between is a secret-dependent branch or table index in the machine code that actually ships. Conditional *moves* and masked selections are not reported, which is correct: they are data flow, not control flow.

The harness is its own crate, [`ctgrind/`](../ctgrind/src/main.rs), and issues the memcheck client requests itself, so the library needs no hooks and stays `#![forbid(unsafe_code)]`. Three properties keep it honest:

- **Every check runs twice**, first on public inputs and then on secret copies, and the two results must be byte-identical. A check cannot pass by not running, or by running on different data.
- **Positive controls must be reported.** A loop bounded by a secret byte, and `double_mul_vartime` on a secret scalar (once per curve), must each produce memcheck reports, otherwise the run fails. This proves the instrumentation is live in that very process.
- **Not running under Valgrind is an error** (exit status 3), not a silent pass.

### Running it

```sh
./scripts/ctgrind.sh                    # Linux (x86_64 or aarch64) with valgrind installed
./scripts/ctgrind.sh --docker           # anywhere with Docker, e.g. macOS
./scripts/ctgrind.sh --filter mul_base  # only the checks whose name contains the text

RUSTFLAGS='--cfg finneycurves_backend="bigint"' ./scripts/ctgrind.sh
RUSTFLAGS='--cfg finneycurves_backend="fiat"'   ./scripts/ctgrind.sh
```

Exit status: `0` every check clean and every control reported; `1` a leak or a silent control; `2` usage or environment problem; `3` not running under Valgrind.

### What is checked

97 checks per curve, 194 per run. "Scalars" below means each of nine values: two random ones, `0`, `1`, `n - 1`, a small one, one whose signed radix-16 digits are all positive, one whose digits are all negative, and `lambda`.

| Area | Operations (secret operands) | Checks per curve |
|---|---|---:|
| Base field | `+`, `-`, negation, doubling; `*`, squaring; `is_zero`, `is_odd`, `ct_eq`, `conditional_select`; `invert` and canonical encoding for a random element, `0`, `1`, `p - 1`; `sqrt` of a square, a non-square, `0`; `from_repr` and `reduce_bytes` of a value below `p`, a value `>= p`, `0` | 17 |
| Scalar field | `+`, `-`, negation, `*`, squaring, `is_zero`, `ct_eq`; `from_repr` and `Reduce` of a value below `n`, a value `>= n`, `0`; `invert` and `split_scalar_glv` for each of the scalars | 22 |
| Group | `mul_base_ct_affine`, `mul_base_ct`, `mul_ct`, `mul_ct_affine` for each of the scalars; `mul_ct` and `mul_ct_affine` on the identity point; the generic `ProjectivePoint * Scalar` operator on a random point and on the generator | 40 |
| Protocols | for a random and a small secret key: `ecdh::diffie_hellman_point`, `ecdh::diffie_hellman`, `schnorr::SigningKey::from`, Schnorr signing with the key *and* the auxiliary randomness secret, `ellswift::ecdh_xonly_raw`, `ellswift::bip324_ecdh_xonly` (both directions); `NonZeroScalar::from_repr` of three byte strings; `ellswift` `decode_xonly` of a secret encoding (random, `u = t = 0`, `u, t >= p`) | 18 |

### Valgrind results

| Target | Backend | Checks | Clean | Positive controls reported | memcheck reports, all inside the controls |
|---|---|---:|---:|---:|---|
| `aarch64` Linux | `solinas` (default) | 194 | 194 | 3/3 | 14 + 2470 + 3304 = 5788 |
| `aarch64` Linux | `bigint` | 194 | 194 | 3/3 | 14 + 2403 + 3213 = 5630 |
| `aarch64` Linux | `fiat` | 194 | 194 | 3/3 | 14 + 2403 + 3213 = 5630 |
| `x86_64` Linux | `solinas` (default) | 194 | 194 | 3/3 | 14 + 2341 + 3304 = 5659 |
| `x86_64` Linux | `bigint` | 194 | 194 | 3/3 | 14 + 2403 + 3213 = 5630 |
| `x86_64` Linux | `fiat` | 194 | 194 | 3/3 | 14 + 2403 + 3213 = 5630 |

Recorded in Docker (`rust:1.100-slim`, `rustc 1.100.1`, `--release`, Valgrind `3.24.0`) on an Apple M4 Max: the `aarch64` container runs natively, the `x86_64` container runs under the host's binary translation, so in both cases memcheck analyses the machine code of that target. Every memcheck report of every run falls inside a positive control. CI repeats the check on GitHub's `x86_64` Linux runners for each backend.

### The check is sensitive

While the harness was being written, Schnorr signing was first tested through its `Result`-returning method. Memcheck reported **exactly one** conditional jump, at the conversion of the internal `CtOption<Signature>` into an `Option` (the branch on "was the nonce zero?"), and nothing else in the whole signing path. That one branch is a declassification point (§3), so signing was restructured around a branch-free core, `sign_multipart_with_aux_ct`, which is what the check now exercises with a fully secret key and auxiliary randomness.

### What memcheck cannot see

- **Instruction latency.** A multiplier that finishes early on small operands is invisible to it. That is what §4 measures.
- **Other builds.** The verdict is about one compiled binary: this compiler version, optimization level, target and backend. A different compiler may compile a masked selection into a branch. This is why the check runs in CI rather than being quoted from a past run.
- **Code it does not execute.** Only the operations and inputs listed above run under it. The checked functions have no secret-dependent control flow, so one execution covers all of their paths, but a function that is not in the table is not covered.
- **Functions with a declassification point inside.** See §3.

---

## 3. Declassification Points

These are all the places where the library branches on a value derived from a secret. In each case the value is public by design.

libsecp256k1 has the same kind of points. Where the branch is inside its library it calls `secp256k1_declassify` (key-pair validity, the result of a tweak, the public nonce point, the public key compared in MuSig2 signing, the ElligatorSwift hash state); where a flag is returned to the caller, its test declassifies the return value. This crate has no hooks (they would need `unsafe`), so the functions below cannot be run under the check as a whole. Their building blocks (field and scalar arithmetic, `mul_base_ct_affine`, `mul_ct_affine`, the signing core) are all in the table of §2, and the last column names the branch-free alternative where one exists.

| Where | Branch on | What an observer learns | Branch-free alternative |
|---|---|---|---|
| `schnorr::SigningKey::from_bytes` / `from_slice`, `musig2` secret-key parsing | whether the bytes are a valid scalar (`1 <= d < n`) | That an invalid key was supplied. Nothing about a valid key. | `NonZeroScalar::from_repr` (a `CtOption`), then `SigningKey::from` |
| `SigningKey::sign*` (the `Result`-returning methods) | whether the derived nonce is zero | An event of probability about `2^-384` / `2^-512`. | `sign_multipart_with_aux_ct` returns the same flag in a `CtOption` |
| `SigningKey::tweak_add` | whether `d + tweak == 0 (mod n)` | That the tweak is the negation of the key, which the caller is told anyway: it is the error case. | none |
| `ecdh::diffie_hellman_custom` | whether the shared point is the identity | Nothing: it cannot happen for a non-zero scalar and a validated point on a prime-order curve. | `diffie_hellman`, `diffie_hellman_point` (`CtOption`) |
| `ellswift::EllSwiftPubKey::decode_point` | the validity of the decoded point (the crate's one `expect`) | Nothing: `XSwiftEC` always yields a point, so the branch always goes the same way. Only relevant if the encoding itself is secret. | `decode_xonly` |
| `musig2::nonce_gen*`, `deterministic_sign` | whether a derived nonce is zero; the encodings of the public nonce points | A negligible-probability event; the nonce points are published. | none |
| `musig2::Session::sign`, `sign_verified`, `deterministic_sign` | whether the public key computed from the secret key equals the one stored in the `SecNonce`, and its position in the key list | Whether the caller passed the right key. The public key is public. | none |
| `ellswift::EllSwiftPubKey::create_from_secret*` | rejection sampling driven by a hash that absorbed the secret key | How many candidates were rejected before the returned encoding. The accepted candidate is published; libsecp256k1 declassifies the same hash state. | none |

The timing harness measures both widths through MuSig2 nonce generation, stateful partial signing, ElligatorSwift secret-key creation, and raw ElligatorSwift ECDH. Each signing sample consumes a fresh nonce and prepares its public session before the clock starts. ElligatorSwift creation receives fresh auxiliary bytes for every sample so a class does not repeat a fixed set of rejection counts. Valgrind coverage of the functions with internal declassification points is still limited to their constituent operations.

---

## 4. Timing Measurements (`dudect`)

### How it works

For each operation the harness prepares two pools of 256 inputs (the two *classes*: for example small scalars versus random ones), then repeatedly picks a class at random, picks an input from its pool, and times one execution. The class and input are chosen before the clock starts. Welch's t-statistic is computed over all samples and over 20 subsets that discard the slowest samples (thresholds from the 29th to the 99.9th percentile), and the largest absolute value, `MAX|t|`, is reported. A check passes at `MAX|t| <= 4.5`, the conventional `dudect` threshold. Two positive controls (`double_mul_vartime` on scalars of different size) must exceed `15`.

It is a statistical test on a noisy quantity. A clean run is evidence that no leak of the size the sample can resolve exists between those two classes; it says nothing about other input classes.

The uncropped sample needs at least 30 observations in each class. An inconclusive result fails the strict gate after its configured retries. A cropped subset with insufficient observations is skipped. Equal constant samples score zero, while different constant durations give an infinite absolute score. On AArch64 the harness checks `FEAT_DIT` before accessing the register and reports the measured state.

```sh
# as gated in CI (PSTATE.DIT = 1 on AArch64):
cargo run --release --example ct_dudect -- --enable-dit --scale 4 --strict --retries 2
RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo run --release --example ct_dudect -- --enable-dit --scale 4 --strict --retries 2
RUSTFLAGS='--cfg finneycurves_backend="fiat"'   cargo run --release --example ct_dudect -- --enable-dit --scale 4 --strict --retries 2

# Omitting --enable-dit preserves the current thread's DIT state.
```

`--strict` makes any check over the threshold a failure. `--retries 2` re-measures such a check up to two more times, each time with fresh inputs and twice the samples, and fails only if **every** measurement is over the threshold: a real leak grows with the sample size and reproduces, a scheduling artifact does not. `--scale` multiplies the sample counts.

### Results

The tables below record the earlier 28-operation comparison with DIT on and off on Apple M4 Max, macOS, `rustc 1.100.1 --release`, `--scale 4 --retries 2`, one run per column. Cells are `MAX|t|` of the final measurement. † = over the threshold in the first measurement and within it when re-measured. **Bold** = over the threshold in all three measurements.

| Backend | DIT | Checks within `4.50` | Largest `MAX\|t\|` among checks | Passed only when re-measured | Controls (`MAX\|t\|`, must exceed `15`) |
|---|---|---:|---:|---:|---|
| `solinas` | on | 28/28 | `2.78` | 0 | `1112`, `1079` |
| `bigint` | on | 28/28 | `4.16` | 0 | `874`, `1160` |
| `fiat` | on | 28/28 | `3.06` | 0 | `976`, `1040` |
| `solinas` | off | 26/28 | `1028.79` | 0 | `1026`, `945` |
| `bigint` | off | 25/28 | `876.57` | 0 | `896`, `1231` |
| `fiat` | off | 28/28 | `3.05` | 0 | `960`, `940` |

| Operation (input classes) | Trials | `solinas` DIT on | `bigint` DIT on | `fiat` DIT on | `solinas` DIT off | `bigint` DIT off | `fiat` DIT off |
|---|---:|---:|---:|---:|---:|---:|---:|
| control: `finney384::double_mul_vartime` | 12,000 | `1112.29` | `874.01` | `975.97` | `1025.92` | `896.10` | `960.09` |
| control: `finney512::double_mul_vartime` | 12,000 | `1078.67` | `1160.18` | `1039.59` | `944.63` | `1231.00` | `940.01` |
| `finney384::field::mul` (x32 chain, small vs rand) | 80,000 | `1.86` | `2.61` | `1.90` | `1.23` | `1.93` | `1.53` |
| `finney384::field::mul` (x32 chain, QR vs QNR) | 80,000 | `0.61` | `0.73` | `1.92` | `1.92` | `1.51` | `3.05` |
| `finney384::field::invert` (small vs rand) | 32,000 | `1.30` | `1.44` | `2.23` | `1.10` | `1.56` | `1.35` |
| `finney384::field::sqrt` (QR vs QNR) | 32,000 | `1.29` | `1.92` | `2.32` | `2.30` | `1.74` | `2.22` |
| `finney384::scalar::from_repr` (x32 &lt;n vs &gt;=n) | 80,000 | `0.49` | `0.61` | `1.91` | `1.34` | `1.73` | `1.20` |
| `finney384::scalar::invert` (small vs rand) | 32,000 | `0.72` | `4.16` | `1.14` | `1.35` | `1.04` | `2.07` |
| `finney384::split_scalar_glv` (x16, small vs rand) | 80,000 | `1.87` | `1.11` | `1.50` | **`1028.79`** | **`876.57`** | `0.86` |
| `finney384::split_scalar_glv` (x16, pos vs neg) | 80,000 | `1.43` | `2.75` | `3.06` | `1.90` | `1.49` | `0.61` |
| `finney384::mul_base_ct` (small vs rand) | 12,000 | `1.66` | `1.40` | `1.92` | `2.57` | `1.44` | `1.91` |
| `finney384::mul_base_ct` (pos vs neg digits) | 12,000 | `2.15` | `1.13` | `1.08` | `1.22` | `1.77` | `1.08` |
| `finney384::mul_ct` (small vs rand) | 12,000 | `1.58` | `1.85` | `1.90` | `1.45` | `1.87` | `1.52` |
| `finney512::field::mul` (x32 chain, small vs rand) | 80,000 | `0.97` | `2.83` | `1.88` | `0.69` | `3.79` | `2.13` |
| `finney512::field::mul` (x32 chain, QR vs QNR) | 80,000 | `2.40` | `1.59` | `2.63` | `0.48` | `1.31` | `1.17` |
| `finney512::field::invert` (small vs rand) | 32,000 | `1.61` | `1.32` | `1.70` | `1.85` | `1.38` | `0.60` |
| `finney512::field::sqrt` (QR vs QNR) | 32,000 | `0.86` | `0.72` | `1.48` | `0.88` | `2.56` | `1.26` |
| `finney512::scalar::from_repr` (x32 &lt;n vs &gt;=n) | 80,000 | `1.94` | `1.05` | `1.08` | `0.82` | `1.78` | `1.73` |
| `finney512::scalar::invert` (small vs rand) | 32,000 | `1.56` | `1.17` | `1.52` | `1.04` | `0.78` | `2.20` |
| `finney512::split_scalar_glv` (x16, small vs rand) | 80,000 | `2.78` | `1.71` | `2.77` | **`350.14`** | **`403.46`** | `1.66` |
| `finney512::split_scalar_glv` (x16, pos vs neg) | 80,000 | `2.63` | `1.86` | `2.52` | `1.49` | `0.62` | `1.06` |
| `finney512::mul_base_ct` (small vs rand) | 12,000 | `2.38` | `2.01` | `0.94` | `2.29` | `3.43` | `2.14` |
| `finney512::mul_base_ct` (pos vs neg digits) | 12,000 | `1.83` | `2.48` | `2.01` | `2.27` | `1.25` | `2.07` |
| `finney512::mul_ct` (small vs rand) | 12,000 | `1.05` | `2.25` | `1.94` | `1.76` | **`12.59`** | `1.91` |
| `finney384::schnorr::keygen` (even vs odd y) | 12,000 | `1.72` | `2.23` | `1.70` | `1.90` | `1.51` | `1.49` |
| `finney384::schnorr::sign` (small vs rand sk) | 12,000 | `1.17` | `0.78` | `1.52` | `0.78` | `1.77` | `1.44` |
| `finney384::ecdh::diffie_hellman` (small vs rand) | 12,000 | `1.74` | `1.88` | `1.63` | `1.41` | `2.50` | `1.04` |
| `finney384::ellswift::decode` (case0 vs case2) | 12,000 | `1.41` | `1.25` | `0.93` | `2.30` | `1.52` | `1.22` |
| `finney512::schnorr::keygen` (even vs odd y) | 12,000 | `1.11` | `1.78` | `1.80` | `2.50` | `1.65` | `1.12` |
| `finney512::schnorr::sign` (small vs rand sk) | 12,000 | `2.48` | `1.26` | `1.02` | `1.40` | `1.54` | `2.27` |

### What the DIT-off columns show

With data-independent timing enabled, every check on every backend is within the threshold in its first measurement.

With `PSTATE.DIT = 0`, which is what a macOS process gets unless it asks otherwise:

- `split_scalar_glv` is measurably faster for small scalars than for random ones on the `solinas` and `bigint` backends: about 27 to 29 ns per call on Finney-384 (roughly 8% of the call) and 17 ns on Finney-512. The difference reproduced in all three measurements, the last with 320,000 samples.
- Finney-512 `mul_ct` shows a far smaller difference between the same two classes on `bigint`.
- The `fiat` backend shows nothing.

Memcheck reported no secret-dependent branch or memory access in these compiled `split_scalar_glv` paths. The two affected backends share their scalar field implementation. Setting `PSTATE.DIT = 1` removed the measured difference in the same binaries. These observations are consistent with operand-dependent instruction latency on the tested processor.

What it means in practice:

- A uniformly sampled 64-bit word is zero with probability `2^-64`. The timing run measured small and random scalar classes. Leakage for other operand distributions remains unquantified.
- The measurement compares two input classes. It does not show that small values are the only operand pattern the CPU treats differently, which is the reason to enable DIT rather than to reason about which inputs are safe.
- **Recommendation:** on AArch64 CPUs that implement `FEAT_DIT` (Apple silicon among them), set `PSTATE.DIT = 1` around secret-key operations. The library is `#![forbid(unsafe_code)]` and cannot execute `msr dit, #1` itself; `set_arm64_dit` in [`examples/ct_dudect.rs`](../examples/ct_dudect.rs) shows the sequence. On x86 the corresponding mode (`DOITM`) can only be enabled by the operating system.
- Enabling DIT costs some speed, because it turns those fast paths off: on this machine scalar inversion takes about 11% longer on Finney-384 and 27% longer on Finney-512.

---

## 5. How the Code Stays Branch-Free

1. **Masks instead of branches (`subtle 2.6.1`).** Comparisons and selections go through `subtle::Choice`, `ConditionallySelectable` and `CtOption`. `Choice` passes its byte through an optimization barrier (a volatile read, as `subtle` is configured here), so the compiler cannot turn a mask back into a branch.
2. **Complete formulas.** Every constant-time point operation uses the complete `a = 0` formulas of Renes, Costello and Batina (EUROCRYPT 2016, Algorithms 7-9), which handle addition, doubling, inverses and the identity with one straight-line instruction sequence. `primeorder` implements them for `ProjectivePoint`; `curve_ops.rs` has a line-by-line port (`CtProj`) for the fixed-base accumulators, tested against `primeorder`.
3. **Table lookups scan the whole table.** `select_window_ct` reads all eight entries of a window and keeps one by masking; the digit's sign mask passes through `core::hint::black_box` so that the magnitude extraction is not lowered to a branch. Table entries are added from their raw coordinates, so no validity check (and no branch on its outcome) sits between the lookup and the addition.
4. **Fixed-schedule exponentiation and inversion.**
   - `solinas`: inversion is `x^(p-2)` and square root is `x^((p+1)/4)`, both with a fixed addition chain over a public exponent ([`src/pow_chain.rs`](../src/pow_chain.rs)).
   - `bigint`: `crypto-bigint`'s constant-time `safegcd` inversion; the same fixed chain for square roots.
   - `fiat`: synthesized Bernstein-Yang `divstep` with a fixed iteration count (`1,110` for 384-bit, `1,479` for 512-bit); the same fixed chain for square roots.
   - Scalar-field inversion is `crypto-bigint`'s constant-time `safegcd` (`divstep` under `fiat`).
5. **Zero test without canonical reduction (`solinas`).** A field element is kept within tight limb bounds but not canonical, so zero has two limb patterns. `is_zero` compares against both with masks, and `ct_eq` is `is_zero` of the difference.
6. **Scalar decomposition.** `split_scalar_glv` uses fixed-width widening multiplications, shifts by public constants and masked sign extraction.
7. **Signing.** The nonce is derived, a zero nonce is replaced by `1` under a mask, the whole computation runs, and the output is wiped under the same mask. The flag is returned in a `CtOption`.

---

## 6. Function Inventory

The same holds for `finneycurves::finney384::*` and `finneycurves::finney512::*`. "Valgrind" and "dudect" say which of the two checks exercises the function directly.

| Function | Timing class | Checked by |
|---|---|---|
| `FieldElement`, `Scalar`: `+`, `-`, `*`, negation, `double`, `square`, `is_zero`, `ct_eq`, `conditional_select` | constant-time | Valgrind; dudect (`field::mul`) |
| `FieldElement::invert`, `Scalar::invert` | constant-time | Valgrind; dudect |
| `FieldElement::sqrt` | constant-time | Valgrind; dudect |
| `from_repr`, `from_bytes`, `reduce_bytes`, `to_repr`, `to_bytes`, `Reduce` | constant-time | Valgrind; dudect (`scalar::from_repr`) |
| `split_scalar_glv` | constant-time | Valgrind; dudect |
| `mul_base_ct`, `mul_base_ct_affine` | constant-time | Valgrind; dudect |
| `mul_ct`, `mul_ct_affine` | constant-time | Valgrind; dudect (`mul_ct`) |
| `ProjectivePoint * Scalar` (operator, from `primeorder`) | constant-time, no endomorphism | Valgrind |
| `ProjectivePoint` `+`, `-`, `double`, `to_affine`; `endomorphism_affine`, `endomorphism_projective` | constant-time | through the group checks |
| `encode_compressed`, `decode_compressed`, `encode_xonly`, `decode_xonly` | constant-time (inputs are normally public) | `encode_compressed` through `ecdh::diffie_hellman`; the others not directly |
| `schnorr::SigningKey::from(NonZeroScalar)` (key generation) | constant-time | Valgrind; dudect (`schnorr::keygen`) |
| `schnorr::SigningKey::sign_multipart_with_aux_ct` | constant-time | Valgrind |
| `schnorr::SigningKey::sign*`, `try_sign_with_rng`, `Signer` impls | constant-time up to the zero-nonce flag (§3) | through the core; dudect (`schnorr::sign`) |
| `schnorr::SigningKey::from_bytes`, `tweak_add` | constant-time up to the validity flag (§3) | through their building blocks |
| `ecdh::diffie_hellman_point`, `ecdh::diffie_hellman` | constant-time | Valgrind; dudect |
| `ecdh::diffie_hellman_custom` | constant-time up to the validity flag (§3); the callback is the caller's | through its building blocks |
| `ellswift::EllSwiftPubKey::decode_xonly` | constant-time | Valgrind; dudect (`ellswift::decode`) |
| `ellswift::EllSwiftPubKey::decode_point` | the same computation, then one always-taken branch (§3) | through `decode_xonly` |
| `ellswift::ecdh_xonly_raw`, `bip324_ecdh_xonly` | constant-time | Valgrind, plus dudect on the raw exchange |
| `ellswift::EllSwiftPubKey::create_from_secret*` | secret-derived rejection sampling (§3) | dudect on the explicit-aux entry point |
| `musig2::nonce_gen*`, `Session::sign` | secret scalars and nonces with branches on declassified values (§3) | dudect on `nonce_gen_internal` and `Session::sign` |
| `Session::sign_verified`, `deterministic_sign` | secret arithmetic followed by public partial verification | through their building blocks |
| `verify`, `verify_batch`, `musig2::partial_sig_verify`, `double_mul_vartime`, `double_mul_affine_vartime`, `mul_vartime`, `invert_vartime`, ElligatorSwift encoding of a public point | **variable-time, public inputs only** | used as the positive control |
| `from_hex_vartime` | variable-time, compile-time constants only | n/a |

---

## 7. Limits

- **The Valgrind verdict is per build and per input set.** It covers `aarch64` and `x86_64` Linux builds with `rustc 1.100.1` at `opt-level = 3`. Timing remains unmeasured on 32-bit and WebAssembly targets. CI runs functional tests in 32-bit WebAssembly.
- **The timing measurements are statistical.** They compare two input classes per operation at a finite sample size, on one machine. They were recorded on Apple M4 Max; CI repeats them on GitHub's Linux and macOS runners. No measurement has been made on other `x86_64` or `aarch64` hardware.
- **Data-independent timing is the caller's responsibility.** A `#![forbid(unsafe_code)]` library cannot set `PSTATE.DIT` (AArch64) or `DOITM` (x86, where only the operating system can). See §4.
- **Whole-function coverage varies by method.** The timing harness exercises MuSig2 nonce generation and partial signing and ElligatorSwift key creation, including their internal declassification points. Valgrind checks their constituent operations. The per-function table in §6 lists the coverage of the remaining wrappers.
- **Wiping is best-effort and stops at the arithmetic.** The protocol functions and the two constant-time multiplication cores zeroize the named values that hold a key or a nonce, or that either can be read back from: byte encodings, masked keys, pre-reduction digests, the recoded digits, the GLV halves, partial sums and un-normalized results. Hasher state is wiped by `sha2` (`zeroize` feature). This follows what libsecp256k1 clears in the corresponding functions, and adds the GLV halves, which it leaves. Temporaries inside the field, scalar and group arithmetic (`decompose_scalar` and `primeorder::LookupTable` included) are not wiped, the compiler may leave copies in registers or dead stack slots, and neither check looks for any of that.
- **Not in scope:** power and electromagnetic side channels, fault injection, and speculative-execution attacks.
