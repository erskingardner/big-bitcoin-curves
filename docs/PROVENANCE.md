# `fiat-crypto` Provenance

The limb-level field arithmetic under `src/fiat/` is synthesized by [`mit-plv/fiat-crypto`](https://github.com/mit-plv/fiat-crypto) and committed verbatim, so that `fiat-crypto` (and Coq/OCaml) is **not** a Cargo build dependency. `scripts/regen-fiat.sh --check` re-runs the synthesis and fails on any byte difference; CI runs it on every change.

## What the Synthesis Proves, and What It Does Not

`fiat-crypto` proves, in Coq, that each emitted function computes the stated modular operation **whenever its input limbs are within the bounds stated in its header comment**, and that its outputs are then within the stated output bounds.

That statement covers exactly the functions in `src/fiat/`. It does not extend to anything built on top of them:

| Covered by the `fiat-crypto` proofs | Additional verification obligations |
|---|---|
| `solinas` backend: base-field `mul`, `square`, `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes` (for bk383 / bk511, `mul` and `square` only) | The wrapper in `src/field_solinas.rs`: the argument that every call meets the input bounds (below), the zero test, equality, parity, canonical-decoding check |
| | bk383 / bk511 `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes`: hand-written in `src/bk_limbs.rs` (see "The bk exception" below) |
| `fiat` backend: base- and scalar-field Montgomery `mul`, `square`, `add`, `sub`, `opp`, `to_montgomery`, `from_montgomery`, `nonzero`, `selectznz`, `to_bytes`, `from_bytes`, one `divstep` | The inversion loop around `divstep`, the addition chains for inversion and square roots (`src/pow_chain.rs`), `reduce_bytes` |
| | The `bigint` backend entirely (`crypto-bigint`, not formally verified) |
| | The scalar field on the `solinas` and `bigint` backends (`crypto-bigint`) |
| | Point arithmetic, scalar multiplication, GLV decomposition, encodings and every protocol |
| | Timing behaviour: the proofs are about values, not about constant-time execution (see [`CONSTANT_TIME.md`](CONSTANT_TIME.md)) |

The uncovered arithmetic is checked three ways: all three base-field backends are compiled into the test binary and compared against each other and against plain-integer arithmetic on edge cases and random inputs (`src/secp{384,512}k1/field.rs`, `src/finney{384,512}/field.rs` and `src/bk{383,511}/field.rs`, `cross_backend`); `fuzz_diff_arith` compares field, scalar and group operations with an arbitrary-precision oracle; and the JSON vectors are checked against the independent C (`callebtc/secp384k1`, `callebtc/libsecp512k1`) and Go (`roasbeef/finneycurves`) implementations.

## Tooling Version & Binary Digests

- **Project:** `https://github.com/mit-plv/fiat-crypto`
- **Release Tag:** `v0.1.6` (published `2025-10-06T22:41:21Z`)
- **Git Commit:** `9d0682462646bf645cba7409fa45794dee0418aa`
- **Official Release Binary SHA-256 Digests:**
  - `Fiat-Cryptography_v0.1.6_macOS_arm64`: `a7fc34984f6a82c05227abb2efe622f8c49d6ea95c1d94b7d1daf23034efa6d7`
  - `Fiat-Cryptography_v0.1.6_macOS_x86_64`: `c224be19460b87d020a1c28ec6b43642a368d1aa066a681bb0f8859809bcc539`
  - `Fiat-Cryptography_v0.1.6_Linux_x86_64`: `41ed19904870342cf7b77be050ef39d6b929548ed3251b875271c6f3b49fdb0e`

## Two Families of Synthesized Code

### 1. `word-by-word-montgomery` (the `fiat` backend)

Saturated 64-bit Montgomery arithmetic for all twelve prime moduli (`F_p` and `F_n` of `secp384k1`, `secp512k1`, and—behind `--features finney` and `--features bk`—`finney384`, `finney512`, `bk383` and `bk511`), in the shape RustCrypto's `primefield::fiat_monty_field_arithmetic!` expects (`[u64; 6]` / `[u64; 8]`, matching `crypto_bigint::U384` / `U512`). It includes `divstep`, `divstep_precomp` and `msat` for Bernstein-Yang constant-time inversion (1,110 iterations for 384-bit, 1,479 for 512-bit). 64-bit targets only.

### 2. `dettman-multiplication` + `unsaturated-solinas` (the `solinas` backend, default on 64-bit targets)

Special-form arithmetic for `p = 2^k - c` on unsaturated limbs: a product is reduced by folding the high half back in with a multiplication by `c`, with no Montgomery conversion. This is how `libsecp256k1` implements its field (`5 x 52` limbs for a 256-bit prime), and `dettman-multiplication` is `fiat-crypto`'s verified synthesis of that multiplication algorithm.

- **Limb layout:** 384-bit fields (`secp384k1`, `Finney-384`) use 7 limbs (`6 x 55` bits `+ 54` bits); 512-bit fields (`secp512k1`, `Finney-512`) use 9 limbs (`8 x 57` bits `+ 56` bits). The emitted `tight`, `loose`, Dettman input, and Dettman output limb bounds are identical for both 384-bit primes and for both 512-bit primes.
- **Why two generators:** with `c` of 28 / 29 bits, plain `unsaturated-solinas` `carry_mul` at 7 or 8 limbs (384-bit) or 9 to 11 limbs (512-bit) overflows 128-bit accumulators: the generator emits 256-bit integer types, which Rust does not have. It only fits at 9 limbs of about 43 bits for Finney-384 and 12 for Finney-512, which costs many more limb products. Dettman multiplication interleaves reduction with accumulation and stays within 128 bits at 7 / 9 limbs. So `mul` and `square` come from `dettman-multiplication`, and `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes` (none of which multiply limbs together) come from `unsaturated-solinas` over the same limb weights.
- **`--inline`:** both are emitted with `--inline` so the small helpers inline across modules.

#### Limb bounds the wrapper relies on

Each generator states its own bounds. The wrapper (`src/field_solinas.rs`) keeps every stored field element *tight* and is correct only if these containments hold, which they do:

| | 384-bit fields (limbs 0–5, limb 6) | 512-bit fields (limbs 0–7, limb 8) |
|---|---|---|
| `tight` (stored form; `carry` output) | `<= 2^55`, `<= 2^54` | `<= 2^57`, `<= 2^56` |
| `loose` (`add` / `sub` / `opp` output; `carry` input) | `<= 3 * 2^55`, `<= 3 * 2^54` | `<= 3 * 2^57`, `<= 3 * 2^56` |
| Dettman input (`mul`, `square`) | `<= 2^56 - 2`, `<= 2^55 - 2` | `<= 2^58 - 2`, `<= 2^57 - 2` |
| Dettman output | `<= 2^56 - 2`, `<= 0x5fffffffffffff` | `<= 2^58 - 2`, `<= 0x17fffffffffffff` |

- `tight` is inside the Dettman input bounds, so stored elements can be multiplied and squared directly.
- The Dettman output is inside `loose`, so it can be carried back to `tight`. Every public field operation ends with that `carry`.
- The Dettman output is also inside the Dettman input bounds, so the addition chains for inversion and square roots chain `mul` / `square` without carrying in between and carry once at the end.
- `add`, `sub` and `opp` take `tight` inputs and return `loose` outputs, which are carried immediately; no lazy (uncarried) additions are used.

The [Lean replay](../verification/README.md) reads the actual intervals from the generated headers and checks these containments for every limb on both curves. The Rust test `long_operation_chains_stay_tight_and_agree` also checks the stored tight invariant after sequences of real operations.

**A stored element is tight but not canonical.** The tight bounds admit values slightly above `p`, so the residue `0` can be stored either as all-zero limbs or as the limbs of `p`. (`p` has exactly one tight representation, because none of its digits in this radix is zero; `modulus_has_no_zero_digit` checks that.) Equality is therefore "the difference is zero", the zero test accepts both representations of zero, and encoding always goes through the canonicalizing `to_bytes`. `assert_zero_test_exact` compares the zero test with the canonical encoding on every value the cross-backend tests produce.

#### The bk exception

bk383 (`2^383 − 1,694,677`) and bk511 (`2^511 − 66,464,101`) are one bit short of their 48- and 64-byte encodings. Their layouts are 7 limbs (`6 x 55` bits `+ 53`) and 9 limbs (`8 x 57` bits `+ 55`), and `dettman-multiplication` synthesizes `mul` and `square` for them. Its input and output bounds have the same shape as in the table above: inputs `<= 2^(w+1) - 2`; outputs `<= 2^(w+1) - 2`, with the last limb `<= 0x2fffffffffffff` (bk383) and `<= 0xbfffffffffffff` (bk511).

`unsaturated-solinas` cannot supply the rest. It places limb `i` at bit `ceil(k*i/n)`, so for `k = 383, n = 7` it emits limbs of 55,55,55,54,55,55,54 bits, which does not match Dettman's layout; for `k = 511, n = 9` it is the same. `carry`, `add`, `sub`, `opp`, `to_bytes` and `from_bytes` for bk are therefore hand-written (`src/bk_limbs.rs`), to the same contract:

- tight limbs `<= 2^w`;
- loose limbs `< 2^62`, which contains `add` / `sub` / `opp` outputs (`< 3 * 2^w`) and the Dettman outputs;
- `to_bytes` canonical for every tight input;
- `from_bytes` tight for every input, folding the spare top bit in as `c`.

Those six functions are outside the fiat-crypto proofs. They are tested in `src/bk{383,511}/field.rs` against `crypto-bigint` and fiat-crypto Montgomery, on random, boundary and arbitrary tight-limb inputs.

## Exact Synthesis Commands

`scripts/regen-fiat.sh` invokes `fiat_crypto` through a `./fiat_crypto` symlink so the generated header comment is path-independent across machines:

```sh
# default curves: secp384k1 (2^384 - 25454517) and secp512k1 (2^512 - 115401765)
./fiat_crypto word-by-word-montgomery --lang Rust \
    secp384k1_fe 64 '2^384 - 25454517' \
    > src/fiat/secp384k1_fp_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    secp384k1_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467' \
    > src/fiat/secp384k1_fn_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    secp512k1_fe 64 '2^512 - 115401765' \
    > src/fiat/secp512k1_fp_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    secp512k1_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909' \
    > src/fiat/secp512k1_fn_64.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    secp384k1_dett 64 7 54 2 '2^384 - 25454517' \
    > src/fiat/secp384k1_fp_dettman.rs
./fiat_crypto unsaturated-solinas --lang Rust --inline \
    secp384k1_sol 64 7 '2^384 - 25454517' carry add sub opp to_bytes from_bytes \
    > src/fiat/secp384k1_fp_solinas.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    secp512k1_dett 64 9 56 2 '2^512 - 115401765' \
    > src/fiat/secp512k1_fp_dettman.rs
./fiat_crypto unsaturated-solinas --lang Rust --inline \
    secp512k1_sol 64 9 '2^512 - 115401765' carry add sub opp to_bytes from_bytes \
    > src/fiat/secp512k1_fp_solinas.rs

# opt-in `--features finney`: Finney-384 (2^384 - 225114369) and Finney-512 (2^512 - 314258493)
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney384_fe 64 '2^384 - 225114369' \
    > src/fiat/fp384_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney384_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71' \
    > src/fiat/fn384_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney512_fe 64 '2^512 - 314258493' \
    > src/fiat/fp512_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney512_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077' \
    > src/fiat/fn512_64.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    finney384_dett 64 7 54 2 '2^384 - 225114369' \
    > src/fiat/fp384_dettman.rs
./fiat_crypto unsaturated-solinas --lang Rust --inline \
    finney384_sol 64 7 '2^384 - 225114369' carry add sub opp to_bytes from_bytes \
    > src/fiat/fp384_solinas.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    finney512_dett 64 9 56 2 '2^512 - 314258493' \
    > src/fiat/fp512_dettman.rs
./fiat_crypto unsaturated-solinas --lang Rust --inline \
    finney512_sol 64 9 '2^512 - 314258493' carry add sub opp to_bytes from_bytes \
    > src/fiat/fp512_solinas.rs

# opt-in `--features bk`: bk383 (2^383 - 1694677) and bk511 (2^511 - 66464101)
./fiat_crypto word-by-word-montgomery --lang Rust \
    bk383_fe 64 '2^383 - 1694677' \
    > src/fiat/bk383_fp_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    bk383_sc 64 '0x7ffffffffffffffffffffffffffffffffffffffffffffffe9d3c5f38208f2de0d5b2dc052a6530781d50115218da2b2b' \
    > src/fiat/bk383_fn_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    bk511_fe 64 '2^511 - 66464101' \
    > src/fiat/bk511_fp_64.rs
./fiat_crypto word-by-word-montgomery --lang Rust \
    bk511_sc 64 '0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69' \
    > src/fiat/bk511_fn_64.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    bk383_dett 64 7 53 2 '2^383 - 1694677' \
    > src/fiat/bk383_fp_dettman.rs
./fiat_crypto dettman-multiplication --lang Rust --inline \
    bk511_dett 64 9 55 2 '2^511 - 66464101' \
    > src/fiat/bk511_fp_dettman.rs
```

## Committed File Digests (SHA-256)

| File | Generator | Limbs | SHA-256 |
|---|---|---|---|
| `src/fiat/secp384k1_fp_64.rs` | `word-by-word-montgomery` | `6 x u64` | `f8f4d42e85fd3e3e08a2ed66015810ecfd8cd5a8f5a7234670cde38316d43055` |
| `src/fiat/secp384k1_fn_64.rs` | `word-by-word-montgomery` | `6 x u64` | `337df8d1f0f2035a27cf0785f7e69f43f1f81abbc91018da8114c22dfb9b6726` |
| `src/fiat/secp512k1_fp_64.rs` | `word-by-word-montgomery` | `8 x u64` | `7028b95272553cc4e16718cba479e0bb2da1fc3082a6f484a8a14f9b1fd52fb1` |
| `src/fiat/secp512k1_fn_64.rs` | `word-by-word-montgomery` | `8 x u64` | `55335b046c83582442274318c8d27e93453240fa03278f3d7017dce61c9cc2d4` |
| `src/fiat/secp384k1_fp_dettman.rs` | `dettman-multiplication` | `7 x u64` | `8859a80e9ff5a002f84ce76e4967a356088ee177b0c0734af15156ccc2da482e` |
| `src/fiat/secp384k1_fp_solinas.rs` | `unsaturated-solinas` | `7 x u64` | `904d8f81d0aa674c425fcf835e258dc95acc1a31dca106468f009df468855863` |
| `src/fiat/secp512k1_fp_dettman.rs` | `dettman-multiplication` | `9 x u64` | `da93abaef981cd887120c475dd06678dbe1b3dc1a89484bd7482f33596674ef1` |
| `src/fiat/secp512k1_fp_solinas.rs` | `unsaturated-solinas` | `9 x u64` | `1aff435e84d781198ebc9f057ff922ab70f215b5db9618336fd60ee4abcf035e` |
| `src/fiat/fp384_64.rs` | `word-by-word-montgomery` | `6 x u64` | `de1d5d7ba09b62990aa1b9a92fa166e3a41fbd9f5c13b0111c3a44561002c0fd` |
| `src/fiat/fn384_64.rs` | `word-by-word-montgomery` | `6 x u64` | `c1c047f91c6f367b4228a66156e960ba6dfd3c97895ebc64b306f7fde925db5b` |
| `src/fiat/fp512_64.rs` | `word-by-word-montgomery` | `8 x u64` | `1ea0070d621a2da1423d8db1acbf60b0587cfa5833d55d78015ea3982f3a52fa` |
| `src/fiat/fn512_64.rs` | `word-by-word-montgomery` | `8 x u64` | `42043aeee038e89d0ab71c282d1f4b0ec81718034cbea55dc52d33ba63674025` |
| `src/fiat/fp384_dettman.rs` | `dettman-multiplication` | `7 x u64` | `aed0c550e0d3cd48ff913e4750f88329342c9e076366cd082a8d7aad463707f7` |
| `src/fiat/fp384_solinas.rs` | `unsaturated-solinas` | `7 x u64` | `45842ceabb2f87f98444f780a85fdc88ac5db9a973f2f5c66d96f10944fffd10` |
| `src/fiat/fp512_dettman.rs` | `dettman-multiplication` | `9 x u64` | `af7d609695be1a66e420e49c41959201d71d0455fdac5c6e689a65db0010b014` |
| `src/fiat/fp512_solinas.rs` | `unsaturated-solinas` | `9 x u64` | `60648bfcc772710b610aa702f049167433795aa7665650ce3c728429e0d6e951` |
| `src/fiat/bk383_fp_64.rs` | `word-by-word-montgomery` | `6 x u64` | `b46b94b351ef07ce3d6edbc2ba7a23bb097926370c1a89ab8187354e14f0ae6e` |
| `src/fiat/bk383_fn_64.rs` | `word-by-word-montgomery` | `6 x u64` | `0d1571f7f6f35336cea30e03ca4aa47814c7f52276505eecb3921fc9629ba601` |
| `src/fiat/bk511_fp_64.rs` | `word-by-word-montgomery` | `8 x u64` | `1e5a5660e008048fbb87513897cddf5218c7c4f2b40c146b04f14a564db2a6b3` |
| `src/fiat/bk511_fn_64.rs` | `word-by-word-montgomery` | `8 x u64` | `243ec7437ac3e4440aec6ac930dcce4bec6068e6105fea0d5e69f797c220d52b` |
| `src/fiat/bk383_fp_dettman.rs` | `dettman-multiplication` | `7 x u64` | `cfcad904738ef5d8ee688b5bda2774cec69ee90fee52be438d82de40c531c8d6` |
| `src/fiat/bk511_fp_dettman.rs` | `dettman-multiplication` | `9 x u64` | `f7e9055506ba528f795fdd7b7f3c312b862850ab4f44016e549eedf69ae8dfee` |

Each module in `src/fiat/mod.rs` is annotated with `#[rustfmt::skip]` so `cargo fmt` preserves byte-for-byte identity with `fiat_crypto` stdout.

## Regeneration and CI Verification

```sh
# Regenerate all committed files:
./scripts/regen-fiat.sh

# Verify committed files match fresh synthesis (exits non-zero on any diff):
./scripts/regen-fiat.sh --check
```
