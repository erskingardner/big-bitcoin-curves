# `fiat-crypto` Provenance

All formally verified field and scalar arithmetic modules under `src/fiat/` are synthesized by [`mit-plv/fiat-crypto`](https://github.com/mit-plv/fiat-crypto) and committed verbatim so that `fiat-crypto` (and Coq/OCaml) is **not** a Cargo build dependency.

## Tooling Version & Binary Digests

- **Project:** `https://github.com/mit-plv/fiat-crypto`
- **Release Tag:** `v0.1.6` (published `2025-10-06T22:41:21Z`)
- **Git Commit:** `9d0682462646bf645cba7409fa45794dee0418aa`
- **Official Release Binary SHA-256 Digests:**
  - `Fiat-Cryptography_v0.1.6_macOS_arm64`: `a7fc34984f6a82c05227abb2efe622f8c49d6ea95c1d94b7d1daf23034efa6d7`
  - `Fiat-Cryptography_v0.1.6_macOS_x86_64`: `c224be19460b87d020a1c28ec6b43642a368d1aa066a681bb0f8859809bcc539`
  - `Fiat-Cryptography_v0.1.6_Linux_x86_64`: `41ed19904870342cf7b77be050ef39d6b929548ed3251b875271c6f3b49fdb0e`

## Backend & Limb Choice (`unsaturated-solinas` vs `word-by-word-montgomery`)

We evaluated `unsaturated-solinas` on both pseudo-Mersenne base-field primes (`p_384 = 2^384 - 225114369`, `p_512 = 2^512 - 314258493`) before selecting `word-by-word-montgomery`:

1. **`unsaturated-solinas` limb constraints:** Because `c` is 28 bits (Finney-384) and 29 bits (Finney-512), `unsaturated-solinas` with 7 or 8 limbs (384-bit) or 9, 10, or 11 limbs (512-bit) overflows 128-bit accumulators and emits uncompilable 256-bit Rust types (`fiat_*_u256`). `(auto)` is forced down to **9 mixed 43/43/42-bit limbs** for Finney-384 and **12 mixed 43/43/42-bit limbs** for Finney-512, and does not synthesize `divstep` for constant-time inversion.
2. **`primefield` integration compatibility:** RustCrypto's `primefield::fiat_monty_field_arithmetic!` macro requires saturated Montgomery-domain representations matching `crypto_bigint::U384` (`[u64; 6]`) and `crypto_bigint::U512` (`[u64; 8]`), and validates Montgomery `R` and saturated modulus `msat` equality via `primefield::test_fiat_monty_field_arithmetic!`.
3. **Full `safegcd` synthesis:** `word-by-word-montgomery` synthesizes `divstep`, `divstep_precomp`, and `msat` (Bernstein-Yang constant-time modular inversion: 1,110 iterations for 384-bit, 1,479 iterations for 512-bit) for all four moduli.

## Exact Synthesis Commands

`scripts/regen-fiat.sh` invokes `fiat_crypto` through a `./fiat_crypto` symlink so the generated header comment is path-independent across machines:

```sh
# 1. Finney-384 base field F_p (6 x 64-bit limbs)
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney384_fe 64 '2^384 - 225114369' \
    > src/fiat/fp384_64.rs

# 2. Finney-384 scalar field F_n (6 x 64-bit limbs)
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney384_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71' \
    > src/fiat/fn384_64.rs

# 3. Finney-512 base field F_p (8 x 64-bit limbs)
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney512_fe 64 '2^512 - 314258493' \
    > src/fiat/fp512_64.rs

# 4. Finney-512 scalar field F_n (8 x 64-bit limbs)
./fiat_crypto word-by-word-montgomery --lang Rust \
    finney512_sc 64 '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077' \
    > src/fiat/fn512_64.rs
```

## Committed File Digests (SHA-256)

| File | Limbs | SHA-256 |
|---|---|---|
| `src/fiat/fp384_64.rs` | `6 x u64` | `de1d5d7ba09b62990aa1b9a92fa166e3a41fbd9f5c13b0111c3a44561002c0fd` |
| `src/fiat/fn384_64.rs` | `6 x u64` | `c1c047f91c6f367b4228a66156e960ba6dfd3c97895ebc64b306f7fde925db5b` |
| `src/fiat/fp512_64.rs` | `8 x u64` | `1ea0070d621a2da1423d8db1acbf60b0587cfa5833d55d78015ea3982f3a52fa` |
| `src/fiat/fn512_64.rs` | `8 x u64` | `42043aeee038e89d0ab71c282d1f4b0ec81718034cbea55dc52d33ba63674025` |

Each module in `src/fiat/mod.rs` is annotated with `#[rustfmt::skip]` so `cargo fmt` preserves byte-for-byte identity with `fiat_crypto` stdout.

## Regeneration and CI Verification

```sh
# Regenerate all committed files:
./scripts/regen-fiat.sh

# Verify committed files match fresh synthesis (exits non-zero on any diff):
./scripts/regen-fiat.sh --check
```
