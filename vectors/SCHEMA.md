# Cross-Implementation Test-Vector Schema (`finneycurves-vectors-v1`)

This directory contains language-neutral, deterministic JSON test vectors for cross-checking independent implementations of **Finney-384 (`secp384k1`)** and **Finney-512 (`secp512k1` candidate)** without sharing source code:

- [`finney384_v1.json`](finney384_v1.json) — 384-bit curve (`p = 2^384 − 225,114,369`, 48-byte field/scalar width)
- [`finney512_v1.json`](finney512_v1.json) — 512-bit candidate (`p = 2^512 − 314,258,493`, 64-byte field/scalar width)

## Generation & Cross-Check Commands

```sh
# Regenerate JSON vector files from finneycurves-rs:
cargo run --release --example gen_vectors

# Verify committed JSON files match deterministic generation (CI check):
cargo run --release --example gen_vectors -- --check

# Validate committed JSON files against finneycurves-rs (bigint & fiat) + num-bigint:
cargo nextest run --release vectors
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo nextest run --release vectors

# Cross-check committed JSON files against roasbeef/finneycurves (Go) via black-box external module:
./scripts/crosscheck-go.sh
```

---

## Encoding Conventions

- **Hexadecimal strings:** All byte arrays, field elements, scalars, and coordinates are lowercase hexadecimal without a `0x` prefix.
- **Byte width (`L`):** `L = 48` bytes (`96` hex chars) for Finney-384; `L = 64` bytes (`128` hex chars) for Finney-512.
- **Endianness:** Big-endian fixed-width `L`-byte encodings for all field elements (`[0, p)`), scalars (`[0, n)`), and affine coordinates (`x`, `y`).
- **Compressed SEC 1 points:** `L + 1` bytes (`98` or `130` hex chars): `02 || x` for even `y`, `03 || x` for odd `y`. Finite points only (`infinity` is flagged explicitly via boolean fields in group/multiplication records).
- **BIP-340 x-only points:** `L` bytes: big-endian `x`, lifting uniquely to the curve point `(x, y)` on `y² = x³ + 7` with **even** `y` (`y mod 2 == 0`).

---

## Top-Level JSON Object Structure

```json
{
  "schema": "finneycurves-vectors-v1",
  "parameters": { ... },
  "field_encoding": [ ... ],
  "field_ops": [ ... ],
  "scalar_encoding": [ ... ],
  "scalar_ops": [ ... ],
  "point_validation": [ ... ],
  "group_law": [ ... ],
  "scalar_mul": [ ... ]
}
```

### 1. `parameters`
Published domain parameters for sanity-checking that both implementations target the exact same curve before running operational vectors:
- `curve` (`"Finney-384"` or `"Finney-512"`), `systematic_name` (`"secp384k1"` or `"secp512k1"`), `field_bytes` (`48` or `64`)
- `p`, `n`, `b`, `gx`, `gy`, `g_compressed`, `g_xonly`, `beta`, `lambda`

### 2. `field_encoding`
Canonical `F_p` deserialization boundary tests (`0`, `1`, `p − 1`, `p`, `p + 1`, `p + 2`, `2^(8L) − 1`):
- `label` (`string`), `bytes` (`2L`-char hex), `valid` (`bool`: `true` iff integer value `< p`)

### 3. `field_ops`
Modular arithmetic over `F_p` on canonical inputs `a, b ∈ [0, p)`:
- `label`, `a`, `b`, `add` (`(a + b) mod p`), `sub` (`(a − b) mod p`), `mul` (`(a · b) mod p`), `a_square` (`a² mod p`), `a_neg` (`−a mod p`)
- `a_inv`: `a^(p−2) mod p`, or `null` when `a == 0`
- `a_sqrt_principal`: `a^((p+1)/4) mod p` (the unique root that is itself a quadratic residue since `p ≡ 3 mod 4`), or `null` if `a` is a quadratic non-residue
- `a_sqrt_even`: the unique root `r ∈ [0, p)` with `r² ≡ a (mod p)` and `r mod 2 == 0` (`0` for `a = 0`), or `null` if `a` is a quadratic non-residue

### 4. `scalar_encoding`
Canonical `F_n` deserialization boundary tests (`0`, `1`, `n − 1`, `n`, `n + 1`, `p`, `2^(8L) − 1`):
- `label` (`string`), `bytes` (`2L`-char hex), `valid` (`bool`: `true` iff integer value `< n`)

### 5. `scalar_ops`
Modular arithmetic over `F_n` on canonical inputs `a, b ∈ [0, n)`:
- `label`, `a`, `b`, `add`, `sub`, `mul`, `a_square`, `a_neg`
- `a_inv`: `a^(n−2) mod n`, or `null` when `a == 0`
- `a_is_high` (`bool`): `true` iff `a > (n − 1) / 2`

### 6. `point_validation`
Mandatory on-curve and canonical-coordinate point decoding tests (valid points, invalid SEC 1 prefix tags, `x >= p` including `x = p + Gx`, and off-curve quadratic-twist `x` values where `x³ + 7` is non-square in `F_p`, including `x = 1` on Finney-512):
- `label`
- `compressed` (`2(L+1)`-char hex), `compressed_valid` (`bool`), `compressed_x` (`string | null`), `compressed_y` (`string | null`)
- `xonly` (`2L`-char hex), `xonly_valid` (`bool`), `xonly_x` (`string | null`), `xonly_y` (`string | null`, always even when valid)

### 7. `group_law`
Point addition and doubling edge cases (`O + O`, `O + G`, `G + O`, `G + (−G) = O`, `G + G = 2G`, `2G + (−G) = G`, `G + φ(G) = −φ²(G)` verifying `1 + λ + λ² ≡ 0 (mod n)`, and pseudo-random pairs), where `P = p_scalar · G` and `Q = q_scalar · G`:
- `label`, `p_scalar`, `q_scalar`
- `p_infinity` (`bool`), `p_x` (`string | null`), `p_y` (`string | null`)
- `q_infinity` (`bool`), `q_x` (`string | null`), `q_y` (`string | null`)
- `p_double_infinity` (`bool`), `p_double_x` (`string | null`), `p_double_y` (`string | null`)
- `p_plus_q_infinity` (`bool`), `p_plus_q_x` (`string | null`), `p_plus_q_y` (`string | null`)

### 8. `scalar_mul`
Cross-checks fixed-base `k · G`, variable-base `a · P` (`P = p_scalar · G`), and joint `a · P + b · G` across algebraic boundaries (`0, 1, 2, 15, 16, 17, 2^(4L)±1, λ, λ², n−λ, n/2, n−1`), **GLV reciprocal-rounding cliffs** (`ceil((q·S − S/2)/g) + {−1, 0, +1}` at **both** `S = 2^575` and `S = 2^576` for Finney-384, and `S = 2^768` for Finney-512), Strauss stream collisions/cancellations (`1·G + (−1)·G = O`, `1·φ(G) + (−λ)·G = O`, `λ·G + λ·G = 2λ·G`), and deterministic pseudo-random triples:
- `label`, `k`
- `k_g_infinity` (`bool`), `k_g_x` (`string | null`), `k_g_y` (`string | null`)
- `p_scalar`, `a`, `b`
- `a_p_infinity` (`bool`), `a_p_x` (`string | null`), `a_p_y` (`string | null`)
- `lincomb_infinity` (`bool`), `lincomb_x` (`string | null`), `lincomb_y` (`string | null`)
