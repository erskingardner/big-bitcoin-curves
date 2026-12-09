# Cross-Implementation Test-Vector Schemas (`finneycurves-vectors-v1` & `finneycurves-protocols-v1`)

This directory contains language-neutral, deterministic JSON test vectors for cross-checking independent implementations of **`secp384k1`** and **`secp512k1`** (default) as well as **Finney-384** and **Finney-512** (`--features finney`) without sharing source code:

- **Default `secp384k1` & `secp512k1` vectors (410 records, cross-checked live against `callebtc/secp384k1` & `callebtc/libsecp512k1`):**
  - [`secp384k1_v1.json`](secp384k1_v1.json) — 161 core records (`p = 2^384 − 25,454,517`, `y² = x³ + 10`, 48-byte field/scalar width)
  - [`secp512k1_v1.json`](secp512k1_v1.json) — 161 core records (`p = 2^512 − 115,401,765`, `y² = x³ + 3`, 64-byte field/scalar width)
  - [`secp384k1_protocols_v1.json`](secp384k1_protocols_v1.json) — 44 protocol records (`SHA-384`, `BIP0340-384/*`, `bip324_ellswift_xonly_ecdh_384`, `KeyAgg-384`/`MuSig-384/*`)
  - [`secp512k1_protocols_v1.json`](secp512k1_protocols_v1.json) — 44 protocol records (`SHA-512`, `BIP0340-512/*`, `bip324_ellswift_xonly_ecdh_512`, `KeyAgg-512`/`MuSig-512/*`)
- **Opt-in `--features finney` vectors (`Finney-384` & `Finney-512` — 428 records, cross-checked live against `roasbeef/finneycurves`):**
  - [`finney384_v1.json`](finney384_v1.json) — 179 core records (`p = 2^384 − 225,114,369`, `y² = x³ + 7`)
  - [`finney512_v1.json`](finney512_v1.json) — 161 core records (`p = 2^512 − 314,258,493`, `y² = x³ + 7`)
  - [`finney384_protocols_v1.json`](finney384_protocols_v1.json) — 44 protocol records (`SHA-384`, `secp384k1/*`)
  - [`finney512_protocols_v1.json`](finney512_protocols_v1.json) — 44 protocol records (`SHA-512`, `secp512k1/*`)

See [`docs/PROTOCOL_SPECS.md`](../docs/PROTOCOL_SPECS.md) for the complete table distinguishing **upstream-verified (`roasbeef/finneycurves`)** rules from **`draft-finneycurves-rs`** domain-separation tags that a Go implementation must match.

## Generation & Cross-Check Commands

```sh
# Regenerate default secp384k1 & secp512k1 JSON vector files:
cargo run --release --example gen_vectors

# Regenerate all 8 JSON vector files (including --features finney):
cargo run --release --features finney --example gen_vectors

# Verify committed JSON files match deterministic generation (CI check):
cargo run --release --example gen_vectors -- --check
cargo run --release --features finney --example gen_vectors -- --check

# Validate committed JSON files against finneycurves-rs (solinas, bigint & fiat):
cargo nextest run --release --features finney vectors
RUSTFLAGS='--cfg finneycurves_backend="fiat"' cargo nextest run --release --features finney vectors

# Cross-check default secp384k1 & secp512k1 JSON files live against callebtc C libraries:
./scripts/crosscheck-c.sh

# Cross-check Finney JSON files live against roasbeef/finneycurves (Go):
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

---

## Protocol Schema (`finneycurves-protocols-v1`)

`finney384_protocols_v1.json` (`L = 48`, `SHA-384`) and `finney512_protocols_v1.json` (`L = 64`, `SHA-512`) contain **44 records each** (88 total), paired with a self-describing `domain_tags_and_status` header and per-record `status` markers (`"upstream-verified"`, `"pure-algebraic-bip324"`, or `"draft-finneycurves-rs"` — see [`docs/PROTOCOL_SPECS.md`](../docs/PROTOCOL_SPECS.md)):

```json
{
  "schema": "finneycurves-protocols-v1",
  "curve": "Finney-384",
  "systematic_name": "secp384k1",
  "hash_function": "SHA-384",
  "field_bytes": 48,
  "domain_tags_and_status": { ... },
  "schnorr_sign_verify": [ ... ],
  "schnorr_verify_only": [ ... ],
  "xonly_tweak": [ ... ],
  "ecdh": [ ... ],
  "ellswift_decode": [ ... ],
  "ellswift_xdh": [ ... ],
  "musig2": [ ... ]
}
```

### 1. `schnorr_sign_verify` (16 records per curve — `upstream-verified`)
Deterministic (`aux: null`, zero-aux XOR mask) and hedged (`aux: "<2L hex>"`) BIP-340-style signing and verification across `sk = 1` (odd `Gy` negation on Finney-384), `sk = 2`, `sk = n − 1`, `sk = λ`, GLV rounding-cliff keys, and pseudo-random keys over empty, 1-byte, `L`-byte, `128`-byte (SHA-384/512 block boundary), and `257`-byte messages:
- `label`, `status` (`"upstream-verified"`), `sk`, `xonly_pk`, `msg`, `aux` (`string | null`), `sig` (`4L`-char hex)

### 2. `schnorr_verify_only` (9 records per curve — `upstream-verified`)
Positive and negative verification vectors (modeled after BIP-340 vectors 5–14), including `r == p`, `s == n`, `pk == p`, `pk` on the quadratic twist, negated nonce point with **odd** `R_y`, bit-flipped `r`, bit-flipped `s`, and wrong message:
- `label`, `status` (`"upstream-verified"`), `xonly_pk`, `msg`, `sig`, `valid` (`bool`)

### 3. `xonly_tweak` (4 records per curve — `upstream-verified`)
Taproot x-only key tweaking (`Q = lift_x_even(base_xonly_pk) + tweak · G`), verifying tweaked parity `y_was_odd` and signing with the tweaked key (verified live by Go `PublicKey.Verify`):
- `label`, `status`, `base_sk`, `base_xonly_pk`, `tweak`, `tweaked_xonly_pk`, `y_was_odd` (`bool`), `msg`, `tweaked_sig`
- `tweaked_sig` is the deterministic signature of `msg` under the tweaked key, i.e. signed with `aux = null` (the all-zero auxiliary input, as in the `aux: null` records of `schnorr_sign`).

### 4. `ecdh` (4 records per curve — `point_status: "upstream-verified"`, `kdf_status: "draft-finneycurves-rs"`)
Symmetric Diffie-Hellman key exchange verifying both the raw shared curve point `(shared_x, shared_y)` against Go `ScalarMult` and the draft compressed-point hash `SHA-384`/`SHA-512(encode_compressed(S))`:
- `label`, `point_status`, `kdf_status`, `alice_sk`, `alice_pk_compressed`, `bob_sk`, `bob_pk_compressed`, `shared_x`, `shared_y`, `kdf_sha_compressed`

### 5. `ellswift_decode` (5 records per curve — `pure-algebraic-bip324`)
Tag-free BIP-324 `XSwiftEC(u, t)` decoding vectors covering `(0, 0)`, all-`0xff` non-canonical reduction `mod p`, `(p, p + 1)` reduction equivalence to `(0, 1)`, the degenerate `u³ + t² + 7 == 0 (mod p)` doubling branch, and pseudo-random `(u, t)` inputs:
- `label`, `status` (`"pure-algebraic-bip324"`), `ellswift` (`4L`-char hex), `xonly_pk` (`2L`-char hex)

### 6. `ellswift_xdh` (3 records per curve — `raw_x_status: "upstream-verified"`, `tags_status: "draft-finneycurves-rs"`)
End-to-end BIP-324 v2 transport handshake vectors testing deterministic `create_from_secret_with_aux` (`CREATE_TAG_DRAFT`), `XSwiftEC` round-tripping, raw x-only ECDH (`shared_x_raw`, verified against Go `ScalarMult`), and directional `bip324_ecdh_xonly` (`XDH_TAG_DRAFT`):
- `label`, `raw_x_status`, `tags_status`, `alice_sk`, `alice_aux`, `alice_ellswift`, `alice_xonly_pk`, `bob_sk`, `bob_aux`, `bob_ellswift`, `bob_xonly_pk`, `shared_x_raw`, `bip324_xdh_shared_secret`
- **Alice is the initiator:** `bip324_xdh_shared_secret = TaggedHash(XDH_TAG_DRAFT, alice_ellswift[2L] || bob_ellswift[2L] || shared_x_raw[L])`. Both sides compute this same value: Alice with `initiating = true` (`ours = alice`), Bob with `initiating = false` (`theirs = alice`).

### 7. `musig2` (3 records per curve — `final_sig_status: "upstream-verified"`, `internal_tags_status: "draft-finneycurves-rs"`)
BIP-327 multi-signature sessions covering 2-of-2 untweaked signing, 3-of-3 chained plain + x-only tweaked signing, and 2-of-2 stateless `deterministic_sign` for the final signer — with every final `agg_sig` verified directly by Go's unmodified `PublicKey.Verify`:
- `label`, `final_sig_status`, `internal_tags_status`, `pubkeys_sorted` (`string[]`), `plain_tweak` (`string | null`), `xonly_tweak` (`string | null`), `agg_xonly_pk`, `aggnonce`, `msg`, `partial_sigs` (`string[]`), `agg_sig`
- **Tweak order:** when both tweaks are present, `plain_tweak` is applied first and `xonly_tweak` second (`ApplyTweak(ApplyTweak(ctx, plain_tweak, false), xonly_tweak, true)`); `agg_xonly_pk` is the x-only key after both. The order matters: applying them the other way round gives a different key.
- `partial_sigs` are listed in the generator's signer order, which is not necessarily the order of `pubkeys_sorted`. Aggregation is a sum, so the order does not affect `agg_sig`; the records do not say which key produced which partial signature.
