# Protocol Specifications & C / Go Interoperability Contract

This document specifies the Phase 2 protocol layer of `finneycurves-rs`:

- **Default curves (`secp384k1` & `secp512k1`):** Every protocol module (`schnorr`, `ecdh`, `ellswift`, `musig2`) uses the domain-separation tags published in `github.com/callebtc/secp384k1` (`SHA-384`) and `github.com/callebtc/libsecp512k1` (`SHA-512`) and is cross-checked live against those C libraries via [`scripts/crosscheck-c.sh`](../scripts/crosscheck-c.sh) (see [`docs/SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md) §4 for the side-by-side tag comparison).
- **Opt-in Finney curves (`--features finney`: `finney384` & `finney512`):** Cross-checked live against `github.com/roasbeef/finneycurves` (`SHA-384` / `SHA-512`) via [`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh), with explicit `status` tags distinguishing upstream-verified Go tags from `draft-finneycurves-rs` tags detailed below:

- **Milestone A:** BIP-340-style Schnorr signatures (`schnorr`), Taproot x-only key tweaking (`tweak_add`, `check_tweaked`), zero-`alloc` batch verification (`verify_batch`), and constant-time ECDH (`ecdh`).
- **Milestone B:** BIP-324 ElligatorSwift (`ellswift`: constant-time `XSwiftEC`, 8-case `XSwiftECInv`, uniform `96`-byte / `128`-byte public-key encoding, and v2 transport XDH).
- **Milestone C:** BIP-327 MuSig2 two-nonce multi-signatures (`musig2`: `key_sort`, `KeyAggContext` with chained plain & x-only tweaks, non-`Clone` single-use `SecNonce`, `PubNonce`, `AggNonce`, `Session`, `deterministic_sign`, `partial_sig_verify`, and `partial_sig_agg`).

> **Scope Note (BIP-352 Silent Payments):** Silent Payments is intentionally excluded from this crate because BIP-352 input-hash derivation couples directly to Bitcoin transaction outpoint serialization (`36`-byte `txid32 || vout4` vs hypothetical `48`/`64`-byte transaction hashes), which belongs at the transaction/wallet layer rather than the curve crate, whereas `ecdh` provides the underlying shared-point primitive (`diffie_hellman_point`).

---

## 1. Master Interoperability Contract: Upstream-Verified vs `finneycurves-rs` Draft Choices

Every protocol vector in [`vectors/finney384_protocols_v1.json`](../vectors/finney384_protocols_v1.json) and [`vectors/finney512_protocols_v1.json`](../vectors/finney512_protocols_v1.json) carries an explicit `status` tag distinguishing **what is already verified live against `github.com/roasbeef/finneycurves`** from **draft domain-separation tags / KDF conventions chosen in `finneycurves-rs` that a future Go implementation must match**.

Let `L = 48` (`H = SHA-384`) for **Finney-384** and `L = 64` (`H = SHA-512`) for **Finney-512**, and let `TaggedHash(tag, msg) = H(H(tag) || H(tag) || msg)`.

| Protocol Component | Status | Finney-384 (`L = 48`, `SHA-384`) | Finney-512 (`L = 64`, `SHA-512`) | Go Interoperability Notes |
|---|---|---|---|---|
| **Schnorr `AUX_TAG`** | **`upstream-verified`** | `"secp384k1/aux"` | `"secp512k1/aux"` | Verified bit-for-bit against Go `PrivateKey.Sign` via [`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh). |
| **Schnorr `NONCE_TAG`** | **`upstream-verified`** | `"secp384k1/nonce"` | `"secp512k1/nonce"` | Verified bit-for-bit against Go `PrivateKey.Sign`. |
| **Schnorr `CHALLENGE_TAG`** | **`upstream-verified`** | `"secp384k1/challenge"` | `"secp512k1/challenge"` | Raw `msg` bytes (no outer pre-hash!); verified against Go `Sign` & `Verify`. |
| **Schnorr `aux == None` rule** | **`upstream-verified`** | `aux_rand = [0x00; 48]` (zero-aux XOR mask) | `aux_rand = [0x00; 64]` (zero-aux XOR mask) | Confirmed via black-box Go test: `priv.Sign(msg, nil) == priv.Sign(msg, &[L]byte{0})`. |
| **X-only `tweak_add`** | **`upstream-verified`** | `(d' + t) mod n`, `(P_even + t·G)` (`48 B`) | `(d' + t) mod n`, `(P_even + t·G)` (`64 B`) | Pure BIP-341 algebra; tweaked signatures verified live by Go `PublicKey.Verify`. |
| **ECDH raw point (`diffie_hellman_point`)** | **`upstream-verified`** | `S = d · P` (`(x, y)` = `48 + 48 B`) | `S = d · P` (`(x, y)` = `64 + 64 B`) | Verified bit-for-bit against Go `ScalarMult(&d, &P)`. |
| **ECDH hashed KDF (`diffie_hellman`)** | **`draft-finneycurves-rs`** | `SHA-384(encode_compressed(d · P))` (`49 B → 48 B`) | `SHA-512(encode_compressed(d · P))` (`65 B → 64 B`) | **Picked here** (mirrors `libsecp256k1` default ECDH hash). Go must hash compressed SEC 1 `(0x02\|y_odd) \|\| x`, or callers can use `diffie_hellman_custom`. |
| **ElligatorSwift `XSwiftEC` / `XSwiftECInv`** | **`pure-algebraic-bip324`** | `96 B` (`u[48] \|\| t[48]`), `MINUS_3_SQRT = 0xe12dd99d...df4f19f9` | `128 B` (`u[64] \|\| t[64]`), `MINUS_3_SQRT = 0x23a4d0b9...3c9d7b10` | Tag-free BIP-324 `F_p` rational map using canonical principal `(-3)^((p+1)/4) mod p`; `u, t` reduced `mod p`. |
| **ElligatorSwift `CREATE_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/ellswift/create"` | `"secp512k1/ellswift/create"` | **Picked here** for deterministic `(sk, aux) -> EllSwiftPubKey` vector reproducibility (does not affect `XSwiftEC` decoding of any valid `(u, t)`). |
| **ElligatorSwift `XDH_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/ellswift/xdh"` | `"secp512k1/ellswift/xdh"` | **Picked here** for directional BIP-324 v2 transport KDF (`bip324_ecdh_xonly_with_tag` also accepts custom tags). |
| **MuSig2 final `Signature` (`partial_sig_agg`)** | **`upstream-verified`** | `96 B` (`R_x[48] \|\| s[48]`) via `"secp384k1/challenge"` | `128 B` (`R_x[64] \|\| s[64]`) via `"secp512k1/challenge"` | Verified live by Go `PublicKey.Verify(msg, &aggSig)` with zero Go changes. |
| **MuSig2 `KEYAGG_LIST_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/KeyAgg list"` | `"secp512k1/MuSig2/KeyAgg list"` | **Picked here** — Go MuSig2 must match to derive identical aggregate public keys `Q`. |
| **MuSig2 `KEYAGG_COEFF_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/KeyAgg coefficient"` | `"secp512k1/MuSig2/KeyAgg coefficient"` | **Picked here** — Go MuSig2 must match (with BIP-327 second-distinct-key `a_i = 1` rule). |
| **MuSig2 `AUX_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/aux"` | `"secp512k1/MuSig2/aux"` | **Picked here** — Go MuSig2 must match for secret-key XOR masking in `NonceGen` / `DeterministicSign`. |
| **MuSig2 `NONCE_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/nonce"` | `"secp512k1/MuSig2/nonce"` | **Picked here** — Go MuSig2 must match tag + exact length framing (§4.2) to reproduce `NonceGen` vectors. |
| **MuSig2 `DET_NONCE_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/deterministic/nonce"` | `"secp512k1/MuSig2/deterministic/nonce"` | **Picked here** — Go MuSig2 must match tag + framing (§4.4) for `DeterministicSign`. |
| **MuSig2 `NONCECOEF_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/MuSig2/noncecoef"` | `"secp512k1/MuSig2/noncecoef"` | **Picked here** — Go MuSig2 must match to derive identical binding coefficient `b` and session `R`. |
| **Schnorr `BATCH_TAG_DRAFT`** | **`draft-finneycurves-rs`** | `"secp384k1/schnorr/batch"` | `"secp512k1/schnorr/batch"` | Verifier-internal CSPRNG weight transcript only; zero wire or Go impact. |

---

## 2. Milestone A Specification (`schnorr` & `ecdh`)

### 2.1 BIP-340-Style Schnorr (`finney{384,512}::schnorr`)

1. **Key derivation (`SigningKey::from_bytes`):**
   - Input: canonical secret scalar `d ∈ [1, n − 1]` (`L` big-endian bytes).
   - Compute `P = d · G` in constant time (`mul_base_ct`).
   - Effective signing scalar: `d' = d` if `P.y` is even, else `n − d` (`ConditionallySelectable`).
   - Note on **Finney-384**: because `G = (1, Gy)` has **odd** `Gy`, `d = 1` yields `d' = n − 1` while `xonly_pk = 0x00...01` lifts to `−G` (even `y`). `SigningKey::to_bytes()` preserves the original input scalar `d` (both `raw_secret` and `signing_scalar` implement `ZeroizeOnDrop`), so `from_bytes(&b)?.to_bytes() == b`.
2. **Nonce & signature generation (`sign_with_aux` / `sign_deterministic` / `try_sign_with_rng`):**
   - Auxiliary randomness `a`: `[u8; L]` (when `aux == None` in `sign_deterministic` / `Signer::try_sign`, `a = [0x00; L]`).
   - Mask: `t = bytes(d') XOR TaggedHash("<curve>/aux", a)`.
   - Raw nonce: `k_0 = TaggedHash("<curve>/nonce", t || pk_x[L] || msg) mod n` (fail with `Error` if `k_0 == 0`; as in `libsecp256k1` the failure is carried as a flag to the end of the function rather than taken as an early return, so signing has no branch on secret data — see `sign_multipart_with_aux_ct`).
   - Compute `R = k_0 · G` (`mul_base_ct`); set `k = k_0` if `R.y` is even, else `n − k_0`.
   - Challenge: `e = TaggedHash("<curve>/challenge", R.x[L] || pk_x[L] || msg) mod n`.
   - Signature: `sig = R.x[L] || bytes((k + e · d') mod n)[L]` (`2L` bytes: `96` or `128`).
   - **No signing method verifies its own output**, in any build profile, except `sign_with_aux_verified`. This matches `libsecp256k1` (`secp256k1_schnorrsig_sign32` does not verify; Bitcoin Core adds the check on top in `CKey::SignSchnorr`). `sign_with_aux`, `sign_deterministic` and the `Signer` / `RandomizedSigner` / `MultipartSigner` trait implementations all return the signature unverified; callers that want the BIP-340 fault-injection countermeasure call `sign_with_aux_verified`.
3. **Zero-inversion fast-reject verification (`VerifyingKey::verify`):**
   - Parse `0 <= r < p` and `0 <= s < n` (`s == 0` is permitted per BIP-340 and `roasbeef/finneycurves`).
   - Compute `e = TaggedHash("<curve>/challenge", r[L] || pk_x[L] || msg) mod n`.
   - Evaluate `R_jac = (−e) · P_even + s · G` directly in Jacobian coordinates (`VartimeJac`: 4-stream GLV + width-5 w-NAF + Strauss).
   - Reject infinity or a mismatched x-coordinate (`R_jac.X != r · R_jac.Z²`) without a final field inversion.
   - Only when `X` matches, invert `R_jac.Z` once (`invert_vartime_fast`) and require `(R_jac.Y · Z⁻³) mod 2 == 0`.
4. **Taproot x-only tweaking (`tweak_add`, `check_tweaked`):**
   - Given internal x-only public key `P` (lifted to even `y`) and canonical tweak scalar `t ∈ [0, n − 1]`, compute `Q = P + t · G` (rejecting `Q == O`). Returns `(VerifyingKey(Q.x), q_had_odd_y)`.
   - On `SigningKey`, updates `d_tweaked = (d' + t) mod n` (rejecting `0`), normalizing to `n − d_tweaked` if `Q.y` was odd.
5. **Zero-`alloc` `#![no_std]` batch verification (`verify_batch`):**
   - API: `verify_batch(items: &[BatchItem<'_>], rand_seed: &[u8; L]) -> Result<()>`, where a `BatchItem` is `(verifying_key, message, signature)`. No `alloc`. An empty batch is accepted; a batch of one is plain `verify`.
   - Checks `(−∑ u_i · s_i) · G + ∑ (u_i · R_i + (u_i · e_i) · P_i) == O`, with `R_i = lift_x_even(r_i)` (rejecting the batch if any `r_i` does not lift) and `e_i` the usual challenge.
   - Randomizers: `batch_key = TaggedHash(BATCH_TAG_DRAFT, rand_seed[L] || ∏_i (pk_x_i[L] || sig_i[2L] || u64_be(len(msg_i)) || msg_i))`, then `u_0 = 1` and `u_i = (int(H(batch_key || u64_be(i))) mod (n − 1)) + 1` for `i ≥ 1`. The transcript covers every key, signature and message, so the randomizers cannot be chosen before the batch is fixed. `rand_seed` is caller-supplied: fresh CSPRNG bytes are recommended against an adversary who can influence how signatures are grouped into batches; `[0x00; L]` makes the check deterministic. There is no RNG-taking variant.
   - Evaluation: the sum over the signatures is a Strauss multi-scalar multiplication (GLV + width-5 w-NAF per point, the structure of `libsecp256k1`'s `ecmult_multi_var`), taken four signatures (eight points) at a time so that they share one doubling chain; `G` is handled by one fixed-base multiplication at the end. Working memory is a fixed stack buffer (about `10 KiB` / `14 KiB`) for any batch size. A failing batch says only that at least one signature is invalid.
   - `libsecp256k1` has no batch verification in its released API; this follows the BIP-340 batch equation.

---

## 3. Milestone B Specification (`ellswift` — Draft Details for Go)

Both Finney-384 and Finney-512 satisfy `y² = x³ + 7` with `p ≡ 7 (mod 12)` (`p ≡ 1 mod 3` and `p ≡ 3 mod 4`), so BIP-324's Shallue–van de Woestijne `XSwiftEC` / `XSwiftECInv` polynomials carry over verbatim with curve-specific `MINUS_3_SQRT`:

- **Constant `MINUS_3_SQRT`:** Principal square root `c_0 = (−3)^((p + 1) / 4) mod p` (the unique square root of `−3` that is itself a quadratic residue modulo `p`):
  - **Finney-384:** `0xe12dd99df440af90a5242019e63c661b05745cb4ff47da1a8942f1e4e505e03696358342ec2dcaec8f439e61df4f19f9`
  - **Finney-512:** `0x23a4d0b97db73512e854e5fd6ce86b1e7724bd21f0d97528069ec620e5284e905eac97c7687d11d2f2fb13ef6ff6bb72164f801ce9fd0132db60bea13c9d7b10`
  - Auxiliary constants: `HALF = 2⁻¹ mod p = (p + 1) / 2`, `C1 = (1 − MINUS_3_SQRT) / 2 mod p`, `C2 = (1 + MINUS_3_SQRT) / 2 mod p`. These are the two primitive **sixth** roots of unity in `F_p`: `{C1, C2} = {−β, −β²}`, the negatives of the primitive cube roots of unity `β, β² = (−1 ± MINUS_3_SQRT) / 2` (so `C1 + C2 = 1` and `C1 · C2 = 1`).
- **Constant-time `XSwiftEC(u_bytes, t_bytes)` (`EllSwiftPubKey::decode_xonly`):**
  1. Reduce `u = int(u_bytes) mod p` and `t = int(t_bytes) mod p` in constant time (`FieldElement::reduce_bytes`).
  2. Replace `u == 0` with `1` and `t == 0` with `1`; if `u³ + t² + 7 == 0`, replace `t` with `2 · t`.
  3. Compute `X = (u³ + 7 − t²) / (2 · t)`, `Y = (X + t) / (MINUS_3_SQRT · u)`, and candidate abscissas:
     - `x_1 = u + 4 · Y²`
     - `x_2 = (−X / Y − u) / 2`
     - `x_3 = (X / Y − u) / 2`
  4. Evaluate all three `lift_even_ct(x_j)` unconditionally and select the first valid `(x_j, y_even)` in priority order `x_1`, then `x_2`, else `x_3` using `ConditionallySelectable`.
- **Draft Deterministic Encoding PRNG (`CREATE_TAG_DRAFT` — what Go must match to reproduce encoding vectors):**
  - Tag: `"secp384k1/ellswift/create"` (Finney-384) or `"secp512k1/ellswift/create"` (Finney-512).
  - Derive `L`-byte `prng_seed`:
    - Public point (`encode_point_with_aux(P, aux)`): `TaggedHash(CREATE_TAG_DRAFT, 0x00 || P.x[L] || aux[L])`.
    - Secret scalar (`create_from_secret_with_aux(d, aux)`): `TaggedHash(CREATE_TAG_DRAFT, 0x01 || bytes(d)[L] || (d·G).x[L] || aux[L])`.
  - For counter `ctr: u32 = 0, 1, 2, ...` (`ctr_be = ctr.to_be_bytes()`, `4` bytes):
    1. `u_bytes = TaggedHash(CREATE_TAG_DRAFT, prng_seed[L] || ctr_be[4] || 0x00)`. If `int(u_bytes) == 0` or `int(u_bytes) >= p`, increment `ctr` and continue.
    2. `case = TaggedHash(CREATE_TAG_DRAFT, prng_seed[L] || ctr_be[4] || 0x01)[0] & 0x07`.
    3. If `t = XSwiftECInv(P.x, u, case)` returns `Some(t)`, return `u.to_bytes()[L] || t.to_bytes()[L]` (`2L` bytes).
- **Draft Directional BIP-324 v2 XDH (`XDH_TAG_DRAFT` — what Go must match for `bip324_xdh_shared_secret`):**
  - Tag: `"secp384k1/ellswift/xdh"` (Finney-384) or `"secp512k1/ellswift/xdh"` (Finney-512).
  - Let `shared_x = (d · lift_x_even(XSwiftEC(theirs))).x` (`L` big-endian bytes).
  - Initiator (`initiating == true`): `TaggedHash(XDH_TAG_DRAFT, ours[2L] || theirs[2L] || shared_x[L])`.
  - Responder (`initiating == false`): `TaggedHash(XDH_TAG_DRAFT, theirs[2L] || ours[2L] || shared_x[L])`.

---

## 4. Milestone C Specification (`musig2` — Draft Details for Go)

`finney{384,512}::musig2` ports every algorithm of [BIP-327](https://bips.dev/327/) from 32-byte `secp256k1` / `SHA-256` to `L`-byte Finney curves (`L = 48, SHA-384` and `L = 64, SHA-512`). Below are the exact byte widths and hash inputs a Go implementation must use to interoperate on key aggregation, nonces, and partial signatures:

### 4.1 Wire Widths

| Object | Finney-384 (`L = 48`) | Finney-512 (`L = 64`) | Encoding |
|---|---:|---:|---|
| Individual `plain_pk` | `49 B` | `65 B` | Compressed SEC 1 (`0x02` / `0x03 \|\| x[L]`; infinity rejected). |
| Aggregate `xonly_pk` | `48 B` | `64 B` | Big-endian `Q.x` (implicitly lifted to even `y`). |
| `PubNonce` (`R_1 \|\| R_2`) | `98 B` | `130 B` | Two finite compressed SEC 1 points (`[0x00; L+1]` rejected in `PubNonce`). |
| `AggNonce` (`R_1 \|\| R_2`) | `98 B` | `130 B` | Two BIP-327 `cbytes_ext` points (compressed SEC 1, or `[0x00; L+1]` if `R_j == O`). |
| Partial signature `s_i` | `48 B` | `64 B` | Canonical big-endian scalar `s_i ∈ [0, n − 1]`. |
| Final `Signature` | `96 B` | `128 B` | Standard Finney Schnorr `R.x[L] \|\| s[L]` (**verifies in Go today**). |

### 4.2 Draft Tagged Hashes & Exact Byte Framing

1. **Key-list hash (`KEYAGG_LIST_TAG_DRAFT = "secp{384,512}k1/MuSig2/KeyAgg list"`):**
   - `keys_hash = TaggedHash(KEYAGG_LIST_TAG_DRAFT, pk_1[L+1] || pk_2[L+1] || ... || pk_u[L+1])` (`L` bytes).
2. **Key-aggregation coefficient (`KEYAGG_COEFF_TAG_DRAFT = "secp{384,512}k1/MuSig2/KeyAgg coefficient"`):**
   - Let `second_key` be the first `pk_k` (`k >= 2`) with `pk_k != pk_1` (or `[0x00; L+1]` if all keys equal `pk_1`).
   - If `pk_i == second_key`, `a_i = 1`; else `a_i = TaggedHash(KEYAGG_COEFF_TAG_DRAFT, keys_hash[L] || pk_i[L+1]) mod n`.
3. **Nonce secret-key mask (`AUX_TAG_DRAFT = "secp{384,512}k1/MuSig2/aux"`):**
   - If `sk` (`[u8; L]`) is supplied to `NonceGen`, `rand' = sk XOR TaggedHash(AUX_TAG_DRAFT, session_rand[L])`; else `rand' = session_rand`.
4. **Nonce scalar derivation (`NONCE_TAG_DRAFT = "secp{384,512}k1/MuSig2/nonce"`, `i ∈ {0, 1}`):**
   - Mirrors BIP-327 `nonce_hash` length prefixes scaled to `L`:
     ```text
     k_{i+1} = TaggedHash(
         NONCE_TAG_DRAFT,
         rand'[L]
         || u8(L + 1) || pk[L + 1]
         || (u8(L) || aggpk[L]                   if aggpk is Some, else 0x00)
         || (0x01 || u64_be(len(msg)) || msg     if msg is Some,   else 0x00)
         || u32_be(len(extra_in)) || extra_in    (empty slice -> 0x00000000)
         || u8(i)
     ) mod n
     ```
5. **Stateless deterministic final-signer nonce (`DET_NONCE_TAG_DRAFT = "secp{384,512}k1/MuSig2/deterministic/nonce"`, `i ∈ {0, 1}`):**
   - If `aux_rand` (`[u8; L]`) is supplied, `sk' = sk XOR TaggedHash(AUX_TAG_DRAFT, aux_rand)`; else `sk' = sk`.
     ```text
     k_{i+1} = TaggedHash(
         DET_NONCE_TAG_DRAFT,
         sk'[L] || agg_other_nonce[2(L + 1)] || aggpk[L] || u64_be(len(msg)) || msg || u8(i)
     ) mod n
     ```
6. **Session nonce binding coefficient (`NONCECOEF_TAG_DRAFT = "secp{384,512}k1/MuSig2/noncecoef"`):**
   - `b = TaggedHash(NONCECOEF_TAG_DRAFT, aggnonce[2(L + 1)] || Q.x[L] || msg) mod n`.
   - Effective session nonce: `R = R_1 + b · R_2`, substituting `R = G` if `R_1 + b · R_2 == O` (BIP-327 rogue-cancellation defense).
7. **Challenge hash (**upstream** `CHALLENGE_TAG = "secp{384,512}k1/challenge"`):**
   - `e = TaggedHash(CHALLENGE_TAG, R.x[L] || Q.x[L] || msg) mod n`.
   - Because `CHALLENGE_TAG` is upstream's exact Schnorr challenge tag, `partial_sig_agg` outputs `(R.x, (∑ s_i + e · g · tacc) mod n)`, which verifies directly under `roasbeef/finneycurves` `PublicKey.Verify`.

### 4.3 Signing API Behaviour

These points are not wire-visible, but a caller porting from another MuSig2 implementation should know them:

1. **The public-key list is bound to the context.** `Session::sign`, `Session::sign_verified`, `Session::partial_sig_verify` and `deterministic_sign` take the `pubkeys` list again. Unless it is the exact ordered list the `KeyAggContext` was built from (its `keys_hash` is recomputed and compared), the signing functions fail with `MusigError::PubkeysMismatch` and `partial_sig_verify` returns `false`; a signer key that is not in the list fails with `MusigError::SignerNotInPubkeys`. The key-aggregation coefficient `a_i` therefore always comes from the list that produced the aggregate key `Q`.
2. **Partial signing does not verify its own output.** `Session::sign` returns the partial signature unverified, like `libsecp256k1`'s `secp256k1_musig_partial_sign`. `Session::sign_verified` additionally takes the signer's own `PubNonce` and runs `PartialSigVerify` before releasing the partial signature (the BIP-327 fault countermeasure), failing with `MusigError::InvalidPartialSignature(0)`.
3. **`extra_in` is limited to `2^32 − 1` bytes**, the range of its `u32_be` length prefix. Longer input is rejected with `MusigError::ExtraInputTooLong` instead of being framed with a truncated length.
4. **`deterministic_sign` requires finite nonce halves.** An aggregate of the other signers' nonces with `R_1 == O` or `R_2 == O` is rejected with `MusigError::InvalidNonce`.
5. **A `SecNonce` is single-use by construction**: it is not `Clone`, signing consumes it by value, and it is wiped when dropped.
