# Phase 2 Research & Design Recommendation: Schnorr Signatures on Finney-384 & Finney-512

> **Status:** **Implemented in Phase 2 (Milestones A, B & C)!** See [`docs/PROTOCOL_SPECS.md`](PROTOCOL_SPECS.md) for the authoritative specification and the upstream-verified vs `draft-finneycurves-rs` domain-tag contract (`schnorr`, `ecdh`, `ellswift`, `musig2`), and [`vectors/`](../vectors/SCHEMA.md) (`finney{384,512}_protocols_v1.json`) for the 88 cross-checked JSON protocol vectors. Black-box testing against `roasbeef/finneycurves` confirmed that Go's `priv.Sign(msg, nil)` uses **zero-aux masking** (`aux_rand = [0u8; L]`), matching our recommendation in §2.5.

This document surveys how BIP-340-style Schnorr signatures are specified across the 384-bit / 512-bit Koblitz-curve ecosystem, identifies subtle interoperability and security traps across existing implementations, and recommends a concrete Rust architecture for Phase 2 of `finneycurves-rs`.

---

## 1. Ecosystem Survey

Four primary references inform a Schnorr signature specification for Finney-384 (`secp384k1`) and Finney-512 (`secp512k1` candidate):

1. **[BIP-340](https://bips.dev/340/)** (*Wuille, Nick, Ruffing, 2020*) — Taproot Schnorr over `secp256k1` (`SHA-256`, 32-byte even-`y` x-only public keys, 64-byte signatures).
2. **[`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves)** (*commit `41a059df945280752bc9578a394bfcdfa5e3d534`*, Markdown docs `docs/wiki/implementation/schnorr.md`, `docs/wiki/implementation/secp512k1-package.md`, `docs/wiki/open-questions.md`) — Upstream Go specification for **Finney-384** and **Finney-512** (our mathematical equivalence target).
3. **[`callebtc/secp384k1`](https://github.com/callebtc/secp384k1)** (*`doc/secp384k1_migration_plan.md` §5.2, §6.4–6.7*) — C port of `libsecp256k1` (including Schnorr, MuSig2, ElligatorSwift, and Silent Payments) over a *different* 384-bit curve (`p = 2^384 − 25,454,517`, `y² = x³ + 10`), useful for comparing 384-bit BIP-340 scaling conventions.
4. **[`RustCrypto/elliptic-curves` (`k256 0.14.0`)](https://github.com/RustCrypto/elliptic-curves)** — Idiomatic `#![no_std]` Rust API conventions built on `signature 3.0` and `sha2 0.11`.

### Side-by-Side Comparison

| Property | BIP-340 (`secp256k1`) | `roasbeef/finneycurves` **Finney-384** | `roasbeef/finneycurves` **Finney-512** | `callebtc/secp384k1` ("BIP-340-384") |
|---|---|---|---|---|
| **Curve `(p, b)`** | `2^256 − 2^32 − 977`, `b = 7` | `2^384 − 225,114,369`, `b = 7` | `2^512 − 314,258,493`, `b = 7` | `2^384 − 25,454,517`, `b = 10` |
| **Generator `Gy` parity** | Even (`0x02`) | **Odd (`0x03`)** | Even (`0x02`) | Even (`0x02`) |
| **Secret key width** | 32 B (`[1, n − 1]`) | **48 B** (`[1, n − 1]`) | **64 B** (`[1, n − 1]`) | 48 B (`[1, n − 1]`) |
| **X-only public key** | 32 B (even `y`) | **48 B** (even `y`) | **64 B** (even `y`) | 48 B (even `y`) |
| **Signature `R_x \|\| s`** | 64 B (`32 + 32`) | **96 B** (`48 + 48`) | **128 B** (`64 + 64`) | 96 B (`48 + 48`) |
| **Hash function `H`** | `SHA-256` (32 B out, 64 B block) | **`SHA-384`** (48 B out, 128 B block) | **`SHA-512`** (64 B out, 128 B block) | `SHA-384` (48 B out, 128 B block) |
| **Tagged-hash prefix `H(tag) \|\| H(tag)`** | `64 B` (**1 exact block** → midstate) | `96 B` (`< 128 B` block → const prefix) | `128 B` (**1 exact block** → midstate!) | `96 B` (`< 128 B` block → const prefix) |
| **Aux tag** | `"BIP0340/aux"` | **`"secp384k1/aux"`** | **`"secp512k1/aux"`** | `"BIP0340-384/aux"` |
| **Nonce tag** | `"BIP0340/nonce"` | **`"secp384k1/nonce"`** | **`"secp512k1/nonce"`** | `"BIP0340-384/nonce"` |
| **Challenge tag** | `"BIP0340/challenge"` | **`"secp384k1/challenge"`** | **`"secp512k1/challenge"`** | `"BIP0340-384/challenge"` |
| **Message length** | 32 B originally; arbitrary in `sign_custom` | **Arbitrary `&[u8]`** | **Arbitrary `&[u8]`** | 48 B (`sign48`) or arbitrary (`sign_custom`) |
| **External test vectors** | Official BIP-340 CSV vectors | None yet (`open-questions.md`) | None yet (`secp512k1-package.md`) | Internal C generator |

---

## 2. Six Technical Nuances & Traps Uncovered During Research

### 2.1 Hash-Width & Block-Alignment Geometry (`SHA-384` vs `SHA-512`)

- **Single-subtraction scalar reduction:** For both Finney-384 (`2^383 < n_384 < 2^384`) and Finney-512 (`2^511 < n_512 < 2^512`), `SHA-384` (48 bytes) and `SHA-512` (64 bytes) produce outputs strictly below `2 * n`. Reducing a nonce or challenge digest modulo `n` requires **only one constant-time conditional subtraction**, which is already implemented in `finneycurves-rs` via `<Scalar as Reduce<FieldBytes>>::reduce`.
- **Tagged-hash midstate caching asymmetry:**
  - Both `SHA-384` and `SHA-512` use the **same 128-byte compression block** (`Sha512VarCore`).
  - On **Finney-384**, `SHA384(tag) || SHA384(tag)` is `48 + 48 = 96` bytes (`32` bytes short of one 128-byte block). We cannot freeze a full block-aligned midstate after the tag alone, **but** we should precompute the three `[u8; 96]` tag prefixes (`AUX_PREFIX`, `NONCE_PREFIX`, `CHALLENGE_PREFIX`) as compile-time constants so each tagged hash skips two `SHA-384` evaluations.
  - On **Finney-512**, `SHA512(tag) || SHA512(tag)` is `64 + 64 = 128` bytes — **filling one exact 128-byte `SHA-512` compression block**! That restores BIP-340's exact midstate optimization: we can initialize each tagged `Sha512` instance by cloning a pre-compressed 1-block state (or feeding a `const [u8; 128]` prefix).

### 2.2 Finney-384's Odd Generator `Gy` (`d = 1` Negation)

Unlike `secp256k1`, Finney-512, and `callebtc/secp384k1`—all of which have an **even** generator `Gy`—**Finney-384's generator `G = (1, Gy)` has odd `Gy` (`...f0065`)**:

- For secret key `d = 1`, `P = 1 · G = G` has odd `y`.
- Under BIP-340 key preparation (`d' = d` if `P.y` is even, else `n − d`), `SigningKey::from_bytes(1)` **must negate** the internal signing scalar to `d' = n − 1`, while its 48-byte x-only `VerifyingKey` serializes as `0x00...01` (which `decode_xonly` lifts to `−G`, the even-`y` point!).
- Every cross-implementation Schnorr test-vector suite **must** explicitly include `d = 1` and `d = n − 1` on Finney-384 to catch implementations that forget key-parity negation or serialize before negating.

### 2.3 Trap in RustCrypto `k256::schnorr`: `Signer::sign(msg)` Pre-Hashes `msg` Twice!

Inspecting `k256 0.14.0` (`src/schnorr/signing.rs` and `verifying.rs`) revealed an important interoperability trap:

- In `k256::schnorr`, `SigningKey`'s implementation of `signature::Signer::try_sign(msg)` first hashes `msg` with **un-tagged `SHA-256`** and then passes that 32-byte digest into `sign_raw(prehash, aux)`, computing:
  `TaggedHash("BIP0340/challenge", r || pk || SHA256(msg))`!
- In `roasbeef/finneycurves` (`docs/wiki/implementation/schnorr.md`), `Sign(msg, aux)` and `Verify(msg, sig)` accept arbitrary-length `msg` and pass **`msg` directly** into the tagged hashes:
  `TaggedHash("secp384k1/challenge", r || pk || msg)`!
- **Consequence:** If we copied `k256::schnorr`'s `Signer` / `Verifier` wiring, `signing_key.sign(b"hello")` in Rust would **fail to verify** in Go's `pubKey.Verify(b"hello", sig)`!
- **Fix for `finneycurves-rs`:** Implement `signature::Signer` / `MultipartSigner` and `signature::Verifier` / `MultipartVerifier` to feed the raw message bytes (or message chunks!) directly into the `"secp{384,512}k1/nonce"` and `"secp{384,512}k1/challenge"` streaming `Sha384`/`Sha512` state—matching `roasbeef/finneycurves` bit-for-bit. Callers who explicitly want to sign an already-computed external digest can pass `&digest` (or use `DigestSigner` behind an explicit `sign_digest` method with clear documentation that it signs the digest bytes).

### 2.4 Trap in `k256::schnorr`: Over-Rejecting `s == 0` (`NonZeroScalar` vs `Scalar`)

- `k256::schnorr::Signature` stores `s: NonZeroScalar` and explicitly rejects `r == 0` and `s == 0` during `Signature::from_bytes`.
- In both **BIP-340** and **`roasbeef/finneycurves`** (`Verify` rejects only `r >= p` and `s >= n`), **`s == 0` is algebraically valid** (`0 <= s < n`): if `k ≡ −e·d' (mod n)` with `e != 0`, then `R = (−e·d')·G = −e·P` is a valid finite curve point and `s = k + e·d' = 0 (mod n)` satisfies `s·G − e·P = −e·P = R`. (Note also that `r == 0` is already naturally rejected on both Finney-384 and Finney-512 during verification because `(7 / p_384) = (7 / p_512) = −1` by quadratic reciprocity, so `x = 0` is not on either curve.)
- **Fix for `finneycurves-rs`:** Represent `Signature` as `{ r: FieldElement, s: Scalar }` accepting all canonical `0 <= r < p` and `0 <= s < n`.

### 2.5 Deterministic `aux == None` Semantics (`Sign(msg, nil)` vs `ZERO_MASK`)

There are **two** ways BIP-340-derived libraries implement deterministic signing when no auxiliary randomness is supplied:

1. **Zero-aux masking (`libsecp256k1` / `callebtc/secp384k1` / `k256`):** Substitute `aux_rand = [0u8; L]` (`48` or `64` zero bytes) and still XOR with the precomputed mask:
   `t = bytes(d') XOR TaggedHash("<curve>/aux", [0u8; L])`.
2. **Unmasked deterministic fallback:** When `aux == nil`, skip `"<curve>/aux"` altogether (`t = bytes(d')`) and feed `t || pk || msg` directly into `"<curve>/nonce"`.

`roasbeef/finneycurves`'s wiki (`docs/wiki/implementation/schnorr.md`) states *"With `aux` nil the signature is deterministic"* without spelling out whether `nil` uses `aux = [0u8; 48]` or skips the XOR mask. Per our clean-room policy (never reading upstream `.go` files), at the start of Phase 2 we will run a 5-line black-box check in `scripts/crosscheck-go.sh` testing whether `priv.Sign(msg, nil) == priv.Sign(msg, new([48]byte))` in Go, ensuring 100% deterministic-mode compatibility.

### 2.6 Zero / Uninitialized Public-Key & Fault-Injection Hardening

- **Zero-key bug (`TestSchnorrZeroKey`):** Upstream `docs/wiki/implementation/schnorr.md` notes that a zero-initialized Go `PublicKey{}` previously accepted forged signatures before its second review. In Rust, keeping `VerifyingKey`'s inner `AffinePoint` private, refusing to implement `Default`, and constructing `VerifyingKey` solely through `from_bytes` / `try_from(AffinePoint)` (rejecting `IDENTITY` and normalizing/enforcing even `y`) makes an uninitialized or identity `VerifyingKey` **unrepresentable in safe Rust**.
- **`k == 0` handling in `#![no_std]`:** Go's `Sign` panics if the nonce hash reduces to `0 mod n` (`Pr ≈ 2^−383`). In a `#![no_std]` Rust library, panicking on any signing path is undesirable; returning `Result<Signature, signature::Error>` (or retrying with incremented `aux` in `Signer::try_sign` as `k256` does when RNG/aux isn't pinned) is strictly cleaner.
- **Fault-attack countermeasure:** BIP-340 recommends verifying every freshly generated signature before returning it so a transient fault during `R = k·G` cannot leak `d'` via `s = k + e·d'`. **As implemented:** the library follows `libsecp256k1`, whose `secp256k1_schnorrsig_sign32` does not verify (Bitcoin Core adds the check one layer up, in `CKey::SignSchnorr`). No signing method verifies its own output in any build profile — not `sign_with_aux`, not `sign_deterministic`, not the `Signer` / `RandomizedSigner` traits — and the one that does is the explicit `sign_with_aux_verified`. An earlier revision verified in debug builds only, which made debug and release behave differently and is gone.

---

## 3. Open Questions to Confirm Before Freezing Wire Format

Before declaring Finney Schnorr wire-stable across implementations, three ecosystem-level questions are worth aligning on with upstream (`roasbeef/finneycurves`):

1. **Canonical Domain-Separation Tag Prefix (`"secp384k1/*"` vs `"Finney384/*"` vs `"BIP0340-384/*"`):**
   - `roasbeef/finneycurves` currently uses `"secp384k1/{aux,nonce,challenge}"` and `"secp512k1/{aux,nonce,challenge}"`.
   - Because `callebtc/secp384k1` also calls its (different!) curve `secp384k1` (using `"BIP0340-384/*"`), keeping `"secp384k1/*"` avoids colliding with Calle's tags, though `"Finney384/*"` / `"Finney512/*"` would make the curve identity even more explicit if upstream ever revises tags.
   - **Recommendation:** Default to **`"secp384k1/*"`** and **`"secp512k1/*"`** for immediate bit-for-bit interoperability with `roasbeef/finneycurves`, while structuring our internal tagged-hash helper around a `const` `SchnorrDomain` struct so supporting alternate domain tags requires zero algorithmic changes.
2. **Deterministic `aux == None` Convention:**
   - Confirm via black-box `go run` check whether `Sign(msg, nil)` equals `Sign(msg, &[0u8; 48])` (`ZERO_MASK`, matching BIP-340 / `libsecp256k1`) or omits the `"*/aux"` XOR, and expose both `sign_deterministic(&msg)` (matching Go's `Sign(msg, nil)`) and `sign_with_aux(&msg, &aux)` (`aux: &[u8; 48]` / `&[u8; 64]`).
3. **Scope of Higher-Level Protocols (MuSig2, Taproot Tweaking, Batch Verification):**
   - Phase 2A should land core **BIP-340-style Schnorr + Jacobian zero-inversion fast reject + batch verification + `v2` cross-implementation JSON vectors + `dudect` signing coverage** first, keeping Taproot x-only key tweaking (`tweak_add`) and MuSig2 for Phase 2B once core vectors are locked.

---

## 4. Recommended Phase 2 Architecture for `finneycurves-rs`

### 4.1 Feature Flags & RustCrypto Dependencies (`Cargo.toml`)

Keep the default crate footprint minimal and `#![no_std]` / zero-`alloc`, gating Schnorr behind an opt-in `schnorr` Cargo feature using **only approved RustCrypto crates**:

```toml
[features]
default = []
alloc = ["elliptic-curve/alloc", "primeorder/alloc", "signature?/alloc"]
schnorr = ["dep:sha2", "dep:signature"]

[dependencies]
sha2 = { version = "0.11", default-features = false, optional = true }
signature = { version = "3.0", default-features = false, optional = true }
```

- Both `sha2 0.11` and `signature 3.0` are pure-Rust `#![no_std]` crates from the `RustCrypto` organization (`Apache-2.0 OR MIT`), requiring zero changes to our `deny.toml` license/source policy and integrating cleanly with `cargo vet` and `aarch64-unknown-none` / `thumbv7em-none-eabihf` / `wasm32-unknown-unknown`.

### 4.2 Module & Type Layout (`finney384::schnorr`, `finney512::schnorr`)

Mirror `src/curve_ops.rs` with a shared `src/schnorr_ops.rs` macro (`impl_schnorr!`) instantiated for:
- `finney384::schnorr` (`Sha384`, 48-byte keys/aux, 96-byte `SignatureBytes`, `[u8; 96]` `const` tag prefixes for `"secp384k1/{aux,nonce,challenge}"`)
- `finney512::schnorr` (`Sha512`, 64-byte keys/aux, 128-byte `SignatureBytes`, `[u8; 128]` 1-block tag prefixes for `"secp512k1/{aux,nonce,challenge}"`)

Core types per curve module:
- **`SigningKey`**:
  - Holds parity-adjusted secret `d': NonZeroScalar` + cached `verifying_key: VerifyingKey`, implements `ZeroizeOnDrop` (redacting secret material in `Debug`).
  - `from_bytes(&FieldBytes) -> Result<Self, Error>` / `to_bytes() -> FieldBytes` (note: carefully verify whether `roasbeef/finneycurves` `PrivateKey.Bytes()` returns the *original* scalar `d` or the *parity-negated* scalar `d'` via black-box `crosscheck-go.sh` so key round-tripping matches Go!).
  - `try_sign_with_rng(&mut rng, msg)` (`RandomizedSigner` — recommended primary API, hedging the nonce against a weak or repeated derivation input with fresh 48B/64B `aux_rand`; it does **not** verify the signature, see `sign_with_aux_verified` for the fault countermeasure).
  - `sign_with_aux(msg: &[u8], aux_rand: &[u8; FIELD_LEN]) -> Result<Signature, Error>`.
  - `sign_deterministic(msg: &[u8]) -> Result<Signature, Error>` (`Signer::try_sign`).
- **`VerifyingKey`**:
  - Wraps validated non-identity even-`y` `AffinePoint` + cached 48B/64B `x_bytes: FieldBytes` (so `verify` neither re-decompresses `sqrt` nor re-serializes `pk.x`!).
  - `from_bytes(&[u8; FIELD_LEN]) -> Result<Self, Error>` (`decode_xonly`).
  - `verify(msg: &[u8], sig: &Signature) -> Result<(), Error>` (`Verifier::verify` and `MultipartVerifier`).
- **`Signature`**:
  - `{ r: FieldElement, s: Scalar }` (`BYTE_SIZE = 96` or `128`), `from_bytes` / `from_slice` / `to_bytes`, constant-time `PartialEq` on `s`.

### 4.3 Zero-Inversion Invalid-Signature Rejection via `VartimeJac`

Because `src/curve_ops.rs` now has an internal `VartimeJac` engine (`2M + 5S` doubling, `8M + 3S` mixed addition, compile-time `ODD_G_TABLE` / `ODD_PHI_G_TABLE`, and 1-inversion batch-normalized `P` table), we can expose a crate-private `pub(crate) fn verify_schnorr_lincomb_vartime(e_neg: &Scalar, pk: &AffinePoint, s: &Scalar, r: &FieldElement) -> bool` that checks the Schnorr verification equation **directly in Jacobian coordinates**:

1. Compute `R = (-e) · P + s · G` as `VartimeJac { X, Y, Z, infinity }` without calling `to_projective()`.
2. If `R.infinity`, return `false` (`0` final inversions).
3. Compute `z2 = R.z.square()`. Check **`R.x == *r * z2` first**!
   - If `R.x != *r * z2`, **reject immediately** without inverting `R.z`! (Saves the final `invert_vartime_fast()` and `AffinePoint::from_coordinates` check on every invalid signature.)
4. Only when `X` matches `r · Z²`, invert `R.z` once (`z_inv = R.z.invert_vartime_fast()`) and check `!bool::from((R.y * z2_inv * z_inv).is_odd())` (Wait: `(z_inv^2) * z_inv = z_inv^3`, so `y_aff = R.y * z_inv^3` has even parity!).
   - *Bonus mathematical shortcut:* Can we check whether `y_aff = Y / Z^3` is even without even inverting `Z`? No, parity (`LSB` mod `p`) is not multiplicative, whereas **Legendre symbol** wasn't used by BIP-340 specifically so signers/verifiers use cheap parity after 1 inversion—and checking `X == r · Z²` before that 1 inversion already eliminates the final inversion on all mismatched signatures and skips `AffinePoint::from_coordinates`'s `x^3 + 7` re-validation even on valid signatures!

### 4.4 Cross-Implementation `v2` Test Vectors & `dudect` Extension

Upstream `roasbeef/finneycurves` explicitly lists two open gaps in [`docs/wiki/open-questions.md`](https://github.com/roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/open-questions.md):
1. *"Test vectors and interoperability: The Schnorr scheme is this repo's own. There's nothing to test it against except itself."*
2. *"The constant-time claim is unmeasured... Nobody has run a leak test such as dudect on it."*

Phase 2 of `finneycurves-rs` will directly close **both** gaps:
- **`vectors/finney384_schnorr_v1.json` & `vectors/finney512_schnorr_v1.json` + `scripts/crosscheck-go.sh`:**
  - Positive signing & verification vectors covering `d = 1` (odd `Gy` negation on Finney-384!), `d = n − 1`, GLV rounding-cliff keys, empty message `""`, 1-byte, 48/64-byte, 128-byte (SHA-384/512 block boundary!), and multi-block messages, both deterministic (`aux = None`) and randomized (`aux = non-zero`).
  - Negative verification-only vectors modeled after BIP-340 vectors `5–14`: `r >= p` (`r = p`), `s >= n` (`s = n`), `pk` on the quadratic twist, signature crafted for negated nonce point `−R` (matching `R_x` with **odd** `R_y`!), bit-flipped `r` / `s` / `msg`, and `s = 0` valid algebraic edge vector.
- **`examples/ct_dudect.rs` signing timing checks:**
  - Class 0 vs Class 1 checks on `SigningKey::from_bytes` (`d·G` even `y` vs odd `y` negation branch!) and `SigningKey::sign_with_aux` (`k·G` even `y` vs odd `y`, small vs random `d`, small vs random `k`).
