# BIP-340-style Schnorr signatures over decaf448

**Status: a strawman written for this repository's comparison. No one has proposed it for Bitcoin, and it has had no outside review.** It exists so that Decaf448 can be measured doing the same job as the other candidates, and as a starting point if a real specification is ever written. [`DECAF448_SCOPING.md`](DECAF448_SCOPING.md) covers what building a production library for it would involve.

The scheme is BIP-340 moved onto the decaf448 group of [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.html), with as few changes as the group allows. Every change is listed in the [differences from BIP-340](#differences-from-bip-340) section, with the reason for it.

| | |
|---|---|
| Group | decaf448 (RFC 9496 section 5): prime order `l ≈ 2^446`, on edwards448 |
| Secret key | 56 bytes, a scalar in `[1, l − 1]`, little-endian |
| Public key | 56 bytes, the decaf448 encoding of `d·G` |
| Signature | 112 bytes, `R ‖ s`: a decaf448 encoding and a little-endian scalar |
| Auxiliary randomness | 32 bytes, as BIP-340 |
| Hash | SHAKE256, in BIP-340's tagged-hash construction |

Implementations in this repository:

- [`compare/reference/decaf448_schnorr.py`](../compare/reference/decaf448_schnorr.py) is a reference implementation in plain Python, written from this page and RFC 9496. It checks itself against every RFC 9496 decaf448 vector and generates the test vectors.
- [`compare/src/decaf448/`](../compare/src/decaf448/) is the Rust implementation that is benchmarked. It has two backends: fiat-crypto's p448 field with this repository's point code, and RustCrypto `ed448-goldilocks`. Both pass every vector.
- [`compare/vectors/decaf448_schnorr_v1.csv`](../compare/vectors/decaf448_schnorr_v1.csv) holds 21 vectors in the column layout of BIP-340's `test-vectors.csv`: 6 valid signatures and 15 that must be rejected.

## Notation

- `p = 2^448 − 2^224 − 1` and `l = 2^446 − 13818066809895115352007386748515426880336692474882178609894547503885`.
- `G` is the canonical decaf448 generator. Its encoding is 28 bytes `0x66` followed by 28 bytes `0x33` (RFC 9496 section 5).
- `encode(P)`, `decode(b)` and `P == Q` are RFC 9496 sections 5.3.2, 5.3.1 and 5.3.3. `decode` rejects non-canonical, negative and non-square inputs. Two internal representations must only ever be compared with RFC 9496's equality, never by their coordinates.
- `int(b)` reads a byte string as a little-endian integer. `bytes(x)` is the 56-byte little-endian encoding of `0 ≤ x < 2^448`.
- `‖` is concatenation, and `xor` is bytewise.

## Tagged hashes

```
hash_tag(x, n) = SHAKE256(T ‖ T ‖ x), read out to n bytes, where T = SHAKE256(tag), read out to 68 bytes
```

The prefix `T ‖ T` is 136 bytes, exactly one SHAKE256 rate block. An implementation can absorb it once per tag and start every hash from that saved state. BIP-340's `SHA256(tag) ‖ SHA256(tag)` fills one SHA-256 block for the same reason.

Where a hash becomes a scalar, it is read out to 112 bytes and reduced mod `l`. The bias is about `2^−450`, so there is no rejection loop to test.

| Name | Tag | Output |
|---|---|---|
| `hash_aux` | `BIP0340-Decaf448/aux` | 56 bytes |
| `hash_nonce` | `BIP0340-Decaf448/nonce` | 112 bytes, reduced mod `l` |
| `hash_challenge` | `BIP0340-Decaf448/challenge` | 112 bytes, reduced mod `l` |
| `hash_batch` | `BIP0340-Decaf448/batch` | batch verification only (below) |

## Public key generation

Input: a 56-byte secret key `sk`.

1. Let `d = int(sk)`. Fail if `d = 0` or `d ≥ l`.
2. Return `encode(d·G)`.

There is no even-`y` normalization: the encoding names the group element exactly, so `d` is used as given.

## Signing

Input: the secret key `sk` (56 bytes), the message `m` (any length) and auxiliary randomness `a` (32 bytes).

1. Let `d = int(sk)`. Fail if `d = 0` or `d ≥ l`.
2. Let `pk = encode(d·G)`.
3. Let `t = bytes(d) xor hash_aux(a, 56)`.
4. Let `k = int(hash_nonce(t ‖ pk ‖ m, 112)) mod l`. Fail if `k = 0`.
5. Let `r = encode(k·G)`.
6. Let `e = int(hash_challenge(r ‖ pk ‖ m, 112)) mod l`.
7. Return `r ‖ bytes((k + e·d) mod l)`.

As in BIP-340, `a` should be fresh randomness, and all zeros gives deterministic signing. Implementations should verify the signature before returning it, as protection against fault attacks; the Python reference does.

## Verification

Input: the public key `pk` (56 bytes), the message `m` and the signature `sig` (112 bytes).

1. Let `P = decode(pk)`. Fail if decoding fails or `P` is the identity.
2. Let `r = sig[0:56]` and `R = decode(r)`. Fail if decoding fails or `R` is the identity.
3. Let `s = int(sig[56:112])`. Fail if `s ≥ l`.
4. Let `e = int(hash_challenge(r ‖ pk ‖ m, 112)) mod l`.
5. Succeed if and only if `s·G − e·P == R`.

Each valid signature has exactly one encoding: `decode` accepts one string per group element, and `s` must be canonical. Checking `encode(s·G − e·P) = r` instead of decoding `R` is equivalent and costs about the same: one inverse square root either way.

## Batch verification

Input: `u` triples `(pk_i, m_i, sig_i)` and a seed (32 bytes; it can be all zeros when the batch is not chosen adaptively by an attacker).

1. Decode `P_i`, `R_i` and `s_i` as in verification steps 1–3. Fail if any step fails.
2. Compute `e_i` as in step 4.
3. Let `K = hash_batch(seed ‖ for each i: pk_i ‖ sig_i ‖ len(m_i) as 8 bytes little-endian ‖ m_i, 64)`.
4. Let `a_1 = 1`, and for `i ≥ 2` let `a_i = int(hash_batch(K ‖ (i − 1) as 8 bytes little-endian, 112)) mod l`.
5. Succeed if and only if `(Σ a_i·s_i)·G == Σ a_i·R_i + Σ (a_i·e_i)·P_i`.

The `a_i` are full-size scalars. Using 128-bit randomizers would roughly halve the cost of the `R_i` terms, for decaf448 and the other curves alike; it is not done here because `finneycurves`'s batch verification does not do it either.

## Differences from BIP-340

| BIP-340 | Here | Why |
|---|---|---|
| x-only public keys and `R`; the signer negates `d` and `k` to make `y` even | full group elements; no negation | A decaf448 encoding names one group element in 56 bytes. There is no parity to drop, and no byte to save by dropping it. Tweaking and MuSig2 lose BIP-340's parity bookkeeping. |
| `lift_x` with on-curve validation | RFC 9496 `decode` | decaf448's canonical decoding; it also rejects non-canonical encodings. |
| SHA-256, 32-byte outputs | SHAKE256, 112-byte outputs for scalars | A 446-bit scalar needs more than 256 bits of hash output to reduce without measurable bias. SHAKE256 is the hash of Ed448 and the RFC 9496 ecosystem (RFC 9380, 9497, 9591), and its output length is free. |
| `SHA256(tag) ‖ SHA256(tag)`, 64 bytes | `SHAKE256(tag) ‖ SHAKE256(tag)`, 2 × 68 = 136 bytes | Keeps the one-block precomputed prefix of BIP-340. |
| Big-endian integers | little-endian | RFC 9496 encodes field elements and scalars little-endian. Mixing orders in one scheme invites bugs. |
| Tags `BIP0340/*` | `BIP0340-Decaf448/*` | Domain separation from BIP-340 and from the other curves' schemes. |
| 32-byte secret keys | 56-byte secret keys | The scalar size. The auxiliary randomness stays 32 bytes, because 256 bits of fresh entropy is enough at this security level. |

## Choices a real specification would have to settle

- **The hash.** SHAKE256 is the natural fit for decaf448. A Bitcoin specification might prefer SHA-256 everywhere, as bk does with `expand_message_xmd` (section 3.3 of [`CURVE_COMPARISON.md`](CURVE_COMPARISON.md)), or SHA-512 for symmetry with secp512k1. Only `hash_tag` changes. The cost difference is too small to show in verification time.
- **Byte order.** Little-endian, as here, to match RFC 9496, or big-endian, to match Bitcoin.
- **Tags**, and whether the 32-byte auxiliary input should grow.
- **Batch verification randomizers.** Full-size, as here, or 128-bit.
- **Script integration.** Key length alone identifies a 56-byte key, as bk's tapscript proposal does for 48- and 64-byte keys.
