# Decaf448 Schnorr: scoping a production library

This page collects what this repository can say, before anyone builds it, about a small, heavily reviewed library for BIP-340-style Schnorr signatures over decaf448:

- how fast the scheme can be;
- how big its keys and signatures are;
- what building the library would take, and what can be borrowed;
- what is still unknown.

The scheme is specified in [`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md). The measured implementation is [`compare/src/decaf448/`](../compare/src/decaf448/), about 1,000 lines of Rust without tests. All numbers are from an Apple M4 Max, through the same harness as every other curve in [`CURVE_COMPARISON.md`](CURVE_COMPARISON.md). Raw output is in [`compare/results/`](../compare/results/).

## Summary

- **Signing costs the same as on the 384-bit curves:** 42.9 µs against secp384k1's 41.9 µs.
- **Verifying one signature costs 1.28× the 384-bit curves** (100.6 µs against 78.3 µs). That is 0.74× the 512-bit curves and 6.1× libsecp256k1.
- **Batch verification costs the same as on the 384-bit curves:** 65.3 µs per signature against 67.4 µs, for batches of 64 or more. Batching helps Decaf448 more than the GLV curves, because the doublings it shares are the part that GLV already halves on the other curves.
- **Keys and signatures are 56 and 112 bytes:** 8 and 16 bytes more than the 384-bit curves, and 8 and 16 bytes fewer than the 512-bit curves.
- **Its security level is in between:** rho 2^222.8, against 2^191 and 2^255. It meets every SafeCurves criterion. It has no CM structure, complete addition formulas and prime order, with no cofactor handling exposed to protocols.
- **The library would be small.** Everything a Schnorr library needs exists here in about 1,000 lines and passes the RFC 9496 vectors. The field arithmetic can come from fiat-crypto, formally verified, as this repository's own curves' does. There is no GLV decomposition, no exceptional case in the addition formulas, no x-only parity bookkeeping and no cofactor logic. The work that remains is mostly assurance: constant-time validation, fuzzing, a second independent implementation, and review.
- **What is still unknown** is mainly the ceiling with libsecp256k1-grade engineering, the cost on 32-bit hardware wallets, and which hash and byte order a Bitcoin specification would choose (section 5).

The fast numbers are new. Until this change the comparison measured Decaf448 on RustCrypto `ed448-goldilocks`'s field and point code, at 345 µs per verification. Most of that was the arithmetic, not the curve: the same algorithms on fiat-crypto's p448 field run 3.6× faster.

## 1. Speed

### 1.1 Measurements

Default build: each curve on the fastest field it has in this repository. For every curve that is a fiat-crypto special-form field.

| | sign (µs) | verify (µs) | verify ÷ libsecp256k1 | batch of 64, per signature (µs) | decode a public key (µs) |
|---|--:|--:|--:|--:|--:|
| secp256k1 (libsecp256k1) | 8.7 | 16.5 | 1.00× | — | 2.3 |
| secp384k1 | 41.9 | 78.3 | 4.76× | 67.4 | 5.5 |
| bk383 | 41.6 | 74.8 | 4.54× | 65.9 | 5.4 |
| **decaf448** | **42.9** | **100.6** | **6.11×** | **65.3** | **7.5** |
| secp512k1 | 72.4 | 135.4 | 8.22× | 116.2 | 10.8 |
| bk511 | 72.2 | 133.6 | 8.11× | 115.4 | 10.8 |

Batch verification per signature, for each batch size:

| | 4 | 16 | 64 | 256 |
|---|--:|--:|--:|--:|
| secp384k1 | 69.5 | 67.0 | 67.4 | 67.6 |
| decaf448 | 76.2 | 66.8 | 65.3 | 65.3 |
| secp512k1 | 118.7 | 115.8 | 116.2 | 115.6 |

Field arithmetic:

| field | multiply (ns) | square (ns) |
|---|--:|--:|
| secp384k1 (fiat-crypto Solinas) | 20.4 | 21.6 |
| p448 (fiat-crypto `p448_solinas_64`) | 22.3 | 16.4 |
| secp512k1 (fiat-crypto Solinas) | 25.8 | 25.3 |

### 1.2 How the comparison was kept fair

Decaf448 uses the same algorithms and the same precomputation sizes as `finneycurves`:

- **Signing** uses the same fixed-base layout as `finneycurves`'s `mul_base_ct`: signed radix-16 digits routed into 8 accumulators, then 7 steps of 4 doublings. The table is 120 points (30 KiB), against `finneycurves`'s 104 points for its 384-bit curves. An earlier draft used a 113-row comb with 20 times the memory, which made signing look faster than a fair comparison allows.
- **Verification** uses width-5 w-NAF for both `G` and `P`, so `G` gets 8 precomputed odd multiples, as in `finneycurves`. A width-8 table for `G` (64 multiples, 16 KiB) saves about 5%. A larger table would help the `j = 0` curves as well. libsecp256k1 uses a much larger one.
- **Batch verification** mirrors `finneycurves`'s `verify_batch`: Strauss passes of 4 signatures (8 points) sharing one doubling chain, width-5 w-NAF per point, and full-size randomizers.
- **The point formulas** are what any good Edwards implementation uses. Points are kept in extended coordinates with the Hisil–Wong–Carter–Dawson formulas. Table entries are stored with `x + y` and `d·t` already computed, which takes the multiplication by `d` out of every addition. A run of doublings skips the `T` coordinate.

### 1.3 Why it is closer than "no GLV" suggests

Without GLV, a Decaf448 verification runs one 446-step doubling chain for its two scalars. secp384k1 runs a 192-step chain over four half-length scalars, so Decaf448 does 2.3 times as many doublings. Three things make up most of that:

- **Squaring is cheap in the golden-ratio field.** Its squaring costs 0.76× a secp384k1 squaring, and a doubling is mostly squarings (4S + 3M).
- **Complete Edwards formulas are cheap.** An addition from a precomputed table costs 8 or 9 multiplications, with no exceptional cases to branch around.
- **Multiplication costs only 10% more than at 384 bits.** Schoolbook scaling from 384 to 448 bits would predict about 36%.

Batching amortizes the doubling chain over 8 points. That removes most of what GLV buys, which is why batch verification costs the same per signature as on the 384-bit curves.

### 1.4 The ceiling: what better engineering would buy

This is safe Rust without assembly. Two reference points:

- **OpenSSL's Ed448** (C, derived from libdecaf, portable 64-bit field code) signs in 34.4 µs and verifies in 101 µs on the same machine (`openssl speed ed448`, OpenSSL 4.0.3). That is the same verification speed as the Rust here. OpenSSL's Ed25519 verifies in 41 µs against libsecp256k1's 16.5 µs, so OpenSSL is not a libsecp256k1-grade reference either.
- **Calle's C port of libsecp256k1 to secp384k1** verifies at 2.6× libsecp256k1, against 4.8× for this repository's Rust. If the same engineering bought Decaf448 the same factor of about 1.8, it would verify at roughly 3.4× libsecp256k1. That is an extrapolation, not a measurement (section 5).

### 1.5 Caveats

- **Code placement moves Decaf448's numbers by up to 10%.** The same verification measures between 96 and 106 µs depending on which binary calls it and how the field multiplication is inlined. The fastest variant forces the field multiplication and the point operations out of line. The tables use the harness's own measurement, the same as every other row. The `finneycurves` rows vary by about 3%.
- **"Same arithmetic" is not the same as before.** The comparison's `bigint` build puts every `finneycurves` curve on crypto-bigint Montgomery arithmetic. Its equal-arithmetic Decaf448 row is the `ed448-goldilocks` backend, which has neither the precomputed-addition forms nor the cheap doublings. On that build Decaf448 still verifies at 1.8× the 384-bit curves, as the comparison said before. The default build, with a fiat-crypto special-form field under every curve, is now the closer comparison.

## 2. Sizes

| | public key | signature | key-path spend: output key + signature |
|---|--:|--:|--:|
| secp256k1 (BIP-340) | 32 | 64 | 96 |
| secp384k1, Finney-384, bk383 | 48 | 96 | 144 |
| **decaf448** | **56** | **112** | **168** |
| secp512k1, Finney-512, bk511 | 64 | 128 | 192 |
| P-521 ECDSA | 67 | 132 | 199 |

Sizes are in bytes. Decaf448 is the only candidate whose encoding was designed for its group from the start: the 56 bytes name one group element, with no parity bit to carry or imply.

bk set its validation weights (147 for bk383, 195 for bk511, against 50 for secp256k1) so that worst-case block validation time does not grow. Applying the same method to Decaf448 would put its weight between bk383's and bk511's. Exactly where depends on which implementations the weight is calibrated against, which is why the ceiling question in section 1.4 matters.

## 3. What a production library needs

| Component | Size here | What to build on | Risk |
|---|--:|---|---|
| Field mod `p` | 160 lines | fiat-crypto `p448_solinas_64` and `_32`: formally verified, the same generator this repository uses for its own curves | Low. The inversion and square-root chain (`x^((p−3)/4)`) is the only hand-written part. |
| Scalars mod `l` | borrowed | `ed448-goldilocks` here. A library would generate Montgomery arithmetic for `l` with fiat-crypto, or use crypto-bigint, plus a 112-byte wide reduction. | Low |
| Edwards point arithmetic | 250 lines | HWCD formulas for `a = 1`. Complete, so constant-time code has no special cases. | Low |
| decaf448 encode, decode, equality | 60 lines | RFC 9496 section 5.3, line for line | Medium: sign conventions and the inverse square root are easy to get subtly wrong. RFC 9496's vectors (multiples of `G`, and 21 invalid encodings) catch most mistakes. |
| Scalar multiplication | 300 lines | constant-time fixed-base (signing), variable-time double-base (verification), Strauss (batch). No GLV decomposition. | Low to medium: the constant-time fixed-base path needs side-channel testing. |
| Schnorr, batch verification, tagged hashes | 200 lines | [`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md) | Low for the code. The specification itself has had no review. |
| SHAKE256 | dependency | any Keccak implementation | Low. Bitcoin Core already contains Keccak-f for SHA3-256 (BIP 155 Tor v3 address checksums). SHAKE256 is the same permutation with a different rate and padding. |

Existing code to borrow from or check against:

- **libdecaf** (Mike Hamburg, the author of Decaf; C; x86-64 assembly for the field). It is the reference Decaf implementation, and OpenSSL's curve448 code is derived from it. It has no Schnorr scheme of this shape; its signatures are Ed448.
- **RustCrypto `ed448-goldilocks`** implements Decaf448 in Rust. Its scalar multiplication is plain double-and-add and its field is generic crypto-bigint, which is why the comparison's earlier Decaf448 numbers were slow. `cx448` and `ed448-goldilocks-plus` are forks of it.
- **This repository's [`compare/src/decaf448/`](../compare/src/decaf448/):** the fiat field, the point formulas, the scalar multiplications and the scheme, checked against the RFC vectors, against `ed448-goldilocks` on random and edge-case scalars, and against the Python reference's signature vectors.

No existing library implements BIP-340-style Schnorr over decaf448 in any language that this survey found.

Assurance that a production library needs and this code does not have:

- **Constant-time validation.** This repository runs Valgrind and dudect on its own curves ([`CONSTANT_TIME.md`](CONSTANT_TIME.md)). The Decaf448 code has not been put through either.
- **An independent second implementation of the scheme.** The Python reference and the Rust share an author and a specification, so a misreading of the specification would show up in both. The group layer is independently checked, through the RFC vectors and `ed448-goldilocks`. The Schnorr layer is not.
- `no_std`, zeroization of secrets, fuzzing of the decoders, and review.

The `j = 0` alternatives need more of their own code: GLV decomposition and its proofs, incomplete Weierstrass formulas with exceptional cases, x-only parity normalization, and twist-attack checks in every decoder. libsecp256k1 shows how to do all of that, and Calle's and the bk authors' C libraries reuse it. Decaf448 can borrow less from libsecp256k1 but needs less in the first place.

## 4. The protocol stack

| Bitcoin protocol | On decaf448 |
|---|---|
| Taproot output tweaking (BIP-341) | `Q = P + t·G`, with no parity bit in the control block and no negation of the secret key. Simpler than BIP-341. |
| MuSig2 (BIP-327) | The even-`y` bookkeeping (BIP-327's `g`, `gacc` and `tacc`) disappears. Prime order means no cofactor clearing. |
| FROST | RFC 9591 already has an Ed448 ciphersuite with SHAKE256. Moving it onto decaf448 is mechanical. |
| BIP-32-style additive derivation | Works directly. Unlike Ed448, decaf448 secret keys are plain scalars with no clamping. |
| ECDH | Decaf448 Diffie-Hellman, or X448 (RFC 7748) on the Montgomery form for a faster ladder. |
| BIP-324 (ElligatorSwift) | Needs an encoding that cannot be told apart from random bytes. RFC 9496 specifies only the one-way map. libdecaf implements an inverse Elligator, but it has no standard. This is the one item with real specification work in it. |
| Silent payments (BIP-352) | ECDH-based, and the x-only special cases go away. |
| Hash to group | RFC 9380 defines `decaf448_XOF:SHAKE256_D448MAP_RO_`. |

## 5. What is still unknown

In rough order of how much each could change a decision:

1. **The libsecp256k1-grade ceiling.** Section 1.4 extrapolates a factor of about 1.8. To measure it: build libdecaf on x86-64 with its assembly field and time its double-base multiplication, or write the hot path in C, as Calle did for secp384k1. This matters most for validation weights.
2. **32-bit hardware wallets.** fiat-crypto has a 32-bit p448 field. Signing on a Cortex-M4 or M33 should be measured against the 384-bit curves' 32-bit fields. Golden-ratio Karatsuba is known to suit 32-bit machines, but nobody has measured it here.
3. **Constant-time behaviour** of this code under the repository's Valgrind and dudect harnesses.
4. **Precomputation trade-offs for both families.** Measure larger tables of `G`, 128-bit batch randomizers and Pippenger for large batches on Decaf448 and the `j = 0` curves together. Each helps both, and they may not help equally.
5. **A second, independent implementation of the Schnorr layer**, ideally from someone working only from [`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md).
6. **Specification choices** that only Bitcoin developers can make: the hash (SHAKE256 here; SHA-256 and SHA-512 are the alternatives), byte order, tags, and the inverse-Elligator encoding for BIP-324.

## 6. Reproducing

```sh
python3 -I compare/reference/decaf448_schnorr.py   # RFC 9496 self-test, then check the vectors
cd compare
cargo test --release                                # both backends against the vectors, RFC 9496 and ed448-goldilocks
cargo run --release --bin report                    # every table above
openssl speed -seconds 3 ed448                      # the OpenSSL reference point
```
