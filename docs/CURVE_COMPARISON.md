# Curve comparison

This page compares the larger-curve candidates in Bitcoin's cryptography-upgrade discussion side by side. It covers:

- what each curve is;
- why its authors chose it;
- how strong it is;
- how big its keys and signatures are;
- how fast it signs and verifies when the curves run under one harness.

Curves compared:

| Curve(s) | Proposed by | Source | In this repository |
|---|---|---|---|
| **secp384k1**, **secp512k1** | Calle (`callebtc`) | [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1), [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1) | `finneycurves::secp384k1`, `finneycurves::secp512k1` (default features) |
| **Finney-384**, **Finney-512** | Olaoluwa Osuntokun (roasbeef) | [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) | `finneycurves::finney384`, `finneycurves::finney512` (`--features finney`) |
| **bk383**, **bk511** | Brandon Black (reardencode) | [`bip-bk-curves`](https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-curves.md), [`bip-bk-schnorr`](https://github.com/rbitcoin-org/bips/blob/rbtc/pq-outline/rbtc/bip-bk-schnorr.md) (rbitcoin-org/bips, branch `rbtc/pq-outline`) | `finneycurves::bk383`, `finneycurves::bk511` (`--features bk`) |
| **Decaf448** / **Ed448** | Mike Hamburg; IRTF CFRG | [RFC 9496](https://www.rfc-editor.org/rfc/rfc9496.html), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html), [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html) | [`compare/src/decaf448/`](../compare/src/decaf448/): BIP-340-style Schnorr over Decaf448 ([`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md)); Ed448 from RustCrypto |
| **P-521** | NIST; proposed for Bitcoin on [Delving Bitcoin 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338) | FIPS 186-5, SEC 2 | RustCrypto `p521`, for reference |
| secp256k1 (baseline) | SECG; Bitcoin today | SEC 2 | libsecp256k1 and RustCrypto `k256`, for reference |

All of these curves fall to Shor's algorithm. Each proposal treats a bigger curve as a hedge against classical progress on the discrete logarithm problem, usually alongside a hash-based post-quantum signature, not as a replacement for one.

Sources were retrieved on 2026-12-10 at these commits:
- `callebtc/secp384k1` `5ec1579`
- `callebtc/libsecp512k1` `640118f`
- `roasbeef/finneycurves` `41a059d`
- `rbitcoin-org/bips` `rbtc/pq-outline` `62e5bae` (the bk certificates come from `b07a0c4`)

The bk drafts were still changing on the day of retrieval.

---

## 1. Summary

| | secp384k1 | Finney-384 | bk383 | Decaf448 | secp512k1 | Finney-512 | bk511 | P-521 |
|---|---|---|---|---|---|---|---|---|
| Shape | `y² = x³ + 10` | `y² = x³ + 7` | `y² = x³ + 14` | Edwards, cofactor 4, Decaf quotient | `y² = x³ + 3` | `y² = x³ + 7` | `y² = x³ + 3` | `y² = x³ − 3x + b` |
| Field prime | `2^384 − 25454517` | `2^384 − 225114369` | `2^383 − 1694677` | `2^448 − 2^224 − 1` | `2^512 − 115401765` | `2^512 − 314258493` | `2^511 − 66464101` | `2^521 − 1` |
| Group order (bits) | 384, prime | 384, prime | 383, prime | 446, prime | 512, prime | 512, prime | 511, prime | 521, prime |
| Rho security, bits | 191.0 | 191.0 | 190.5 | 222.8 | 255.0 | 255.0 | 254.5 | 260.3 |
| GLV endomorphism | yes | yes | yes | no | yes | yes | yes | no |
| Public key / signature, bytes | 48 / 96 | 48 / 96 | 48 / 96 | 56 / 112 | 64 / 128 | 64 / 128 | 64 / 128 | 67 / 132 (ECDSA) |
| Signature hash | SHA-384 tagged | SHA-384 tagged | SHA-256 `expand_message_xmd` | SHAKE256 tagged (this repo's scheme) | SHA-512 tagged | SHA-512 tagged | SHA-256 `expand_message_xmd` | SHA-512 (ECDSA) |
| Verify, ÷ libsecp256k1, authors' C or Go code | 2.6× (C) | Go only | 2.2–2.8× (C) | — | 5.0× (C) | Go only | 3.2–3.9× (asm), 4.4–5.1× (C) | — |
| Verify, ÷ libsecp256k1, this repo's default build | 4.8× | 4.8× | 4.5× | 6.1× | 8.2× | 8.3× | 8.1× | 17.5× (RustCrypto `p521`) |
| Batch verification of 64, per signature, ÷ libsecp256k1 single verify | 4.1× | 4.1× | 4.0× | 4.0× | 7.0× | 7.0× | 7.0× | — |
| Verify, ÷ k256, crypto-bigint arithmetic (`bigint` backend) | 6.8× | 6.8× | 6.7× | 12.3× ¹ | 13.1× | 13.3× | 13.0× | 10.3× (own field code) |

¹ On `ed448-goldilocks`'s point code, which lacks the precomputed-addition forms the other rows have (section 6.3).

What the measurements show (section 6):

- **Same size, same speed.** When secp384k1, Finney-384 and bk383 run on identical field arithmetic, they sign and verify at the same speed, within 3%. The same holds for the three 512-bit-class curves. The choice of `c`, `b` and `G` does not affect speed, so arguments between these proposals are about rules, encodings and hashing, not performance.
- **Size does affect speed.** On the same arithmetic, moving from the 384-bit class to the 512-bit class roughly doubles both signing and verification time.
- **The endomorphism matters less than expected.** Decaf448 has no GLV endomorphism. With a fiat-crypto special-form field under every curve (the default build), it signs as fast as the 384-bit curves and verifies 1.28× slower than them, 0.74× the time of the 512-bit curves. In batches of 64 or more it verifies as fast per signature as the 384-bit curves. Its golden-ratio field squares cheaply, and complete Edwards additions are cheap, which recovers most of what GLV gives the others ([`DECAF448_SCOPING.md`](DECAF448_SCOPING.md)).
- **Field form matters more than the curve.** At the same size, generic Montgomery arithmetic signs and verifies about 2× slower than a special-form field. On the default build every curve in this crate has a special-form field, and the three curves of each size are within 5% of each other. Earlier, bk ran here on Montgomery only and measured 2× slower than its peers for that reason alone (section 6.1).

---

## 2. Parameters side by side

### 2.1 About 192-bit security

| | secp256k1 (baseline) | **secp384k1** | **Finney-384** | **bk383** |
|---|---|---|---|---|
| Field prime `p` | `2^256 − 2^32 − 977` | `2^384 − 25,454,517` | `2^384 − 225,114,369` | `2^383 − 1,694,677` |
| `c` (bits) | `2^32 + 977` (33) | 25 | 28 | 21 |
| Equation | `y² = x³ + 7` | `y² = x³ + 10` | `y² = x³ + 7` | `y² = x³ + 14` |
| Order `n` | 256-bit prime, `n < p` | 384-bit prime, `n < p` | 384-bit prime, `n < p` | 383-bit prime, `n < p` |
| Cofactor | 1 | 1 | 1 | 1 |
| Quadratic twist order | `3²·13²·3319·22639·P220` | `3·P383` | `3·P383` | `3·P382` |
| Generator | SEC 2 (no published derivation) | `x = SHA-384("secp384k1 generator:2")`, even `y` | smallest `x` on the curve: `x = 1`, odd `y` | smallest `x` on the curve: `x = 3`, even `y` |
| Spare top bit in a 48-byte field element / scalar | — | no / no | no / no | **yes / yes** |
| GLV half-scalar bound | `< 2^128` | `< 2^192` | `< 2^192` | `< 2^191` |

### 2.2 About 256-bit security

| | **secp512k1** | **Finney-512** | **bk511** | **P-521** |
|---|---|---|---|---|
| Field prime `p` | `2^512 − 115,401,765` | `2^512 − 314,258,493` | `2^511 − 66,464,101` | `2^521 − 1` |
| `c` (bits) | 27 | 29 | 26 | 1 |
| Equation | `y² = x³ + 3` | `y² = x³ + 7` | `y² = x³ + 3` | `y² = x³ − 3x + b`, `b` from SHA-1 of a seed; the seed is `lrand48` output seeded with a 1997 timestamp |
| Order `n` | 512-bit prime, `n < p` | 512-bit prime, `n < p` | 511-bit prime, `n < p` | 521-bit prime, `n < p` |
| Cofactor | 1 | 1 | 1 | 1 |
| Quadratic twist order | `3·P511` | `3·P511` | `3·P510` | `5·7·69697531·635884237·P461` |
| Generator | `x = SHA-512("secp512k1 generator:0")`, even `y` | smallest `x` on the curve: `x = 2`, even `y` | `(1, 2)` | published by NIST; how it was derived is still unknown |
| Spare top bit in a 64-byte field element / scalar | no / no | no / no | **yes / yes** | (66-byte elements) |
| GLV half-scalar bound | `< 2^256` | `< 2^256` | `< 2^255` | no endomorphism |

### 2.3 Decaf448 and Ed448

| | **Decaf448** (RFC 9496) | **Ed448** (RFC 8032) |
|---|---|---|
| Field prime `p` | `2^448 − 2^224 − 1` ("golden-ratio Solinas") | same |
| Curve | Edwards `x² + y² = 1 − 39081·x²y²` | same |
| Group | prime-order quotient of the order-`4l` curve | the order-`l` subgroup of the order-`4l` curve (cofactored verification equation) |
| `l` | `2^446 − 13818066809895115352007386748515426880336692474882178609894547503885` (446 bits) | same |
| Quadratic twist order | `4·P447` | same |
| Encoding | 56-byte points, 56-byte little-endian scalars | 57-byte points and secret seeds, 114-byte signatures |
| Endomorphism | none usable (CM discriminant `|D| > 2^443`) | none |

The complete constants for every curve, in hex, are in [`verification/compare_curves.py`](../verification/compare_curves.py). The curves this crate implements are in `src/<curve>/mod.rs`.

---

## 3. Rationale, from each curve's own sources

Quoted text is verbatim from the linked source. Everything else is a close paraphrase of it.

### 3.1 secp384k1 and secp512k1 (Calle)

- **Goal: a minimal-deviation port of libsecp256k1.** The library is "a 384-bit port of `libsecp256k1`, preserving its 1-to-1 constant-time architecture, algebraic formulas, and misuse-resistant API design while widening keys/hashes from 256-bit/SHA-256 to 384-bit/SHA-384". The 512-bit library says the same with SHA-512.
- **The plan's principle** is "Zero New Algorithms or Implementation Concepts in `src/`". Only the group and the SHA-2 width change.
- **Why `a = 0`:** "Preserving $a = 0$ retains `libsecp256k1`'s complete/Jacobian group formulas, GLV endomorphism speedup, and `ellswift` decoding algebra."
- **Selection rule.** The sources call it "NUMS" and say `(p, b, G)` are "the unique first output" of a deterministic search.
  - Candidates: increasing `c` with `p = 2^k − c ≡ 7 (mod 12)` and `p` prime.
  - Constraints on the trace `t` (several):
    - `t > ⌊√p⌋ + 2`, which also forces `n < 2^k`;
    - `n` prime;
    - exact Babai GLV error bounds below ½;
    - twist order `3·prime`;
    - large embedding degrees.
  - Then the smallest `b` at the smallest such `c`.
- **Field shape.** `c < 2^26` is required, so that `2^384 ≡ c (mod p)` "fits in **a single limb**" on both 64-bit and 32-bit (15×26) backends.
- **Twist.** Twist cofactor 3 is "the theoretical minimum", "eliminating `secp256k1`'s composite-twist weakness".
- **Generator.** The first counter for which `SHA-384("secp384k1 generator:{ctr}")` is a valid `x`, with even `y`. SHA-512 is used for the 512-bit curve.
- **Hashing.** BIP-340's exact tagged-hash formula with SHA-384/512 and tags `BIP0340-384/*` and `BIP0340-512/*`.
  - SHA-384 because "256-bit hashes cap signature collision resistance at 128 bits, cannot sample unbiased 384-bit nonces in a single output, and fall short of the 2λ = 384-bit Random Oracle challenge space".
  - At 512 bits, `SHA512(tag) ‖ SHA512(tag)` fills one 128-byte block, which "restores 100% 1-block midstate isomorphism with `libsecp256k1`".
- **Scope.** The READMEs frame the modules as analogues of BIP-340, BIP-324, BIP-327 and BIP-352. They state no threat model beyond the security level.

### 3.2 Finney-384 and Finney-512 (roasbeef)

- **Goal: Bitcoin's curve, bigger.** "A 384-bit analogue of Bitcoin's secp256k1: the curve `y² = x³ + 7` … with prime group order, cofactor one, and the same cheap endomorphism that libsecp256k1 uses for its GLV speedup." Also: "SEC 2 never defined a `secp384k1`."
- **Trigger** (bitcoindev, 2026-12-06): a rumoured algorithm that "reduces the security of an n-bit Elliptic Curve key from N/2 bits to N/3 bits". The proposal is to "move to a larger Elliptic Curve with all the same properties" and to "keep the hybrid dream alive by coupling an upgrade that adds a new PQ signature type".
- **Name.** After Hal Finney, "who in February 2011 proposed using secp256k1's endomorphism to speed up signature verification in Bitcoin".
- **Selection rule, with `b` fixed at 7.**
  - "Search `p = 2³⁸⁴ − c` in increasing order of `c`, and require `p` prime, `p ≡ 7 (mod 12)`, `y² = x³ + 7` to have a 384-bit prime order, and the quadratic twist to have order 3 times a prime."
  - Fixing `b` "removes the only tunable number". Bitcoin's exact equation is the first thing listed in the curve's favour.
  - On SECG's prime shape: "the `2³²` term buys nothing over a plain `2³⁸⁴ − c`" on 64-bit machines.
- **Generator.** The point with the smallest `x`. For Finney-512, `x = 1` is not on the curve, so `x = 2`.
- **2-cycle.** Each curve has a partner over `F_n`: Hal-384 (`y² = x³ + 5`) and Hal-512 (`y² = x³ + 7`), so that "Hal exists for proofs about Finney". Nothing implements the Hal curves yet.
- **Proofs and hashing.**
  - Lean 4 proofs of the group order, embedding degree, GLV bound and limb code, and Goose/Perennial links to the Go code.
  - Schnorr is "BIP340 moved to this curve, with SHA-384 in place of SHA-256", with the scheme's own tags (`secp384k1/*` and `secp512k1/*`) "so that its hashes can't collide with BIP340's".
- **Caveats stated by the author.**
  - The name is "a working name, and the curve has had no outside review".
  - "The Schnorr scheme here is not a standard. Don't use it for real keys."

### 3.3 bk383 and bk511 (Brandon Black)

- **Goal: a wide classical margin without new assumptions.** Larger curves "restore a wide margin against all of these, without moving to a new family of cryptographic assumptions". "These" are:
  - ECDLP algorithm improvements;
  - special hardware;
  - secp256k1-specific attacks;
  - "a quantum computer too small to attack larger curves".
  - secp256k1's shape is kept "on purpose", so libsecp256k1's techniques and review experience carry over.
- **Why 383 and 511 bits.** They are "the largest sizes that leave one spare top bit in 48-byte and 64-byte field elements *and* scalars". That bit carries the `y` parity, so keys are full points in 48 or 64 bytes, and "*x*-only keys saved a byte on secp256k1; here they would save nothing."
- **Selection rule.** "No seeds, no hashes, and no hand-chosen constants":
  - smallest `c`, then smallest `b`;
  - `n < p`;
  - twist order `3·q`;
  - generator at the smallest `x` with even `y`.
- **Rejected alternatives.**
  - Finney-512 "only because it uses all 512 bits, leaving no parity bit".
  - P-521 for:
    - its 66-byte encoding;
    - nonce-bias pitfalls of the PuTTY class;
    - no GLV;
    - provenance concerns;
    - its `≈ 2^230` twist.
  - Ed448 because cofactor 4 "needs a decaf-style wrapper" and "RFC 8032 key derivation conflicts with BIP32-style derivation and tweaking". Decaf448 "is covered by the Ed448 bullet".
- **Hashing.** "SHA-256 remains the only hash function": RFC 9380 `expand_message_xmd` with SHA-256 to `L` bytes, top bit masked, reduced mod `n`. The DSTs are `BK383/…` and `BK511/…`. The authors chose to "reduce, not grind": the bias is `2^−190` or `2^−255`, and a retry branch "could never be tested". They accept a `2^128` collision bound, "the same as the sighash, txid, and Merkle roots".
- **Use in script** (`bip-bk-tapscript`).
  - Pure soft-fork additions to tapscript `0xc0`, with "no new leaf version". `OP_CHECKSIG` and friends dispatch on key length:
    - 32 bytes: BIP-340;
    - 48: bk383;
    - 49: fail (the SHRINCS key length, so misuse fails closed);
    - 64: bk511.
  - Hybrids are AND-composed in script ("No Tripwire"). For example, `<k1> CHECKSIGVERIFY <bk511> CHECKSIGVERIFY <shrincs> CHECKSHRINCS`.
- **Validation weight.**
  - 147 for bk383 and 195 for bk511, against 50 for secp256k1. Each is set so that the worst-case block validation time stays at or below today's.
  - The bk authors' libbkcurves measures bk383 verification at 2.23–2.76× libsecp256k1 in portable C.
  - bk511 measures 3.19–3.90× with assembly and 4.4–5.1× in portable C.

### 3.4 Decaf448 and Ed448 (Hamburg; IRTF CFRG)

- **Goal: a stronger companion to Curve25519.** "Recently there has been interest in a stronger curve" than the 128-bit curves (Hamburg, eprint 2015/625). RFC 7748: "The ~224-bit security level of curve448 is a trade-off between performance and paranoia", for designs that "wish to hedge against some amount of analytical advance against elliptic curves".
- **Prime.** Hamburg's project page says the golden-ratio form `2^n − 2^(n/2) − 1` "supports Karatsuba multiplication essentially for free". He wanted "a prime which was at least 384 bits long and not more than 521 bits". RFC 7748 says only that the prime is "recommended for performance on a wide range of architectures". The page's wording was read through a summarising fetch and still needs confirming against the paper.
- **Cofactor.** The curve has cofactor 4, which RFC 7748 calls minimal for `p ≡ 3 (mod 4)`. Decaf "effectively divides the curve's cofactor by 4 at very little cost to performance" (eprint 2015/673). RFC 9496 specifies decaf448 as a prime-order group with 56-byte non-malleable encodings.
- **Standing.**
  - RFC 7748, RFC 8032 and RFC 9496 are IRTF CFRG Informational RFCs.
  - SafeCurves lists Ed448-Goldilocks as meeting every one of its criteria, with rho `2^222.8`.
- **In Bitcoin.** There is no BIP or bips PR.
  - [Delving 3459](https://delvingbitcoin.org/t/simply-modernized-bitcoin-cryptography/3459) (dr-orlovsky) outlines `DECAF448CHECK` and `DECAF448ADD` opcodes for "Decaf448 Schnorrs". It is an outline only, with no specification.
  - Posts [#76](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/76), [#100](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/100) and [#121](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338/121) in Delving 3338 suggest Decaf448 or Ed448.
  - **No Decaf448 Schnorr scheme has been specified, so the one measured here is this repository's own**: BIP-340 moved onto decaf448 with SHAKE256 tagged hashes ([`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md)). [`DECAF448_SCOPING.md`](DECAF448_SCOPING.md) covers what a production library would take.

### 3.5 P-521 (Delving Bitcoin 3338)

- **The proposal.** "a Merkle tree of Tapscript-like Scripts (like P2MR), with SHRINCS as a cornerstone, and a P-521 (secp521r1) option to ease adoption". ECC leaves "may be disabled in a later soft fork", with a Tripwire.
- **Why P-521.** "P-521 is the largest standardized prime-field elliptic curve. Using a standardized curve reduces migration friction". Recent discoveries about the origin of its parameters make it "exceedingly unlikely they were chosen with intentional weaknesses".
- **Why not P-384.** "We would rather err on the side of safety to reduce the likelihood of another migration in the short term."

### 3.6 How the selection rules relate

[`verification/bk_selection.py`](../verification/bk_selection.py) reimplements the bk rule independently. Its output is [`bk_selection.out.txt`](../verification/bk_selection.out.txt).

- It reproduces bk383's and bk511's `(c, b, G)` exactly.
- Applied at 512 bits, the same rule gives **exactly secp512k1's `p` and `b`**, with generator `(1, 2)` instead of Calle's hashed one.
- Applied at 384 bits, it gives `(c, b) = (3474933, 11)`, which is the curve roasbeef lists as the rejected "any-b" option. It does not give secp384k1, because Calle's rule adds the single-limb and GLV-bound constraints.

---

## 4. Security

Rho figures in this section all use one convention: the expected Pollard-rho cost with each curve's own automorphism group.

- `j = 0` curves: `log2 √(πn/12)`, because the order-6 automorphism group speeds up rho by `√6`.
- P-521 and Ed448: `log2 √(πn/4)`, because only negation helps.

Values were recomputed by [`verification/compare_curves.py`](../verification/compare_curves.py).

| | secp256k1 | secp384k1 | Finney-384 | bk383 | Decaf448 / Ed448 | secp512k1 | Finney-512 | bk511 | P-521 |
|---|---|---|---|---|---|---|---|---|---|
| Rho, bits | 127.0 | 191.0 | 191.0 | 190.5 | 222.8 | 255.0 | 255.0 | 254.5 | 260.3 |
| Quadratic twist rho, bits | 108.7 | 190.2 | 190.2 | 189.7 | 222.8 | 254.2 | 254.2 | 253.7 | 230.1 |
| Embedding degree | huge | > 1000 | > 1000 | > 1000 (spec: `(n−1)/10`) | huge | > 1000 | > 1000 | `n − 1` (proven) | huge |
| CM discriminant | −3 | −3 | −3 | −3 | `\|D\| > 2^443` | −3 | −3 | −3 | `\|D\| > 2^515` |
| Rigidity | SEC 2 constants | rule + hashed `G` | rule (`b = 7` pinned) + smallest-`x` `G` | rule + smallest-`x` `G` | rule (golden-ratio prime; curve constant by RFC 7748 Appendix A) | rule + hashed `G` | rule + smallest-`x` `G` | rule + smallest-`x` `G` | SHA-1 of an `lrand48` seed (traced 2026); `G` unexplained |
| Complete formulas, ladder, Elligator (SafeCurves 8–10) | no (RCB complete formulas and ElligatorSwift close the practical gaps) | same as secp256k1 | same | same | **yes** | same | same | same | no |

Notes:

- **The bk numbers match the bk authors' claims.** The bk spec's rho claims (190.5/189.7 and 254.5/253.7) match the recomputation above. All eight of their primality certificates replay under PARI/GP 2.19.1 ([`verification/certificates/`](../verification/certificates/)).
- **The `j = 0` curves cost the same.** The order-6 automorphism group costs every `j = 0` curve the same ≈ 1.3 bits relative to a generic group, so it does not separate secp384k1, Finney-384 and bk383. bk loses another ½ bit by being one bit smaller.
- **Sextic twists.** Every `j = 0` curve here has six twists. Four of them have small factors on every one of these curves, so all of them need on-curve validation of untrusted points. This repository's decoders always do it.
- **Corrections to [`SAFECURVES_AND_ECOSYSTEM.md`](SAFECURVES_AND_ECOSYSTEM.md).** It gave rho 190.7/254.7 and twist rho 189.9/253.9 (from `√(n/6)`, which drops the `√(π/2)` factor), and P-521 rho 259.3 (which matches no convention for P-521). These are corrected there.

### 4.1 Weaknesses and trade-offs, curve by curve

No curve here has a known attack better than generic rho. The differences are in structure, in how the parameters were chosen, in what the encodings and hashes ask of implementers, and in how much review each has had.

**Shared by every candidate**

- **Shor's algorithm breaks all of them.** A bigger curve raises the size of quantum computer needed, roughly in proportion to the field size. It does not escape the attack. Every proposal pairs the curve with a hash-based signature for that reason.
- **Not much review yet.** secp384k1/secp512k1, Finney and bk were all published in late 2026. Finney's author states the curves have "had no outside review", and the bk drafts were still changing when retrieved. Decaf448, Ed448 and P-521 have years of analysis and deployed implementations behind them.

**Shared by the `j = 0` curves (secp384k1, Finney, bk, and secp256k1 today)**

- **Special structure, CM discriminant −3.** This is what gives the GLV speed-up. The same automorphisms speed up rho by `√6`, which the table above already counts. No attack exploits the structure beyond that. It still fails SafeCurves' CM-discriminant criterion, as secp256k1 does. Choosing these curves means trusting that −3 stays harmless.
- **Sextic twists and incomplete formulas.** Four of the six twists have small factors, so a decoder that skips the on-curve check opens an invalid-curve attack. Short-Weierstrass addition also has exceptional cases. Both are the same engineering burden libsecp256k1 already carries, and its techniques transfer.
- **Quadratic twist is strong** (`3 × prime` on every new curve), unlike secp256k1's `108.7`-bit twist. That matters for x-only ladders that skip validation.

| Curve | Main concerns | How much they matter |
|---|---|---|
| **secp384k1 / secp512k1** | The selection rule has more author-chosen constraints than the others: single-limb `c`, Babai GLV bounds, embedding-degree thresholds. That is more freedom in the rule, though the result is still deterministic. The challenge hash is SHA-384/512, which Bitcoin does not use in consensus today. | The constraints are public and checkable. The bk rule, applied independently at 512 bits, lands on exactly secp512k1's `p` and `b` (section 3.6), which is good evidence that secp512k1 was not steered. SHA-384/512 gives the full `2λ` challenge space; the cost is a new hash in consensus code. |
| **Finney-384 / Finney-512** | Uses all 384/512 bits, so there is no spare bit for `y` parity. The Schnorr scheme is explicitly "not a standard". There is no C implementation; only Go and Lean code exist. | The most rigid rule here (`b = 7` fixed, smallest `x` for `G`). The concerns are about maturity and encoding, not the curve. |
| **bk383 / bk511** | One bit smaller, which costs ½ bit of rho. Keys are full points with parity in the spare top bit, a new encoding: decoders must reject non-canonical `x` and the identity. Hashing is SHA-256 only, so message and challenge collisions are bounded at `2^128`. The bk383 embedding-degree claim is only partly verified here, because a large factor of `n − 1` is unfactored. | The ½ bit is negligible. This repository's decoder accepts exactly one encoding per point. The authors' answer to the `2^128` bound is that sighashes, txids and Merkle roots already stop at `2^128`. Calle argues the opposite (section 3.1). The embedding degree is enormous either way. |
| **Decaf448** | Cofactor 4 is hidden behind the Decaf encoding, which is more complex to implement than a prime-order curve. Ed448 itself has cofactor pitfalls (cofactored versus cofactorless verification) and RFC 8032 key clamping, which conflicts with BIP32-style tweaking. There is no GLV: a single verification costs 1.3× the 384-bit curves, though batch verification costs the same. No Bitcoin Schnorr scheme exists for it; this repository's strawman is in [`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md). | It passes every SafeCurves criterion, with complete formulas and no CM structure. Its security level (222.8 bits) sits between the two `j = 0` classes. The risks are integration and speed, not the group. |
| **P-521** | `b` is SHA-1 of a 20-byte seed. In October 2026 Anthropic traced that seed to C's `lrand48` generator seeded with the Unix timestamp 1997-08-08 01:12:04, candidate 1136 of that run ([ECDSA curve origins](https://www.anthropic.com/research/ecdsa-curve-origins)). How the generator `G` was chosen is still unknown. Its twist has only 230 bits of security. There is no endomorphism, and it uses 66-byte encodings. Its ECDSA ecosystem has real nonce-bias failures: PuTTY's CVE-2024-31497 reduced a 512-bit hash modulo the 521-bit order and leaked keys. | The seed is now explained, and Anthropic concludes it "makes us more confident the curves were chosen without any backdoors". It is not a break. One gap remains: NIST may have passed over some earlier qualifying candidates; Anthropic shows this for P-256, P-224 and the ANSI curves, with criteria it does not know. Too few were skipped for a weak curve to have been selected deliberately. The Delving proposal relies on the same finding ("exceedingly unlikely"). The twist matters only without point validation. The nonce issue is an implementation trap, and a Schnorr scheme with full-width nonces would avoid it. |

---

## 5. Sizes

| | secret key | public key | signature | key + signature | public key format |
|---|--:|--:|--:|--:|---|
| secp256k1 (BIP-340) | 32 | 32 | 64 | 96 | `x`, even `y` implied |
| secp384k1, Finney-384 | 48 | 48 | 96 | 144 | `x`, even `y` implied |
| bk383 | 48 | 48 | 96 | 144 | `x` with the `y` parity in the spare top bit |
| Decaf448 (this repo's Schnorr) | 56 | 56 | 112 | 168 | Decaf encoding |
| Ed448 | 57 | 57 | 114 | 171 | Edwards `y` and the sign of `x` |
| secp512k1, Finney-512 | 64 | 64 | 128 | 192 | `x`, even `y` implied |
| bk511 | 64 | 64 | 128 | 192 | `x` with the `y` parity in the spare top bit |
| P-521 (ECDSA, fixed-width `r ‖ s`) | 66 | 67 | 132 | 199 | compressed SEC 1 |

Sizes are in bytes. In tapscript, bk adds a sighash byte to non-default signatures (97 and 129 bytes), as BIP-342 does (65 bytes).

Because bk keeps the `y` parity, it can encode a full point in the same 48 or 64 bytes. With the parity in the key, bk does not need BIP-340's even-`y` normalization. That normalization is what makes x-only keys awkward for tweaking and MuSig2.

---

## 6. Performance

### 6.1 How it was measured

[`compare/`](../compare/) is a separate crate. It does not belong to the main crate's workspace, so its dependencies never reach the library's lockfile, `cargo deny` or `cargo vet`.

- **One interface for every scheme.** Each scheme implements one `Scheme` trait in [`compare/src/lib.rs`](../compare/src/lib.rs):
  - keygen: parse a secret key and derive the public key;
  - sign;
  - verify: parse the public key and the signature, then verify;
  - decode a public key alone;
  - batch verification, for the schemes whose implementation has it: parse every key and signature, then verify `n` signatures by `n` different keys.
- **Self-test.** Every scheme first passes a self-test: sizes, round trips, rejection of tampered signatures and wrong messages, and a batch with one tampered signature.
- **What a measurement is.** All schemes sign the same 32-byte message with all-zero auxiliary randomness. Each figure is the best of three medians of 31 rounds, and each round lasts about 20 ms. Taking the best of three keeps background load on a desktop machine out of the tables.
- **Implementations:**
  - **secp256k1**: libsecp256k1 at commit `6e2c8bc`, through `secp256k1-sys` 0.14.1, on one context that is randomized once, as Bitcoin Core does. The safe `rust-secp256k1` 0.33 API re-randomizes its context on every keypair creation and signature. That doubles the cost of signing, so it is not used.
  - **secp256k1 (k256)**: RustCrypto `k256` 0.14.0. It is in the table because the other curves run in Rust.
  - **secp384k1, Finney-384, bk383, secp512k1, Finney-512, bk511**: this crate. secp384k1 and Finney use BIP-340-style Schnorr with the upstream tags. bk uses `bip-bk-schnorr` and passes all 32 of the spec's test vectors ([`tests/suite/bk_vectors.rs`](../tests/suite/bk_vectors.rs)).
  - **Decaf448**: [`compare/src/decaf448/`](../compare/src/decaf448/), BIP-340-style Schnorr as specified in [`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md).
    - Signature: `R ‖ s`, 56 + 56 bytes. Hashing: SHAKE256 in BIP-340's tagged-hash construction.
    - It is checked against 21 vectors from an independent Python reference ([`compare/reference/decaf448_schnorr.py`](../compare/reference/decaf448_schnorr.py)), against RFC 9496's decaf448 vectors, and against `ed448-goldilocks` on random and edge-case scalars.
    - The same algorithms run on two backends. **decaf448**: fiat-crypto's `p448_solinas_64` field (the same generator as this crate's special-form fields) and this repository's point code. **decaf448 (goldilocks)**: RustCrypto `ed448-goldilocks` 0.14.0-pre.15's field and point code.
    - The algorithms copy the precomputation sizes of this crate. Signing uses the same 8-accumulator fixed-base layout as `mul_base_ct`, with 120 table points. Verification is interleaved width-5 w-NAF for `G` and `P`. Batch verification uses Strauss passes of 4 signatures, as `verify_batch` does.
    - **No Decaf448 Schnorr scheme has been specified, so this is a construction for measurement only.**
    - Decaf448's timings move by up to 10% with code placement (which binary calls the code, how the field multiplication is inlined). The `finneycurves` rows move by about 3%. [`DECAF448_SCOPING.md`](DECAF448_SCOPING.md) section 1.5 has the details.
    - The goldilocks backend and Ed448 are sensitive to the `hybrid-array` version. With 0.4.16 instead of 0.4.15 both run about 6% faster. The compare crate pins 0.4.15, the version the library's lockfile has, so that the finneycurves rows measure exactly the code the library's tests run (`scripts/check-lockfiles.py`).
  - **Ed448**: RustCrypto `ed448-goldilocks` 0.14.0-pre.15, as shipped. Its scalar multiplication is plain double-and-add, so it measures that crate, not the curve. The decaf448 (goldilocks) row runs this repository's algorithms on the same field and point code.
  - **P-521**: RustCrypto `p521` 0.14.1 ECDSA, with RFC 6979 nonces and SHA-512, as shipped (generic scalar multiplication, no fixed-base table).
- **Machine.** Apple M4 Max, `rustc 1.100.1`, release profile. Raw output is in [`compare/results/`](../compare/results/).

To reproduce:

```sh
cd compare
cargo run --release --bin report                                       # default build
RUSTFLAGS='--cfg finneycurves_backend="fiat"'   cargo run --release --bin report
RUSTFLAGS='--cfg finneycurves_backend="bigint"' cargo run --release --bin report
cargo bench                                                            # the same closures under Criterion
```

**Field backends.** The six curves in this crate can run on three field backends, chosen at build time. Section 6.3 uses them to separate the effect of the curve from the effect of the arithmetic.

| Backend | secp384k1, secp512k1, Finney | bk383, bk511 |
|---|---|---|
| default | special-form (Solinas) field from fiat-crypto | special-form field: fiat-crypto multiplication, hand-written limb helpers |
| `fiat` | Montgomery (fiat-crypto) | Montgomery (fiat-crypto) |
| `bigint` | Montgomery (crypto-bigint) | Montgomery (crypto-bigint) |

bk's special-form field uses the same limb layout as libbkcurves, the bk authors' C library: 7×55-bit (last limb 53) and 9×57-bit (last limb 55). Its multiplication and squaring come from fiat-crypto's `dettman-multiplication`, as the other curves' do, and are formally verified.

fiat-crypto's `unsaturated-solinas` generator provides the rest for the other curves: carry, addition, subtraction, negation and byte conversion. It has no limb layout for these primes that matches Dettman's. It spreads 383 or 511 bits unevenly over the limbs, and its own multiplication would need 256-bit intermediates. So those six helpers are hand-written for bk ([`src/bk_limbs.rs`](../src/bk_limbs.rs)). They contain no limb multiplications, and they are cross-checked against crypto-bigint and fiat-crypto Montgomery, including on limb patterns that ordinary inputs never produce. They are not formally verified.

Before those helpers existed, bk ran on Montgomery arithmetic on the default build and measured about 2× slower (bk383 sign/verify 81.9/152.3 µs, bk511 154.1/293.5 µs). That was a gap in this repository's arithmetic, not a property of the curves.

`ed448-goldilocks` does its field arithmetic with crypto-bigint's generic Montgomery type (`ConstMontyType<U448>`), so the `bigint` backend is the like-for-like comparison with the decaf448 (goldilocks) and Ed448 rows. The decaf448 row's fiat-crypto p448 field is the same kind of field as the default build's, so the default build is the like-for-like comparison for it.

### 6.2 Default build (fastest arithmetic each curve has here)

| curve | keygen (µs) | sign (µs) | verify (µs) | sign ÷ libsecp256k1 | verify ÷ libsecp256k1 | sign ÷ k256 | verify ÷ k256 | decode a public key (µs) |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| secp256k1 (libsecp256k1) | 8.0 | 8.7 | 16.5 | 1.00× | 1.00× | 0.34× | 0.58× | 2.34 |
| secp256k1 (k256) | 25.2 | 25.5 | 28.6 | 2.93× | 1.74× | 1.00× | 1.00× | 3.31 |
| secp384k1 | 41.1 | 41.9 | 78.3 | 4.81× | 4.76× | 1.64× | 2.74× | 5.50 |
| Finney-384 | 41.0 | 41.6 | 78.3 | 4.78× | 4.76× | 1.63× | 2.74× | 5.37 |
| bk383 | 40.4 | 41.6 | 74.8 | 4.77× | 4.54× | 1.63× | 2.62× | 5.39 |
| Decaf448 (this repo's Schnorr, fiat-crypto field) | 41.1 | 42.9 | 100.6 | 4.92× | 6.11× | 1.68× | 3.52× | 7.46 |
| Decaf448 (same algorithms, `ed448-goldilocks`) | 120.9 | 123.0 | 359.8 | 14.11× | 21.86× | 4.82× | 12.59× | 26.19 |
| Ed448 (as shipped) | 266.5 | 287.4 | 714.0 | 32.96× | 43.37× | 11.26× | 24.98× | 95.27 |
| secp512k1 | 71.8 | 72.4 | 135.4 | 8.31× | 8.22× | 2.84× | 4.74× | 10.77 |
| Finney-512 | 71.8 | 72.8 | 136.8 | 8.36× | 8.31× | 2.85× | 4.78× | 10.76 |
| bk511 | 71.0 | 72.2 | 133.6 | 8.28× | 8.11× | 2.83× | 4.67× | 10.78 |
| P-521 ECDSA (as shipped) | 260.7 | 275.5 | 287.3 | 31.60× | 17.45× | 10.79× | 10.05× | 10.05 |

Batch verification, in µs per signature, for each batch size. libsecp256k1, `k256`, Ed448 and P-521 have no batch verification in the versions measured.

| curve | single verify | 4 | 16 | 64 | 256 | 256 ÷ single |
|---|--:|--:|--:|--:|--:|--:|
| secp384k1 | 78.3 | 69.5 | 67.0 | 67.4 | 67.6 | 0.86× |
| Finney-384 | 78.3 | 68.7 | 66.8 | 67.3 | 67.4 | 0.86× |
| bk383 | 74.8 | 67.0 | 66.0 | 65.9 | 65.6 | 0.88× |
| Decaf448 (fiat-crypto field) | 100.6 | 76.2 | 66.8 | 65.3 | 65.3 | 0.65× |
| Decaf448 (`ed448-goldilocks`) | 359.8 | 258.2 | 215.6 | 205.8 | 204.6 | 0.57× |
| secp512k1 | 135.4 | 118.7 | 115.8 | 116.2 | 115.6 | 0.85× |
| Finney-512 | 136.8 | 117.0 | 115.3 | 115.1 | 116.0 | 0.85× |
| bk511 | 133.6 | 117.2 | 115.0 | 115.4 | 115.1 | 0.86× |

The report also times field multiplication and squaring. p448 multiplies in 22.3 ns and squares in 16.4 ns, against 20.4/21.6 ns for secp384k1's field and 25.8/25.3 ns for secp512k1's ([`compare/results/apple-m4-max-default.md`](../compare/results/apple-m4-max-default.md)).

### 6.3 Same arithmetic for every curve

These are the `bigint` build's numbers. Every curve in this crate, the decaf448 (goldilocks) row and Ed448 do their field arithmetic with crypto-bigint Montgomery here.

| curve | sign (µs) | verify (µs) | sign ÷ k256 | verify ÷ k256 |
|---|--:|--:|--:|--:|
| secp384k1 | 92.2 | 194.4 | 3.53× | 6.77× |
| Finney-384 | 92.1 | 194.4 | 3.53× | 6.76× |
| bk383 | 91.5 | 191.0 | 3.51× | 6.65× |
| Decaf448 (`ed448-goldilocks`) | 128.8 | 354.6 | 4.94× | 12.34× |
| secp512k1 | 171.7 | 376.8 | 6.58× | 13.11× |
| Finney-512 | 172.1 | 381.1 | 6.60× | 13.26× |
| bk511 | 175.9 | 374.4 | 6.74× | 13.03× |

On this build Decaf448 verifies 1.8× slower than the 384-bit curves. That overstates the curve's cost. The row can only use `ed448-goldilocks`'s public point operations, which have no precomputed-addition forms and no cheaper doubling runs, while this crate adds precomputed affine points. This build therefore compares point code as well as curves. With fiat-crypto special-form fields under every curve (section 6.2), the gap is 1.28×.

The `fiat` build gives the same picture: within each size class the three `j = 0` curves land within 3% of each other. Its full table is in [`compare/results/apple-m4-max-fiat.md`](../compare/results/apple-m4-max-fiat.md).

### 6.4 What the authors report for their own implementations

| | Implementation | Machine | Verify vs libsecp256k1 |
|---|---|---|---|
| secp384k1 | Calle's C port of libsecp256k1 (portable C) | Apple M5 Max | 39.2 µs vs 15.1 µs = 2.6× (overall range 1.9–2.6×) |
| secp512k1 | Calle's C port (portable C) | Apple M5 Max | 75.6 µs = 5.0× (overall range 3.3–5.2×) |
| Finney-384 | roasbeef's Go | Apple M4 Max | verify 48.6 µs, sign 28.8 µs (no libsecp256k1 ratio given) |
| bk383 | libbkcurves (portable C) | five x86-64 and ARM64 CPUs | 2.23–2.76× (key parse + verify) |
| bk511 | libbkcurves (BMI2/ADX or ARM64 assembly; portable C) | same | 3.19–3.90× with assembly; 4.4–5.1× in portable C |

These figures were not reproduced here. They are lower than the ratios in section 6.2 because those implementations are C (or Go with assembly) built to libsecp256k1's standard, while this crate is safe Rust without assembly. The tables in sections 6.2 and 6.3 compare the curves with each other; they do not measure how fast the best implementation of each curve can be.

### 6.5 Reading the numbers

- **Within a size class, the curve choice does not affect speed.** secp384k1, Finney-384 and bk383 differ only in `c`, `b`, `G` and the hash. They are equal on equal arithmetic, and within 5% of each other on the default build. The same is true at 512 bits. bk verifies 3–5% faster than the others in its class on the default build. This repository has not established why.
- **bk's spare bit costs nothing in speed.** It makes the prime one bit short of the byte boundary, which only changes how the limb helpers are written. In exchange, keys are full points with the parity carried inside the 48 or 64 bytes.
- **Verification cost scales with width and the endomorphism.**
  - Going from 384 to 512 bits roughly doubles the cost on equal arithmetic.
  - Decaf448 is in between in size. Without GLV it verifies 1.28× slower than the 384-bit curves on the default build, and as fast per signature in batches.
  - P-521 has neither GLV nor a fixed-base table in the implementation measured here.
- **Ratios against libsecp256k1 depend on the implementation as much as on the curve.** For a consensus weight, the relevant ratio is the one measured with the implementation a node would actually run. That is the reason the bk authors measured libbkcurves against Bitcoin Core's libsecp256k1 build when they set their weights.

---

## 7. What this repository has checked

| | Parameters | Implementation cross-check | Protocols here |
|---|---|---|---|
| secp384k1, secp512k1 | primality certificates replayed; GLV proofs in Lean ([`verification/`](../verification/README.md)) | live, bit for bit, against Calle's C ([`scripts/crosscheck-c.sh`](../scripts/crosscheck-c.sh)) | Schnorr, Taproot tweak, ECDH, ElligatorSwift, MuSig2 |
| Finney-384, Finney-512 | same | live against roasbeef's Go ([`scripts/crosscheck-go.sh`](../scripts/crosscheck-go.sh)) | same |
| bk383, bk511 | the bk certificates replayed under PARI/GP; selection rule rerun independently; every constant recomputed ([`verification/compare_curves.py`](../verification/compare_curves.py)) | all 32 `bip-bk-schnorr` test vectors ([`vectors/bk_schnorr_upstream.csv`](../vectors/bk_schnorr_upstream.csv)) | `bip-bk-schnorr` signing, verification, batch verification |
| Decaf448 | from the RFC; not re-proven | RFC 9496 vectors; scalar multiplications against `ed448-goldilocks`; 21 signature vectors from an independent Python reference ([`compare/vectors/decaf448_schnorr_v1.csv`](../compare/vectors/decaf448_schnorr_v1.csv)) | this repository's BIP-340-style Schnorr and batch verification, for measurement ([`DECAF448_SCHNORR.md`](DECAF448_SCHNORR.md)) |

Not yet done for bk:

- bk is not in the parameter replay (`verification/parameters.py` and `.gp`) or the JSON vector files.
- bk has no ECDH, ElligatorSwift or MuSig2 here. The bk drafts do not specify them.
- bk is not in the constant-time harnesses.
