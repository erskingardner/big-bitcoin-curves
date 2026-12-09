# Verified Curve Parameters

This document records the independent verification of the **`secp384k1`** and **`secp512k1`** default curve parameters (`callebtc/secp384k1`, `callebtc/libsecp512k1`), as well as the opt-in **`--features finney`** (**Finney-384** and **Finney-512**, `roasbeef/finneycurves`) parameters, carried out in `tests/suite/parameters.rs` using an independent `num-bigint` reference implementation (`tests/suite/ref_math.rs`).

## Upstream Parameter Consistency Check

Checked against upstream parameter documentation (Markdown documentation only — no upstream C, Go, or Lean implementation source code was read):
- `github.com/callebtc/secp384k1` (`5ec157929d09afa74906572a656eaaa05d9553a0`, `README.md`, `doc/secp384k1_migration_plan.md`)
- `github.com/callebtc/libsecp512k1` (`640118faa3d8931f16cd09d5de92882bbd5c8466`, `README.md`, `doc/secp512k1_migration_plan.md`)
- `github.com/roasbeef/finneycurves` (`41a059df945280752bc9578a394bfcdfa5e3d534`, `README.md`, `docs/wiki/curves/secp384k1.md`, `docs/wiki/curves/secp512k1-candidate.md`)

Every published constant matches verbatim.

---

## Verification Methodology (`tests/suite/parameters.rs`)

For each curve, the test suite verifies from scratch using textbook affine arithmetic over `num_bigint::BigUint`:

1. **Pseudo-Mersenne form & congruences:** `p == 2^k - c`, exact bit widths of `p`, `n`, and `2^k - n`, `n < p`, and residues `p mod 4`, `p mod 3`, `p mod 8`, `p mod 12`.
2. **Primality (`Baillie-PSW + 25-base Miller-Rabin`):** `p`, `n`, and the prime twist factor `m = (2p + 2 - n) / 3` pass trial division, strong Miller-Rabin across all 25 primes `2..=97`, and the strong Lucas probable-prime test with Selfridge's Method A parameter selection (`D in {5, -7, 9, -11, ...}`). The primality tester itself is unit-tested against strong base-2 Miller-Rabin pseudoprimes (including Jaeschke's 7-base composite `341550071728321`), strong Selfridge Lucas pseudoprimes (`5459`, `5777`, `10877`, ...), Carmichael numbers, and prime squares.
3. **Hasse bound & group order:** `(p + 1 - n)^2 <= 4p`, `G = (Gx, Gy)` satisfies `Gy^2 == Gx^3 + 7 (mod p)`, every positive integer `1 <= x < Gx` has non-square `x^3 + 7 (mod p)`, `Gy` is the smaller of the two square roots (`Gy < p - Gy`, see "Generator `y` selection" below), `n * G == O`, and `(n - 1) * G == -G`. Because `n` is prime and `n > 4 * sqrt(p)`, `n * G == O` with `G != O` determines `#E(F_p) = n` uniquely (cofactor `h = 1`).
4. **GLV endomorphism pairing:**
   - `0 < beta < p`, `beta != 1`, `beta^3 == 1 (mod p)`, `1 + beta + beta^2 == 0 (mod p)`.
   - `0 < lambda < n`, `lambda != 1`, `lambda^3 == 1 (mod n)`, `1 + lambda + lambda^2 == 0 (mod n)`.
   - `lambda * G == (beta * Gx mod p, Gy)` and `lambda^2 * G == (beta^2 * Gx mod p, Gy)`.
5. **Quadratic twist order:** `#E'(F_p) = 2p + 2 - n` satisfies `#E' == 3 * m` where `m` is a `(k - 1)`-bit probable prime. In addition, the test locates a full-order point `P'` on the quadratic twist `y^2 = x^3 - 7 (mod p)` (`-1` is a quadratic non-residue since `p == 3 (mod 4)`) and confirms `3 * P' != O`, `m * P' != O`, and `(3 * m) * P' == O`.

### Generator `y` selection

Upstream fixes `Gx` as the smallest positive `x` on the curve but does not state which of the two roots `Gy` is. The rule that fits both published generators is **the smaller root as an integer** (`Gy < p - Gy`). "The principal root `(Gx^3 + 7)^((p+1)/4)`" fits Finney-384 only: on Finney-512 the published `Gy` is the negation of the principal root. Parity is not the rule either, since `Gy` is odd on Finney-384 and even on Finney-512, which is why the compressed generators carry different SEC 1 tags (`0x03` and `0x02`) and why x-only lifting of `Gx` gives `-G` on Finney-384 but `G` on Finney-512. `tests/suite/parameters.rs` pins the smaller-root rule and the principal-root relation for each curve, and `tests/suite/scalar_mul_encoding.rs` pins the parity through the compressed generator tags.

---

## `secp384k1` (Default 384-Bit Curve)

- **Curve equation:** `y^2 = x^3 + 10` over `F_p` (`a = 0`, `b = 10`)
- **Field prime `p`:** `2^384 - 25,454,517` (`c = 0x18467b5`, 25 bits)
  - `p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b984b` (384 bits)
  - `p == 3 (mod 4)`, `p == 1 (mod 3)`, `p == 7 (mod 12)`, `p == 3 (mod 8)`
- **Group order `n` (cofactor `h = 1`):**
  - `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467` (384 bits, `n < p`)
- **Generator `G`:**
  - `Gx = 0xa7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7` (`SHA-384("secp384k1 generator:2") mod p`)
  - `Gy = 0xb0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc` (even)
- **Endomorphism `(x, y) -> (beta * x, y) = lambda * (x, y)`:**
  - `beta   = 0xfd555c6a4f68ff0c6d755a8354984168edfc9a3e962a52f171bf6ebe1418be85c51d1e52a9ff5c4fdf2e645920891f0d`
  - `lambda = 0x6417e77252cbc928b6a90cd652f36bb0b64eed39bcd29d27074e3e536baf28a67554cde7aae22ad4d7451e986aa807c8`
- **Quadratic twist (`y^2 = x^3 - 10`):** `#E' = 2p + 2 - n = 3 * m` with 383-bit probable prime `m`.

---

## `secp512k1` (Default 512-Bit Curve)

- **Curve equation:** `y^2 = x^3 + 3` over `F_p` (`a = 0`, `b = 3`)
- **Field prime `p`:** `2^512 - 115,401,765` (`c = 0x6e0e425`, 27 bits)
  - `p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff91f1bdb` (512 bits)
  - `p == 3 (mod 4)`, `p == 1 (mod 3)`, `p == 7 (mod 12)`, `p == 3 (mod 8)`
- **Group order `n` (cofactor `h = 1`):**
  - `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909` (512 bits, `n < p`)
- **Generator `G`:**
  - `Gx = 0x5c09747717fd1ccbc3aca3c3ef3c6d6ab648bfe2744a58dc60683c883961072cb21bc16ccc727fa042ac65dda7549f812720c1a3a5718f1918141759f7c58c5a` (`SHA-512("secp512k1 generator:0") mod p`)
  - `Gy = 0x83f6bb3a9c287ffe6bab91dbfd2043c96840a8ee39079e51f6e56541520205ff365040ded04278ba63ad360a50dc7be78b8c0a330be59b0bceae671e6f3ebbbc` (even)
- **Endomorphism `(x, y) -> (beta * x, y) = lambda * (x, y)`:**
  - `beta   = 0xbdc02cf7b389ed8dfb274d03f0bd39778ff4b11ab89ba4d2ea6ece04733fee92963608252706acec1cd1d6eec030dc881f070c019485a07afdf6e195c499206d`
  - `lambda = 0x727fb04826c055850af86b0da4b919c65cf8060eea41ab998836d5d50d4e6ffcb4cd1266560d6a1217b678a0f53962cfd3d6f6c8357d7eb2dfb86d7d1621d5be`
- **Quadratic twist (`y^2 = x^3 - 3`):** `#E' = 2p + 2 - n = 3 * m` with 511-bit probable prime `m`.

---

## Finney-384 (`--features finney`)

- **Curve equation:** `y^2 = x^3 + 7` over `F_p` (`a = 0`, `b = 7`)
- **Field prime `p`:** `2^384 - 225114369` (`c = 0xd6af901`, 28 bits)
  - `p = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506ff` (384 bits)
  - `p == 3 (mod 4)`, `p == 1 (mod 3)`, `p == 7 (mod 12)`, `p == 7 (mod 8)`
- **Group order `n` (cofactor `h = 1`):**
  - `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71` (384 bits, `n < p`)
  - `2^384 - n = 0x1d9852946f8e3e8ccfc9d15c8b342e2aec9bcd36ea6d1f38f` (193 bits)
  - Frobenius trace `t = p + 1 - n = +0x1d9852946f8e3e8ccfc9d15c8b342e2aec9bcd36e9966fa8f` (`t^2 < 4p`)
- **Generator `G`:**
  - `Gx = 0x1`
  - `Gy = 0x74ca6fba6612e219b7e2e1100ca93b9ca808c90a692df81d671c842fceeaed9422614bee9aece32569bd9f8e6eef0065` (odd; the smaller root, which here is also the principal root `8^((p+1)/4) mod p`)
- **Endomorphism `(x, y) -> (beta * x, y) = lambda * (x, y)`:**
  - `beta   = 0x7096eccefa2057c85292100cf31e330d82ba2e5a7fa3ed0d44a178f27282f01b4b1ac1a17616e57647a1cf30efa78cfc`
  - `lambda = 0x1ed8c9e3ee45b84875020eea10bab47a8688231ff136628392fcfbfe630b58519d3a4d5bd879c1d4c5c7f45bb95b0608`
- **Quadratic twist (`y^2 = x^3 - 7`):**
  - `#E' = 0x1000000000000000000000000000000000000000000000001d9852946f8e3e8ccfc9d15c8b342e2aec9bcd36e8bfc018f`
  - `#E' = 3 * m` with 383-bit probable prime `m = 0x555555555555555555555555555555555555555555555555f32c6317a84bf84454345c983bc0f63a433ef124d9540085`

---

## Finney-512 (`--features finney`)

- **Curve equation:** `y^2 = x^3 + 7` over `F_p` (`a = 0`, `b = 7`)
- **Field prime `p`:** `2^512 - 314258493` (`c = 0x12bb343d`, 29 bits)
  - `p = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed44cbc3` (512 bits)
  - `p == 3 (mod 4)`, `p == 1 (mod 3)`, `p == 7 (mod 12)`, `p == 3 (mod 8)`
  - Because `p == 3 (mod 8)`, `2` (and hence `1^3 + 7 = 8 = 2^3`) is a quadratic non-residue in `F_p`, so `x = 1` is not on the curve; `x = 2` (`2^3 + 7 = 15`, quadratic residue) is the smallest positive `x` on the curve.
- **Group order `n` (cofactor `h = 1`):**
  - `n = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077` (512 bits, `n < p`)
  - `2^512 - n = 0x122d86b320308b8a0001d06dd2f37a78189fd297556573ee6792ad378b0564f89` (257 bits)
  - Frobenius trace `t = p + 1 - n = +0x122d86b320308b8a0001d06dd2f37a78189fd297556573ee6792ad3789d9b1b4d` (`t^2 < 4p`)
- **Generator `G`:**
  - `Gx = 0x2`
  - `Gy = 0x53bc462c8af1c5d62098452ac975a06c798d8c3dd42a932a2d374c5aad56c4b98fa5d711260d7e512638b64251cf3b6fca419413c12543cbdcc79b77896b4de2` (even; the smaller root, which here is the **negation** of the principal root: `Gy = p - 15^((p+1)/4) mod p`)
- **Endomorphism `(x, y) -> (beta * x, y) = lambda * (x, y)`:**
  - `beta   = 0x6e2d97a3412465768bd58d01498bca70c46da16f0793456bfcb09cef8d6bd8b7d0a9b41c4bc17716868276084804a246f4d83ff18b017f66924fa0af5853a859`
  - `lambda = 0x7cff05120594f77deddfd9793d9cd4a313b88e2a274a43da68aff4ffd25221d7d0221b22cac5d3bb2afa1d29adb57751b452b1955d9e7cf9aa021a57fcd312bf`
- **Quadratic twist (`y^2 = x^3 - 7`):**
  - `#E' = 0x1000000000000000000000000000000000000000000000000000000000000000122d86b320308b8a0001d06dd2f37a78189fd297556573ee6792ad3788adfe711`
  - `#E' = 3 * m` with 511-bit probable prime `m = 0x5555555555555555555555555555555555555555555555555555555555555555b64823bb56583d8aaab4579f0fbd37d5d8a9b87c721d14f77db8f1282e4aa25b`

---

## Mandatory Point Validation Warning

While the quadratic twist `y^2 = x^3 - 7` has near-prime order `3 * m`, curves of `j`-invariant `0` (`a = 0`) over `F_p` with `p == 1 (mod 3)` admit **six** isomorphism classes of twists (`y^2 = x^3 + b'` as `b'` ranges over `F_p^* / (F_p^*)^6`), and the other `j = 0` curves `y^2 = x^3 + b'` (where short-Weierstrass formulas that do not depend on `b`—such as Jacobian doubling—operate identically!) contain small prime factors. Accepting an unvalidated `(x, y)` pair therefore exposes variable-base scalar multiplication to small-subgroup / invalid-curve attacks. All point decoders in this library enforce `y^2 == x^3 + 7 (mod p)` on canonical `x, y < p`.

---

## Comparison: `secp384k1` (`callebtc/secp384k1`) vs Finney-384 (`roasbeef/finneycurves`)

Although both projects explored 384-bit `j = 0` GLV curves with `p == 7 (mod 12)`, prime group order `n < 2^384`, and optimal quadratic twist cofactor `3` (`#E' = 3 * q_twist`), **they are completely different curves over different base fields** because their deterministic NUMS search criteria made different engineering trade-offs:

| Property | `secp384k1` (`callebtc/secp384k1`, default) | Finney-384 (`roasbeef/finneycurves`, `--features finney`) |
|---|---|---|
| **Field prime `p`** | `2^384 - 25,454,517` (`c` = 25 bits, `< 2^26`) | `2^384 - 225,114,369` (`c` = 28 bits) |
| **Curve equation** | `y^2 = x^3 + 10` (smallest `b >= 1` hitting all rules at minimal `c`) | `y^2 = x^3 + 7` (`b = 7` pinned to match Bitcoin) |
| **Frobenius trace & GLV `G1`** | Enforced `t > floor(sqrt(p)) + 2` + smaller-multiplier `λ` so both `G1` (383 bits) and `G2` (384 bits) fit in 384 bits at `2^576` | `t ≈ 1.85 · sqrt(p)` with conjugate `λ` (`b2` = 193 bits, so `G1` is 385 bits at `2^576` and 384 bits at `2^575`) |
| **Generator `G`** | Hashed NUMS `Gx = SHA-384("secp384k1 generator:2")`, normalized to **even** `Gy` | Minimal `Gx = 1`, `Gy` the smaller root (on this curve also the principal root `8^((p+1)/4) mod p`; **odd** `Gy`) |
