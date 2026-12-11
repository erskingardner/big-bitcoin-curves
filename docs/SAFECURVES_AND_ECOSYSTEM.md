# SafeCurves Audit, Ecosystem Comparison & Curve Selection Guide

> The side-by-side comparison of every candidate, including bk383 / bk511 and Decaf448, with parameters, each proposal's rationale, sizes and benchmarks, is in [`CURVE_COMPARISON.md`](CURVE_COMPARISON.md). Rho figures here use the same convention as that page: each curve's own automorphism group, so $\sqrt{\pi n / 12}$ for the $j = 0$ curves and $\sqrt{\pi n / 4}$ otherwise. bk383 and bk511 score the same as the other $j = 0$ curves on every criterion below.

This document provides an objective, primary-source comparison across the larger elliptic-curve candidates discussed in Bitcoin's cryptographic-upgrade conversations:

1. **`secp384k1` & `secp512k1`** ([`callebtc/secp384k1`](https://github.com/callebtc/secp384k1) & [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1)) — **Primary default curves of this crate** (`finneycurves::secp384k1`, `finneycurves::secp512k1`).
2. **Finney-384 & Finney-512** ([`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves)) — **Opt-in curves behind `--features finney`** (`finneycurves::finney384`, `finneycurves::finney512`).
3. **Standardized non-Koblitz reference points:** Bitcoin's existing **`secp256k1`**, **`NIST P-521` (`secp521r1`)** (proposed alongside hash-based `SHRINCS` on Delving Bitcoin), and **`Ed448-Goldilocks` / `Decaf448`** (RFC 7748 / RFC 8032, the 224-bit SafeCurves-compliant Edwards/Montgomery curve).

---

## 1. Full 11-Criterion `safecurves.cr.yp.to` Scorecard

[SafeCurves](https://safecurves.cr.yp.to/) (Daniel J. Bernstein / `@hashbreaker` and Tanja Lange) evaluates elliptic curves on **both** mathematical discrete-logarithm hardness (**ECDLP security**) and resistance to real-world implementation footguns (**ECC security**).

Scoring `secp256k1`, **`secp384k1` / `secp512k1`**, **Finney-384 / Finney-512**, **NIST P-521**, and **Ed448-Goldilocks** against all 11 criteria on `safecurves.cr.yp.to` shows an important mathematical fact: **`secp384k1` / `secp512k1` and Finney-384 / Finney-512 achieve the exact same Pass/Fail result on every single SafeCurves criterion.**

*(Note on `twist` vs `ladder`: SafeCurves' [`twist` criterion](https://safecurves.cr.yp.to/twist.html) requires combined small-subgroup/twist attacks on an `x`-only ladder to still cost $\ge 2^{100}$; `NIST P-521` passes because its quadratic twist order factors as $5 \times 7 \times 69697531 \times 635884237 \times q_{461}$, leaving an $\approx 2^{230.1}$ rho/kangaroo search space, distinct from the separate single-coordinate [`ladder` criterion](https://safecurves.cr.yp.to/ladder.html) which all four Weierstrass families fail. Both `secp384k1` / `secp512k1` and `Finney-384` / `Finney-512` go further by pinning the prime-order $j = 0$ theoretical optimum of twist cofactor $3$.)*

| # | SafeCurves Criterion | `secp256k1` | **`secp384k1` / `secp512k1`** | **Finney-384 / Finney-512** | `NIST P-521` | `Ed448-Goldilocks` (`Decaf448`) |
|---|---|---|---|---|---|---|
| 1 | **Fields / Equation / Base** | Pass | **Pass** | **Pass** | Pass | Pass |
| 2 | **Prime proofs** (`primeproofs`) | Pass | **Pass** (ECPP certs) | **Pass** (ECPP certs) | Pass | Pass |
| 3 | **Pollard's rho** ($\ge 2^{100}$, `rho`) | Pass ($2^{127.0}$; SafeCurves lists $2^{127.8}$, counting negation only) | **Pass** ($2^{191.0}$ / $2^{255.0}$) | **Pass** ($2^{191.0}$ / $2^{255.0}$) | Pass ($2^{260.3}$) | Pass ($2^{222.8}$) |
| 4 | **Transfers / MOV** ($\ge (\ell-1)/100$, $\ell \ne p$) | Pass | **Pass** | **Pass** | Pass | Pass |
| 5 | **Rigidity** (`rigid`) | *"somewhat rigid"* | **Pass — Fully rigid** | **Pass — Fully rigid** | *"manipulatable"* (hashed seed) | **Pass — Fully rigid** |
| 6 | **Twist security** (`twist`) | Pass ($2^{108.7}$, composite twist) | **Pass — Optimal** ($3 \times \text{prime}$, $2^{190.2}$ / $2^{254.2}$) | **Pass — Optimal** ($3 \times \text{prime}$, $2^{190.2}$ / $2^{254.2}$) | Pass ($\approx 2^{230.1}$, composite twist) | **Pass** |
| 7 | **CM discriminant** ($\|D\| > 2^{100}$, `disc`) | **FAIL** ($D = -3$) | **FAIL** ($D = -3$) | **FAIL** ($D = -3$) | **Pass** ($\|D\| > 2^{515}$) | **Pass** ($\|D\| > 2^{443}$) |
| 8 | **Single-coord $(X:Z)$ ladder** (`ladder`) | **FAIL** | **FAIL** | **FAIL** | **FAIL** | **Pass** |
| 9 | **Completeness** (Edwards form, `complete`) | **FAIL** *(mitigated by RCB 2016)* | **FAIL** *(mitigated by RCB 2016)* | **FAIL** *(mitigated by RCB 2016)* | **FAIL** *(mitigated by RCB 2016)* | **Pass** |
| 10 | **Indistinguishability** (`Elligator 2`, `ind`) | **FAIL** *(mitigated by 2-elem SwiftEC)* | **FAIL** *(mitigated by 2-elem SwiftEC)* | **FAIL** *(mitigated by 2-elem SwiftEC)* | **FAIL** *(2-elem SwiftEC applies)* | **Pass** (1-elem Elligator 2) |

### Why Every Prime-Order $j = 0$ GLV Curve Fails Criteria 7–10 by Algebra

No choice of $(p, b, G)$ inside the Koblitz/GLV family $y^2 = x^3 + b$ can pass SafeCurves criteria 7–10:

1. **CM Discriminant $D = -3$ (`disc`):** The fast cube-root endomorphism $\phi(x, y) = (\beta x, y) = \lambda(x, y)$ exists over $\mathbb{F}_p$ *if and only if* the curve has $j$-invariant $0$ ($a = 0$, $p \equiv 1 \pmod 3$), which means its endomorphism ring has Complex Multiplication by the Eisenstein integers $\mathbb{Z}[\omega]$ of discriminant **$D = -3$**.
   - *Known cryptanalytic impact:* The 6-element automorphism group $\{\pm P, \pm \phi(P), \pm \phi^2(P)\}$ accelerates Pollard's rho by $\sqrt{6}$, costing $\frac{1}{2}\log_2(6) \approx 1.29$ bits relative to a generic group ($\approx 0.79$ bits relative to negation-only curves), leaving **191.0 bits** (384-bit) and **255.0 bits** (512-bit) of classical security, $\log_2\sqrt{\pi n / 12}$ (bk383 and bk511, one bit smaller, have 190.5 and 254.5). No subexponential attack exploiting small $|D|$ is known in the public literature, though SafeCurves conservatively penalizes small $|D|$ in case future classical cryptanalysis ever exploits $\mathbb{Z}[\omega]$ structure.
2. **Prime Order ($h = 1$) vs Montgomery/Edwards (`ladder`, `complete`, `ind`):** Every Montgomery or twisted Edwards curve over $\mathbb{F}_p$ has group order divisible by $4$ ($h \ge 4$). Bitcoin's protocol stack (BIP-32, BIP-340 Schnorr, Taproot tweaking, BIP-327 MuSig2, FROST) relies heavily on a true **prime-order group ($h = 1$)** with no small-torsion points. Modern results deployed after SafeCurves (2013) close the two practical implementation gaps on short-Weierstrass $a = 0$ curves:
   - **Complete addition formulas:** Renes, Costello, and Batina (EUROCRYPT 2016, `EquationAIsZero`) provide exception-free straight-line projective addition for every prime-order $a = 0$ curve (used on all constant-time paths in this crate).
   - **Uniform point encoding:** Chavez-Saab, Rodríguez-Henríquez, and Tibouchi's *SwiftEC* (ASIACRYPT 2022) / **BIP-324 ElligatorSwift** provides constant-time uniform encoding in $2L$ bytes (`96 B` / `128 B`) for every $a = 0, p \equiv 7 \pmod{12}$ curve.
   - **Mandatory on-curve validation ($j = 0$ invalid-curve warning):** Because $b$ cancels out of short-Weierstrass doubling, unvalidated $(x, y)$ pairs lie on arbitrary curves $y^2 = x^3 + (y^2 - x^3)$ containing small subgroups (Biehl–Meyer–Müller 2000). Every decoder in this crate enforces $y^2 \equiv x^3 + b \pmod p$ on canonical $x, y < p$.

---

## 2. Ecosystem Perspectives (December 2026 Landscape)

Three distinct technical schools of thought have emerged in Bitcoin's cryptography-upgrade discussions:

1. **Conservative Hash-Based PQC + Existing Standard Curve (`SHRINCS` + `P-521` + `secp256k1` Hybrids):**
   - Proposed on *Delving Bitcoin* (*"Design for a Bitcoin cryptography upgrade"*, Poinsot, Wuille, Nick, Ruffing, Maxwell, Corallo, et al.): pair hash-based `SHRINCS` (anchored strictly to `SHA-256`) with `NIST P-521` (and optional additive `secp256k1` hybrids).
   - *Strengths:* Diversifies away from $D = -3$ Koblitz structure (`|D| > 2^515`), jumps straight to ~259-bit classical security, and leverages existing P-521 support in commercial HSMs, YubiKeys, and FIPS libraries.
   - *Drawbacks:* No GLV endomorphism ($\sim 3\text{--}4\times$ higher verification CPU cost per vByte), 66-byte coordinate width misaligned with 64-byte `SHA-512` / `HMAC-SHA512` (requiring `SHAKE256` or wide reduction to prevent nonce bias), and historical community skepticism toward NIST curves.
2. **100% SafeCurves Non-NIST Curve (`Ed448-Goldilocks` / `Decaf448`):**
   - Passes every SafeCurves criterion (rho $2^{222.8}$) and was selected by the IRTF CFRG (RFC 7748, RFC 8032; `decaf448` in RFC 9496, all Informational): ~223-bit security, $|D| > 2^{443}$, fully rigid prime $p = 2^{448} - 2^{224} - 1$ (Karatsuba-friendly), complete Edwards arithmetic, and prime-order group abstraction via `Decaf448` (RFC 9496).
   - *Drawbacks:* 56/57-byte encodings require adapting Bitcoin's `x`-only short-Weierstrass conventions (`lift_x`, Taproot tweaking, BIP-324 `XSwiftEC`) to `Decaf448` encodings.
3. **Scaled Prime-Order GLV Curves (`secp384k1` / `secp512k1` & `Finney-384` / `Finney-512`):**
   - Preserves 100% architectural continuity with Bitcoin's `secp256k1` stack: cofactor $1$, $p \equiv 7 \pmod{12}$, single-exponentiation square roots, GLV endomorphism verification speedup, 48-byte (`SHA-384`) or 64-byte (`SHA-512`, exact 1-block 128-byte tagged-hash midstates) alignment, BIP-32, BIP-340 Schnorr, Taproot tweaking, BIP-324 ElligatorSwift, and BIP-327 MuSig2, while upgrading quadratic twist security to the theoretical optimum ($3 \times \text{prime}$).

---

## 3. Head-to-Head Comparison: `secp384k1` / `secp512k1` vs Finney-384 / Finney-512

Both `callebtc/{secp384k1,libsecp512k1}` and `roasbeef/finneycurves` run deterministic NUMS searches over $p = 2^k - c \equiv 7 \pmod{12}$ requiring prime curve order $n < 2^k$ and optimal quadratic twist order $n' = 3 \cdot q_{\text{twist}}$ ($q_{\text{twist}}$ prime), but make different tie-breaking choices:

| Property | **`secp384k1`** (Default) | **Finney-384** (`--features finney`) | **`secp512k1`** (Default) | **Finney-512** (`--features finney`) |
|---|---|---|---|---|
| **Upstream reference** | [`callebtc/secp384k1`](https://github.com/callebtc/secp384k1) (C) | [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) (Go/Lean) | [`callebtc/libsecp512k1`](https://github.com/callebtc/libsecp512k1) (C) | [`roasbeef/finneycurves`](https://github.com/roasbeef/finneycurves) (Go/Lean) |
| **Field prime $p$** | $2^{384} - 25{,}454{,}517$ (`c` = 25b) | $2^{384} - 225{,}114{,}369$ (`c` = 28b) | $2^{512} - 115{,}401{,}765$ (`c` = 27b) | $2^{512} - 314{,}258{,}493$ (`c` = 29b) |
| **Curve equation** | $y^2 = x^3 + 10$ (min $b$ at min $c$) | $y^2 = x^3 + 7$ ($b = 7$ pinned) | $y^2 = x^3 + 3$ (min $b$ at min $c$) | $y^2 = x^3 + 7$ ($b = 7$ pinned) |
| **NUMS $c$ cap** | $c < 2^{26}$ (1 `15×26` C limb) | None needed (first hit) | $c < 2^{30}$ (`R0, R1` in `20×26` C) | None needed (first hit) |
| **32-bit `libsecp` ($c < 2^{30}$)** | **Yes** (`25b < 30b`) | **Yes** (`28b < 30b`) | **Yes** (`27b < 30b`) | **Yes** (`29b < 30b`) |
| **GLV $G_1, G_2 < 2^k$ at $2^{3k/2}$** | **Yes** (`383b, 384b` at $2^{576}$) | `384b, 383b` in `libsecp` basis (`S=575` in Euclid basis) | **Yes** (`512b, 511b` at $2^{768}$) | **Yes** (`509b, 512b` at $2^{768}$) |
| **Generator $G$** | `SHA384("secp384k1 generator:2")`, **even** $G_y$ (`0x02`) | Minimal $G_x = 1$, **odd** $G_y$ (`0x03`) | `SHA512("secp512k1 generator:0")`, **even** $G_y$ (`0x02`) | Minimal $G_x = 2$, **even** $G_y$ (`0x02`) |
| **2-cycle partner over $\mathbb{F}_n$** | $j = 0$ partner, $n \equiv 3 \pmod 4$ | $y^2 = x^3 + 5$, $n \equiv 1 \pmod 4$ | $j = 0$ partner, $n \equiv 1 \pmod 4$ | $y^2 = x^3 + 7$ (`Hal-512`), $n \equiv 3 \pmod 4$ |

### Why `secp384k1` & `secp512k1` Are Default (and `--features finney` Is Opt-In)

1. **Full `libsecp256k1`-lineage C reference interoperability across all protocols:** `callebtc/secp384k1` and `callebtc/libsecp512k1` provide complete, battle-tested C89 `libsecp256k1` ports—including portable 32-bit `15×26` / `20×26` hardware-wallet limbs, 64-bit `7×55` / `9×57` limbs, scalar/projective randomization blinding, ECDSA, ECDH, BIP-340-style Schnorr, Taproot tweaking, BIP-324 ElligatorSwift, and BIP-327 MuSig2. Defaulting to `secp384k1` and `secp512k1` means **every** protocol module in this crate (`schnorr`, `ecdh`, `ellswift`, `musig2`) is cross-checked bit-for-bit against an independent C implementation ([`scripts/crosscheck-c.sh`](../scripts/crosscheck-c.sh)), with zero draft-only protocol tags on the default curves.
2. **Hashed, even-$y$ NUMS generators:** Hashing `Gx = SHA-384("secp384k1 generator:2")` / `SHA-512("secp512k1 generator:0")` and normalizing $G_y$ to **even** parity (`0x02`) avoids leading-zero limb edge cases on $G_x$ and avoids the $d = 1 \implies d' = n - 1$ BIP-340 parity flip present on Finney-384's odd-$y$ generator.
3. **Word-aligned $2^{3k/2}$ GLV shifts on both widths:** Both `secp384k1` ($S = 576 = 384 + 192$) and `secp512k1` ($S = 768 = 512 + 256$) keep $G_1, G_2 < 2^k$ at pure 64-bit word-aligned shifts without needing a 1-bit shift adjustment ($S = 575$).
4. **Why `--features finney` remains first-class:** `roasbeef/finneycurves` (`finney384`, `finney512`) preserves the uniform $y^2 = x^3 + 7$ curve equation across both widths, carries Lean 4 + Goose/Perennial proofs, and admits the symmetric `Hal-512` ($y^2 = x^3 + 7$ over $\mathbb{F}_n$, $n \equiv 3 \pmod 4$) 2-cycle for recursive proof systems. Both Finney curves remain tested and Go-cross-checked in CI via `--features finney`.

---

## 4. Protocol Domain-Separation Tag Comparison

| Protocol Tag / Rule | `secp384k1` / `secp512k1` (Default) | `finney384` / `finney512` (`--features finney`) |
|---|---|---|
| **Schnorr `AUX_TAG`** | `"BIP0340-{384,512}/aux"` *(matches C)* | `"secp{384,512}k1/aux"` *(matches Go)* |
| **Schnorr `NONCE_TAG`** | `"BIP0340-{384,512}/nonce"` *(matches C)* | `"secp{384,512}k1/nonce"` *(matches Go)* |
| **Schnorr `CHALLENGE_TAG`** | `"BIP0340-{384,512}/challenge"` *(matches C)* | `"secp{384,512}k1/challenge"` *(matches Go)* |
| **Schnorr `aux == None` rule** | Zero-aux XOR mask (`0x00^L`) | Zero-aux XOR mask (`0x00^L`) |
| **ECDH `diffie_hellman`** | `SHA-{384,512}(encode_compressed(d · P))` *(matches C)* | `SHA-{384,512}(encode_compressed(d · P))` *(draft for Go)* |
| **EllSwift `XDH_TAG`** | `"bip324_ellswift_xonly_ecdh_{384,512}"` *(matches C)* | `"secp{384,512}k1/ellswift/xdh"` *(draft for Go)* |
| **EllSwift `CREATE_TAG`** | `"secp{384,512}k1_ellswift_create"` *(BIP-324 `XSwiftEC` decoding & XDH match C)* | `"secp{384,512}k1/ellswift/create"` *(draft for Go)* |
| **MuSig2 `KEYAGG_LIST_TAG`** | `"KeyAgg-{384,512} list"` *(matches C)* | `"secp{384,512}k1/MuSig2/KeyAgg list"` *(draft for Go)* |
| **MuSig2 `KEYAGG_COEFF_TAG`** | `"KeyAgg-{384,512} coefficient"` *(matches C)* | `"secp{384,512}k1/MuSig2/KeyAgg coefficient"` *(draft for Go)* |
| **MuSig2 `AUX_TAG`** | `"MuSig-{384,512}/aux"` *(matches C)* | `"secp{384,512}k1/MuSig2/aux"` *(draft for Go)* |
| **MuSig2 `NONCE_TAG`** | `"MuSig-{384,512}/nonce"` *(matches C)* | `"secp{384,512}k1/MuSig2/nonce"` *(draft for Go)* |
| **MuSig2 `NONCECOEF_TAG`** | `"MuSig-{384,512}/noncecoef"` *(matches C)* | `"secp{384,512}k1/MuSig2/noncecoef"` *(draft for Go)* |

```sh
# Build and test default curves (secp384k1 & secp512k1):
cargo nextest run --release

# Build and test with Finney-384 and Finney-512 also enabled:
cargo nextest run --features finney --release

# Cross-check default secp384k1 & secp512k1 curves against callebtc C libraries:
./scripts/crosscheck-c.sh

# Cross-check Finney-384 & Finney-512 curves against roasbeef/finneycurves (Go):
./scripts/crosscheck-go.sh
```
