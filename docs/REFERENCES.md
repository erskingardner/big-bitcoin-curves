# External References

Every external document, paper, standard, or tool consulted during the design and implementation of `finneycurves-rs` is recorded here.

## Parameter Sources (Documentation Only — No Code Consulted)

1. **`roasbeef/finneycurves` parameter & wiki documentation** (`github.com/roasbeef/finneycurves`, commit `41a059df945280752bc9578a394bfcdfa5e3d534`, 2026-12-06):
   - `README.md`
   - `docs/wiki/curves/secp384k1.md`
   - `docs/wiki/curves/secp512k1-candidate.md`
   - `docs/wiki/implementation/schnorr.md` (Phase 2 Schnorr design survey in `docs/SCHNORR_DESIGN.md`)
   - `docs/wiki/implementation/secp512k1-package.md` (Phase 2 Finney-512 Schnorr tag survey in `docs/SCHNORR_DESIGN.md`)
   - `docs/wiki/open-questions.md` (Phase 2 interoperability & `dudect` survey in `docs/SCHNORR_DESIGN.md`)
   - `docs/wiki/concepts/selection-rules.md`, `docs/wiki/concepts/two-cycle.md`, `docs/wiki/concepts/libsecp256k1-techniques.md` (curve-generation rule comparison vs `callebtc/secp384k1`)
   - *Scope:* Consulted strictly to confirm published curve constants (`p`, `n`, `b`, `Gx`, `Gy`, `beta`, `lambda`), high-level curve properties (twist cofactor 3, `j = 0` twist warning), and Phase 2 Schnorr specification metadata (`SHA-384` / `SHA-512` tagged-hash names and wire widths). No Go or Lean source files were read.

## Formal Synthesis Tooling

2. **Fiat-Cryptography (`mit-plv/fiat-crypto`)**:
   - A. Erbsen, J. Philipoom, J. Gross, R. Sloan, and A. Chlipala, *"Simple High-Level Code For Cryptographic Arithmetic — With Proofs, Without Compromises,"* IEEE S&P 2019.
   - Repository & prebuilt CLI release: `https://github.com/mit-plv/fiat-crypto` (`v0.1.6`, commit `9d0682462646bf645cba7409fa45794dee0418aa`).
   - Pipelines used: `word-by-word-montgomery` (the `fiat` backend), `dettman-multiplication` and `unsaturated-solinas` (the `solinas` backend). Commands, digests and the scope of the proofs are in `docs/PROVENANCE.md`.

## Mathematical & Algorithmic Literature

3. **Primality Testing (Baillie-PSW)**:
   - R. Baillie and S. S. Wagstaff, Jr., *"Lucas Pseudoprimes,"* Mathematics of Computation, 35(152):1391–1417, 1980.
   - R. Crandall and C. Pomerance, *"Prime Numbers: A Computational Perspective,"* 2nd ed., Springer, 2005 (Algorithm 3.5.2 Miller-Rabin, Algorithm 3.6.7 Strong Lucas test with Selfridge parameters).
   - G. Jaeschke, *"On Strong Pseudoprimes to Several Bases,"* Mathematics of Computation, 61(204):915–926, 1993 (composite test vectors).

4. **Constant-Time Modular Inversion (`safegcd` / `divsteps`)**:
   - D. J. Bernstein and B.-Y. Yang, *"Fast constant-time gcd computation and modular inversion,"* IACR TCHES 2019(3):340–398, 2019 (`https://gcd.cr.yp.to/papers.html`).

5. **Complete Short-Weierstrass Addition (`a = 0`)**:
   - J. Renes, C. Costello, and L. Batina, *"Complete addition formulas for prime order elliptic curve groups,"* EUROCRYPT 2016, LNCS 9665, pp. 403–428 (`https://eprint.iacr.org/2015/1060`, Section 3.2 / Algorithm 7 for `a = 0` homogeneous projective coordinates).

6. **Jacobian Short-Weierstrass Arithmetic (`a = 0`)**:
   - D. Hankerson, A. Menezes, and S. Vanstone, *"Guide to Elliptic Curve Cryptography,"* Springer, 2004 (Section 3.2.2 Jacobian coordinates; Section 3.3 wNAF and interleaved multi-scalar multiplication / Strauss-Shamir method).
   - Bernstein & Lange, *Explicit-Formulas Database (EFD)*, Short Weierstrass Jacobian coordinates with `a = 0` (`dbl-2009-l` 2M + 5S doubling, `madd-2007-bl` 7M + 4S mixed addition, `add-2007-bl` 11M + 5S full addition).

7. **GLV Endomorphism & Lattice Decomposition**:
   - R. P. Gallant, R. J. Lambert, and S. A. Vanstone, *"Faster Point Multiplication on Elliptic Curves with Efficient Endomorphisms,"* CRYPTO 2001, LNCS 2139, pp. 190–200, 2001.
   - Babai nearest-plane / rounding decomposition via precomputed rational approximations, with exact Euclidean lattice basis derivation from `(n, lambda)`.

8. **Point Encoding & Validation Standards**:
   - SECG, *"SEC 1: Elliptic Curve Cryptography,"* Version 2.0, 2009 (Section 2.3.3 Elliptic-Curve-Point-to-Octet-String and Section 2.3.4 Octet-String-to-Elliptic-Curve-Point compressed format `0x02`/`0x03`).
   - P. Wuille, J. Nick, and T. Ruffing, *"BIP-340: Schnorr Signatures for secp256k1,"* 2020 (`https://bips.dev/340/`, `lift_x` even-`y` x-only point encoding convention).
   - I. Biehl, B. Meyer, and V. Müller, *"Differential fault attacks on elliptic curve cryptosystems,"* CRYPTO 2000 (invalid-curve attacks when `b` is absent from curve addition/doubling formulas).

9. **Verification Philosophy (Exhaustive Small-Curve Testing)**:
   - `bitcoin-core/secp256k1` (`https://github.com/bitcoin-core/secp256k1`, `src/tests_exhaustive.c` design concept: instantiating the exact generic group algebra over tiny prime-order `y^2 = x^3 + b` curves to exhaustively verify every point pair and scalar).

10. **RustCrypto `elliptic-curves` Architecture & GLV Reference (`Apache-2.0 OR MIT`)**:
    - `RustCrypto/elliptic-curves` (`https://github.com/RustCrypto/elliptic-curves`):
      - `p384` (`v0.14.0`): dual `bigint`/`fiat` `primefield` backend layout and `primeorder` instantiation structure.
      - `k256` (`v0.14.0`, `src/arithmetic/mul.rs` and `src/arithmetic/mul/glv.rs`): Babai rounding via shifted wide multiplication, wNAF decomposition (`wnaf::WnafBase` / `WnafScalar`), and Strauss interleaved multi-scalar multiplication structure, adapted here to 384-bit and 512-bit widths with independently derived lattice bases and error-bound proofs.
      - `primefield` (`v0.14.0`) and `primeorder` (`v0.14.0`).

11. **Exact Integer GLV Reciprocal-Split Certificate & Rounding-Cliff Test Vectors**:
    - `mjamiv`, *"Optional secp384k1 GLV reciprocal-split review bundle,"* GitHub Gist `https://gist.github.com/mjamiv/7ff4b7d640fffabbd15e00a7d67a60fc` (2026-12-06).
    - *Scope:* Consulted per user review request. Note that the gist certifies two *distinct* 384-bit curves separately (Calle's `smallest-c` C fork vs Roasbeef's Finney-384, plus a third cycle candidate) under a unified `2^S`-scaled integer triangle-inequality budget (`n * |S*t - g1*a - g2*b| + (S/2)*(|a| + |b|) < S * L`) and tests deterministic rounding transitions `ceil((q * S - S/2) / g) + {-1, 0, +1}`. We adapted the exact `BigInt` budget certificate and rounding-transition witness checks (with `0 <= k < n` boundary clamping) in `tests/suite/scalar_mul_encoding.rs` for both Finney-384 (`S = 2^575, L = 2^192`) and Finney-512 (`S = 2^768, L = 2^256`).

12. **Empirical Constant-Time Measurement (`dudect`) & ARMv8.4-A `FEAT_DIT`**:
    - O. Reparaz, J. Balasch, and I. Verbauwhede, *"dude, is my code constant time?"*, Design, Automation & Test in Europe (DATE 2017), pp. 1697–1702 (`https://eprint.iacr.org/2016/1123`).
    - Arm Architecture Reference Manual for A-profile architecture, `FEAT_DIT` (`PSTATE.DIT` Data Independent Timing bit, ARMv8.4-A), disabling data-value-dependent execution fast-paths on zero operands.

13. **`secp384k1` & `secp512k1` Curve Parameter Specifications & Public C Headers (`callebtc/secp384k1`, `callebtc/libsecp512k1`)**:
    - `callebtc/secp384k1` (`https://github.com/callebtc/secp384k1`, commit `5ec157929d09afa74906572a656eaaa05d9553a0`, 2026-12-06): `README.md`, `doc/secp384k1_migration_plan.md`, and public `include/secp384k1*.h` ABI declarations (used by the black-box external test runner `scripts/crosscheck-c.sh`).
    - `callebtc/libsecp512k1` (`https://github.com/callebtc/libsecp512k1`, commit `640118faa3d8931f16cd09d5de92882bbd5c8466`, 2026-12-08): `README.md`, `doc/secp512k1_migration_plan.md`, and public `include/secp512k1*.h` ABI declarations (used by `scripts/crosscheck-c.sh`).
    - `roasbeef/finneycurves` (`docs/wiki/curves/smallest-c.md`, `docs/wiki/concepts/selection-rules.md`): consulted strictly for curve-parameter selection rule comparison (`c = 25,454,517, b = 10` / `c = 115,401,765, b = 3` vs `b = 7`) and BIP-340 / BIP-324 / BIP-327 domain-separation tags. No C or Go implementation source in `src/` was read or ported.

14. **Taproot Key Tweaking, ElligatorSwift & MuSig2 Protocol Specifications**:
    - P. Wuille, J. Nick, and A. Towns, *"BIP-341: Taproot: SegWit version 1 spending rules,"* 2020 (`https://bips.dev/341/`, x-only public/secret key tweaking semantics).
    - D. Strateman, P. Wuille, S. Provoost, et al., *"BIP-324: Version 2 P2P Encrypted Transport Protocol,"* 2023 (`https://bips.dev/324/`, `XSwiftEC`, `XSwiftECInv`, and directional ElligatorSwift x-only ECDH; based on J. Chavez-Saab, F. Rodríguez-Henríquez, and M. Tibouchi, *"SwiftEC: Shallue-van de Woestijne Indifferentiable Function to Elliptic Curves,"* ASIACRYPT 2022).
    - J. Nick, T. Ruffing, and E. Jin, *"BIP-327: MuSig2 for BIP340-Compatible Multi-Signatures,"* 2024 (`https://bips.dev/327/`, `KeySort`, `KeyAgg`, `ApplyTweak`, `NonceGen`, `NonceAgg`, `Sign`, `DeterministicSign`, `PartialSigVerify`, `PartialSigAgg`).

15. **`libsecp256k1` Behaviour Reference (Signing, Declassification, Key Parsing, Constant-Time Testing)**:
    - `bitcoin-core/secp256k1` (`https://github.com/bitcoin-core/secp256k1`, `master` branch as of 2026-12-08): `src/modules/schnorrsig/main_impl.h`, `src/modules/musig/session_impl.h`, `src/modules/musig/keyagg_impl.h`, `src/modules/extrakeys/main_impl.h`, `src/modules/ellswift/main_impl.h`, `src/modules/ecdh/main_impl.h`, `src/eckey_impl.h`, `src/secp256k1.c`, and `src/ctime_tests.c`.
    - *Scope:* Read to establish what the library does, so that this crate matches it where a choice exists: no verification after signing (`secp256k1_schnorrsig_sign_internal`, `secp256k1_musig_partial_sign`), the handling of a zero nonce, where `secp256k1_declassify` is applied, which public-key encodings `secp256k1_ec_pubkey_parse` accepts, variable-time key aggregation, and the Valgrind technique of `ctime_tests`. No C code was copied or ported. `docs/DECISIONS.md` and `docs/CONSTANT_TIME.md` record what was matched.

16. **Constant-Time Checking with Valgrind Memcheck**:
    - A. Langley, *"ctgrind: checking that functions are constant time with Valgrind,"* 2010 (`https://www.imperialviolet.org/2010/04/01/ctgrind.html`): the origin of marking secrets as undefined memory.
    - Valgrind `valgrind.h` and `memcheck.h`: the client-request encoding for `x86_64` and `aarch64` Linux and the request numbers (`RUNNING_ON_VALGRIND`, `COUNT_ERRORS`, `MAKE_MEM_UNDEFINED`, `MAKE_MEM_DEFINED`), reimplemented in `ctgrind/src/main.rs` so that the check needs neither the Valgrind headers nor a C compiler.

17. **SafeCurves Criteria & Bitcoin Cryptographic-Upgrade Discussions**:
    - D. J. Bernstein and T. Lange, *"SafeCurves: choosing safe curves for elliptic-curve cryptography,"* `https://safecurves.cr.yp.to/` (all 11 ECDLP & ECC implementation-safety criteria evaluated in `docs/SAFECURVES_AND_ECOSYSTEM.md`).
    - A. Poinsot et al., *"Design for a Bitcoin cryptography upgrade,"* Delving Bitcoin topic #3338 (`https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338`, Nov–Dec 2026: `SHRINCS` + `NIST P-521` + `secp256k1` hybrid architecture surveyed in `docs/SAFECURVES_AND_ECOSYSTEM.md`).
