# Verification of parameters and arithmetic

The files in `certificates/` are PARI ECPP certificates. Eighteen cover the default curves (`secp384k1`, `secp512k1`), the Finney curves (`Finney-384`, `Finney-512`) and the bk curves (`bk383`, `bk511`). For each curve they certify the field prime `p`, the subgroup order `n`, and the prime `m = (2(p + 1) − n) / 3` in the quadratic twist order. Two more certify the 37-digit and 82-digit prime factors of bk511's `n − 1`. The bk certificates are copied unchanged from the bk authors' repository; [`certificates/bk-SOURCE.md`](certificates/bk-SOURCE.md) records where. For the first four curves, the replay reads the expected integers from the committed vectors, which CI regenerates from the shipping Rust constants on every backend. For bk383 and bk511, it reads them from [`compare_curves.py`](compare_curves.py), which checks them against `src/bk383` and `src/bk511`.

## Replay

Install PARI/GP, Python 3.10 or later, Git, and elan. Run these commands from the Rust checkout. The upstream commit pins both the Lean toolchain and the mathlib manifest. The cache download supplies dependencies for the two upstream parameter modules and the arithmetic proof.

```sh
cargo run --locked --release --features finney --example gen_vectors -- --check
git clone https://github.com/roasbeef/finneycurves.git ../finney-proof-reference
git -C ../finney-proof-reference checkout --detach 41a059df945280752bc9578a394bfcdfa5e3d534
(
  cd ../finney-proof-reference/lean
  lake exe cache get Mathlib.Tactic Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point \
    Mathlib.NumberTheory.LucasPrimality Mathlib.NumberTheory.LegendreSymbol.QuadraticChar.Basic \
    Mathlib.NumberTheory.LegendreSymbol.ZModChar
)
python3 verification/parameters.py --lean-checkout ../finney-proof-reference
python3 -B verification/arithmetic.py ../finney-proof-reference
```

With only PARI/GP and Python installed, `python3 verification/parameters.py` replays all twenty certificates and independently checks the curve and twist counts, the base point's order, and the pairing of the GLV constants across all six curves. It proves full multiplicative order for both declared generators on `secp384k1`, both declared generators on Finney-384, and the Finney-512 scalar-field generator. On `secp512k1` (`10` in `F_p`, `5` in `F_n`) and Finney-512 (`5` in `F_p`), the declared generators pass the order checks for the known prime divisors of `p − 1` and `n − 1`, while large composite cofactors remain unresolved. On bk511 both declared generators (`2` in `F_p`, `5` in `F_n`) are proven to have full order, and `p` has full order modulo `n`, so the embedding degree is exactly `n − 1`. On bk383 the generators (`2`, `3`) pass the checks for the known factors only, and the replay confirms the spec's claim that the embedding degree divides `(n − 1)/10` and is not reduced by its known prime factors. Every elliptic-curve base point `G` has certified prime order `n`.

[`compare_curves.py`](compare_curves.py) recomputes every parameter and security metric in [`docs/CURVE_COMPARISON.md`](../docs/CURVE_COMPARISON.md) for all seven `j = 0` curves, including secp256k1, from the integers alone. Run it with `python3 -I verification/compare_curves.py`. [`bk_selection.py`](bk_selection.py) reruns the bk selection rule independently and reproduces its `(c, b, G)` at 383 and 511 bits. At 384 and 512 bits it gives the results described in that document. The full run takes about 7 minutes on 12 cores; its output is [`bk_selection.out.txt`](bk_selection.out.txt).

The pinned checkout also contains the published candidate tables. Applying the adopted rule to those tables gives 13 qualifying rows at 384 bits and seven at 512 bits. For each width the first hit gives the Rust modulus. An independent exhaustive search would additionally establish that the published tables include every earlier candidate.

The Lean replay builds `K384.Main` and `K512.Curve` from the pinned source. It checks equality of `p, n, m, Gx, Gy` with the vectors and checks the curve equation. For each width it inspects the axioms of seven theorems covering primality, the orders of the generator, curve and twist, cofactor one, and maximal embedding degree. Every reported axiom must belong to `propext`, `Classical.choice`, or `Quot.sound`. [Pinned upstream proof sources](https://github.com/roasbeef/finneycurves/tree/41a059df945280752bc9578a394bfcdfa5e3d534/lean)

## What the arithmetic check establishes

For every canonical scalar, Lean proves that the two signed GLV components have magnitude strictly below `2^192` or `2^256` respectively and reconstruct the input modulo `n`. The proof uses the high half of the full product with the actual Rust shifts, including the rounding bit. It checks that adding the bit fits the machine integer and produces a canonical scalar before `from_uint_unchecked`. The script recognizes the Rust rounding, modular decomposition, and sign selection operations, reads their constants, and fails if the routine changes shape. The translation trusts the documented semantics of `crypto-bigint` widening multiply, shifts, and limb order, and of the scalar field and conditional selection.

For Solinas, the script reads the tight, loose, multiplication, and squaring bounds from the Fiat files selected by each Rust field module. Lean checks the interval inclusions for every limb. Thus a tight element fits every multiplication input, and each possible output fits the next multiplication, squaring or final carry. The proof assumes Fiat's contracts and the wrapper's documented construction of tight elements. The Rust compiler, the complete group formulas, and timing behaviour are outside these arithmetic theorems. [Fiat provenance and representation](../docs/PROVENANCE.md)

The radix-16 proof checks that recentering preserves the input value over any list of nibbles. It bounds every signed digit and shows why a half-width scalar needs at most one extra carry digit. This proof models the digit recurrence. The lookup tables and the compiled loop that consumes the digits are separate obligations.

## Independent protocol replay

The Python adapter checks the digest of the pinned BIP-327 reference before adapting its widths, curve constants, hashes and tags. It uses published test keys and fixture randomness. It compares all twelve MuSig2 transcripts across `secp384k1`, `secp512k1`, Finney-384 and Finney-512, including aggregate keys, public and aggregate nonces, all 28 partial signatures, and final signatures. The Rust tests separately check rejected sessions. [BIP-327 reference](https://github.com/bitcoin/bips/blob/0eb2775bd8fffe05fabc61a6a263db0f9f503a1a/bip-0327/reference.py)

```sh
reference_file=$(mktemp)
curl -fsSL https://raw.githubusercontent.com/bitcoin/bips/0eb2775bd8fffe05fabc61a6a263db0f9f503a1a/bip-0327/reference.py -o "$reference_file"
python3 verification/musig_reference.py "$reference_file"
```

Independent cryptanalytic review still calls for reproducing the candidate search from the published selection rules and assessing these particular groups. Independent implementation review should cover the signer API, the arithmetic representation boundaries and release binaries on the intended hardware. [Parameter-selection rules](https://github.com/roasbeef/finneycurves/blob/41a059df945280752bc9578a394bfcdfa5e3d534/docs/wiki/concepts/selection-rules.md)
