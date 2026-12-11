"""Replay the ECPP certificates of secp384k1, secp512k1, Finney-384, Finney-512, bk383 and bk511
(eighteen curve certificates, plus two for factors of bk511's n - 1), and optionally replay the
upstream Lean parameter proofs for Finney-384 and Finney-512.

The bk constants come from `compare_curves.py`, which checks them against `src/bk383` and
`src/bk511`. The other curves' constants come from their committed JSON vector files."""

import argparse
import csv
import importlib.util
import json
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
UPSTREAM = "41a059df945280752bc9578a394bfcdfa5e3d534"
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
PARI_CURVES = (
    ("secp384k1", "secp384k1"),
    ("secp512k1", "secp512k1"),
    ("finney384", "384"),
    ("finney512", "512"),
    ("bk383", "bk383"),
    ("bk511", "bk511"),
)


def compare_curves():
    spec = importlib.util.spec_from_file_location("compare_curves", HERE / "compare_curves.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parameters(curve):
    if isinstance(curve, str) and curve.startswith("bk"):
        c = compare_curves().CURVES[curve]
        return {key: c["lam" if key == "lambda" else key] for key in
                ("p", "n", "b", "gx", "gy", "beta", "lambda")}
    name = f"finney{curve}" if isinstance(curve, int) else curve
    data = json.loads((ROOT / "vectors" / f"{name}_v1.json").read_text())["parameters"]
    return {key: int(data[key], 16) for key in ("p", "n", "b", "gx", "gy", "beta", "lambda")}


def field_generator(curve, file):
    source = (ROOT / "src" / curve / file).read_text()
    declared = set(re.findall(r"^\s*multiplicative_generator:\s*(\d+),", source, re.MULTILINE))
    if len(declared) != 1:
        raise ValueError(f"expected all field backends to declare one generator in {curve}/{file}")
    return int(declared.pop())


def check_pari():
    calls = ['read("parameters.gp")']
    for curve, cert_prefix in PARI_CURVES:
        v = parameters(curve)
        args = ", ".join(str(v[key]) for key in ("p", "n", "b", "gx", "gy", "beta", "lambda"))
        base = field_generator(curve, "field.rs")
        scalar = field_generator(curve, "scalar.rs")
        calls.append(f'checkcurve("{cert_prefix}", {args}, {base}, {scalar})')
    # GP can recover from a parser error at the next input line. Require the completion
    # marker as well as a successful process exit, including when a certificate is missing.
    program = (
        "iferr(" + "; ".join(calls) + '; print("Replay complete"), err, print(err); quit(1))\n'
    )
    result = subprocess.run(
        ["gp", "-fq"], cwd=HERE, input=program, text=True, capture_output=True, check=False
    )
    print(result.stdout, end="")
    if (
        result.returncode
        or result.stderr.strip()
        or result.stdout.splitlines()[-1:] != ["Replay complete"]
    ):
        raise SystemExit(result.stderr or "PARI replay failed")


def check_selection(checkout):
    tables = {
        384: ("p384-c-upto-1e8.tsv", "p384-c-1e8-to-1e9-pmod4-3.tsv"),
        512: ("p512-c-upto-1e9-pmod4-3.tsv",),
    }
    for width, files in tables.items():
        matches = []
        for name in files:
            with (checkout / "docs" / "raw" / "data" / name).open() as source:
                for row in csv.DictReader(source, delimiter="\t"):
                    c = int(row["c"])
                    if (
                        0 < c <= 10**9
                        and int(row["nbits"]) == width
                        and row["p%4"] == "3"
                        and row["b7"] == "true"
                        and row["twist_h"] == "3"
                        and row["twist_rem_prime"] == "true"
                    ):
                        matches.append(c)
        expected = 2**width - parameters(f"finney{width}")["p"]
        if not matches or len(set(matches)) != len(matches) or min(matches) != expected:
            raise ValueError(f"Rust modulus for Finney-{width} differs from first qualifying row")
        print(
            f"Finney-{width}: first of {len(matches)} qualifying published rows has c = {expected}"
        )


def check_axioms(output, names):
    for name in names:
        line = re.search(
            rf"^'{re.escape(name)}' (?:depends on axioms: \[([^\]]*)\]|does not depend on any axioms)$",
            output,
            re.MULTILINE,
        )
        if line is None:
            raise ValueError(f"missing Lean axiom report for {name}: {output}")
        axioms = {s.strip() for s in (line[1] or "").split(",") if s.strip()}
        if not axioms <= ALLOWED_AXIOMS:
            raise ValueError(f"{name} uses unexpected axioms {axioms - ALLOWED_AXIOMS}")


def pinned_lean_package(checkout):
    checkout = checkout.resolve()
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=checkout, text=True).strip()
    if commit != UPSTREAM:
        raise ValueError(f"expected upstream {UPSTREAM}, found {commit}")
    subprocess.run(
        ["git", "diff", "--quiet", "HEAD", "--", "lean", "docs/raw/data"], cwd=checkout, check=True
    )
    return checkout / "lean"


def verify_theorems(lean, script, names):
    result = subprocess.run(
        ["lake", "env", "lean", "-DwarningAsError=true", str(script)],
        cwd=lean,
        text=True,
        stdout=subprocess.PIPE,
        check=False,
    )
    if result.returncode:
        raise SystemExit(result.stdout or result.returncode)
    check_axioms(result.stdout, names)


def check_lean(checkout):
    lean = pinned_lean_package(checkout)
    check_selection(checkout)
    subprocess.run(["lake", "build", "K384.Main", "K512.Curve"], cwd=lean, check=True)
    source = ["import K384.Main", "import K512.Curve"]
    names = []
    for width, ns in ((384, "K384.Main"), (512, "K512")):
        v = parameters(f"finney{width}")
        v["m"] = (2 * (v["p"] + 1) - v["n"]) // 3
        for key in ("p", "n", "m", "gx", "gy"):
            source.append(f"example : {ns}.{key} = {hex(v[key])} := rfl")
        source.append(f"example : {ns}.gy^2 = {ns}.gx^3 + {v['b']} := {ns}.generator_on_curve")
        for theorem in (
            "p_prime",
            "n_prime",
            "generator_order",
            "group_order",
            "cofactor_one",
            "twist_group_order",
            "embedding_degree",
        ):
            names.append(f"{ns}.{theorem}")
    source += [f"#print axioms {name}" for name in names]
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "Parameters.lean"
        audit.write_text("\n".join(source) + "\n")
        verify_theorems(lean, audit, names)
    print(f"Lean checked the parameter equalities and axiom lists of {len(names)} theorems")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lean-checkout", type=Path, help="pinned roasbeef/finneycurves checkout")
    args = parser.parse_args()
    check_pari()
    if args.lean_checkout:
        check_lean(args.lean_checkout)
