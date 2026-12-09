"""Instantiate the GLV and Solinas obligations from this checkout and run Lean."""

import argparse
import re
import tempfile
from pathlib import Path
from string import Template

from parameters import HERE, ROOT, parameters, pinned_lean_package, verify_theorems

CURVES = (
    ("secp384k1", "Secp384k1", 384, "secp384k1_fp_solinas.rs", "secp384k1_fp_dettman.rs"),
    ("secp512k1", "Secp512k1", 512, "secp512k1_fp_solinas.rs", "secp512k1_fp_dettman.rs"),
    ("finney384", "Finney384", 384, "fp384_solinas.rs", "fp384_dettman.rs"),
    ("finney512", "Finney512", 512, "fp512_solinas.rs", "fp512_dettman.rs"),
)


def capture(pattern, text):
    match = re.search(pattern, text)
    if not match:
        raise ValueError(f"unrecognized input for {pattern}")
    return match[1]


def rust_body(source, name):
    body = capture(rf"(?ms)\bfn {name}\([^{{]+\{{(.*?)^\}}", source)
    return re.sub(r"//[^\n]*|#\[allow\([^\]]+\)\]|\s+", "", body)


def glv(curve, ns, width):
    src = ROOT / "src" / curve
    glv_source = (src / "glv.rs").read_text()
    params = parameters(curve)
    order, eigen = params["n"], params["lambda"]

    def constant(name):
        return int(capture(rf'const {name}: [^=]+=\s*[^;]*?"([0-9a-fA-F]+)"', glv_source), 16)

    # Translate the complete four operations of mul_shift_round. If their structure
    # changes, stop and review the translation before accepting the model again.
    rounding = capture(r"fn (mul_shift_\d+_round)\(", glv_source)
    body = rust_body(glv_source, rounding)
    shifts = re.fullmatch(
        r"let\(_lo,hi\)=k\.widening_mul\(g\);letq=hi\.shr_vartime\((\d+)\);"
        r"letround_bit=\(hi\.shr_vartime\((\d+)\)\.as_words\(\)\[0\]&1\)asu8;"
        rf"Scalar::from_uint_unchecked\(q\.wrapping_add\(&U{width}::from_u8\(round_bit\)\)\)",
        body,
    )
    if not shifts:
        raise ValueError("unrecognized Rust widening/shift/round routine")
    # The model relies on field operations and an upper-half conditional negation.
    # Refuse changes to that wiring until its translation is updated.
    split = f"""let k_uint = k.to_canonical();
        let c1 = {rounding}(&k_uint, &G1) * MINUS_B1;
        let c2 = {rounding}(&k_uint, &G2) * MINUS_B2;
        let r2 = c1 + c2; let r1 = *k + r2 * MINUS_LAMBDA; (r1, r2)"""
    center = """let (r1, r2) = decompose_scalar(k);
        let k1_neg = r1.is_high(); let k2_neg = r2.is_high();
        let r1_abs = Scalar::conditional_select(&r1, &-r1, k1_neg);
        let r2_abs = Scalar::conditional_select(&r2, &-r2, k2_neg);
        GlvDecomposition { k1: r1_abs.to_canonical(), k1_neg,
                          k2: r2_abs.to_canonical(), k2_neg, }"""
    for name, model in (("decompose_scalar", split), ("split_scalar_glv", center)):
        if rust_body(glv_source, name) != re.sub(r"\s+", "", model):
            raise ValueError(f"review the proof translation of {name}")
    qshift, bitshift = map(int, shifts.groups())
    if bitshift != qshift - 1:
        raise ValueError("unexpected rounding bit shift")
    scale = 1 << (width + qshift)
    word = 1 << width
    digits = int(capture(r"half_nibbles:\s*(\d+)", (src / "mod.rs").read_text()))
    if 4 * digits != width // 2:
        raise ValueError("unexpected GLV digit budget")
    m1, m2, ml = map(constant, ("MINUS_B1", "MINUS_B2", "MINUS_LAMBDA"))
    b1, b2 = -m1, order - m2
    a1, a2 = (-b1 * eigen) % order, (-b2 * eigen) % order
    if a1 * b2 - a2 * b1 != order or ml != order - eigen:
        raise ValueError("lattice determinant or negated eigenvalue differs")
    values = {
        "NS": ns,
        "WIDE": word**2,
        "WORD": word,
        "ORDER": order,
        "HALFN": order // 2,
        "QDIV": 1 << qshift,
        "BITDIV": 1 << bitshift,
        "SCALE": scale,
        "HALF": scale // 2,
        "G1": constant("G1"),
        "G2": constant("G2"),
        "BOUND": 16**digits,
        "DIGITS": digits,
        "A1": a1,
        "A2": a2,
        "B1": b1,
        "B2": b2,
        "MB1": m1,
        "MB2": m2,
        "ML": ml,
        "LAMBDA": eigen,
        "RX1": (-a1 - m1 * ml) // order,
        "RX2": (-a2 - m2 * ml) // order,
        "K1": (a1 + eigen * b1) // order,
        "K2": (a2 + eigen * b2) // order,
    }
    return Template((HERE / "Glv.lean.in").read_text()).substitute(values)


def solinas(curve, ns, sol_file, det_file):
    src = ROOT / "src" / "fiat"
    sol = (src / sol_file).read_text()
    det = (src / det_file).read_text()
    wrapper = (ROOT / "src" / curve / "field.rs").read_text()
    limbs = int(capture(r"\blimbs:\s*(\d+),", wrapper))

    def maxima(line):
        intervals = re.findall(r"\[(0x[0-9a-f]+) ~> (0x[0-9a-f]+)\]", line)
        if len(intervals) != limbs or any(int(lo, 16) != 0 for lo, _ in intervals):
            raise ValueError(f"unrecognized limb bounds: {line}")
        return tuple(int(hi, 16) for _, hi in intervals)

    def field_type(kind):
        typename = capture(rf"\b{kind}:\s*(\w+),", wrapper)
        return maxima(
            capture(
                rf"Bounds: ([^\n]+) \*/\n#\[derive\([^\n]+\n"
                rf"pub struct {typename}\(",
                sol,
            )
        )

    def bounds(op):
        name = capture(rf"\b{op}:\s*(\w+),", wrapper)
        header = capture(rf"/// The function {name} ([\s\S]*?)pub const fn {name}\(", det)
        args = [maxima(line) for line in re.findall(r"///   arg\d+: ([^\n]+)", header)]
        if len(args) != {"mul": 2, "square": 1}[op]:
            raise ValueError(f"missing input bounds for {name}")
        return args, maxima(capture(r"///   out1: ([^\n]+)", header))

    tight, loose = field_type("tight"), field_type("loose")
    mul_args, mul_out = bounds("mul")
    sq_args, sq_out = bounds("square")
    inputs = mul_args + sq_args
    # Every stored element can enter either operation. Every output can enter
    # carry or either argument of the next multiplication/square in a chain.
    edges = [(tight, dest) for dest in inputs]
    edges += [(out, dest) for out in (mul_out, sq_out) for dest in [loose, *inputs]]
    inequalities = sorted(
        {pair for source, dest in edges for pair in zip(source, dest, strict=True)}
    )
    conditions = " ∧ ".join(f"(x ≤ {a} → x ≤ {b})" for a, b in inequalities)
    return f"\nnamespace {ns}\ntheorem limb_bounds (x : ℕ) : {conditions} := by omega\nend {ns}\n"


def check(lean):
    with tempfile.TemporaryDirectory() as tmp:
        for curve, ns, width, sol_file, det_file in CURVES:
            names = [
                f"{ns}.{name}"
                for name in (
                    "round_high",
                    "split_bounds",
                    "residues",
                    "centered",
                    "decomposition",
                    "radix16_value",
                    "radix16_digits",
                    "half_width_tail",
                    "limb_bounds",
                )
            ]
            script = Path(tmp) / f"{ns}.lean"
            script.write_text(
                glv(curve, ns, width)
                + solinas(curve, ns, sol_file, det_file)
                + "".join(f"#print axioms {n}\n" for n in names)
            )
            verify_theorems(lean, script, names)
            print(
                f"{ns}: GLV rounding, signed decomposition, radix-16 recoding and Solinas limb bounds verified"
            )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lean_checkout", type=Path, help="pinned roasbeef/finneycurves checkout")
    check(pinned_lean_package(parser.parse_args().lean_checkout))
