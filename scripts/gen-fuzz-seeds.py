#!/usr/bin/env python3
"""Regenerate the committed libFuzzer seed corpus under `fuzz/seeds/`.

The seeds are structured inputs the coverage-guided fuzzer would take a long time to find
on its own: canonical boundary values, every SEC 1 tag class, and protocol-sized inputs for
both curves. Output is deterministic; `--check` verifies the committed files instead of
writing them.

Usage:
    scripts/gen-fuzz-seeds.py            # (re)write fuzz/seeds/
    scripts/gen-fuzz-seeds.py --check    # exit 1 if fuzz/seeds/ is stale
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEEDS = ROOT / "fuzz" / "seeds"

CURVES = {
    "384": {
        "len": 48,
        "p": 2**384 - 25454517,
        "b": 10,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        "gx": 0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        "gy": 0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
    },
    "512": {
        "len": 64,
        "p": 2**512 - 115401765,
        "b": 3,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE1B15E6D415349D8B211D4426113D4D10351674F79D6849B3FFE147DAF2637909,
        "gx": 0x5C09747717FD1CCBC3ACA3C3EF3C6D6AB648BFE2744A58DC60683C883961072CB21BC16CCC727FA042AC65DDA7549F812720C1A3A5718F1918141759F7C58C5A,
        "gy": 0x83F6BB3A9C287FFE6BAB91DBFD2043C96840A8EE39079E51F6E56541520205FF365040DED04278BA63AD360A50DC7BE78B8C0A330BE59B0BCEAE671E6F3EBBBC,
    },
    "finney384": {
        "len": 48,
        "p": 2**384 - 225114369,
        "b": 7,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE267AD6B9071C17330362EA374CBD1D5136432C91592E0C71,
        "gx": 1,
        "gy": 0x74CA6FBA6612E219B7E2E1100CA93B9CA808C90A692DF81D671C842FCEEAED9422614BEE9AECE32569BD9F8E6EEF0065,
    },
    "finney512": {
        "len": 64,
        "p": 2**512 - 314258493,
        "b": 7,
        "n": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDD2794CDFCF7475FFFE2F922D0C8587E7602D68AA9A8C11986D52C874FA9B077,
        "gx": 2,
        "gy": 0x53BC462C8AF1C5D62098452AC975A06C798D8C3DD42A932A2D374C5AAD56C4B98FA5D711260D7E512638B64251CF3B6FCA419413C12543CBDCC79B77896B4DE2,
    },
}


def be(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")


def decode_seeds() -> dict[str, bytes]:
    out: dict[str, bytes] = {"sec1_identity": b"\x00", "empty": b""}
    for name, c in CURVES.items():
        ln, p, b, n, gx, gy = c["len"], c["p"], c["b"], c["n"], c["gx"], c["gy"]
        assert (gy * gy - gx**3 - b) % p == 0, f"generator of curve {name} is off-curve"
        x, y, neg_y = be(gx, ln), be(gy, ln), be(p - gy, ln)
        tag_g = bytes([2 + (gy & 1)])
        tag_neg_g = bytes([2 + ((p - gy) & 1)])
        compressed_g = tag_g + x
        scalars = {
            "zero": 0,
            "one": 1,
            "p_minus_1": p - 1,
            "p": p,
            "n_minus_1": n - 1,
            "n": n,
            "half_p": (p - 1) // 2,
            "all_ff": 2 ** (8 * ln) - 1,
        }
        for label, value in scalars.items():
            out[f"{name}_field_{label}"] = be(value, ln)
        out[f"{name}_xonly_g"] = x
        out[f"{name}_sec1_compressed_g"] = compressed_g
        out[f"{name}_sec1_compressed_neg_g"] = tag_neg_g + x
        out[f"{name}_sec1_uncompressed_g"] = b"\x04" + x + y
        out[f"{name}_sec1_uncompressed_neg_g"] = b"\x04" + x + neg_y
        out[f"{name}_sec1_uncompressed_off_curve"] = b"\x04" + x + x
        out[f"{name}_sec1_compact_g"] = b"\x05" + x
        out[f"{name}_sec1_bad_tag_06"] = b"\x06" + x
        out[f"{name}_sec1_x_equals_p"] = b"\x02" + be(p, ln)
        out[f"{name}_sig_zero"] = bytes(2 * ln)
        out[f"{name}_sig_max_canonical"] = be(p - 1, ln) + be(n - 1, ln)
        out[f"{name}_sig_r_equals_p"] = be(p, ln) + be(1, ln)
        out[f"{name}_sig_s_equals_n"] = be(1, ln) + be(n, ln)
        out[f"{name}_ellswift_all_ff"] = b"\xff" * (2 * ln)
        out[f"{name}_ellswift_u_zero_t_one"] = bytes(ln) + be(1, ln)
        out[f"{name}_nonce_g_g"] = compressed_g + compressed_g
        out[f"{name}_nonce_inf_inf"] = bytes(2 * (ln + 1))
        out[f"{name}_nonce_g_inf"] = compressed_g + bytes(ln + 1)
        out[f"{name}_nonce_inf_g"] = bytes(ln + 1) + compressed_g
    # The exact input on which the original `fuzz_decode` assertion failed during its first
    # run: a SEC 1 compact point (`0x05 || x`), which the generic parser accepts and the
    # original round trip re-encoded with a different tag.
    out["regression_512_sec1_compact_first_run_crash"] = bytes.fromhex(
        "05fffffffffffffffffff4f4f4f4f4f4fffffffffffff4f4f4f4f4f4ffffffffff"
        "ffffffffffffffbbbbbbbbbbbbbbbbffbbbbbbbbffffffffffffffffffffffff"
    )
    return out


def diff_arith_seeds() -> dict[str, bytes]:
    c3, c5 = CURVES["384"], CURVES["512"]
    f3, f5 = CURVES["finney384"], CURVES["finney512"]

    def pack(a3: int, b3: int, a5: int, b5: int) -> bytes:
        return be(a3, 48) + be(b3, 48) + be(a5, 64) + be(b5, 64)

    max3, max5 = 2**384 - 1, 2**512 - 1
    return {
        "zeros": pack(0, 0, 0, 0),
        "ones": pack(1, 1, 1, 1),
        "all_ff": pack(max3, max3, max5, max5),
        "p_minus_1_and_2": pack(c3["p"] - 1, 2, c5["p"] - 1, 2),
        "p_and_p_plus_1": pack(c3["p"], c3["p"] + 1, c5["p"], c5["p"] + 1),
        "n_minus_1_and_n": pack(c3["n"] - 1, c3["n"], c5["n"] - 1, c5["n"]),
        "half_n": pack(c3["n"] // 2, c3["n"] // 2 + 1, c5["n"] // 2, c5["n"] // 2 + 1),
        "finney_p_minus_1_and_2": pack(f3["p"] - 1, 2, f5["p"] - 1, 2),
        "finney_p_and_p_plus_1": pack(f3["p"], f3["p"] + 1, f5["p"], f5["p"] + 1),
        "finney_n_minus_1_and_n": pack(f3["n"] - 1, f3["n"], f5["n"] - 1, f5["n"]),
        "finney_half_n": pack(f3["n"] // 2, f3["n"] // 2 + 1, f5["n"] // 2, f5["n"] // 2 + 1),
        "glv_half_width": pack(2**192 - 1, 2**192, 2**256 - 1, 2**256),
        "limb_boundaries": pack(
            2**64 - 1, (2**384 - 1) ^ (2**64 - 1), 2**64 - 1, (2**512 - 1) ^ (2**64 - 1)
        ),
        "top_limb_only": pack(0xFF << 376, 1 << 383, 0xFF << 504, 1 << 511),
    }


def main() -> int:
    check = "--check" in sys.argv[1:]
    targets = {"fuzz_decode": decode_seeds(), "fuzz_diff_arith": diff_arith_seeds()}
    stale = []
    for target, seeds in targets.items():
        directory = SEEDS / target
        if not check:
            directory.mkdir(parents=True, exist_ok=True)
        expected = set()
        for name, data in sorted(seeds.items()):
            path = directory / name
            expected.add(path.name)
            if check:
                if not path.is_file() or path.read_bytes() != data:
                    stale.append(str(path.relative_to(ROOT)))
            else:
                path.write_bytes(data)
        existing = {p.name for p in directory.iterdir()} if directory.is_dir() else set()
        for extra in sorted(existing - expected):
            if check:
                stale.append(f"{(directory / extra).relative_to(ROOT)} (unexpected)")
            else:
                (directory / extra).unlink()
    if stale:
        print("stale fuzz seeds:\n  " + "\n  ".join(stale), file=sys.stderr)
        return 1
    total = sum(len(seeds) for seeds in targets.values())
    print(f"{'verified' if check else 'wrote'} {total} seeds under fuzz/seeds/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
