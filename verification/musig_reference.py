"""Replay twelve published, valid MuSig2 transcripts through Bitcoin's BIP327 reference.

Covers both default curves (secp384k1, secp512k1) and Finney curves (finney384, finney512).
Usage: python3 verification/musig_reference.py PATH_TO_REFERENCE_PY
The fixture generator is deliberately public. This adapter is for tests only.
"""

import ast
import functools
import hashlib
import json
import sys
import types
from pathlib import Path

REFERENCE_SHA256 = "1167993fe159c39c004f74d9046e931ae700a2ce9203c4cf58a51a000c1294e8"
CURVES = (
    ("secp384k1", 384, 0x3840_CA11_2026_0033),
    ("secp512k1", 512, 0x5120_CA11_2026_0044),
    ("finney384", 384, 0x3840_B340_2026_0011),
    ("finney512", 512, 0x5120_B340_2026_0022),
)


def reference(source, bits, params, tags):
    size = bits // 8
    widths = {
        7: int(params["b"], 16),
        32: size,
        33: size + 1,
        64: 2 * size,
        66: 2 * (size + 1),
        97: 3 * size + 1,
        256: bits,
    }

    class Widths(ast.NodeTransformer):
        def visit_Constant(self, node):
            if type(node.value) is int and node.value in widths:
                node.value = widths[node.value]
            return node

    source = source.split("# The following code is only used for testing.")[0]
    tree = Widths().visit(ast.parse(source))
    implementation = types.ModuleType("adapted_bip327")
    # The entry point checks the exact upstream file digest before parsing it.
    exec(compile(tree, "adapted_bip327", "exec"), implementation.__dict__)  # noqa: S102
    implementation.p, implementation.n = (int(params[k], 16) for k in ("p", "n"))
    implementation.G = tuple(int(params[k], 16) for k in ("gx", "gy"))
    # Cache only within this offline replay of already-published test material.
    implementation.point_mul = functools.lru_cache(maxsize=256)(implementation.point_mul)
    digest = {384: hashlib.sha384, 512: hashlib.sha512}[bits]
    tag_map = {
        "BIP0340/challenge": tags["schnorr_challenge_tag"],
        "KeyAgg list": tags["musig2_keyagg_list_tag_draft"],
        "KeyAgg coefficient": tags["musig2_keyagg_coeff_tag_draft"],
        "MuSig/aux": tags["musig2_aux_tag_draft"],
        "MuSig/nonce": tags["musig2_nonce_tag_draft"],
        "MuSig/deterministic/nonce": tags["musig2_det_nonce_tag_draft"],
        "MuSig/noncecoef": tags["musig2_noncecoef_tag_draft"],
    }

    def tagged_hash(tag, payload):
        if tag not in tag_map:
            raise ValueError(f"unrecognized reference tag {tag}")
        tagged = digest(tag_map[tag].encode()).digest()
        return digest(tagged + tagged + payload).digest()

    implementation.tagged_hash = tagged_hash
    return implementation


def fixture_randomness(bits, seed, vectors):
    # Recreate SplitMix64 from examples/gen_vectors.rs and find the end of
    # the final published EllSwift auxiliary input immediately preceding MuSig2.
    mask = (1 << 64) - 1
    state = seed
    data = bytearray()
    for _ in range(8192):
        state = (state + 0x9E3779B97F4A7C15) & mask
        word = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & mask
        word = ((word ^ (word >> 27)) * 0x94D049BB133111EB) & mask
        data.extend((word ^ (word >> 31)).to_bytes(8, "little"))
    last_aux = bytes.fromhex(vectors["ellswift_xdh"][-1]["bob_aux"])
    assert data.count(last_aux) == 1
    start = data.index(last_aux) + len(last_aux)
    width = bits // 8
    return iter(bytes(data[i : i + width]) for i in range(start, start + 7 * width, width))


def replay(root, source, curve, bits, seed):
    folder = root / "vectors"
    params = json.loads((folder / f"{curve}_v1.json").read_text())["parameters"]
    v = json.loads((folder / f"{curve}_protocols_v1.json").read_text())
    r = reference(source, bits, params, v["domain_tags_and_status"])
    randomness = fixture_randomness(bits, seed, v)
    key_inputs = [bytes.fromhex(v["schnorr_sign_verify"][i]["sk"]) for i in (0, 2, 8)]
    rows = v["musig2"]
    assert len(rows) == 3
    for case, row in enumerate(rows):
        pks = [bytes.fromhex(pk) for pk in row["pubkeys_sorted"]]
        keys = key_inputs[: len(pks)]
        plain = [r.individual_pk(k) for k in keys]
        assert r.key_sort(plain.copy()) == pks
        tweaks, modes = [], []
        for field, mode in (("plain_tweak", False), ("xonly_tweak", True)):
            if row[field] is not None:
                tweaks.append(bytes.fromhex(row[field]))
                modes.append(mode)
        msg = bytes.fromhex(row["msg"])
        aggkey = r.get_xonly_pk(r.key_agg_and_tweak(pks, tweaks, modes))
        assert aggkey.hex() == row["agg_xonly_pk"]
        nondet = 1 if case == 2 else len(keys)
        pairs = [
            r.nonce_gen_internal(next(randomness), sk, pk, aggkey, msg, None)
            for sk, pk in zip(keys[:nondet], plain[:nondet])
        ]
        pubs = [pk_nonce for _, pk_nonce in pairs]
        if case == 2:
            pub, det_partial = r.deterministic_sign(
                keys[1], r.nonce_agg(pubs), pks, tweaks, modes, msg, next(randomness)
            )
            pubs.append(pub)
        if "pubnonces" in row:
            assert [p.hex() for p in pubs] == row["pubnonces"]
        agg = r.nonce_agg(pubs)
        assert agg.hex() == row["aggnonce"]
        ctx = r.SessionContext(agg, pks, tweaks, modes, msg)
        partials = [r.sign(secret_nonce, sk, ctx) for (secret_nonce, _), sk in zip(pairs, keys)]
        if case == 2:
            partials.append(det_partial)
        assert [p.hex() for p in partials] == row["partial_sigs"]
        for ps, pubnonce, pk in zip(partials, pubs, plain):
            assert r.partial_sig_verify_internal(ps, pubnonce, pk, ctx)
        assert r.partial_sig_agg(partials, ctx).hex() == row["agg_sig"]
        print(
            f"{v['curve']} {row['label']}: aggregate key, nonce, "
            f"{len(partials)} verified partials and final signature matched",
            flush=True,
        )
    assert list(randomness) == []


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run Python without -O so validation assertions are enabled.")
    checkout = Path(__file__).resolve().parents[1]
    data = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(data).hexdigest() != REFERENCE_SHA256:
        raise SystemExit("Unexpected reference.py checksum.")
    for curve, bits, seed in CURVES:
        replay(checkout, data.decode(), curve, bits, seed)
