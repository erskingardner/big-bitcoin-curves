"""Recompute and compare the parameters of seven j = 0 curves from first principles.

Curves: secp256k1 (reference), secp384k1 and secp512k1 (callebtc), Finney-384 and Finney-512
(roasbeef/finneycurves), bk383 and bk511 (rbitcoin-org/bips, bip-bk-curves.md).

Python standard library only. Run from anywhere with `python3 -I verification/compare_curves.py`.
It writes `verification/curve_comparison.json` and prints Markdown tables.

Everything below is recomputed here, not copied: primality is Miller-Rabin ("MR"), not a
proof (the ECPP certificates in `certificates/` are the proofs). Point counts come from
Cornacchia on 4p = t^2 + 3v^2, which gives the six possible traces of a j = 0 curve; the
trace that belongs to each b is identified by multiplying points by each candidate order.
The parameters of the curves in this repository are cross-checked against the Rust sources
at run time, so a drift between this file and `src/` fails the script.
"""

import hashlib
import json
import math
import random
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

# ---------------------------------------------------------------------------------------------
# Parameters
# ---------------------------------------------------------------------------------------------

CURVES = {
    # SEC 2 v2.0, section 2.4.1.
    "secp256k1": dict(
        k=256,
        p=2**256 - 2**32 - 977,
        b=7,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
        gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
        # libsecp256k1 src/scalar_impl.h / field: lambda and beta.
        beta=0x7AE96A2B657C07106E64479EAC3434E99CF0497512F58995C1396C28719501EE,
        lam=0x5363AD4CC05C30E0A5261C028812645A122E22EA20816678DF02967C1B23BD72,
        L=32,
        source="SEC 2 v2.0",
        g_rule="SEC 2 (no published derivation)",
        scheme="BIP340 (x-only keys, SHA-256 tagged hashes)",
        repo=None,
    ),
    # src/secp384k1/{mod,field,scalar}.rs (callebtc/secp384k1).
    "secp384k1": dict(
        k=384,
        p=2**384 - 25454517,
        b=10,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE86E734718D057D608E6711619496B4993B7DDDC71B3D1467,
        gx=0xA7B1E206F9D3D7F8A4F19DE3DE57A6692A6877201701C7AF742DE371BCBBA9C4E77634F3FF4AD0C4A2BA9C395C21B3B7,
        gy=0xB0E851823F76687991BEF698CF98C23C01A852AF26FF38E5FB3BF83731A9AE40599818792CF1A1952592789CA35E1ABC,
        beta=0xFD555C6A4F68FF0C6D755A8354984168EDFC9A3E962A52F171BF6EBE1418BE85C51D1E52A9FF5C4FDF2E645920891F0D,
        lam=0x6417E77252CBC928B6A90CD652F36BB0B64EED39BCD29D27074E3E536BAF28A67554CDE7AAE22AD4D7451E986AA807C8,
        L=48,
        source="callebtc/secp384k1 (src/secp384k1)",
        g_rule=("hash", hashlib.sha384, "secp384k1 generator:", 2),
        scheme="BIP340-style (x-only keys, SHA-384 tagged hashes BIP0340-384/*)",
        repo="secp384k1",
    ),
    # src/finney384/{mod,field,scalar}.rs (roasbeef/finneycurves).
    "finney384": dict(
        k=384,
        p=2**384 - 225114369,
        b=7,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE267AD6B9071C17330362EA374CBD1D5136432C91592E0C71,
        gx=1,
        gy=0x74CA6FBA6612E219B7E2E1100CA93B9CA808C90A692DF81D671C842FCEEAED9422614BEE9AECE32569BD9F8E6EEF0065,
        beta=0x7096ECCEFA2057C85292100CF31E330D82BA2E5A7FA3ED0D44A178F27282F01B4B1AC1A17616E57647A1CF30EFA78CFC,
        lam=0x1ED8C9E3EE45B84875020EEA10BAB47A8688231FF136628392FCFBFE630B58519D3A4D5BD879C1D4C5C7F45BB95B0608,
        L=48,
        source="roasbeef/finneycurves (src/finney384)",
        g_rule=("smallest_x", None),
        scheme="BIP340-style (x-only keys, SHA-384 tagged hashes secp384k1/*)",
        repo="finney384",
    ),
    # bip-bk-curves.md (rbitcoin-org/bips, branch rbtc/pq-outline, commit 62e5bae9).
    "bk383": dict(
        k=383,
        p=2**383 - 1694677,
        b=14,
        n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE9D3C5F38208F2DE0D5B2DC052A6530781D50115218DA2B2B,
        gx=3,
        gy=0x5D03D637B109E79873CC7854ABD9D351FBCB19B042897D1F8837103E47E5DB40163CEA4797FDE52CFE623D25F0A29458,
        beta=0x2FC3BFAC54427934DF2D3FC5284614A5649F8BF7E95AB7EF046E45EAE2DBDEFDAEFB72C3D76297DF33551ABD4CC70FFF,
        lam=0x5FF2A46A591F6F99F566DD53FC649FFE6FB1A9B63923AA0B9B5BF40A2788E7335FED8AC4D8809461F81F22E3D7172EB1,
        L=48,
        source="bip-bk-curves.md (rbitcoin-org/bips)",
        g_rule=("smallest_x", 0),
        scheme="bip-bk-schnorr (full point, y parity in top bit; SHA-256 expand_message_xmd)",
        repo="bk383",
        claims=dict(embedding_degree="(n - 1) / 10", rho=190.5, twist_rho=189.7),
    ),
    # src/secp512k1/{mod,field,scalar}.rs (callebtc/libsecp512k1).
    "secp512k1": dict(
        k=512,
        p=2**512 - 115401765,
        b=3,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE1B15E6D415349D8B211D4426113D4D10351674F79D6849B3FFE147DAF2637909,
        gx=0x5C09747717FD1CCBC3ACA3C3EF3C6D6AB648BFE2744A58DC60683C883961072CB21BC16CCC727FA042AC65DDA7549F812720C1A3A5718F1918141759F7C58C5A,
        gy=0x83F6BB3A9C287FFE6BAB91DBFD2043C96840A8EE39079E51F6E56541520205FF365040DED04278BA63AD360A50DC7BE78B8C0A330BE59B0BCEAE671E6F3EBBBC,
        beta=0xBDC02CF7B389ED8DFB274D03F0BD39778FF4B11AB89BA4D2EA6ECE04733FEE92963608252706ACEC1CD1D6EEC030DC881F070C019485A07AFDF6E195C499206D,
        lam=0x727FB04826C055850AF86B0DA4B919C65CF8060EEA41AB998836D5D50D4E6FFCB4CD1266560D6A1217B678A0F53962CFD3D6F6C8357D7EB2DFB86D7D1621D5BE,
        L=64,
        source="callebtc/libsecp512k1 (src/secp512k1)",
        g_rule=("hash", hashlib.sha512, "secp512k1 generator:", 0),
        scheme="BIP340-style (x-only keys, SHA-512 tagged hashes BIP0340-512/*)",
        repo="secp512k1",
    ),
    # src/finney512/{mod,field,scalar}.rs (roasbeef/finneycurves).
    "finney512": dict(
        k=512,
        p=2**512 - 314258493,
        b=7,
        n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDD2794CDFCF7475FFFE2F922D0C8587E7602D68AA9A8C11986D52C874FA9B077,
        gx=2,
        gy=0x53BC462C8AF1C5D62098452AC975A06C798D8C3DD42A932A2D374C5AAD56C4B98FA5D711260D7E512638B64251CF3B6FCA419413C12543CBDCC79B77896B4DE2,
        beta=0x6E2D97A3412465768BD58D01498BCA70C46DA16F0793456BFCB09CEF8D6BD8B7D0A9B41C4BC17716868276084804A246F4D83FF18B017F66924FA0AF5853A859,
        lam=0x7CFF05120594F77DEDDFD9793D9CD4A313B88E2A274A43DA68AFF4FFD25221D7D0221B22CAC5D3BB2AFA1D29ADB57751B452B1955D9E7CF9AA021A57FCD312BF,
        L=64,
        source="roasbeef/finneycurves (src/finney512)",
        g_rule=("smallest_x", None),
        scheme="BIP340-style (x-only keys, SHA-512 tagged hashes secp512k1/*)",
        repo="finney512",
    ),
    # bip-bk-curves.md (rbitcoin-org/bips, branch rbtc/pq-outline, commit 62e5bae9).
    "bk511": dict(
        k=511,
        p=2**511 - 66464101,
        b=3,
        n=0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6A919040BBFBD74532BAB8D8FB6D004D5407C095A8D60DB430FABBBA5BBD6C69,
        gx=1,
        gy=2,
        beta=0x392F67A18414FA9C6B3F7E3B2567932EC1E3F5B4D86058DB182DCD2C4A984E46D4A261A0B077A6C5806BEE54D32C57204CFDF61A9716A2947CC42B41E670C85D,
        lam=0x5ECF812E229F6D12699BA6127FF94BB7678EE749DD2132807812632105C7957DFBA964CCF900E480E25195E574A5F08AEAAB1B67E6A1218335D92307EAD1B890,
        L=64,
        source="bip-bk-curves.md (rbitcoin-org/bips)",
        g_rule=("smallest_x", 0),
        scheme="bip-bk-schnorr (full point, y parity in top bit; SHA-256 expand_message_xmd)",
        repo="bk511",
        claims=dict(
            embedding_degree="n - 1",
            nm1_factors=[
                2, 2, 2, 3, 3, 1451, 2011010467, 2306037724141815431563,
                5884780700394733652945328195658870697,
                2351347696777653821414374726748581307831974357408568509450034256312608763577896599,
            ],
            rho=254.5,
            twist_rho=253.7,
        ),
    ),
}

# ---------------------------------------------------------------------------------------------
# Number theory
# ---------------------------------------------------------------------------------------------

SMALL_PRIMES = [q for q in range(3, 1000) if all(q % d for d in range(2, int(q**0.5) + 1))]
MR_BASES = [2] + SMALL_PRIMES[:39]  # the first 40 primes


def is_probable_prime(m):
    if m < 2:
        return False
    for q in [2] + SMALL_PRIMES:
        if m % q == 0:
            return m == q
    d, s = m - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in MR_BASES:
        x = pow(a, d, m)
        if x in (1, m - 1):
            continue
        for _ in range(s - 1):
            x = x * x % m
            if x == m - 1:
                break
        else:
            return False
    return True


def primes_below(limit):
    sieve = bytearray([1]) * limit
    sieve[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            sieve[i * i :: i] = bytearray(len(range(i * i, limit, i)))
    return [i for i in range(limit) if sieve[i]]


TRIAL_LIMIT = 1 << 24
_TRIAL_PRIMES = None


def factor_small(m):
    """Trial-divide by every prime below 2^24, then classify the cofactor."""
    global _TRIAL_PRIMES
    if _TRIAL_PRIMES is None:
        _TRIAL_PRIMES = primes_below(TRIAL_LIMIT)
    factors = []
    for q in _TRIAL_PRIMES:
        if m % q == 0:
            e = 0
            while m % q == 0:
                m //= q
                e += 1
            factors.append((q, e))
            if m == 1:
                break
    if m == 1:
        cof = None
    elif is_probable_prime(m):
        cof = ("prime", m)
    else:
        cof = ("composite", m)
    return factors, cof


def sqrt_mod(a, p):
    """Square root modulo p == 3 (mod 4), or None."""
    r = pow(a, (p + 1) // 4, p)
    return r if r * r % p == a % p else None


def cornacchia_j0(p):
    """Return (t, v) with 4p = t^2 + 3 v^2, t, v > 0."""
    x0 = sqrt_mod(p - 3, p)
    assert x0 is not None, "-3 is not a square: p != 1 (mod 3)"
    if x0 % 2 == 0:
        x0 = p - x0
    a, b = 2 * p, x0
    limit = math.isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    t = b
    rem = 4 * p - t * t
    assert rem % 3 == 0
    v = math.isqrt(rem // 3)
    assert v * v == rem // 3 and t * t + 3 * v * v == 4 * p
    return t, v


def six_traces(p):
    t, v = cornacchia_j0(p)
    base = [t, (t + 3 * v) // 2, (t - 3 * v) // 2]
    out = []
    for x in base:
        out += [x, -x]
    assert len(set(out)) == 6
    return out


# ---------------------------------------------------------------------------------------------
# Curve arithmetic (affine/Jacobian, a = 0), variable time, for checking only
# ---------------------------------------------------------------------------------------------


def jac_double(P, p):
    X, Y, Z = P
    if Z == 0 or Y == 0:
        return (1, 1, 0)
    A = X * X % p
    B = Y * Y % p
    C = B * B % p
    D = 2 * ((X + B) ** 2 - A - C) % p
    E = 3 * A % p
    X3 = (E * E - 2 * D) % p
    Y3 = (E * (D - X3) - 8 * C) % p
    Z3 = 2 * Y * Z % p
    return (X3, Y3, Z3)


def jac_add(P, Q, p):
    if P[2] == 0:
        return Q
    if Q[2] == 0:
        return P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1 = Z1 * Z1 % p
    Z2Z2 = Z2 * Z2 % p
    U1 = X1 * Z2Z2 % p
    U2 = X2 * Z1Z1 % p
    S1 = Y1 * Z2 * Z2Z2 % p
    S2 = Y2 * Z1 * Z1Z1 % p
    if U1 == U2:
        return jac_double(P, p) if S1 == S2 else (1, 1, 0)
    H = (U2 - U1) % p
    I = (2 * H) ** 2 % p
    J = H * I % p
    r = 2 * (S2 - S1) % p
    V = U1 * I % p
    X3 = (r * r - J - 2 * V) % p
    Y3 = (r * (V - X3) - 2 * S1 * J) % p
    Z3 = ((Z1 + Z2) ** 2 - Z1Z1 - Z2Z2) * H % p
    return (X3, Y3, Z3)


def jac_mul(P, k, p):
    R = (1, 1, 0)
    Q = P
    while k:
        if k & 1:
            R = jac_add(R, Q, p)
        Q = jac_double(Q, p)
        k >>= 1
    return R


def to_affine(P, p):
    if P[2] == 0:
        return None
    zi = pow(P[2], -1, p)
    return (P[0] * zi * zi % p, P[1] * zi * zi * zi % p)


def point_with_x_at_least(p, b, x):
    while True:
        y = sqrt_mod((x * x * x + b) % p, p)
        if y is not None:
            return (x, y, 1)
        x += 1


def order_of_curve(p, b, traces, rng):
    """Identify which candidate trace is the trace of y^2 = x^3 + b."""
    candidates = [p + 1 - t for t in traces]
    for _ in range(8):
        P = point_with_x_at_least(p, b, rng.randrange(1, p))
        candidates = [N for N in candidates if jac_mul(P, N, p)[2] == 0]
        if len(candidates) == 1:
            return candidates[0]
    raise RuntimeError("could not separate candidate orders")


# ---------------------------------------------------------------------------------------------
# Rust cross-check
# ---------------------------------------------------------------------------------------------


def rust_constants(curve):
    d = ROOT / "src" / curve
    if not d.is_dir():
        return None
    text = "\n".join((d / f).read_text() for f in ("mod.rs", "field.rs", "scalar.rs") if (d / f).exists())
    out = {}
    for name in ("MODULUS_HEX", "ORDER_HEX"):
        m = re.search(rf"pub const {name}: &str =\s*\"([0-9a-fA-F]+)\"", text)
        if m:
            out[name] = int(m.group(1), 16)
    for name in ("GENERATOR_X", "GENERATOR_Y", "EQUATION_B", "BETA", "LAMBDA"):
        m = re.search(
            rf"pub const {name}: \w+ = \w+::(?:from_hex_vartime\(\s*\"([0-9a-fA-F]+)\"|from_u64\((\d+)\)|(ONE)\b|(ZERO)\b)",
            text,
        )
        if m:
            if m.group(1):
                out[name] = int(m.group(1), 16)
            elif m.group(2):
                out[name] = int(m.group(2))
            elif m.group(3):
                out[name] = 1
            else:
                out[name] = 0
    return out


def cross_check_repo(name, c, errors):
    if not c["repo"]:
        return "n/a"
    rc = rust_constants(c["repo"])
    if rc is None:
        return "not in src/"
    expected = dict(
        MODULUS_HEX=c["p"], ORDER_HEX=c["n"], GENERATOR_X=c["gx"], GENERATOR_Y=c["gy"],
        EQUATION_B=c["b"], BETA=c["beta"], LAMBDA=c["lam"],
    )
    found = 0
    for key, val in expected.items():
        if key in rc:
            found += 1
            if rc[key] != val:
                errors.append(f"{name}: src/{c['repo']} {key} differs from this script")
    if found < len(expected):
        missing = sorted(set(expected) - set(rc))
        return f"matched {found}/{len(expected)} (not parsed: {', '.join(missing)})"
    return f"matched {found}/{len(expected)}"


# ---------------------------------------------------------------------------------------------
# Analysis
# ---------------------------------------------------------------------------------------------


def log2(x):
    return math.log2(x) if x < 2**1000 else x.bit_length() - 1 + math.log2(x / 2 ** (x.bit_length() - 1))


def rho_bits(m):
    """log2 sqrt(pi m / 12): Pollard rho with the order-6 automorphism speed-up (j = 0)."""
    return 0.5 * (log2(m) + math.log2(math.pi / 12))


def glv_basis(n, lam):
    """Short basis of {(x, y): x + y lam == 0 (mod n)} (GLV 2001, section 4)."""
    sqrt_n = math.isqrt(n)
    r0, r1 = n, lam
    t0, t1 = 0, 1
    seq = [(r0, t0), (r1, t1)]
    while r1 != 0:
        q = r0 // r1
        r0, r1 = r1, r0 - q * r1
        t0, t1 = t1, t0 - q * t1
        seq.append((r1, t1))
    m = max(i for i, (r, _) in enumerate(seq) if r >= sqrt_n)
    a1, b1 = seq[m + 1][0], -seq[m + 1][1]
    cands = [(seq[m][0], -seq[m][1])]
    if m + 2 < len(seq):
        cands.append((seq[m + 2][0], -seq[m + 2][1]))
    a2, b2 = min(cands, key=lambda v: v[0] ** 2 + v[1] ** 2)
    for a, b in ((a1, b1), (a2, b2)):
        assert (a + b * lam) % n == 0
    assert abs(a1 * b2 - a2 * b1) == n
    return a1, b1, a2, b2


def round_div(a, b):
    """round(a / b) for b > 0, halves rounded up."""
    return (2 * a + b) // (2 * b)


def glv_split(k, n, basis):
    a1, b1, a2, b2 = basis
    det = a1 * b2 - a2 * b1
    c1 = round_div(b2 * k * (1 if det > 0 else -1), abs(det))
    c2 = round_div(-b1 * k * (1 if det > 0 else -1), abs(det))
    k1 = k - c1 * a1 - c2 * a2
    k2 = -c1 * b1 - c2 * b2
    return k1, k2


def generator_rule(name, c):
    p, b, gx, gy = c["p"], c["b"], c["gx"], c["gy"]
    rule = c["g_rule"]
    if isinstance(rule, str):
        return rule
    if rule[0] == "smallest_x":
        x = 1
        while sqrt_mod((x**3 + b) % p, p) is None:
            x += 1
        ok = x == gx
        parity = rule[1]
        if parity is not None:
            ok = ok and gy % 2 == parity
        par = {None: "either y", 0: "even y"}[parity]
        return f"smallest x >= 1 on the curve ({par}): x = {x}, {'matches' if ok else 'MISMATCH'}"
    _, h, prefix, counter = rule
    for i in range(counter + 1):
        x = int.from_bytes(h(f"{prefix}{i}".encode()).digest(), "big") % p
        on = sqrt_mod((x**3 + b) % p, p) is not None
        if i < counter and on:
            return f"{h().name.upper()}(\"{prefix}{i}\") already valid: counter MISMATCH"
        if i == counter:
            ok = x == gx and on and gy % 2 == 0
            return (
                f"{h().name.upper()}(\"{prefix}{counter}\") mod p, first valid counter, even y: "
                f"{'matches' if ok else 'MISMATCH'}"
            )


def fmt_factors(factors, cof):
    parts = [f"{q}^{e}" if e > 1 else str(q) for q, e in factors]
    if cof:
        kind, m = cof
        parts.append(f"P{m.bit_length()}" if kind == "prime" else f"C{m.bit_length()}")
    return " * ".join(parts) if parts else "1"


def analyze(name, c, errors):
    rng = random.Random(f"compare_curves:{name}")
    p, n, b, k, L = c["p"], c["n"], c["b"], c["k"], c["L"]
    gx, gy, beta, lam = c["gx"], c["gy"], c["beta"], c["lam"]
    r = {}
    r["source"] = c["source"]
    r["repo_cross_check"] = cross_check_repo(name, c, errors)
    cval = (2**k - p) if name != "secp256k1" else (2**256 - 2**32 - p)
    r["p_form"] = "2^256 - 2^32 - 977" if name == "secp256k1" else f"2^{k} - {cval}"
    r["c"] = cval
    r["c_bits"] = cval.bit_length()
    r["p_bits"] = p.bit_length()
    r["p_mod_12"] = p % 12
    r["b"] = b
    r["p_prime_MR"] = is_probable_prime(p)
    r["n_prime_MR"] = is_probable_prime(n)
    r["n_bits"] = n.bit_length()
    r["n_lt_p"] = n < p
    r["field_spare_bits"] = 8 * L - p.bit_length()
    r["scalar_spare_bits"] = 8 * L - n.bit_length()
    r["encoding_bytes"] = L
    r["secret_key_bytes"] = L
    r["public_key_bytes"] = L
    r["signature_bytes"] = 2 * L
    r["sec1_compressed_bytes"] = L + 1
    r["scheme"] = c["scheme"]
    r["G_on_curve"] = (gy * gy - gx**3 - b) % p == 0
    r["G_y_parity"] = "odd" if gy % 2 else "even"
    r["G_rule"] = generator_rule(name, c)
    r["nG_is_identity"] = jac_mul((gx, gy, 1), n, p)[2] == 0

    traces = six_traces(p)
    t = p + 1 - n
    assert t in traces, f"{name}: n is not one of the six j = 0 orders"
    # Confirm the trace really belongs to b (not to one of its sextic twists).
    assert order_of_curve(p, b, traces, rng) == n, f"{name}: b does not have order n"
    r["trace_t"] = t
    r["trace_bits"] = abs(t).bit_length()
    r["anomalous"] = n == p
    twist = p + 1 + t
    tf, tc = factor_small(twist)
    r["twist_order_factored"] = fmt_factors(tf, tc)
    largest = tc[1] if tc and tc[0] == "prime" else max((q for q, _ in tf), default=1)
    r["twist_is_3_times_prime"] = tf == [(3, 1)] and bool(tc) and tc[0] == "prime"
    r["rho_bits"] = round(rho_bits(n), 2)
    r["twist_rho_bits"] = round(rho_bits(largest), 2)
    # Sextic twists: smallest b' in each class of F_p* / (F_p*)^6.
    classes = {}
    bb = 1
    while len(classes) < 6:
        key = pow(bb * pow(b, -1, p) % p, (p - 1) // 6, p)
        if key not in classes:
            classes[key] = bb
        bb += 1
    sextic = []
    for key, bprime in sorted(classes.items(), key=lambda kv: kv[1]):
        N = order_of_curve(p, bprime, traces, rng)
        f, cof = factor_small(N)
        smallest = min((q for q, _ in f), default=None)
        role = "curve" if N == n else ("quadratic twist" if N == twist else "")
        sextic.append(
            dict(b=bprime, role=role, bits=N.bit_length(), factors=fmt_factors(f, cof),
                 smallest_factor=smallest, largest_known_prime_bits=(cof[1].bit_length() if cof and cof[0] == "prime" else (max(q for q, _ in f).bit_length() if f else 0)))
        )
    r["sextic_twists"] = sextic
    # Embedding degree.
    x = 1
    low_k = None
    for kk in range(1, 1001):
        x = x * p % n
        if x == 1:
            low_k = kk
            break
    r["embedding_degree_gt_1000"] = low_k is None
    claims = c.get("claims", {})
    if "nm1_factors" in claims:
        fs = claims["nm1_factors"]
        prod = 1
        for f in fs:
            prod *= f
        ok = prod == n - 1 and all(is_probable_prime(f) for f in fs)
        order = n - 1
        for q in sorted(set(fs)):
            while order % q == 0 and pow(p, order // q, n) == 1:
                order //= q
        r["embedding_degree_exact"] = "n - 1" if ok and order == n - 1 else f"order {order}"
        r["embedding_degree_note"] = "from the upstream factorization of n - 1 (factors MR-checked here)"
    elif claims.get("embedding_degree") == "(n - 1) / 10":
        e = (n - 1) // 10
        ok = (n - 1) % 10 == 0 and pow(p, e, n) == 1
        r["embedding_degree_exact"] = "divides (n - 1) / 10" if ok else "CLAIM FAILS"
        r["embedding_degree_note"] = "upstream claims exactly (n - 1) / 10; exactness needs the factorization of n - 1"
    r["fold_constant_bits"] = (pow(2, 8 * L, p)).bit_length()
    # GLV.
    assert pow(beta, 3, p) == 1 and beta != 1 and pow(lam, 3, n) == 1 and lam != 1
    lg = to_affine(jac_mul((gx, gy, 1), lam, p), p)
    r["glv_pairing_ok"] = lg == (beta * gx % p, gy)
    if not r["glv_pairing_ok"]:
        errors.append(f"{name}: lambda * G != (beta * Gx, Gy)")
    basis = glv_basis(n, lam)
    a1, b1, a2, b2 = basis
    r["glv_basis_bits"] = [abs(v).bit_length() for v in basis]
    bound = max(abs(a1) + abs(a2), abs(b1) + abs(b2)) // 2 + 1
    r["glv_split_bound_bits"] = bound.bit_length()
    worst = 0
    for kk in [0, 1, n - 1, n // 2, n // 3] + [rng.randrange(n) for _ in range(2000)]:
        k1, k2 = glv_split(kk, n, basis)
        assert (k1 + k2 * lam - kk) % n == 0
        worst = max(worst, abs(k1).bit_length(), abs(k2).bit_length())
    r["glv_split_max_bits_observed"] = worst
    if "rho" in claims:
        r["claimed_rho"] = claims["rho"]
        r["claimed_twist_rho"] = claims["twist_rho"]
        if abs(claims["rho"] - r["rho_bits"]) > 0.05 or abs(claims["twist_rho"] - r["twist_rho_bits"]) > 0.05:
            errors.append(f"{name}: rho differs from upstream claim")
    for key in ("p_prime_MR", "n_prime_MR", "G_on_curve", "nG_is_identity", "embedding_degree_gt_1000"):
        if not r[key]:
            errors.append(f"{name}: {key} failed")
    if "MISMATCH" in r["G_rule"]:
        errors.append(f"{name}: generator rule mismatch")
    return r


def markdown(results):
    names = list(results)
    rows = [
        ("Source", lambda r: r["source"]),
        ("p", lambda r: f"`{r['p_form']}`"),
        ("c bits", lambda r: r["c_bits"]),
        ("p mod 12", lambda r: r["p_mod_12"]),
        ("b", lambda r: r["b"]),
        ("p, n prime (MR)", lambda r: "yes" if r["p_prime_MR"] and r["n_prime_MR"] else "NO"),
        ("p bits / n bits", lambda r: f"{r['p_bits']} / {r['n_bits']}"),
        ("n < p", lambda r: "yes" if r["n_lt_p"] else "no"),
        ("Spare top bits (field / scalar)", lambda r: f"{r['field_spare_bits']} / {r['scalar_spare_bits']}"),
        ("Generator", lambda r: r["G_rule"]),
        ("G y parity", lambda r: r["G_y_parity"]),
        ("Secret key / public key / signature (bytes)",
         lambda r: f"{r['secret_key_bytes']} / {r['public_key_bytes']} / {r['signature_bytes']}"),
        ("Signature scheme", lambda r: r["scheme"]),
        ("Rho, log2 sqrt(pi n / 12)", lambda r: f"{r['rho_bits']:.2f}"),
        ("Quadratic twist order", lambda r: r["twist_order_factored"]),
        ("Twist rho", lambda r: f"{r['twist_rho_bits']:.2f}"),
        ("Embedding degree", lambda r: r.get("embedding_degree_exact", "> 1000 (checked)")),
        ("2^(8L) mod p bits (fold constant)", lambda r: r["fold_constant_bits"]),
        ("GLV basis bits |a1|,|b1|,|a2|,|b2|", lambda r: ", ".join(map(str, r["glv_basis_bits"]))),
        ("GLV half-scalar bound (bits)", lambda r: f"{r['glv_split_bound_bits']} (max seen {r['glv_split_max_bits_observed']})"),
        ("Repo cross-check", lambda r: r["repo_cross_check"]),
    ]
    out = ["| Property | " + " | ".join(names) + " |", "|---" * (len(names) + 1) + "|"]
    for label, f in rows:
        out.append(f"| {label} | " + " | ".join(str(f(results[nm])) for nm in names) + " |")
    out.append("")
    out.append("Sextic twists (smallest b' per isomorphism class; order factored by trial division to 2^24):")
    out.append("")
    out.append("| Curve | b' | role | order factors | smallest factor |")
    out.append("|---|---|---|---|---|")
    for nm in names:
        for s in results[nm]["sextic_twists"]:
            out.append(f"| {nm} | {s['b']} | {s['role']} | {s['factors']} | {s['smallest_factor'] or '-'} |")
    return "\n".join(out)


def main():
    errors = []
    results = {}
    for name, c in CURVES.items():
        results[name] = analyze(name, c, errors)
    json_out = {
        name: {k: (str(v) if isinstance(v, int) and not isinstance(v, bool) and v.bit_length() > 53 else v) for k, v in r.items()}
        for name, r in results.items()
    }
    (HERE / "curve_comparison.json").write_text(json.dumps(json_out, indent=2) + "\n")
    print(markdown(results))
    if errors:
        print("\nERRORS:", *errors, sep="\n  ")
        sys.exit(1)
    print("\nAll checks passed.")


if __name__ == "__main__":
    main()
