"""Independently re-run the bk383 / bk511 selection rule (bip-bk-curves.md, "Selection rule").

For a bit length k: scan c = 1, 2, 3, ... with p = 2^k - c prime and p == 7 (mod 12); for each
such p take the smallest b >= 1 such that y^2 = x^3 + b has prime order n < p and its quadratic
twist has order 3 * q with q prime. The first (c, b) found wins. G is the point with the
smallest x >= 1 on the curve, with even y.

Point counting uses Cornacchia on 4p = t^2 + 3 v^2, which yields the six traces of the six
j = 0 isomorphism classes; the class (and so the smallest b) that carries a given trace is found
by multiplying points by the candidate order. Primality is Miller-Rabin after a small-prime
sieve; this is a search, not a proof (the ECPP certificates in `certificates/` prove the
winners).

Python standard library only:  python3 -I verification/bk_selection.py [--jobs N] [--extra]

`--extra` also scans k = 384 and k = 512 (the same rule at the full widths, which the bk BIP
compares against): expected first hits (3474933, 11) and (115401765, 3).
"""

import argparse
import math
import multiprocessing as mp
import sys
import time

SIEVE_LIMIT = 1 << 16
MR_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71)


def small_primes(limit):
    s = bytearray([1]) * limit
    s[0:2] = b"\x00\x00"
    for i in range(2, math.isqrt(limit) + 1):
        if s[i]:
            s[i * i :: i] = bytearray(len(range(i * i, limit, i)))
    return [i for i in range(limit) if s[i]]


PRIMES = small_primes(SIEVE_LIMIT)
TRIAL = PRIMES[:2000]


def mr(m):
    if m < 2:
        return False
    for q in TRIAL:
        if m % q == 0:
            return m == q
    d, s = m - 1, 0
    while not d & 1:
        d >>= 1
        s += 1
    for a in MR_BASES:
        x = pow(a, d, m)
        if x == 1 or x == m - 1:
            continue
        for _ in range(s - 1):
            x = x * x % m
            if x == m - 1:
                break
        else:
            return False
    return True


def sqrt_mod(a, p):
    r = pow(a, (p + 1) // 4, p)
    return r if r * r % p == a % p else None


def cornacchia_j0(p):
    x0 = sqrt_mod(p - 3, p)
    if x0 % 2 == 0:
        x0 = p - x0
    a, b = 2 * p, x0
    limit = math.isqrt(4 * p)
    while b > limit:
        a, b = b, a % b
    t = b
    v2 = (4 * p - t * t) // 3
    v = math.isqrt(v2)
    assert v * v == v2 and t * t + 3 * v2 == 4 * p
    return t, v


def six_traces(p):
    t, v = cornacchia_j0(p)
    base = (t, (t + 3 * v) // 2, (t - 3 * v) // 2)
    return [s * x for x in base for s in (1, -1)]


# --- Jacobian arithmetic, a = 0 ------------------------------------------------------------


def jdbl(P, p):
    X, Y, Z = P
    if Z == 0 or Y == 0:
        return (1, 1, 0)
    A = X * X % p
    B = Y * Y % p
    C = B * B % p
    D = 2 * ((X + B) ** 2 - A - C) % p
    E = 3 * A % p
    X3 = (E * E - 2 * D) % p
    return (X3, (E * (D - X3) - 8 * C) % p, 2 * Y * Z % p)


def jadd(P, Q, p):
    if P[2] == 0:
        return Q
    if Q[2] == 0:
        return P
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    Z1Z1, Z2Z2 = Z1 * Z1 % p, Z2 * Z2 % p
    U1, U2 = X1 * Z2Z2 % p, X2 * Z1Z1 % p
    S1, S2 = Y1 * Z2 * Z2Z2 % p, Y2 * Z1 * Z1Z1 % p
    if U1 == U2:
        return jdbl(P, p) if S1 == S2 else (1, 1, 0)
    H = (U2 - U1) % p
    I = (2 * H) ** 2 % p
    J = H * I % p
    r = 2 * (S2 - S1) % p
    V = U1 * I % p
    X3 = (r * r - J - 2 * V) % p
    return (X3, (r * (V - X3) - 2 * S1 * J) % p, ((Z1 + Z2) ** 2 - Z1Z1 - Z2Z2) * H % p)


def jmul(P, k, p):
    R, Q = (1, 1, 0), P
    while k:
        if k & 1:
            R = jadd(R, Q, p)
        Q = jdbl(Q, p)
        k >>= 1
    return R


def has_order(p, b, N):
    """True if y^2 = x^3 + b over F_p has N points (checked on several points)."""
    x, hits = 1, 0
    while hits < 4:
        y = sqrt_mod((x * x * x + b) % p, p)
        if y is not None:
            if jmul((x, y, 1), N, p)[2] != 0:
                return False
            hits += 1
        x += 1
    return True


def smallest_b_with_order(p, N, limit=10_000):
    for b in range(1, limit):
        if has_order(p, b, N):
            return b
    raise RuntimeError("no b found")


def qualifying_orders(p, twist_clause=True):
    """Orders n of j = 0 curves over F_p meeting the rule's conditions 2.1-2.3."""
    out = []
    for t in six_traces(p):
        n = p + 1 - t
        if n >= p:  # condition 2.2 (n < p)
            continue
        if twist_clause:
            tw = p + 1 + t
            if tw % 3 or not mr(tw // 3):
                continue
        if mr(n):
            out.append(n)
    return out


def generator(p, b):
    x = 1
    while True:
        y = sqrt_mod((x**3 + b) % p, p)
        if y is not None:
            return x, (y if y % 2 == 0 else p - y)
        x += 1


# --- Scan ----------------------------------------------------------------------------------


def candidates(base, step_residue, lo, hi):
    """c in [lo, hi) with base - c == 7 (mod 12) and base - c free of primes < 2^16."""
    r = (base - 7) % 12  # c == base - 7 (mod 12)
    first = lo + ((r - lo) % 12)
    count = max(0, (hi - first + 11) // 12)
    if count == 0:
        return []
    alive = bytearray([1]) * count
    for q in PRIMES[2:]:
        # base - (first + 12 i) == 0 (mod q)  <=>  i == (base - first) * 12^-1 (mod q)
        i0 = (base - first) * pow(12, -1, q) % q
        # never strike p itself (p is far above q)
        alive[i0::q] = bytes(len(range(i0, count, q)))
    return [first + 12 * i for i in range(count) if alive[i]]


def scan_chunk(args):
    base, lo, hi, twist_clause, want_b7 = args
    hits = []
    for c in candidates(base, None, lo, hi):
        p = base - c
        if pow(2, p - 1, p) != 1 or not mr(p):
            continue
        orders = qualifying_orders(p, twist_clause)
        if not orders:
            continue
        found = sorted((smallest_b_with_order(p, n), n) for n in orders)
        b7 = any(b == 7 for b, _ in found)
        if not b7 and want_b7:
            # b = 7 can only qualify if its class is one of the qualifying classes; the class
            # representative found above is the smallest b, so check 7 directly.
            b7 = any(has_order(p, 7, n) for n in orders)
        hits.append((c, found[0][0], b7, [b for b, _ in found]))
    return hits


def scan(base, limit, jobs, twist_clause=True, chunk=600_000, stop_after=None, want_b7=True):
    tasks = [(base, lo, min(lo + chunk, limit + 1), twist_clause, want_b7) for lo in range(1, limit + 1, chunk)]
    hits = []
    if jobs == 1:
        for t in tasks:
            hits += scan_chunk(t)
            if stop_after and len(hits) >= stop_after:
                break
    else:
        with mp.Pool(jobs) as pool:
            for res in pool.imap(scan_chunk, tasks):
                hits += res
                if stop_after and len(hits) >= stop_after:
                    pool.terminate()
                    break
    return sorted(hits)


def report(label, k, base, hits, expect_first, expect_next=(), expect_b7=None):
    ok = True
    print(f"\n## {label}")
    for c, b, b7, all_b in hits:
        extra = f" (other qualifying classes: b = {all_b[1:]})" if len(all_b) > 1 else ""
        print(f"  c = {c:>10}  b = {b:>3}{'  [b = 7 qualifies]' if b7 and b != 7 else ''}{extra}")
    if not hits:
        print("  no hits")
        return False
    first = hits[0][:2]
    good = first == expect_first
    ok &= good
    print(f"  first hit {first}: {'matches' if good else 'MISMATCH, expected ' + str(expect_first)}")
    if expect_next:
        got = [h[:2] for h in hits[1 : 1 + len(expect_next)]]
        good = got == list(expect_next)
        ok &= good
        print(f"  next hits {got}: {'match' if good else 'MISMATCH, expected ' + str(list(expect_next))}")
    if expect_b7 is not None:
        b7 = [h[0] for h in hits if h[2]]
        got = b7[0] if b7 else None
        good = got == expect_b7
        ok &= good
        print(f"  first c with b = 7 qualifying: {got}: {'matches' if good else 'MISMATCH, expected ' + str(expect_b7)}")
    c, b = first
    p = base - c
    gx, gy = generator(p, b)
    print(f"  G = ({gx}, {hex(gy)})")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=mp.cpu_count())
    ap.add_argument("--extra", action="store_true", help="also scan k = 384 and k = 512")
    args = ap.parse_args()
    t0 = time.time()
    ok = True

    # Calibration: secp256k1's template without clause 2.3 gives c = 977, b = 7.
    base = 2**256 - 2**32
    hits = scan(base, 977, 1, twist_clause=False, chunk=10_000)
    ok &= report("secp256k1 template 2^256 - 2^32 - c, rule without clause 2.3", 256, base, hits, (977, 7))
    p = base - 977
    print(f"  secp256k1 G per this rule would be x = {generator(p, 7)[0]} (SEC 2 chose its own G)")
    # And with clause 2.3, secp256k1 is skipped.
    ok_skip = not qualifying_orders(p, True)
    print(f"  with clause 2.3, c = 977 is rejected: {'yes' if ok_skip else 'NO'}")
    ok &= ok_skip

    base = 2**383
    hits = scan(base, 10_386_889, args.jobs)
    ok &= report("k = 383 (bk383)", 383, base, hits, (1694677, 14), ((9070885, 12), (10386889, 7)), 10386889)
    print(f"  [{time.time() - t0:.0f}s]")

    base = 2**511
    hits = scan(base, 172_034_737, args.jobs)
    ok &= report("k = 511 (bk511)", 511, base, hits, (66464101, 3), ((97162357, 23), (114231337, 39)), 172034737)
    print(f"  [{time.time() - t0:.0f}s]")

    if args.extra:
        base = 2**384
        hits = scan(base, 3_474_933, args.jobs)
        ok &= report("k = 384, same rule (yelhousni/secp384k1 claim)", 384, base, hits, (3474933, 11))
        base = 2**512
        hits = scan(base, 115_401_765, args.jobs)
        ok &= report("k = 512, same rule (callebtc/libsecp512k1)", 512, base, hits, (115401765, 3))
        print(f"  [{time.time() - t0:.0f}s]")

    print(f"\n{'ALL MATCH' if ok else 'MISMATCHES FOUND'} ({time.time() - t0:.0f}s, {args.jobs} jobs)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
