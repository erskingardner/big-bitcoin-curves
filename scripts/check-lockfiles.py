#!/usr/bin/env python3
"""Check that the helper crates build against the dependency versions the library pins.

`fuzz/`, `ctgrind/` and `compare/` are separate Cargo workspaces with their own lockfiles. The
fuzzers, the Valgrind constant-time check and the curve comparison benchmarks are only evidence
about the library if they compile the same dependency code as `cargo test` does, so every package that appears in a helper
lockfile and in the root `Cargo.lock` must have the same version and checksum in both.

Usage:
    scripts/check-lockfiles.py    # exit 1 and list the differences if the lockfiles disagree
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
HELPERS = ("fuzz/Cargo.lock", "ctgrind/Cargo.lock", "compare/Cargo.lock")


def packages(path):
    """Map each package name in a lockfile to its set of `(version, checksum)` pairs."""
    found = {}
    for block in path.read_text().split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
        version = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
        checksum = re.search(r'^checksum = "([^"]+)"', block, re.M)
        found.setdefault(name, set()).add((version, checksum.group(1) if checksum else None))
    return found


def main():
    root = packages(ROOT / "Cargo.lock")
    problems = []
    for helper in HELPERS:
        helper_packages = packages(ROOT / helper)
        shared = sorted(set(helper_packages) & set(root))
        for name in shared:
            for version, checksum in sorted(helper_packages[name] - root[name], key=str):
                pinned = ", ".join(sorted(v for v, _ in root[name]))
                problems.append(f"{helper}: {name} {version} ({checksum}); Cargo.lock pins {pinned}")
        print(f"{helper}: {len(shared)} packages shared with Cargo.lock")
    if problems:
        print("error: helper lockfiles differ from Cargo.lock:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print("ok: helper lockfiles pin the same versions and checksums as Cargo.lock")
    return 0


if __name__ == "__main__":
    sys.exit(main())
