#!/usr/bin/env bash
# Regenerate (or check with --check) all committed fiat-crypto Rust modules.
#
# Provenance: mit-plv/fiat-crypto v0.1.6 (commit 9d0682462646bf645cba7409fa45794dee0418aa).
#
# Two families of modules are synthesized:
#
# 1. word-by-word-montgomery (64-bit limb width) for all twelve prime moduli
#    (secp384k1 / secp512k1, Finney-384 / Finney-512 and bk383 / bk511 F_p and F_n), compatible with
#    `primefield::fiat_monty_field_arithmetic!`. Used by `finneycurves_backend="fiat"`.
#
# 2. Special-form (`p = 2^k - c`) base-field arithmetic in an unsaturated radix, used by
#    `finneycurves_backend="solinas"` (the default on 64-bit targets):
#      - `dettman-multiplication`: `mul` and `square` (the algorithm of libsecp256k1's
#        5x52 field, here 7x55 limbs for 384-bit and 9x57 limbs for 512-bit);
#      - `unsaturated-solinas`: `carry`, `add`, `sub`, `opp`, `to_bytes`, `from_bytes`
#        over the same limb weights.
#    These are emitted with `--inline` so the small helpers can be inlined across modules.
#
# Set FIAT_CRYPTO=/path/to/fiat_crypto to override binary discovery; otherwise
# this script caches and SHA-256-verifies the official v0.1.6 release binary.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIAT_VERSION="v0.1.6"

MODE="regen"
if [[ "${1:-}" == "--check" ]]; then
    MODE="check"
elif [[ $# -gt 0 ]]; then
    echo "Usage: $0 [--check]" >&2
    exit 2
fi

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

resolve_fiat_binary() {
    if [[ -n "${FIAT_CRYPTO:-}" ]]; then
        if [[ ! -x "$FIAT_CRYPTO" ]]; then
            echo "error: FIAT_CRYPTO='$FIAT_CRYPTO' is not executable" >&2
            exit 1
        fi
        printf '%s\n' "$FIAT_CRYPTO"
        return
    fi

    if command -v fiat_crypto >/dev/null 2>&1; then
        command -v fiat_crypto
        return
    fi

    local os arch asset expected_sha
    os="$(uname -s)"
    arch="$(uname -m)"
    case "${os}_${arch}" in
        Darwin_arm64)
            asset="Fiat-Cryptography_${FIAT_VERSION}_macOS_arm64"
            expected_sha="a7fc34984f6a82c05227abb2efe622f8c49d6ea95c1d94b7d1daf23034efa6d7"
            ;;
        Darwin_x86_64)
            asset="Fiat-Cryptography_${FIAT_VERSION}_macOS_x86_64"
            expected_sha="c224be19460b87d020a1c28ec6b43642a368d1aa066a681bb0f8859809bcc539"
            ;;
        Linux_x86_64)
            asset="Fiat-Cryptography_${FIAT_VERSION}_Linux_x86_64"
            expected_sha="41ed19904870342cf7b77be050ef39d6b929548ed3251b875271c6f3b49fdb0e"
            ;;
        *)
            echo "error: unsupported platform ${os}_${arch}; set FIAT_CRYPTO=/path/to/fiat_crypto" >&2
            exit 1
            ;;
    esac

    local cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}/finneycurves-fiat/${FIAT_VERSION}"
    local cached_bin="${cache_dir}/${asset}"
    mkdir -p "$cache_dir"

    if [[ ! -f "$cached_bin" ]]; then
        local url="https://github.com/mit-plv/fiat-crypto/releases/download/${FIAT_VERSION}/${asset}"
        echo "Downloading ${url} ..." >&2
        curl -fsSL "$url" -o "${cached_bin}.tmp"
        mv "${cached_bin}.tmp" "$cached_bin"
    fi

    local actual_sha
    actual_sha="$(sha256_file "$cached_bin")"
    if [[ "$actual_sha" != "$expected_sha" ]]; then
        echo "error: SHA-256 mismatch for ${cached_bin}" >&2
        echo "  expected: ${expected_sha}" >&2
        echo "  actual:   ${actual_sha}" >&2
        exit 1
    fi

    chmod +x "$cached_bin"
    printf '%s\n' "$cached_bin"
}

FIAT_BIN="$(resolve_fiat_binary)"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# Invoke through a fixed './fiat_crypto' symlink so line 1 of every generated
# file records a deterministic argv[0] across machines.
ln -s "$FIAT_BIN" "${WORK_DIR}/fiat_crypto"
mkdir -p "${WORK_DIR}/out"

SECP384K1_N_HEX="0xfffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467"
SECP512K1_N_HEX="0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe1b15e6d415349d8b211d4426113d4d10351674f79d6849b3ffe147daf2637909"
FINNEY_N384_HEX="0xfffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71"
BK383_N_HEX="0x7ffffffffffffffffffffffffffffffffffffffffffffffe9d3c5f38208f2de0d5b2dc052a6530781d50115218da2b2b"
BK511_N_HEX="0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6a919040bbfbd74532bab8d8fb6d004d5407c095a8d60db430fabbba5bbd6c69"
FINNEY_N512_HEX="0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedd2794cdfcf7475fffe2f922d0c8587e7602d68aa9a8c11986d52c874fa9b077"

(
    cd "$WORK_DIR"

    echo "Synthesizing secp384k1 base field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        secp384k1_fe 64 '2^384 - 25454517' \
        > out/secp384k1_fp_64.rs

    echo "Synthesizing secp384k1 scalar field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        secp384k1_sc 64 "$SECP384K1_N_HEX" \
        > out/secp384k1_fn_64.rs

    echo "Synthesizing secp512k1 base field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        secp512k1_fe 64 '2^512 - 115401765' \
        > out/secp512k1_fp_64.rs

    echo "Synthesizing secp512k1 scalar field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        secp512k1_sc 64 "$SECP512K1_N_HEX" \
        > out/secp512k1_fn_64.rs

    echo "Synthesizing secp384k1 base field (dettman-multiplication, 7 limbs: 6x55 + 54 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        secp384k1_dett 64 7 54 2 '2^384 - 25454517' \
        > out/secp384k1_fp_dettman.rs

    echo "Synthesizing secp384k1 base field (unsaturated-solinas helpers, 7 limbs)..." >&2
    ./fiat_crypto unsaturated-solinas --lang Rust --inline \
        secp384k1_sol 64 7 '2^384 - 25454517' \
        carry add sub opp to_bytes from_bytes \
        > out/secp384k1_fp_solinas.rs

    echo "Synthesizing secp512k1 base field (dettman-multiplication, 9 limbs: 8x57 + 56 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        secp512k1_dett 64 9 56 2 '2^512 - 115401765' \
        > out/secp512k1_fp_dettman.rs

    echo "Synthesizing secp512k1 base field (unsaturated-solinas helpers, 9 limbs)..." >&2
    ./fiat_crypto unsaturated-solinas --lang Rust --inline \
        secp512k1_sol 64 9 '2^512 - 115401765' \
        carry add sub opp to_bytes from_bytes \
        > out/secp512k1_fp_solinas.rs

    echo "Synthesizing Finney-384 base field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        finney384_fe 64 '2^384 - 225114369' \
        > out/fp384_64.rs

    echo "Synthesizing Finney-384 scalar field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        finney384_sc 64 "$FINNEY_N384_HEX" \
        > out/fn384_64.rs

    echo "Synthesizing Finney-512 base field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        finney512_fe 64 '2^512 - 314258493' \
        > out/fp512_64.rs

    echo "Synthesizing Finney-512 scalar field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        finney512_sc 64 "$FINNEY_N512_HEX" \
        > out/fn512_64.rs

    echo "Synthesizing Finney-384 base field (dettman-multiplication, 7 limbs: 6x55 + 54 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        finney384_dett 64 7 54 2 '2^384 - 225114369' \
        > out/fp384_dettman.rs

    echo "Synthesizing Finney-384 base field (unsaturated-solinas helpers, 7 limbs)..." >&2
    ./fiat_crypto unsaturated-solinas --lang Rust --inline \
        finney384_sol 64 7 '2^384 - 225114369' \
        carry add sub opp to_bytes from_bytes \
        > out/fp384_solinas.rs

    echo "Synthesizing Finney-512 base field (dettman-multiplication, 9 limbs: 8x57 + 56 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        finney512_dett 64 9 56 2 '2^512 - 314258493' \
        > out/fp512_dettman.rs

    echo "Synthesizing Finney-512 base field (unsaturated-solinas helpers, 9 limbs)..." >&2
    ./fiat_crypto unsaturated-solinas --lang Rust --inline \
        finney512_sol 64 9 '2^512 - 314258493' \
        carry add sub opp to_bytes from_bytes \
        > out/fp512_solinas.rs

    # bk383 / bk511: Montgomery for `fiat`, and Dettman `mul` / `square` for `solinas`.
    # `unsaturated-solinas` has no limb layout matching Dettman's for 2^383 - c or 2^511 - c
    # (it spreads the bits unevenly), so their carry/add/sub/opp/byte helpers are hand-written
    # in src/bk_limbs.rs.
    echo "Synthesizing bk383 base field (dettman-multiplication, 7 limbs: 6x55 + 53 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        bk383_dett 64 7 53 2 '2^383 - 1694677' \
        > out/bk383_fp_dettman.rs

    echo "Synthesizing bk511 base field (dettman-multiplication, 9 limbs: 8x57 + 55 bits)..." >&2
    ./fiat_crypto dettman-multiplication --lang Rust --inline \
        bk511_dett 64 9 55 2 '2^511 - 66464101' \
        > out/bk511_fp_dettman.rs

    echo "Synthesizing bk383 base field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        bk383_fe 64 '2^383 - 1694677' \
        > out/bk383_fp_64.rs

    echo "Synthesizing bk383 scalar field (word-by-word-montgomery, 6x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        bk383_sc 64 "$BK383_N_HEX" \
        > out/bk383_fn_64.rs

    echo "Synthesizing bk511 base field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        bk511_fe 64 '2^511 - 66464101' \
        > out/bk511_fp_64.rs

    echo "Synthesizing bk511 scalar field (word-by-word-montgomery, 8x64-bit limbs)..." >&2
    ./fiat_crypto word-by-word-montgomery --lang Rust \
        bk511_sc 64 "$BK511_N_HEX" \
        > out/bk511_fn_64.rs
)

FILES=(
    "secp384k1_fp_64.rs"
    "secp384k1_fn_64.rs"
    "secp512k1_fp_64.rs"
    "secp512k1_fn_64.rs"
    "secp384k1_fp_dettman.rs"
    "secp384k1_fp_solinas.rs"
    "secp512k1_fp_dettman.rs"
    "secp512k1_fp_solinas.rs"
    "fp384_64.rs"
    "fn384_64.rs"
    "fp512_64.rs"
    "fn512_64.rs"
    "fp384_dettman.rs"
    "fp384_solinas.rs"
    "fp512_dettman.rs"
    "fp512_solinas.rs"
    "bk383_fp_64.rs"
    "bk383_fn_64.rs"
    "bk511_fp_64.rs"
    "bk511_fn_64.rs"
    "bk383_fp_dettman.rs"
    "bk511_fp_dettman.rs"
)

if [[ "$MODE" == "check" ]]; then
    status=0
    for f in "${FILES[@]}"; do
        gen="${WORK_DIR}/out/${f}"
        dest="${REPO_ROOT}/src/fiat/${f}"
        if [[ ! -f "$dest" ]]; then
            echo "FAIL: missing committed file ${dest}" >&2
            status=1
        elif ! diff -u "$dest" "$gen"; then
            echo "FAIL: ${dest} differs from freshly synthesized fiat-crypto output" >&2
            status=1
        fi
    done
    if [[ "$status" -eq 0 ]]; then
        echo "OK: all ${#FILES[@]} committed fiat-crypto files match fresh synthesis." >&2
    fi
    exit "$status"
else
    mkdir -p "${REPO_ROOT}/src/fiat"
    for f in "${FILES[@]}"; do
        cp "${WORK_DIR}/out/${f}" "${REPO_ROOT}/src/fiat/${f}"
    done
    echo "Wrote ${#FILES[@]} synthesized files under src/fiat/." >&2
fi
