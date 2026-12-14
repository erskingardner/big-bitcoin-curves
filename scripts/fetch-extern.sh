#!/usr/bin/env bash
# Fetch and verify the pinned upstream C repositories into extern/.
# Idempotent: skips network fetch when the pinned commit is already checked out.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../extern/PINS
source "${ROOT_DIR}/extern/PINS"

fetch_pinned() {
    local name="$1"
    local url="$2"
    local rev="$3"
    local dest="${ROOT_DIR}/extern/${name}"

    if [[ -d "${dest}/.git" ]]; then
        local current
        current="$(git -C "${dest}" rev-parse HEAD 2>/dev/null || true)"
        if [[ "${current}" == "${rev}" ]]; then
            echo "extern/${name}: already at ${rev:0:12}"
            return 0
        fi
        echo "extern/${name}: updating to ${rev:0:12} ..."
        git -C "${dest}" fetch -q --depth 1 origin "${rev}"
        git -C "${dest}" checkout -q FETCH_HEAD
    else
        echo "extern/${name}: cloning ${url} @ ${rev:0:12} ..."
        rm -rf "${dest}"
        git init -q "${dest}"
        git -C "${dest}" remote add origin "${url}"
        git -C "${dest}" fetch -q --depth 1 origin "${rev}"
        git -C "${dest}" checkout -q FETCH_HEAD
    fi

    local actual
    actual="$(git -C "${dest}" rev-parse HEAD)"
    if [[ "${actual}" != "${rev}" ]]; then
        echo "ERROR: extern/${name} checked out ${actual}, expected ${rev}" >&2
        exit 1
    fi
}

fetch_pinned "libbkcurves" "${LIBBKCURVES_URL}" "${LIBBKCURVES_REV}"
fetch_pinned "secp384k1" "${SECP384K1_URL}" "${SECP384K1_REV}"
fetch_pinned "libsecp512k1" "${LIBSECP512K1_URL}" "${LIBSECP512K1_REV}"
fetch_pinned "p521-schnorr" "${P521_SCHNORR_URL}" "${P521_SCHNORR_REV}"
fetch_pinned "shrincs-cpp" "${SHRINCS_CPP_URL}" "${SHRINCS_CPP_REV}"
