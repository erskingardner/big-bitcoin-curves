#!/usr/bin/env bash
#
# Constant-time check under Valgrind memcheck.
#
# Builds `ctgrind/` and runs it under `valgrind`. Secret inputs are marked undefined, so
# memcheck reports every branch and every memory access that depends on them (the technique
# of libsecp256k1's `ctime_tests`). The verdict is deterministic: it does not depend on
# machine load, unlike the timing measurements of `examples/ct_dudect.rs`.
#
# Usage:
#   ./scripts/ctgrind.sh                         # default field backend
#   RUSTFLAGS='--cfg finneycurves_backend="bigint"' ./scripts/ctgrind.sh
#   RUSTFLAGS='--cfg finneycurves_backend="fiat"'   ./scripts/ctgrind.sh
#   ./scripts/ctgrind.sh --filter mul_base       # only checks whose name contains the text
#   ./scripts/ctgrind.sh --docker [args...]      # same, inside a Linux container
#
# Valgrind needs Linux (x86_64 or aarch64). On macOS use `--docker`.
#
# Exit status: 0 = every check clean and every positive control reported,
#              1 = a secret-dependent branch/index was found, or a control stayed silent,
#              2 = usage or environment problem, 3 = the binary did not run under Valgrind.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ "${1:-}" == "--docker" ]]; then
    shift
    if ! command -v docker >/dev/null 2>&1; then
        echo "error: docker not found" >&2
        exit 2
    fi
    IMAGE="finneycurves-ctgrind:rust-1.100"
    docker build --quiet --tag "$IMAGE" - >/dev/null <<'DOCKERFILE'
FROM rust:1.100-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends valgrind \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
    # The source tree is mounted read-only; build output and the crate cache live in volumes.
    # `RUSTUP_TOOLCHAIN` pins the image's own 1.100.x so `rust-toolchain.toml` downloads nothing.
    exec docker run --rm \
        --volume "$ROOT":/src:ro \
        --volume finneycurves-ctgrind-target:/target \
        --volume finneycurves-ctgrind-registry:/usr/local/cargo/registry \
        --env CARGO_TARGET_DIR=/target \
        --env RUSTFLAGS="${RUSTFLAGS:-}" \
        --workdir /src \
        "$IMAGE" \
        bash -c 'RUSTUP_TOOLCHAIN="$RUST_VERSION" exec ./scripts/ctgrind.sh "$@"' ctgrind "$@"
fi

if ! command -v valgrind >/dev/null 2>&1; then
    echo "error: valgrind not found (Linux only; on macOS run: $0 --docker)" >&2
    exit 2
fi

cargo build --release --locked --manifest-path "$ROOT/ctgrind/Cargo.toml"

TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/ctgrind/target}"

# No `--error-exitcode`: the positive controls are *supposed* to produce memcheck errors.
# The harness counts errors per check through client requests and sets the exit status.
exec valgrind \
    --tool=memcheck \
    --error-limit=no \
    --leak-check=no \
    --num-callers=24 \
    "$TARGET_DIR/release/finneycurves-ctgrind" "$@"
