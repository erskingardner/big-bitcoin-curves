//! Independent pure-Rust implementation of the [`secp384k1`] and [`secp512k1`]
//! `j = 0` Koblitz elliptic curves (`callebtc/secp384k1`, `callebtc/libsecp512k1`).
//!
//! With `--features finney`, this crate also exposes the Finney curve pair
//! (`finney384` and `finney512`, `roasbeef/finneycurves`) over the same three verified /
//! cross-checked field backends and protocol machinery.
//!
//! With `--features bk`, it exposes Brandon Black's `bk383` and `bk511` curves
//! (`bip-bk-curves`) with `bip-bk-schnorr` signatures, on the same three field backends. Their
//! special-form field combines fiat-crypto `dettman-multiplication` with hand-written limb
//! helpers (`src/bk_limbs.rs`); `docs/DECISIONS.md` explains why.
//!
//! `docs/CURVE_COMPARISON.md` compares all of these curves with each other and with
//! Decaf448 and P-521.
//!
//! Built on the RustCrypto [`elliptic_curve`], [`primefield`], and [`primeorder`]
//! ecosystem in `#![no_std]` safe Rust (`#![forbid(unsafe_code)]`).
//!
//! # Base-field backends
//!
//! The base field `F_p` has three interchangeable implementations, selected at build time
//! with `RUSTFLAGS='--cfg finneycurves_backend="<name>"'`. Whichever one is selected, the test
//! suite compiles all of them and cross-checks them against each other.
//!
//! - **`solinas` (default on 64-bit targets):** special-form arithmetic for
//!   `p = 2^k - c` on unsaturated limbs, the approach of `libsecp256k1`'s 5x52 field.
//!   Multiplication, squaring, carrying, addition, subtraction, negation and byte conversion
//!   are synthesized by `fiat-crypto` `v0.1.6` (`dettman-multiplication` and
//!   `unsaturated-solinas`); inversion and square roots are fixed addition chains over them.
//! - **`bigint` (default on every other target):** [`crypto_bigint`] / [`primefield`]
//!   Montgomery arithmetic with `safegcd` inversion.
//! - **`fiat`:** 64-bit `word-by-word-montgomery` code synthesized by `fiat-crypto`
//!   `v0.1.6`, including Bernstein-Yang `divstep` inversion. 64-bit targets only.
//!
//! The scalar field `F_n` uses Montgomery arithmetic everywhere: `fiat-crypto` code under
//! `fiat`, [`crypto_bigint`] otherwise.
//!
//! # What "formally verified" covers
//!
//! The `fiat-crypto` pipeline proves that each synthesized function computes the stated
//! modular operation whenever its input limbs are inside stated bounds. That is the
//! limb-level field arithmetic of the `solinas` and `fiat` backends listed above, and
//! nothing else. It does **not** cover the Rust wrappers that call those functions (including
//! the argument that every call meets the input bounds), the zero test and equality, the
//! addition chains for inversion and square roots, the `bigint` backend, the scalar field
//! outside `fiat`, point arithmetic, scalar multiplication, encodings, or any protocol.
//! Separate Lean checks cover the Rust GLV split's arithmetic model and the limb bounds
//! between Solinas operations. The crate also uses differential testing and independent
//! protocol vectors. See `verification/README.md` and `docs/PROVENANCE.md`.
//!
//! # Scalar multiplication
//!
//! Each curve module exports the routines the protocols use, and they are the ones to call:
//!
//! | Operation | Constant-time (secret scalars) | Variable-time (public inputs only) |
//! |---|---|---|
//! | `k * G` | `mul_base_ct`, `mul_base_ct_affine`, `ProjectivePoint::mul_by_generator` | `ProjectivePoint::mul_by_generator_vartime` |
//! | `k * P` | `mul_ct`, `mul_ct_affine` | `ProjectivePoint::mul_vartime` |
//! | `a * P + b * G` | | `double_mul_vartime`, `double_mul_affine_vartime` |
//!
//! The `*` operator (`ProjectivePoint * Scalar`) is constant-time and correct, but it is
//! [`primeorder`]'s generic single-stream ladder: [`primeorder`] lets a curve replace
//! multiplication by the generator only, so the operator uses neither the endomorphism nor,
//! for `ProjectivePoint::GENERATOR * k`, the basepoint table. It takes 1.3 to 1.5 times as
//! long as `mul_ct` and 2.6 to 3.6 times as long as `mul_base_ct`, depending on the backend
//! (`docs/BENCHMARKS.md`). `ProjectivePoint::mul_vartime` is generic in the same way:
//! `double_mul_vartime`, which computes `a * P + b * G`, is faster than it on every backend.
//!
//! # Public-key encodings
//!
//! Every protocol in this crate reads points through the strict fixed-width decoders:
//! `decode_compressed` (SEC 1 tags `0x02` / `0x03` only) and `decode_xonly` (BIP-340
//! x-only). They reject the identity, coordinates `>= p` and off-curve points, and give each
//! point exactly one encoding.
//!
//! The generic RustCrypto parsers inherited from [`primeorder`]
//! (`AffinePoint::from_sec1_point`, `PublicKey::from_sec1_bytes`) validate the same way but
//! also accept the uncompressed (`0x04`) and compact (`0x05`) forms, and at the
//! `AffinePoint` level the identity (`0x00`). One key therefore has up to three byte
//! encodings there. Do not use them where an encoding has to be unique (identifiers,
//! deduplication, anything hashed or signed); the accepted set is pinned by tests.
//!
//! Use each curve's `encode_compact` for compact SEC 1 output and `lincomb` for a
//! possibly empty sum. The underlying `primeorder` 0.14.0 compact trait can return
//! `0x05 || 0` for the identity, and its optimized constant-time `lincomb` debug-asserts
//! on an empty input. These wrappers handle those cases before delegating.
//!
//! # Security Notice
//!
//! - **Experimental parameters:** Neither `secp384k1` / `secp512k1` nor Finney-384 / Finney-512
//!   is a standardized SECG curve. Do not use with real production keys.
//! - **Mandatory point validation:** Curves with `j = 0` (`y^2 = x^3 + b`) over
//!   `p == 1 (mod 3)` have six twist isomorphism classes, several of which have
//!   small subgroup factors. Because short-Weierstrass doubling and some
//!   projective formulas do not depend on `b`, **every untrusted encoded point
//!   must be validated on-curve** via this crate's decoding APIs to prevent
//!   invalid-curve attacks.
//! - **Constant-time status:** Secret-handling operations use constant-time selection
//!   (`subtle`), complete curve formulas and fixed-length inversion. Two automated checks
//!   back this up. `scripts/ctgrind.sh` runs the secret paths under Valgrind memcheck with
//!   the secrets marked undefined, which reports every secret-dependent branch or memory
//!   index in the compiled code; it is deterministic and gates CI. `examples/ct_dudect.rs`
//!   measures execution time statistically (`dudect`). Neither is a proof, and both speak
//!   only for the builds they ran on. Data-dependent *instruction* timing is outside what
//!   the library can control from safe Rust: on Apple Silicon, callers should set
//!   `PSTATE.DIT = 1` around secret-key operations. See `docs/CONSTANT_TIME.md`.
//! - **No post-signing verification:** like `libsecp256k1`, the signing functions return
//!   the signature without verifying it. Use `SigningKey::sign_with_aux_verified` (Schnorr)
//!   or `Session::sign_verified` (MuSig2) where fault attacks are in scope.

#![no_std]
#![forbid(unsafe_code)]
// Library code must not panic on any input. Every `expect` / `unwrap` / `panic!` outside the
// test modules needs an explicit `#[allow]` with a justification next to it; the only one is
// the SwiftEC completeness invariant in `ellswift::EllSwiftPubKey::decode_point`.
#![cfg_attr(
    not(test),
    warn(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::unreachable,
        clippy::todo,
        clippy::unimplemented
    )
)]
// Compile-time Jacobian generation of L1-resident basepoint tables exceeds 2M Miri steps on 32-bit limbs.
#![allow(long_running_const_eval)]

/// Emits the items only when the base field uses the special-form (`solinas`) backend:
/// requested explicitly, or by default on 64-bit targets when no backend is requested.
macro_rules! cfg_field_solinas {
    ($($item:item)*) => {
        $(
            #[cfg(any(
                finneycurves_backend = "solinas",
                all(
                    not(finneycurves_backend = "bigint"),
                    not(finneycurves_backend = "fiat"),
                    target_pointer_width = "64"
                )
            ))]
            $item
        )*
    };
}

/// Emits the items only when the base field uses a Montgomery backend (`bigint` or `fiat`).
macro_rules! cfg_field_monty {
    ($($item:item)*) => {
        $(
            #[cfg(not(any(
                finneycurves_backend = "solinas",
                all(
                    not(finneycurves_backend = "bigint"),
                    not(finneycurves_backend = "fiat"),
                    target_pointer_width = "64"
                )
            )))]
            $item
        )*
    };
}

#[cfg(all(feature = "bk", feature = "schnorr"))]
mod bk_schnorr_ops;
mod curve_ops;
#[cfg(feature = "ecdh")]
mod ecdh_ops;
#[cfg(feature = "ellswift")]
mod ellswift_ops;
pub(crate) mod fiat;
// Compiled for tests on every backend so the three field implementations are always
// cross-checked against each other.
#[cfg(any(
    test,
    finneycurves_backend = "solinas",
    all(
        not(finneycurves_backend = "bigint"),
        not(finneycurves_backend = "fiat"),
        target_pointer_width = "64"
    )
))]
mod field_solinas;
// Hand-written limb helpers for the bk special-form fields, gated like `field_solinas`.
#[cfg(all(
    feature = "bk",
    any(
        test,
        finneycurves_backend = "solinas",
        all(
            not(finneycurves_backend = "bigint"),
            not(finneycurves_backend = "fiat"),
            target_pointer_width = "64"
        )
    )
))]
mod bk_limbs;
#[cfg(feature = "musig2")]
mod musig2_ops;
mod pow_chain;
#[cfg(feature = "schnorr")]
mod schnorr_ops;

#[cfg(feature = "bk")]
pub mod bk383;
#[cfg(feature = "bk")]
pub mod bk511;
#[cfg(feature = "finney")]
pub mod finney384;
#[cfg(feature = "finney")]
pub mod finney512;
pub mod secp384k1;
pub mod secp512k1;

pub use elliptic_curve;
pub use ff;
pub use group;
#[cfg(any(feature = "ecdh", feature = "schnorr", feature = "ellswift"))]
pub use sha2;
#[cfg(feature = "schnorr")]
pub use signature;
pub use subtle;
