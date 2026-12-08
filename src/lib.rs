//! Independent pure-Rust implementation of the Finney elliptic curves:
//! Finney-384 ([`finney384`], `secp384k1`) and Finney-512 ([`finney512`],
//! `secp512k1` candidate).
//!
//! Built on the RustCrypto [`elliptic_curve`], [`primefield`], and [`primeorder`]
//! ecosystem in `#![no_std]` safe Rust (`#![forbid(unsafe_code)]`), with two
//! selectable field/scalar arithmetic backends:
//!
//! - **`bigint` (default):** [`crypto_bigint`] / [`primefield`] Montgomery
//!   arithmetic.
//! - **`fiat` (`RUSTFLAGS='--cfg finneycurves_backend="fiat"'`):** formally
//!   verified 64-bit `word-by-word-montgomery` code synthesized by
//!   `fiat-crypto` `v0.1.6` (including Bernstein-Yang `divstep` constant-time
//!   inversion).
//!
//! # Security Notice
//!
//! - **Experimental parameters:** Neither Finney-384 nor Finney-512 is a
//!   standardized SECG curve. Do not use with real production keys.
//! - **Mandatory point validation:** Curves with `j = 0` (`y^2 = x^3 + b`) over
//!   `p == 1 (mod 3)` have six twist isomorphism classes, several of which have
//!   small subgroup factors. Because short-Weierstrass doubling and some
//!   projective formulas do not depend on `b`, **every untrusted encoded point
//!   must be validated on-curve** via this crate's decoding APIs to prevent
//!   invalid-curve attacks.
//! - **Constant-time status:** Secret-handling operations use constant-time
//!   selection (`subtle`), complete curve formulas (`primeorder`), and
//!   fixed-iteration `safegcd` inversion. Empirically tested on Apple M4 Max
//!   via `dudect` (`examples/ct_dudect.rs`, 22/22 checks `max |t| <= 2.55` with
//!   ARMv8.4-A `PSTATE.DIT = 1`; callers on Apple Silicon M3/M4 should enable
//!   `PSTATE.DIT = 1` around secret-key operations — see `docs/CONSTANT_TIME.md`).

#![no_std]
#![forbid(unsafe_code)]
// Compile-time Jacobian generation of L1-resident basepoint tables exceeds 2M Miri steps on 32-bit limbs.
#![allow(long_running_const_eval)]

mod curve_ops;
#[cfg(feature = "ecdh")]
mod ecdh_ops;
#[cfg(feature = "ellswift")]
mod ellswift_ops;
#[cfg(any(finneycurves_backend = "fiat", test))]
pub(crate) mod fiat;
#[cfg(feature = "musig2")]
mod musig2_ops;
#[cfg(feature = "schnorr")]
mod schnorr_ops;

pub mod finney384;
pub mod finney512;

pub use elliptic_curve;
pub use ff;
pub use group;
#[cfg(any(feature = "ecdh", feature = "schnorr", feature = "ellswift"))]
pub use sha2;
#[cfg(feature = "schnorr")]
pub use signature;
pub use subtle;
