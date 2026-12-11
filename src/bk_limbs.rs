//! Hand-written limb helpers for the bk special-form primes `p = 2^k - c`, where `k` is one
//! bit short of the encoding (`2^383 - 1,694,677` in 48 bytes, `2^511 - 66,464,101` in 64).
//!
//! The bk base fields use the same unsaturated representation as the other curves
//! (`crate::field_solinas`, the approach of libsecp256k1's 5x52 field), with this split of
//! work:
//!
//! - `mul` and `square` are fiat-crypto `dettman-multiplication` output
//!   (`src/fiat/bk*_fp_dettman.rs`), generated and formally verified like the other curves'.
//! - `carry`, `add`, `sub`, `opp`, `to_bytes` and `from_bytes` are written here. fiat-crypto's
//!   `unsaturated-solinas` cannot produce them for these primes in the Dettman limb layout
//!   (equal limbs plus a narrower last one): it spreads `k` bits unevenly over the limbs
//!   unless `k` is a multiple of the limb count or one less, and neither 383 nor 511 is,
//!   for 7 or 9 limbs.
//!
//! | curve | limbs | limb widths         | `c`          |
//! |-------|-------|---------------------|--------------|
//! | bk383 | 7     | 6 x 55 bits, 1 x 53 | `1,694,677`  |
//! | bk511 | 9     | 8 x 57 bits, 1 x 55 | `66,464,101` |
//!
//! These are linear operations without multiplications of limbs, which is why they are
//! small. They are checked against `crypto-bigint` and fiat-crypto Montgomery arithmetic by
//! the cross-backend tests in `src/bk383/field.rs` and `src/bk511/field.rs`.
//!
//! # Bounds
//!
//! They keep the contract `crate::field_solinas` documents for the fiat-crypto helpers:
//!
//! - *tight* limbs: every limb `<= 2^w` for its width `w`. Such a value is below
//!   `2^k + 2^(k - w_last + 1) < 2p`, and it is inside the input bounds of the Dettman
//!   `mul` / `square` (`<= 2^(w+1) - 2`).
//! - *loose* limbs: every limb `< 2^62`. `add`, `sub` and `opp` of tight inputs give limbs
//!   below `3 * 2^w`, and Dettman outputs are below `2^(w+1)`, so both are loose.
//! - `carry` maps loose limbs to tight limbs. Only limb 1 can reach `2^w`, after the top
//!   carry is folded into limb 0.
//! - `from_bytes` accepts all `8 * byte_len` bits, so the spare top bit is folded in as `c`,
//!   and returns tight limbs. For an input below `p` the limbs are the input's own bits.
//! - `to_bytes` returns the canonical residue for any tight input.

/// Define a module of limb helpers for `p = 2^k - c` with `limbs` limbs: `limbs - 1` of
/// `limb_bits` bits and a last one of `last_bits` bits (`k = (limbs - 1) * limb_bits +
/// last_bits = 8 * byte_len - 1`).
macro_rules! bk_limb_helpers {
    (
        mod: $module:ident,
        limbs: $n:expr,
        limb_bits: $w:expr,
        last_bits: $wl:expr,
        c: $c:expr,
        byte_len: $len:expr,
        doc: $doc:expr
    ) => {
        #[doc = $doc]
        pub(crate) mod $module {
            /// Number of limbs.
            const N: usize = $n;
            /// Width of every limb but the last.
            const W: u32 = $w;
            /// Width of the last limb.
            const WL: u32 = $wl;
            /// `c` in `p = 2^k - c`.
            const C: u64 = $c;
            /// Encoding length in bytes.
            const LEN: usize = $len;
            /// Field bits `k`.
            const K: u32 = W * (N as u32 - 1) + WL;

            const MASK: u64 = (1u64 << W) - 1;
            const MASK_LAST: u64 = (1u64 << WL) - 1;

            // The layout is the one the Dettman code was generated for, the spare bit is
            // exactly one, and `c` is small enough for every bound in the module docs.
            const _: () = assert!(K + 1 == 8 * LEN as u32);
            const _: () = assert!(WL < W && W <= 58 && N >= 3);
            const _: () = assert!(C < (1u64 << 28) && (C << (63 - WL)) < (1u64 << W));

            /// Limbs of `2p`: `p` has digits `2^w - c`, `2^w - 1`, ..., `2^wl - 1`.
            const TWO_P: [u64; N] = {
                let mut limbs = [2 * MASK; N];
                limbs[0] = 2 * ((1u64 << W) - C);
                limbs[N - 1] = 2 * MASK_LAST;
                limbs
            };

            /// Limbs with every limb `<= 2^w` (see the module docs).
            #[derive(Clone, Copy)]
            pub(crate) struct Tight(pub(crate) [u64; N]);

            /// Limbs with every limb `< 2^62` (see the module docs).
            #[derive(Clone, Copy)]
            pub(crate) struct Loose(pub(crate) [u64; N]);

            /// One carry pass from limb 0 to the top, folding the carry out of the top limb
            /// back into limb 0 as `c` (`2^k = c mod p`). For inputs `< 2^62` the top carry is
            /// below `2^(63 - wl)`, so limb 0 ends below `2^w + 2^(63 - wl) * c < 2^(w+1)`
            /// and carries at most 1 into limb 1.
            #[inline(always)]
            const fn carry_limbs(t: &mut [u64; N]) {
                let mut i = 0;
                while i < N - 1 {
                    t[i + 1] += t[i] >> W;
                    t[i] &= MASK;
                    i += 1;
                }
                let top = t[N - 1] >> WL;
                t[N - 1] &= MASK_LAST;
                t[0] += top * C;
                t[1] += t[0] >> W;
                t[0] &= MASK;
            }

            /// Loose to tight.
            #[inline]
            pub(crate) const fn carry(out: &mut Tight, arg: &Loose) {
                let mut t = arg.0;
                carry_limbs(&mut t);
                *out = Tight(t);
            }

            /// `a + b`, limb by limb.
            #[inline]
            pub(crate) const fn add(out: &mut Loose, a: &Tight, b: &Tight) {
                let mut i = 0;
                while i < N {
                    out.0[i] = a.0[i] + b.0[i];
                    i += 1;
                }
            }

            /// `a - b + 2p`, limb by limb. Each limb of `2p` is at least `2^w`, so no limb
            /// underflows for a tight `b`.
            #[inline]
            pub(crate) const fn sub(out: &mut Loose, a: &Tight, b: &Tight) {
                let mut i = 0;
                while i < N {
                    out.0[i] = a.0[i] + TWO_P[i] - b.0[i];
                    i += 1;
                }
            }

            /// `2p - a`, limb by limb.
            #[inline]
            pub(crate) const fn opp(out: &mut Loose, a: &Tight) {
                let mut i = 0;
                while i < N {
                    out.0[i] = TWO_P[i] - a.0[i];
                    i += 1;
                }
            }

            /// Canonical little-endian encoding of a tight element.
            ///
            /// Two carry passes bring the value below `2^k` with every limb inside its
            /// width (the first pass's fold leaves a value too small to carry out of the top
            /// again). Then `p <= v < 2^k` holds exactly when `v + c` reaches `2^k`, and in
            /// that case `v - p` is `v + c - 2^k`. The choice is a mask, not a branch.
            #[inline]
            pub(crate) const fn to_bytes(out: &mut [u8; LEN], arg: &Tight) {
                let mut t = arg.0;
                carry_limbs(&mut t);
                carry_limbs(&mut t);

                let mut u = t;
                u[0] += C;
                let mut i = 0;
                while i < N - 1 {
                    u[i + 1] += u[i] >> W;
                    u[i] &= MASK;
                    i += 1;
                }
                let ge_p = u[N - 1] >> WL;
                u[N - 1] &= MASK_LAST;
                let take_u = 0u64.wrapping_sub(ge_p);
                let mut i = 0;
                while i < N {
                    t[i] = (u[i] & take_u) | (t[i] & !take_u);
                    i += 1;
                }

                let mut acc: u128 = 0;
                let mut acc_bits: u32 = 0;
                let mut j = 0;
                let mut i = 0;
                while i < N {
                    acc |= (t[i] as u128) << acc_bits;
                    acc_bits += if i == N - 1 { WL } else { W };
                    while acc_bits >= 8 {
                        out[j] = acc as u8;
                        acc >>= 8;
                        acc_bits -= 8;
                        j += 1;
                    }
                    i += 1;
                }
                // `k = 8 * LEN - 1`, so the last byte holds the remaining 7 bits.
                out[j] = acc as u8;
            }

            /// Tight limbs of any little-endian `LEN`-byte integer, reduced modulo `p` up to
            /// the tight bounds. The last limb first takes `wl + 1` bits, so the spare top
            /// bit is folded in as `c` by the carry pass.
            #[inline]
            pub(crate) const fn from_bytes(out: &mut Tight, arg: &[u8; LEN]) {
                let mut t = [0u64; N];
                let mut acc: u128 = 0;
                let mut acc_bits: u32 = 0;
                let mut j = 0;
                let mut i = 0;
                while i < N {
                    let width = if i == N - 1 { WL + 1 } else { W };
                    while acc_bits < width {
                        acc |= (arg[j] as u128) << acc_bits;
                        acc_bits += 8;
                        j += 1;
                    }
                    t[i] = (acc as u64) & ((1u64 << width) - 1);
                    acc >>= width;
                    acc_bits -= width;
                    i += 1;
                }
                carry_limbs(&mut t);
                *out = Tight(t);
            }
        }
    };
}

#[cfg(feature = "bk")]
bk_limb_helpers! {
    mod: bk383,
    limbs: 7,
    limb_bits: 55,
    last_bits: 53,
    c: 1_694_677,
    byte_len: 48,
    doc: "Limb helpers for the `bk383` base field `p = 2^383 - 1,694,677` (7 limbs: 6 x 55 + 53 bits)."
}

#[cfg(feature = "bk")]
bk_limb_helpers! {
    mod: bk511,
    limbs: 9,
    limb_bits: 57,
    last_bits: 55,
    c: 66_464_101,
    byte_len: 64,
    doc: "Limb helpers for the `bk511` base field `p = 2^511 - 66,464,101` (9 limbs: 8 x 57 + 55 bits)."
}
