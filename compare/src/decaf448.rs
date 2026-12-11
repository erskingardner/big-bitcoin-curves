//! Schnorr signatures over the Decaf448 group (RFC 9496), built for this comparison.
//!
//! **There is no specification for this scheme.** It is the BIP-340 shape transplanted onto
//! Decaf448 so that the curve can be measured doing the same job as the others: 56-byte
//! secret keys and public keys (the canonical Decaf encoding), 112-byte signatures `R || s`,
//! SHAKE256 with a length-prefixed tag as the hash, and nonces derived like BIP-340's
//! (secret key masked with a hash of the auxiliary data, then hashed with the key and the
//! message). Decaf448 has prime order, so no cofactor handling appears anywhere.
//!
//! Field arithmetic, point formulas and the Decaf encoding come from RustCrypto's
//! `ed448-goldilocks`. Its own scalar multiplication is plain double-and-add (its source
//! says so), which would understate the curve badly, so this module adds the standard
//! techniques the other curves get, written only against the public group operations:
//!
//! - `k * G`: a constant-time signed radix-16 comb over a precomputed table (113 windows of
//!   8 multiples, built once), one table scan and one addition per window;
//! - `k * P`: a constant-time signed radix-16 window (8 multiples, 448 doublings);
//! - `s * G - e * P` in verification: an interleaved, variable-time w-NAF double-base
//!   multiplication (width 8 for `G` over a precomputed table, width 5 for `P`).
//!
//! There is no GLV endomorphism on this curve, so verification cannot halve its doublings
//! the way the `j = 0` curves do.

use ed448_goldilocks::{
    CompressedDecaf, DecafPoint, DecafScalar, WideDecafScalarBytes,
    elliptic_curve::{
        Group,
        ff::PrimeField,
        subtle::{Choice, ConditionallySelectable, ConstantTimeEq},
    },
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};
use std::sync::OnceLock;

/// Encoded size of scalars and points.
pub const LEN: usize = 56;
/// Signature size `R || s`.
pub const SIG_LEN: usize = 2 * LEN;

/// Signed radix-16 digits of a 448-bit scalar, least significant first.
const DIGITS: usize = 2 * LEN + 1;

/// `SHAKE256(len(tag) || tag || parts...)` read out to 112 bytes and reduced mod `l`.
fn hash_to_scalar(tag: &[u8], parts: &[&[u8]]) -> DecafScalar {
    let mut h = Shake256::default();
    h.update(&[u8::try_from(tag.len()).expect("short tag")]);
    h.update(tag);
    for part in parts {
        h.update(part);
    }
    let mut wide = WideDecafScalarBytes::default();
    h.finalize_xof().read(&mut wide);
    DecafScalar::from_bytes_mod_order_wide(&wide)
}

fn scalar_bytes(k: &DecafScalar) -> [u8; LEN] {
    let mut out = [0u8; LEN];
    out.copy_from_slice(&k.to_repr());
    out
}

/// Signed radix-16 recoding: `k = sum(d_i * 16^i)`, `d_i` in `[-8, 8]`.
fn radix16(k: &DecafScalar) -> [i8; DIGITS] {
    // The scalar encoding is little-endian.
    let bytes = scalar_bytes(k);
    let mut d = [0i8; DIGITS];
    for (i, b) in bytes.iter().enumerate() {
        d[2 * i] = (b & 0xf) as i8;
        d[2 * i + 1] = (b >> 4) as i8;
    }
    for i in 0..DIGITS - 1 {
        let carry = (d[i] + 8) >> 4;
        d[i] -= carry << 4;
        d[i + 1] += carry;
    }
    d
}

/// Constant-time `digit * P` from `table[j] = (j + 1) * P`, `digit` in `[-8, 8]`.
fn select(table: &[DecafPoint; 8], digit: i8) -> DecafPoint {
    let neg = Choice::from(((digit as u8) >> 7) & 1);
    let abs = (digit as i16).unsigned_abs() as u8;
    let mut out = DecafPoint::IDENTITY;
    for (j, entry) in table.iter().enumerate() {
        out.conditional_assign(entry, abs.ct_eq(&((j + 1) as u8)));
    }
    DecafPoint::conditional_select(&out, &-out, neg)
}

fn multiples(p: &DecafPoint) -> [DecafPoint; 8] {
    let mut t = [*p; 8];
    for j in 1..8 {
        t[j] = t[j - 1] + p;
    }
    t
}

/// `BASE[w][j] = (j + 1) * 16^w * G`.
fn base_table() -> &'static [[DecafPoint; 8]] {
    static TABLE: OnceLock<Vec<[DecafPoint; 8]>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut out = Vec::with_capacity(DIGITS);
        let mut g = DecafPoint::GENERATOR;
        for _ in 0..DIGITS {
            out.push(multiples(&g));
            for _ in 0..4 {
                g = g.double();
            }
        }
        out
    })
}

/// Constant-time `k * G` (comb over [`base_table`]).
pub fn mul_base(k: &DecafScalar) -> DecafPoint {
    let digits = radix16(k);
    let table = base_table();
    let mut acc = DecafPoint::IDENTITY;
    for (w, d) in digits.iter().enumerate() {
        acc += select(&table[w], *d);
    }
    acc
}

/// Constant-time `k * P` (fixed signed radix-16 window).
pub fn mul(p: &DecafPoint, k: &DecafScalar) -> DecafPoint {
    let digits = radix16(k);
    let table = multiples(p);
    let mut acc = select(&table, digits[DIGITS - 1]);
    for i in (0..DIGITS - 1).rev() {
        for _ in 0..4 {
            acc = acc.double();
        }
        acc += select(&table, digits[i]);
    }
    acc
}

/// Width-`w` NAF of a little-endian 448-bit scalar, least significant digit first.
fn wnaf(k: &DecafScalar, w: u32) -> [i16; 450] {
    let bytes = scalar_bytes(k);
    let mut limbs = [0u64; 8];
    for (i, chunk) in bytes.chunks(8).enumerate() {
        let mut b = [0u8; 8];
        b[..chunk.len()].copy_from_slice(chunk);
        limbs[i] = u64::from_le_bytes(b);
    }
    let window = 1i64 << w;
    let mut out = [0i16; 450];
    let mut i = 0;
    while limbs.iter().any(|&l| l != 0) {
        if limbs[0] & 1 == 1 {
            let mut d = (limbs[0] & (window as u64 - 1)) as i64;
            if d >= window / 2 {
                d -= window;
            }
            out[i] = d as i16;
            // limbs -= d
            if d >= 0 {
                let (v, mut borrow) = limbs[0].overflowing_sub(d as u64);
                limbs[0] = v;
                let mut j = 1;
                while borrow {
                    let (v, b) = limbs[j].overflowing_sub(1);
                    limbs[j] = v;
                    borrow = b;
                    j += 1;
                }
            } else {
                let (v, mut carry) = limbs[0].overflowing_add((-d) as u64);
                limbs[0] = v;
                let mut j = 1;
                while carry {
                    let (v, c) = limbs[j].overflowing_add(1);
                    limbs[j] = v;
                    carry = c;
                    j += 1;
                }
            }
        }
        // limbs >>= 1
        for j in 0..8 {
            limbs[j] = (limbs[j] >> 1) | if j < 7 { limbs[j + 1] << 63 } else { 0 };
        }
        i += 1;
    }
    out
}

fn odd_multiples<const N: usize>(p: &DecafPoint) -> [DecafPoint; N] {
    let two_p = p.double();
    let mut t = [*p; N];
    for j in 1..N {
        t[j] = t[j - 1] + two_p;
    }
    t
}

/// Odd multiples `G, 3G, ..., 127G` for the width-8 NAF of the generator term.
fn g_odd_table() -> &'static [DecafPoint; 64] {
    static TABLE: OnceLock<[DecafPoint; 64]> = OnceLock::new();
    TABLE.get_or_init(|| odd_multiples::<64>(&DecafPoint::GENERATOR))
}

/// Variable-time `a * G + b * P` (interleaved w-NAF). Public inputs only.
pub fn double_mul_vartime(a: &DecafScalar, b: &DecafScalar, p: &DecafPoint) -> DecafPoint {
    let na = wnaf(a, 8);
    let nb = wnaf(b, 5);
    let tg = g_odd_table();
    let tp = odd_multiples::<8>(p);
    let top = (0..450).rev().find(|&i| na[i] != 0 || nb[i] != 0);
    let Some(top) = top else {
        return DecafPoint::IDENTITY;
    };
    let mut acc = DecafPoint::IDENTITY;
    for i in (0..=top).rev() {
        acc = acc.double();
        let (d, e) = (na[i], nb[i]);
        if d > 0 {
            acc += tg[(d / 2) as usize];
        } else if d < 0 {
            acc -= tg[(-d / 2) as usize];
        }
        if e > 0 {
            acc += tp[(e / 2) as usize];
        } else if e < 0 {
            acc -= tp[(-e / 2) as usize];
        }
    }
    acc
}

/// A Decaf448 Schnorr secret key with its public key.
#[derive(Clone)]
pub struct SigningKey {
    d: DecafScalar,
    public: [u8; LEN],
}

/// A parsed public key.
#[derive(Clone, Copy)]
pub struct VerifyingKey {
    point: DecafPoint,
    bytes: [u8; LEN],
}

impl SigningKey {
    /// Parse a canonical non-zero scalar.
    pub fn from_bytes(bytes: &[u8; LEN]) -> Option<Self> {
        let mut repr = <DecafScalar as PrimeField>::Repr::default();
        repr.copy_from_slice(bytes);
        let d = Option::<DecafScalar>::from(DecafScalar::from_repr(repr))?;
        if bool::from(d.is_zero()) {
            return None;
        }
        let public = mul_base(&d).compress().0;
        Some(Self { d, public })
    }

    /// The 56-byte public key.
    pub fn public_key(&self) -> [u8; LEN] {
        self.public
    }

    /// Sign `msg` with 32 bytes of auxiliary randomness.
    pub fn sign(&self, msg: &[u8], aux: &[u8; 32]) -> [u8; SIG_LEN] {
        let mask = hash_to_scalar(b"decaf448-schnorr/aux", &[aux]);
        let mut t = scalar_bytes(&self.d);
        for (tb, mb) in t.iter_mut().zip(scalar_bytes(&mask)) {
            *tb ^= mb;
        }
        let k = hash_to_scalar(b"decaf448-schnorr/nonce", &[&t, &self.public, msg]);
        let r = mul_base(&k).compress().0;
        let e = hash_to_scalar(b"decaf448-schnorr/challenge", &[&r, &self.public, msg]);
        let s = k + e * self.d;
        let mut out = [0u8; SIG_LEN];
        out[..LEN].copy_from_slice(&r);
        out[LEN..].copy_from_slice(&scalar_bytes(&s));
        out
    }
}

impl VerifyingKey {
    /// Decode a canonical Decaf448 encoding (rejects the identity).
    pub fn from_bytes(bytes: &[u8; LEN]) -> Option<Self> {
        let point = Option::<DecafPoint>::from(CompressedDecaf(*bytes).decompress())?;
        if bool::from(point.is_identity()) {
            return None;
        }
        Some(Self {
            point,
            bytes: *bytes,
        })
    }

    /// Verify: `s * G - e * P == R`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(sig) = <&[u8; SIG_LEN]>::try_from(sig) else {
            return false;
        };
        let mut r_bytes = [0u8; LEN];
        r_bytes.copy_from_slice(&sig[..LEN]);
        let Some(r) = Option::<DecafPoint>::from(CompressedDecaf(r_bytes).decompress()) else {
            return false;
        };
        let mut s_repr = <DecafScalar as PrimeField>::Repr::default();
        s_repr.copy_from_slice(&sig[LEN..]);
        let Some(s) = Option::<DecafScalar>::from(DecafScalar::from_repr(s_repr)) else {
            return false;
        };
        let e = hash_to_scalar(b"decaf448-schnorr/challenge", &[&r_bytes, &self.bytes, msg]);
        double_mul_vartime(&s, &-e, &self.point) == r
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar(v: u64) -> DecafScalar {
        DecafScalar::from(v)
    }

    #[test]
    fn scalar_encoding_is_little_endian() {
        assert_eq!(scalar_bytes(&scalar(1))[0], 1);
    }

    #[test]
    fn windowed_multiplication_matches_the_crate() {
        let p = DecafPoint::GENERATOR * scalar(0xdead_beef);
        for k in [
            scalar(0),
            scalar(1),
            scalar(15),
            scalar(16),
            -scalar(1),
            hash_to_scalar(b"t", &[b"x"]),
        ] {
            assert_eq!(mul_base(&k), DecafPoint::GENERATOR * k);
            assert_eq!(mul(&p, &k), p * k);
            let k2 = hash_to_scalar(b"t", &[b"y"]);
            assert_eq!(
                double_mul_vartime(&k, &k2, &p),
                DecafPoint::GENERATOR * k + p * k2
            );
        }
    }

    #[test]
    fn sign_verify_and_tamper() {
        let sk = SigningKey::from_bytes(&scalar_bytes(&hash_to_scalar(b"k", &[b"1"]))).unwrap();
        let vk = VerifyingKey::from_bytes(&sk.public_key()).unwrap();
        let sig = sk.sign(b"hello", &[0u8; 32]);
        assert!(vk.verify(b"hello", &sig));
        assert!(!vk.verify(b"hellp", &sig));
        let mut bad = sig;
        bad[LEN] ^= 1;
        assert!(!vk.verify(b"hello", &bad));
    }
}
