//! BIP-340-style Schnorr signatures over decaf448 (RFC 9496), built for this comparison.
//!
//! **No one has specified this scheme for Bitcoin.** It is BIP-340 transplanted onto decaf448
//! as directly as the group allows. The full specification, with the reasons for each
//! departure from BIP-340, is in `docs/DECAF448_SCHNORR.md`.
//!
//! - 56-byte secret keys, public keys and `R`, so signatures are 112 bytes (`R || s`).
//! - Tagged hashes `SHAKE256(T || T || x)`, where `T = SHAKE256(tag)` is 68 bytes, so the
//!   prefix fills exactly one 136-byte SHAKE256 block, as BIP-340's `SHA256(tag) || SHA256(tag)`
//!   fills one SHA-256 block. Values reduced mod `l` read 112 bytes.
//! - BIP-340's signing algorithm, minus everything that exists only for x-only keys: decaf448
//!   encodes a whole group element, so there is no `y` parity to normalize.
//!
//! An independent Python implementation (`compare/reference/decaf448_schnorr.py`) generates
//! `compare/vectors/decaf448_schnorr_v1.csv`, and the tests check both Rust backends against it.
//!
//! The scheme is generic over a [`group::Backend`]: [`group::Fiat`] is this module's own point
//! code on fiat-crypto's p448 field, and [`group::Goldilocks`] runs the same algorithms on
//! RustCrypto `ed448-goldilocks`.

pub mod field;
pub mod group;
pub mod point;

use ed448_goldilocks::{
    DecafScalar, WideDecafScalarBytes,
    elliptic_curve::ff::PrimeField,
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};
use group::{Backend, scalar_bytes};
use std::{marker::PhantomData, sync::OnceLock};

/// Encoded size of scalars and group elements.
pub const LEN: usize = 56;
/// Signature size, `R || s`.
pub const SIG_LEN: usize = 2 * LEN;
/// Auxiliary randomness size (as BIP-340).
pub const AUX_LEN: usize = 32;

/// The hash tags.
#[derive(Clone, Copy)]
enum Tag {
    Aux = 0,
    Nonce = 1,
    Challenge = 2,
    Batch = 3,
}

const TAGS: [&str; 4] = [
    "BIP0340-Decaf448/aux",
    "BIP0340-Decaf448/nonce",
    "BIP0340-Decaf448/challenge",
    "BIP0340-Decaf448/batch",
];

/// `SHAKE256(tag)` output length: two copies fill one 136-byte SHAKE256 rate block.
const TAG_PREFIX_LEN: usize = 68;

/// SHAKE256 states with `T || T` already absorbed (the analogue of BIP-340's midstates).
fn tagged(tag: Tag) -> Shake256 {
    static PREFIXES: OnceLock<[Shake256; 4]> = OnceLock::new();
    PREFIXES.get_or_init(|| {
        TAGS.map(|t| {
            let mut digest = [0u8; TAG_PREFIX_LEN];
            let mut h = Shake256::default();
            h.update(t.as_bytes());
            h.finalize_xof().read(&mut digest);
            let mut h = Shake256::default();
            h.update(&digest);
            h.update(&digest);
            h
        })
    })[tag as usize]
        .clone()
}

fn hash(tag: Tag, parts: &[&[u8]], out: &mut [u8]) {
    let mut h = tagged(tag);
    for part in parts {
        h.update(part);
    }
    h.finalize_xof().read(out);
}

/// A tagged hash read out to 112 bytes and reduced mod `l`.
fn hash_to_scalar(tag: Tag, parts: &[&[u8]]) -> DecafScalar {
    let mut wide = WideDecafScalarBytes::default();
    hash(tag, parts, &mut wide);
    DecafScalar::from_bytes_mod_order_wide(&wide)
}

/// Parse a canonical scalar (`< l`).
fn parse_scalar(bytes: &[u8]) -> Option<DecafScalar> {
    let mut repr = <DecafScalar as PrimeField>::Repr::default();
    repr.copy_from_slice(bytes);
    DecafScalar::from_repr(repr).into()
}

/// A secret key with its public key.
pub struct SigningKey<B: Backend> {
    d: DecafScalar,
    d_bytes: [u8; LEN],
    public: [u8; LEN],
    _backend: PhantomData<B>,
}

impl<B: Backend> Clone for SigningKey<B> {
    fn clone(&self) -> Self {
        Self { ..*self }
    }
}

impl<B: Backend> SigningKey<B> {
    /// Parse a secret key: a canonical scalar in `[1, l - 1]`.
    pub fn from_bytes(bytes: &[u8; LEN]) -> Option<Self> {
        let d = parse_scalar(bytes)?;
        if bool::from(d.is_zero()) {
            return None;
        }
        let public = B::encode(&group::mul_base::<B>(&d));
        Some(Self {
            d,
            d_bytes: *bytes,
            public,
            _backend: PhantomData,
        })
    }

    /// The 56-byte public key.
    pub fn public_key(&self) -> [u8; LEN] {
        self.public
    }

    /// Sign `msg` with 32 bytes of auxiliary randomness.
    pub fn sign(&self, msg: &[u8], aux: &[u8; AUX_LEN]) -> [u8; SIG_LEN] {
        let mut t = [0u8; LEN];
        hash(Tag::Aux, &[aux], &mut t);
        for (tb, db) in t.iter_mut().zip(self.d_bytes) {
            *tb ^= db;
        }
        let k = hash_to_scalar(Tag::Nonce, &[&t, &self.public, msg]);
        // k = 0 happens with probability 2^-446; BIP-340 fails here too.
        assert!(!bool::from(k.is_zero()), "nonce is zero");
        let r = B::encode(&group::mul_base::<B>(&k));
        let e = hash_to_scalar(Tag::Challenge, &[&r, &self.public, msg]);
        let s = k + e * self.d;
        let mut out = [0u8; SIG_LEN];
        out[..LEN].copy_from_slice(&r);
        out[LEN..].copy_from_slice(&scalar_bytes(&s));
        out
    }
}

/// A parsed public key.
pub struct VerifyingKey<B: Backend> {
    point: B::Point,
    bytes: [u8; LEN],
}

impl<B: Backend> Clone for VerifyingKey<B> {
    fn clone(&self) -> Self {
        Self { ..*self }
    }
}

/// `(R, s)` parsed from a signature: `R` decoded and not the identity, `s < l`.
fn parse_signature<B: Backend>(sig: &[u8]) -> Option<(B::Point, DecafScalar)> {
    let sig = <&[u8; SIG_LEN]>::try_from(sig).ok()?;
    let r = B::decode(sig[..LEN].try_into().expect("56 bytes"))?;
    if bool::from(B::is_identity(&r)) {
        return None;
    }
    Some((r, parse_scalar(&sig[LEN..])?))
}

impl<B: Backend> VerifyingKey<B> {
    /// Decode a canonical decaf448 encoding; the identity is rejected.
    pub fn from_bytes(bytes: &[u8; LEN]) -> Option<Self> {
        let point = B::decode(bytes)?;
        if bool::from(B::is_identity(&point)) {
            return None;
        }
        Some(Self {
            point,
            bytes: *bytes,
        })
    }

    fn challenge(&self, r: &[u8], msg: &[u8]) -> DecafScalar {
        hash_to_scalar(Tag::Challenge, &[r, &self.bytes, msg])
    }

    /// Verify: `s*G - e*P == R`.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_with(msg, sig, group::double_mul_vartime::<B>)
    }

    /// [`Self::verify`] with the width-8 table of `G` (measurement only).
    pub fn verify_wide_g(&self, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_with(msg, sig, group::double_mul_vartime_wide_g::<B>)
    }

    fn verify_with(
        &self,
        msg: &[u8],
        sig: &[u8],
        double_mul: fn(&DecafScalar, &DecafScalar, &B::Point) -> B::Point,
    ) -> bool {
        let Some((r, s)) = parse_signature::<B>(sig) else {
            return false;
        };
        let e = self.challenge(&sig[..LEN], msg);
        bool::from(B::ct_eq(&double_mul(&s, &-e, &self.point), &r))
    }
}

/// Batch verification (BIP-340's linear combination). Returns `true` only if every signature
/// is valid, except with probability about `2^-446` per batch.
///
/// Checks `sum(u_i * R_i) + sum((u_i * e_i) * P_i) - (sum(u_i * s_i)) * G == 0` with `u_0 = 1`
/// and the other `u_i` derived from `seed` and the whole batch. The `R_i` and `P_i` terms go
/// through [`group::multi_mul_vartime`] and the `G` term through one more multiplication, the
/// structure of `finneycurves`'s `verify_batch`.
pub fn verify_batch<B: Backend>(items: &[(&VerifyingKey<B>, &[u8], &[u8])], seed: &[u8]) -> bool {
    let mut transcript = tagged(Tag::Batch);
    transcript.update(seed);
    for (vk, msg, sig) in items {
        transcript.update(&vk.bytes);
        transcript.update(sig);
        transcript.update(&(msg.len() as u64).to_le_bytes());
        transcript.update(msg);
    }
    let mut batch_key = [0u8; 64];
    transcript.finalize_xof().read(&mut batch_key);

    let mut terms = Vec::with_capacity(2 * items.len());
    let mut s_total = DecafScalar::ZERO;
    for (i, (vk, msg, sig)) in items.iter().enumerate() {
        let Some((r, s)) = parse_signature::<B>(sig) else {
            return false;
        };
        let u = if i == 0 {
            DecafScalar::ONE
        } else {
            hash_to_scalar(Tag::Batch, &[&batch_key, &(i as u64).to_le_bytes()])
        };
        let e = vk.challenge(&sig[..LEN], msg);
        s_total += u * s;
        terms.push((u, r));
        terms.push((u * e, vk.point));
    }
    let sum = group::multi_mul_vartime::<B>(&terms);
    let g_term = group::mul_base_vartime::<B>(&s_total);
    bool::from(B::ct_eq(&sum, &g_term))
}

#[cfg(test)]
mod tests {
    use super::group::{Fiat, Goldilocks};
    use super::*;

    const VECTORS: &str = include_str!("../../vectors/decaf448_schnorr_v1.csv");

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn vectors<B: Backend>() {
        let mut n = 0;
        for line in VECTORS.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            let (sk, pk, aux, msg, sig) = (hex(f[1]), hex(f[2]), hex(f[3]), hex(f[4]), hex(f[5]));
            let expected = f[6] == "TRUE";
            if !sk.is_empty() {
                let key = SigningKey::<B>::from_bytes(sk.as_slice().try_into().unwrap()).unwrap();
                assert_eq!(key.public_key().as_slice(), pk, "vector {}", f[0]);
                let got = key.sign(&msg, aux.as_slice().try_into().unwrap());
                assert_eq!(got.as_slice(), sig, "vector {}", f[0]);
            }
            let ok = <&[u8; LEN]>::try_from(pk.as_slice())
                .ok()
                .and_then(VerifyingKey::<B>::from_bytes)
                .is_some_and(|vk| vk.verify(&msg, &sig));
            assert_eq!(ok, expected, "vector {}: {}", f[0], f[7]);
            n += 1;
        }
        assert_eq!(n, 21);
    }

    #[test]
    fn vectors_fiat() {
        vectors::<Fiat>();
    }

    #[test]
    fn vectors_goldilocks() {
        vectors::<Goldilocks>();
    }

    fn batch<B: Backend>() {
        let keys: Vec<SigningKey<B>> = (1..=11u8)
            .map(|i| {
                let mut b = [0u8; LEN];
                b[0] = i;
                b[5] = i.wrapping_mul(29);
                SigningKey::from_bytes(&b).unwrap()
            })
            .collect();
        let vks: Vec<VerifyingKey<B>> = keys
            .iter()
            .map(|k| VerifyingKey::from_bytes(&k.public_key()).unwrap())
            .collect();
        let msgs: Vec<Vec<u8>> = (0..11u8).map(|i| vec![i; i as usize]).collect();
        let mut sigs: Vec<[u8; SIG_LEN]> = keys
            .iter()
            .zip(&msgs)
            .map(|(k, m)| k.sign(m, &[7; AUX_LEN]))
            .collect();
        let items = |sigs: &[[u8; SIG_LEN]]| -> bool {
            let items: Vec<(&VerifyingKey<B>, &[u8], &[u8])> = vks
                .iter()
                .zip(&msgs)
                .zip(sigs)
                .map(|((vk, m), s)| (vk, m.as_slice(), s.as_slice()))
                .collect();
            verify_batch::<B>(&items, &[0u8; 32])
        };
        assert!(items(&sigs));
        sigs[9][LEN] ^= 1;
        assert!(!items(&sigs));
    }

    #[test]
    fn batch_fiat() {
        batch::<Fiat>();
    }

    #[test]
    fn batch_goldilocks() {
        batch::<Goldilocks>();
    }
}
