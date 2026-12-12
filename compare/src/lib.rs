//! One harness for every curve candidate: the same three operations (derive a public key,
//! sign, parse-and-verify), the same message, the same timing loop.
//!
//! [`Scheme`] is the common interface. Each candidate implements it with its own native
//! signature scheme and encodings:
//!
//! | id | curve | scheme | implementation |
//! |---|---|---|---|
//! | `secp256k1` | secp256k1 | BIP-340 | libsecp256k1 via `secp256k1-sys` (baseline) |
//! | `secp256k1 (k256)` | secp256k1 | BIP-340 | RustCrypto `k256` |
//! | `secp384k1`, `secp512k1` | Calle's curves | BIP-340-style, SHA-384/512 tags | this repository |
//! | `finney384`, `finney512` | roasbeef's curves | BIP-340-style, SHA-384/512 tags | this repository |
//! | `bk383`, `bk511` | Brandon Black's curves | `bip-bk-schnorr` | this repository |
//! | `decaf448` | Decaf448 (RFC 9496) | BIP-340-style Schnorr (`docs/DECAF448_SCHNORR.md`) | [`decaf448`] on fiat-crypto's p448 field |
//! | `decaf448 (goldilocks)` | Decaf448 (RFC 9496) | the same | [`decaf448`] on RustCrypto `ed448-goldilocks` |
//! | `ed448` | Ed448-Goldilocks | Ed448 (RFC 8032) | RustCrypto `ed448-goldilocks`, as shipped |
//! | `p521` | NIST P-521 | ECDSA (RFC 6979, SHA-512) | RustCrypto `p521` |
//!
//! [`all`] lists them in display order; `src/bin/report.rs` times them and prints the tables
//! used in `docs/CURVE_COMPARISON.md`; `benches/compare.rs` runs the same closures under
//! Criterion. Besides keygen, sign and verify, the harness times public-key decoding alone and,
//! for the schemes that have it, batch verification.

pub mod decaf448;

use sha2::{Digest, Sha512};

/// The message every scheme signs: a 32-byte sighash-sized value.
pub const MESSAGE: [u8; 32] = [0x5a; 32];

/// The common interface: keys and signatures as bytes in each scheme's native encoding.
pub trait Scheme {
    /// Short identifier.
    const ID: &'static str;
    /// Signature scheme, as specified by the curve's proponents (or as constructed here).
    const SCHEME: &'static str;
    /// Who implements the arithmetic used here.
    const IMPLEMENTATION: &'static str;
    /// Secret key size in bytes.
    const SECRET_KEY_LEN: usize;
    /// Public key size in bytes.
    const PUBLIC_KEY_LEN: usize;
    /// Signature size in bytes.
    const SIGNATURE_LEN: usize;

    /// A parsed secret key, with whatever the scheme caches alongside it.
    type SigningKey;

    /// Derive a key pair from secret bytes (includes the constant-time `d * G`).
    fn keygen(secret: &[u8]) -> Self::SigningKey;
    /// The encoded public key.
    fn public_key(sk: &Self::SigningKey) -> Vec<u8>;
    /// Sign [`MESSAGE`]-like input with all-zero auxiliary data where the scheme takes any.
    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8>;
    /// Parse the public key and the signature from bytes, then verify.
    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool;
    /// Parse (decode and validate) a public key only.
    fn parse_public_key(pk: &[u8]) -> bool;
    /// Parse every `(public key, message, signature)` and batch-verify them; `None` if the
    /// implementation has no batch verification.
    fn verify_batch(_items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
        None
    }
}

/// `len` bytes of secret material from `seed`, masked so that every scheme accepts them as a
/// scalar (`top_mask` applies to the most significant byte, `big_endian` says where it is).
fn secret_bytes(seed: u64, len: usize, top_mask: u8, big_endian: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut counter = 0u32;
    while out.len() < len {
        let mut h = Sha512::new();
        h.update(seed.to_be_bytes());
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(len);
    let top = if big_endian { 0 } else { len - 1 };
    out[top] &= top_mask;
    out
}

/// secp256k1 BIP-340 through libsecp256k1 (Bitcoin Core's library, via `secp256k1-sys`): the
/// baseline every ratio is taken against.
///
/// Called through the C API on one context that is randomized once, as Bitcoin Core does. The
/// safe `rust-secp256k1` 0.33 functions re-randomize their global context with the secret key on
/// every keypair creation and every signature, which adds a second `k * G` to each call.
pub struct Secp256k1;

/// A libsecp256k1 keypair (secret key and cached public key).
#[derive(Clone, Copy)]
pub struct LibsecpKeypair(secp256k1::ffi::Keypair);

fn libsecp_ctx() -> *const secp256k1::ffi::Context {
    use std::sync::OnceLock;
    static CTX: OnceLock<secp256k1::Secp256k1<secp256k1::All>> = OnceLock::new();
    CTX.get_or_init(|| {
        let mut ctx = secp256k1::Secp256k1::new();
        ctx.seeded_randomize(&[0x42; 32]);
        ctx
    })
    .ctx()
    .as_ptr()
}

impl Scheme for Secp256k1 {
    const ID: &'static str = "secp256k1";
    const SCHEME: &'static str = "BIP-340";
    const IMPLEMENTATION: &'static str = "libsecp256k1 (C, `secp256k1-sys` 0.14)";
    const SECRET_KEY_LEN: usize = 32;
    const PUBLIC_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;
    type SigningKey = LibsecpKeypair;

    fn keygen(secret: &[u8]) -> Self::SigningKey {
        use secp256k1::ffi;
        assert_eq!(secret.len(), 32);
        // SAFETY: every pointer is valid for the duration of the call; the context is live
        // for the whole program.
        unsafe {
            let mut kp = ffi::Keypair::new();
            assert_eq!(
                ffi::secp256k1_keypair_create(libsecp_ctx(), &mut kp, secret.as_ptr()),
                1
            );
            LibsecpKeypair(kp)
        }
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        use secp256k1::ffi;
        let mut out = [0u8; 32];
        // SAFETY: as above; `sk.0` was filled by `secp256k1_keypair_create`.
        unsafe {
            let mut xonly = ffi::XOnlyPublicKey::new();
            let mut parity = 0;
            assert_eq!(
                ffi::secp256k1_keypair_xonly_pub(libsecp_ctx(), &mut xonly, &mut parity, &sk.0),
                1
            );
            assert_eq!(
                ffi::secp256k1_xonly_pubkey_serialize(libsecp_ctx(), out.as_mut_ptr(), &xonly),
                1
            );
        }
        out.to_vec()
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        use secp256k1::ffi;
        let aux = [0u8; 32];
        let mut sig = [0u8; 64];
        let extra = ffi::SchnorrSigExtraParams::new(None, aux.as_ptr().cast());
        // SAFETY: as above.
        unsafe {
            assert_eq!(
                ffi::secp256k1_schnorrsig_sign_custom(
                    libsecp_ctx(),
                    sig.as_mut_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    &sk.0,
                    &extra,
                ),
                1
            );
        }
        sig.to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        // Parsing and verification take no secret and no context randomization, so the safe
        // wrapper calls the same C functions directly.
        let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else {
            return false;
        };
        let Ok(pk) = secp256k1::XOnlyPublicKey::from_byte_array(pk) else {
            return false;
        };
        let sig = secp256k1::schnorr::Signature::from_byte_array(sig);
        secp256k1::schnorr::verify(&sig, msg, &pk).is_ok()
    }

    fn parse_public_key(pk: &[u8]) -> bool {
        <[u8; 32]>::try_from(pk)
            .is_ok_and(|pk| secp256k1::XOnlyPublicKey::from_byte_array(pk).is_ok())
    }
}

/// secp256k1 BIP-340 through RustCrypto `k256`: the same curve on a Rust implementation of the
/// same family as the other Rust rows.
pub struct Secp256k1K256;

impl Scheme for Secp256k1K256 {
    const ID: &'static str = "secp256k1 (k256)";
    const SCHEME: &'static str = "BIP-340";
    const IMPLEMENTATION: &'static str = "RustCrypto k256 0.14";
    const SECRET_KEY_LEN: usize = 32;
    const PUBLIC_KEY_LEN: usize = 32;
    const SIGNATURE_LEN: usize = 64;
    type SigningKey = k256::schnorr::SigningKey;

    fn keygen(secret: &[u8]) -> Self::SigningKey {
        k256::schnorr::SigningKey::from_slice(secret).expect("valid secret key")
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.verifying_key().to_bytes().to_vec()
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        sk.sign_raw(msg, &[0u8; 32])
            .expect("signing")
            .to_bytes()
            .to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Ok(vk), Ok(sig)) = (
            k256::schnorr::VerifyingKey::from_slice(pk),
            k256::schnorr::Signature::from_slice(sig),
        ) else {
            return false;
        };
        vk.verify_raw(msg, &sig).is_ok()
    }

    fn parse_public_key(pk: &[u8]) -> bool {
        k256::schnorr::VerifyingKey::from_slice(pk).is_ok()
    }
}

/// Calle's secp384k1 (`callebtc/secp384k1`).
pub struct Secp384k1;
/// Calle's secp512k1 (`callebtc/libsecp512k1`).
pub struct Secp512k1;
/// roasbeef's Finney-384.
pub struct Finney384;
/// roasbeef's Finney-512.
pub struct Finney512;

macro_rules! finney_like {
    ($ty:ident, $id:literal, $m:ident, $len:literal, $scheme:literal) => {
        impl Scheme for $ty {
            const ID: &'static str = $id;
            const SCHEME: &'static str = $scheme;
            const IMPLEMENTATION: &'static str = "this repository (finneycurves)";
            const SECRET_KEY_LEN: usize = $len;
            const PUBLIC_KEY_LEN: usize = $len;
            const SIGNATURE_LEN: usize = 2 * $len;
            type SigningKey = finneycurves::$m::schnorr::SigningKey;

            fn keygen(secret: &[u8]) -> Self::SigningKey {
                Self::SigningKey::from_slice(secret).expect("valid secret key")
            }

            fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
                sk.verifying_key().to_bytes().to_vec()
            }

            fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
                sk.sign_with_aux(msg, &[0u8; $len])
                    .expect("signing")
                    .to_bytes()
                    .to_vec()
            }

            fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                use finneycurves::$m::schnorr::{Signature, VerifyingKey};
                let (Ok(vk), Ok(sig)) = (VerifyingKey::from_slice(pk), Signature::from_slice(sig))
                else {
                    return false;
                };
                vk.verify(msg, &sig).is_ok()
            }

            fn parse_public_key(pk: &[u8]) -> bool {
                finneycurves::$m::schnorr::VerifyingKey::from_slice(pk).is_ok()
            }

            fn verify_batch(items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
                use finneycurves::$m::schnorr::{BatchItem, Signature, VerifyingKey, verify_batch};
                let mut parsed = Vec::with_capacity(items.len());
                for (pk, msg, sig) in items {
                    let (Ok(verifying_key), Ok(signature)) =
                        (VerifyingKey::from_slice(pk), Signature::from_slice(sig))
                    else {
                        return Some(false);
                    };
                    parsed.push(BatchItem {
                        verifying_key,
                        message: msg,
                        signature,
                    });
                }
                Some(verify_batch(&parsed, &[0u8; _]).is_ok())
            }
        }
    };
}

finney_like!(
    Secp384k1,
    "secp384k1",
    secp384k1,
    48,
    "BIP-340-style (SHA-384, `BIP0340-384/*` tags)"
);
finney_like!(
    Secp512k1,
    "secp512k1",
    secp512k1,
    64,
    "BIP-340-style (SHA-512, `BIP0340-512/*` tags)"
);
finney_like!(
    Finney384,
    "finney384",
    finney384,
    48,
    "BIP-340-style (SHA-384, `secp384k1/*` tags)"
);
finney_like!(
    Finney512,
    "finney512",
    finney512,
    64,
    "BIP-340-style (SHA-512, `secp512k1/*` tags)"
);

/// Brandon Black's bk383 (`bip-bk-curves`).
pub struct Bk383;
/// Brandon Black's bk511 (`bip-bk-curves`).
pub struct Bk511;

macro_rules! bk {
    ($ty:ident, $id:literal, $m:ident, $len:literal) => {
        impl Scheme for $ty {
            const ID: &'static str = $id;
            const SCHEME: &'static str =
                "bip-bk-schnorr (SHA-256 `expand_message_xmd`, parity bit)";
            const IMPLEMENTATION: &'static str = "this repository (finneycurves, `--features bk`)";
            const SECRET_KEY_LEN: usize = $len;
            const PUBLIC_KEY_LEN: usize = $len;
            const SIGNATURE_LEN: usize = 2 * $len;
            type SigningKey = finneycurves::$m::schnorr::SigningKey;

            fn keygen(secret: &[u8]) -> Self::SigningKey {
                Self::SigningKey::from_slice(secret).expect("valid secret key")
            }

            fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
                sk.verifying_key().to_bytes().to_vec()
            }

            fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
                sk.sign_with_aux(msg, &[0u8; 32])
                    .expect("signing")
                    .to_bytes()
                    .to_vec()
            }

            fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                use finneycurves::$m::schnorr::{Signature, VerifyingKey};
                let (Ok(vk), Ok(sig)) = (VerifyingKey::from_slice(pk), Signature::from_slice(sig))
                else {
                    return false;
                };
                vk.verify(msg, &sig).is_ok()
            }

            fn parse_public_key(pk: &[u8]) -> bool {
                finneycurves::$m::schnorr::VerifyingKey::from_slice(pk).is_ok()
            }

            fn verify_batch(items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
                use finneycurves::$m::schnorr::{BatchItem, Signature, VerifyingKey, verify_batch};
                let mut parsed = Vec::with_capacity(items.len());
                for (pk, msg, sig) in items {
                    let (Ok(verifying_key), Ok(signature)) =
                        (VerifyingKey::from_slice(pk), Signature::from_slice(sig))
                    else {
                        return Some(false);
                    };
                    parsed.push(BatchItem {
                        verifying_key,
                        message: msg,
                        signature,
                    });
                }
                Some(verify_batch(&parsed, &[0u8; _]).is_ok())
            }
        }
    };
}

bk!(Bk383, "bk383", bk383, 48);
bk!(Bk511, "bk511", bk511, 64);

/// BIP-340-style Schnorr over Decaf448 ([`decaf448`]) on this repository's fiat-crypto backend.
pub struct Decaf448;
/// The same scheme and algorithms on RustCrypto `ed448-goldilocks`'s field and point code.
pub struct Decaf448Goldilocks;

macro_rules! decaf {
    ($ty:ident, $id:literal, $backend:ty, $imp:literal) => {
        impl Scheme for $ty {
            const ID: &'static str = $id;
            const SCHEME: &'static str =
                "BIP-340-style Schnorr over Decaf448 (SHAKE256 tagged hashes; `docs/DECAF448_SCHNORR.md`)";
            const IMPLEMENTATION: &'static str = $imp;
            const SECRET_KEY_LEN: usize = decaf448::LEN;
            const PUBLIC_KEY_LEN: usize = decaf448::LEN;
            const SIGNATURE_LEN: usize = decaf448::SIG_LEN;
            type SigningKey = decaf448::SigningKey<$backend>;

            fn keygen(secret: &[u8]) -> Self::SigningKey {
                decaf448::SigningKey::from_bytes(secret.try_into().expect("56 bytes"))
                    .expect("valid secret key")
            }

            fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
                sk.public_key().to_vec()
            }

            fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
                sk.sign(msg, &[0u8; decaf448::AUX_LEN]).to_vec()
            }

            fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
                <&[u8; decaf448::LEN]>::try_from(pk)
                    .ok()
                    .and_then(decaf448::VerifyingKey::<$backend>::from_bytes)
                    .is_some_and(|vk| vk.verify(msg, sig))
            }

            fn parse_public_key(pk: &[u8]) -> bool {
                <&[u8; decaf448::LEN]>::try_from(pk)
                    .ok()
                    .and_then(decaf448::VerifyingKey::<$backend>::from_bytes)
                    .is_some()
            }

            fn verify_batch(items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
                let mut keys = Vec::with_capacity(items.len());
                for (pk, _, _) in items {
                    let Some(vk) = <&[u8; decaf448::LEN]>::try_from(*pk)
                        .ok()
                        .and_then(decaf448::VerifyingKey::<$backend>::from_bytes)
                    else {
                        return Some(false);
                    };
                    keys.push(vk);
                }
                let batch: Vec<_> = keys
                    .iter()
                    .zip(items)
                    .map(|(vk, (_, msg, sig))| (vk, *msg, *sig))
                    .collect();
                Some(decaf448::verify_batch(&batch, &[0u8; 32]))
            }
        }
    };
}

decaf!(
    Decaf448,
    "decaf448",
    decaf448::group::Fiat,
    "this repository (`compare/src/decaf448/`) on fiat-crypto `p448_solinas_64`"
);
decaf!(
    Decaf448Goldilocks,
    "decaf448 (goldilocks)",
    decaf448::group::Goldilocks,
    "this repository's algorithms (`compare/src/decaf448/`) on RustCrypto ed448-goldilocks field and point code"
);

/// Ed448 (RFC 8032) through RustCrypto `ed448-goldilocks`, as shipped.
pub struct Ed448;

impl Scheme for Ed448 {
    const ID: &'static str = "ed448";
    const SCHEME: &'static str = "Ed448 (RFC 8032, SHAKE256)";
    const IMPLEMENTATION: &'static str = "RustCrypto ed448-goldilocks 0.14.0-pre.15, as shipped";
    const SECRET_KEY_LEN: usize = 57;
    const PUBLIC_KEY_LEN: usize = 57;
    const SIGNATURE_LEN: usize = 114;
    type SigningKey = ed448_goldilocks::SigningKey;

    fn keygen(secret: &[u8]) -> Self::SigningKey {
        let mut sk = ed448_goldilocks::SecretKey::default();
        sk.copy_from_slice(secret);
        ed448_goldilocks::SigningKey::from(&sk)
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.verifying_key().to_bytes().to_vec()
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        sk.sign_raw(msg).to_bytes().to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        let (Ok(pk), Ok(sig)) = (<&[u8; 57]>::try_from(pk), <&[u8; 114]>::try_from(sig)) else {
            return false;
        };
        let Ok(vk) = ed448_goldilocks::VerifyingKey::from_bytes(pk) else {
            return false;
        };
        let sig = ed448_goldilocks::Signature::from_bytes(sig);
        vk.verify_raw(&sig, msg).is_ok()
    }

    fn parse_public_key(pk: &[u8]) -> bool {
        <&[u8; 57]>::try_from(pk)
            .is_ok_and(|pk| ed448_goldilocks::VerifyingKey::from_bytes(pk).is_ok())
    }
}

/// NIST P-521 ECDSA through RustCrypto `p521` (the Delving Bitcoin P-521 proposal's curve).
pub struct P521;

impl Scheme for P521 {
    const ID: &'static str = "p521";
    const SCHEME: &'static str = "ECDSA (RFC 6979 nonces, SHA-512), compressed SEC1 key";
    const IMPLEMENTATION: &'static str = "RustCrypto p521 0.14";
    const SECRET_KEY_LEN: usize = 66;
    const PUBLIC_KEY_LEN: usize = 67;
    const SIGNATURE_LEN: usize = 132;
    type SigningKey = p521::ecdsa::SigningKey;

    fn keygen(secret: &[u8]) -> Self::SigningKey {
        p521::ecdsa::SigningKey::from_slice(secret).expect("valid secret key")
    }

    fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
        sk.verifying_key().to_sec1_point(true).as_bytes().to_vec()
    }

    fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
        use p521::ecdsa::signature::Signer;
        let sig: p521::ecdsa::Signature = sk.sign(msg);
        sig.to_bytes().to_vec()
    }

    fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use p521::ecdsa::signature::Verifier;
        let (Ok(vk), Ok(sig)) = (
            p521::ecdsa::VerifyingKey::from_sec1_bytes(pk),
            p521::ecdsa::Signature::from_slice(sig),
        ) else {
            return false;
        };
        vk.verify(msg, &sig).is_ok()
    }

    fn parse_public_key(pk: &[u8]) -> bool {
        p521::ecdsa::VerifyingKey::from_sec1_bytes(pk).is_ok()
    }
}

/// The measured operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Parse a secret key and derive its public key (`d * G`, constant time).
    Keygen,
    /// Sign [`MESSAGE`].
    Sign,
    /// Parse the public key and the signature, then verify.
    Verify,
    /// Parse (decode and validate) the public key only.
    ParsePublicKey,
}

/// `n` distinct `(public key, message, signature)` triples.
type BatchInputs = Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>;

/// Object-safe view of a [`Scheme`], for iterating over all of them.
pub trait DynScheme {
    /// [`Scheme::ID`].
    fn id(&self) -> &'static str;
    /// [`Scheme::SCHEME`].
    fn scheme(&self) -> &'static str;
    /// [`Scheme::IMPLEMENTATION`].
    fn implementation(&self) -> &'static str;
    /// Secret key, public key and signature sizes.
    fn sizes(&self) -> (usize, usize, usize);
    /// A closure that performs `op` once on prepared inputs.
    fn prepare(&self, op: Op) -> Box<dyn FnMut()>;
    /// A closure that batch-verifies `n` signatures by `n` different keys, or `None` if the
    /// scheme's implementation has no batch verification.
    fn prepare_batch(&self, n: usize) -> Option<Box<dyn FnMut()>>;
    /// Sizes match the declared constants, signatures verify, and tampering is rejected.
    fn self_test(&self) -> Result<(), String>;
}

struct Wrap<S>(core::marker::PhantomData<S>);

impl<S: Scheme + 'static> Wrap<S> {
    fn secret(seed: u64) -> Vec<u8> {
        match S::ID {
            // Little-endian scalars below l ~ 2^446.
            "decaf448" | "decaf448 (goldilocks)" => {
                secret_bytes(seed, S::SECRET_KEY_LEN, 0x1f, false)
            }
            // An Ed448 secret key is a 57-byte seed, not a scalar.
            "ed448" => secret_bytes(seed, S::SECRET_KEY_LEN, 0xff, true),
            // 66 big-endian bytes below n ~ 2^521.
            "p521" => secret_bytes(seed, S::SECRET_KEY_LEN, 0x00, true),
            _ => secret_bytes(seed, S::SECRET_KEY_LEN, 0x3f, true),
        }
    }

    fn batch_inputs(n: usize) -> BatchInputs {
        (0..n)
            .map(|i| {
                let sk = S::keygen(&Self::secret(1000 + i as u64));
                let mut msg = MESSAGE.to_vec();
                msg[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let sig = S::sign(&sk, &msg);
                (S::public_key(&sk), msg, sig)
            })
            .collect()
    }

    fn run_batch(inputs: &BatchInputs) -> Option<bool> {
        let items: Vec<(&[u8], &[u8], &[u8])> = inputs
            .iter()
            .map(|(pk, msg, sig)| (pk.as_slice(), msg.as_slice(), sig.as_slice()))
            .collect();
        S::verify_batch(&items)
    }
}

impl<S: Scheme + 'static> DynScheme for Wrap<S>
where
    S::SigningKey: 'static,
{
    fn id(&self) -> &'static str {
        S::ID
    }

    fn scheme(&self) -> &'static str {
        S::SCHEME
    }

    fn implementation(&self) -> &'static str {
        S::IMPLEMENTATION
    }

    fn sizes(&self) -> (usize, usize, usize) {
        (S::SECRET_KEY_LEN, S::PUBLIC_KEY_LEN, S::SIGNATURE_LEN)
    }

    fn prepare(&self, op: Op) -> Box<dyn FnMut()> {
        let secret = Self::secret(1);
        let sk = S::keygen(&secret);
        let pk = S::public_key(&sk);
        let sig = S::sign(&sk, &MESSAGE);
        match op {
            Op::Keygen => Box::new(move || {
                std::hint::black_box(S::public_key(&S::keygen(std::hint::black_box(&secret))));
            }),
            Op::Sign => Box::new(move || {
                std::hint::black_box(S::sign(&sk, std::hint::black_box(&MESSAGE)));
            }),
            Op::Verify => Box::new(move || {
                assert!(S::verify(
                    std::hint::black_box(&pk),
                    std::hint::black_box(&MESSAGE),
                    std::hint::black_box(&sig)
                ));
            }),
            Op::ParsePublicKey => Box::new(move || {
                assert!(S::parse_public_key(std::hint::black_box(&pk)));
            }),
        }
    }

    fn prepare_batch(&self, n: usize) -> Option<Box<dyn FnMut()>> {
        let inputs = Self::batch_inputs(n);
        Self::run_batch(&inputs)?;
        Some(Box::new(move || {
            assert_eq!(Self::run_batch(std::hint::black_box(&inputs)), Some(true));
        }))
    }

    fn self_test(&self) -> Result<(), String> {
        for seed in 1..=4u64 {
            let secret = Self::secret(seed);
            if secret.len() != S::SECRET_KEY_LEN {
                return Err("secret key length".into());
            }
            let sk = S::keygen(&secret);
            let pk = S::public_key(&sk);
            if pk.len() != S::PUBLIC_KEY_LEN {
                return Err(format!("public key is {} bytes", pk.len()));
            }
            for msg in [&b""[..], &MESSAGE, &[7u8; 100]] {
                let sig = S::sign(&sk, msg);
                if sig.len() != S::SIGNATURE_LEN {
                    return Err(format!("signature is {} bytes", sig.len()));
                }
                if !S::verify(&pk, msg, &sig) {
                    return Err("valid signature rejected".into());
                }
                let mut bad = sig.clone();
                bad[S::SIGNATURE_LEN - 1] ^= 1;
                if S::verify(&pk, msg, &bad) {
                    return Err("tampered signature accepted".into());
                }
                if S::verify(&pk, b"other message", &sig) {
                    return Err("signature accepted for another message".into());
                }
            }
            if !S::parse_public_key(&pk) {
                return Err("public key does not parse".into());
            }
        }
        let mut inputs = Self::batch_inputs(9);
        match Self::run_batch(&inputs) {
            None => {}
            Some(false) => return Err("valid batch rejected".into()),
            Some(true) => {
                let last = inputs[6].2.len() - 1;
                inputs[6].2[last] ^= 1;
                if Self::run_batch(&inputs) != Some(false) {
                    return Err("batch with a tampered signature accepted".into());
                }
            }
        }
        Ok(())
    }
}

fn wrap<S: Scheme + 'static>() -> Box<dyn DynScheme> {
    Box::new(Wrap::<S>(core::marker::PhantomData))
}

/// Every candidate, in display order (by security level, then by proposal).
pub fn all() -> Vec<Box<dyn DynScheme>> {
    vec![
        wrap::<Secp256k1>(),
        wrap::<Secp256k1K256>(),
        wrap::<Secp384k1>(),
        wrap::<Finney384>(),
        wrap::<Bk383>(),
        wrap::<Decaf448>(),
        wrap::<Decaf448Goldilocks>(),
        wrap::<Ed448>(),
        wrap::<Secp512k1>(),
        wrap::<Finney512>(),
        wrap::<Bk511>(),
        wrap::<P521>(),
    ]
}

/// The `finneycurves` field backend this build uses (set with
/// `RUSTFLAGS='--cfg finneycurves_backend="..."'`).
pub const BACKEND: &str = if cfg!(finneycurves_backend = "fiat") {
    "fiat"
} else if cfg!(finneycurves_backend = "bigint") {
    "bigint"
} else if cfg!(any(
    finneycurves_backend = "solinas",
    target_pointer_width = "64"
)) {
    "solinas"
} else {
    "bigint"
};

#[cfg(test)]
mod tests {
    #[test]
    fn every_scheme_passes_its_self_test() {
        for s in super::all() {
            s.self_test().unwrap_or_else(|e| panic!("{}: {e}", s.id()));
        }
    }
}
