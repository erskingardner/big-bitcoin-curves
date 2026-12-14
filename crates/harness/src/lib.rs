//! One harness for every curve candidate: the same operations (derive a public key,
//! sign, parse-and-verify, parse public key, and batch verify), the same message,
//! and the same timing loop.
//!
//! [`Scheme`] is the common interface. Each candidate implements it with its own native
//! signature scheme, encodings, and canonical implementation where available:
//!
//! | id | curve | scheme | implementation |
//! |---|---|---|---|
//! | `secp256k1` | secp256k1 | BIP-340 | `libsecp256k1` (C, `secp256k1-sys`, baseline) |
//! | `secp256k1 (k256)` | secp256k1 | BIP-340 | RustCrypto `k256` (Rust) |
//! | `secp384k1 (C)`, `secp512k1 (C)` | Calle's curves | BIP-340-style, SHA-384/512 | `callebtc/secp384k1`, `callebtc/libsecp512k1` (C) |
//! | `secp384k1 (Rust)`, `secp512k1 (Rust)` | Calle's curves | BIP-340-style, SHA-384/512 | `finneycurves` (Rust) |
//! | `finney384`, `finney512` | roasbeef's curves | BIP-340-style, SHA-384/512 | `finneycurves` (Rust) |
//! | `bk383`, `bk511` | Brandon Black's curves | `bip-bk-schnorr` | `rbitcoin-org/libbkcurves` (C) |
//! | `decaf448` | Decaf448 (RFC 9496) | Schnorr (SHAKE256) | `erskingardner/bitcoin-decaf-rs` (Rust) |
//! | `ed448` | Ed448-Goldilocks | Ed448 (RFC 8032) | RustCrypto `ed448-goldilocks` (Rust) |
//! | `p521-schnorr` | NIST P-521 | BIP-340-style Schnorr (SHAKE256) | `erskingardner/p521-schnorr` (C) |
//! | `p521` | NIST P-521 | ECDSA (RFC 6979, SHA-512) | RustCrypto `p521` (Rust) |
//! | `shrincs (stateful, q=0)` | SHRINCS_B32 | Stateful hash-based (PQ) | `BlockstreamResearch/shrincs-cpp` (C++) |
//! | `shrincs (stateless)` | SHRINCS_B32 | Stateless hash-based (PQ) | `BlockstreamResearch/shrincs-cpp` (C++) |

use sha2::{Digest, Sha512};

/// The message every scheme signs: a 32-byte sighash-sized value.
pub const MESSAGE: [u8; 32] = [0x5a; 32];

/// The common interface: keys and signatures as bytes in each scheme's native encoding.
pub trait Scheme {
    /// Short identifier.
    const ID: &'static str;
    /// Signature scheme, as specified by the curve's proponents.
    const SCHEME: &'static str;
    /// Upstream library and language implementing the arithmetic used here.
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

#[cfg(feature = "baselines")]
mod baselines {
    use super::Scheme;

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
        const IMPLEMENTATION: &'static str = "libsecp256k1 (C, `secp256k1-sys`)";
        const SECRET_KEY_LEN: usize = 32;
        const PUBLIC_KEY_LEN: usize = 32;
        const SIGNATURE_LEN: usize = 64;
        type SigningKey = LibsecpKeypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            use secp256k1::ffi;
            assert_eq!(secret.len(), 32);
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
            unsafe {
                let mut xonly = ffi::XOnlyPublicKey::new();
                let mut parity = 0;
                assert_eq!(
                    ffi::secp256k1_keypair_xonly_pub(
                        libsecp_ctx(),
                        &mut xonly,
                        &mut parity,
                        &sk.0
                    ),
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

    /// secp256k1 BIP-340 through RustCrypto `k256`.
    pub struct Secp256k1K256;

    impl Scheme for Secp256k1K256 {
        const ID: &'static str = "secp256k1 (k256)";
        const SCHEME: &'static str = "BIP-340";
        const IMPLEMENTATION: &'static str = "RustCrypto `k256` 0.14 (Rust)";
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

    /// Ed448 (RFC 8032) through RustCrypto `ed448-goldilocks`, as shipped.
    pub struct Ed448;

    impl Scheme for Ed448 {
        const ID: &'static str = "ed448";
        const SCHEME: &'static str = "Ed448 (RFC 8032, SHAKE256)";
        const IMPLEMENTATION: &'static str = "RustCrypto `ed448-goldilocks` (Rust)";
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

    /// NIST P-521 ECDSA through `aws-lc-rs` (AWS-LC C + `s2n-bignum` assembly).
    pub struct P521;

    impl Scheme for P521 {
        const ID: &'static str = "p521 (ECDSA)";
        const SCHEME: &'static str = "ECDSA (SHA-512), uncompressed SEC1 key";
        const IMPLEMENTATION: &'static str = "AWS-LC `aws-lc-rs` (C + s2n-bignum asm)";
        const SECRET_KEY_LEN: usize = 66;
        const PUBLIC_KEY_LEN: usize = 133;
        const SIGNATURE_LEN: usize = 132;
        type SigningKey = aws_lc_rs::signature::EcdsaKeyPair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 66);
            // RFC 5915 ECPrivateKey DER without optional parameters/publicKey:
            // SEQUENCE (71) { INTEGER 1, OCTET STRING (66) <secret> }
            let mut der = [0u8; 73];
            der[..7].copy_from_slice(&[0x30, 0x47, 0x02, 0x01, 0x01, 0x04, 0x42]);
            der[7..].copy_from_slice(secret);
            aws_lc_rs::signature::EcdsaKeyPair::from_private_key_der(
                &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED_SIGNING,
                &der,
            )
            .expect("valid P-521 secret key")
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            use aws_lc_rs::signature::KeyPair;
            sk.public_key().as_ref().to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            sk.sign(&rng, msg).expect("signing").as_ref().to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            let key = aws_lc_rs::signature::UnparsedPublicKey::new(
                &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED,
                pk,
            );
            key.verify(msg, sig).is_ok()
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            // Verify the point decodes as a valid P-521 public key.
            aws_lc_rs::signature::ParsedPublicKey::new(
                &aws_lc_rs::signature::ECDSA_P521_SHA512_FIXED,
                pk,
            )
            .is_ok()
        }
    }
}

#[cfg(feature = "baselines")]
pub use baselines::{Ed448, P521, Secp256k1, Secp256k1K256};

#[cfg(feature = "calle-c")]
mod calle_c {
    use super::Scheme;
    use std::ptr;
    use std::sync::OnceLock;

    struct Ctx384(*mut calle_sys::secp384k1_context);
    unsafe impl Send for Ctx384 {}
    unsafe impl Sync for Ctx384 {}

    fn ctx384() -> *const calle_sys::secp384k1_context {
        static CTX: OnceLock<Ctx384> = OnceLock::new();
        CTX.get_or_init(|| unsafe {
            let ctx = calle_sys::secp384k1_context_create(calle_sys::SECP384K1_CONTEXT_NONE);
            assert!(!ctx.is_null());
            let seed = [0x42u8; 48];
            assert_eq!(calle_sys::secp384k1_context_randomize(ctx, seed.as_ptr()), 1);
            Ctx384(ctx)
        })
        .0
    }

    struct Ctx512(*mut calle_sys::secp512k1_context);
    unsafe impl Send for Ctx512 {}
    unsafe impl Sync for Ctx512 {}

    fn ctx512() -> *const calle_sys::secp512k1_context {
        static CTX: OnceLock<Ctx512> = OnceLock::new();
        CTX.get_or_init(|| unsafe {
            let ctx = calle_sys::secp512k1_context_create(calle_sys::SECP512K1_CONTEXT_NONE);
            assert!(!ctx.is_null());
            let seed = [0x42u8; 64];
            assert_eq!(calle_sys::secp512k1_context_randomize(ctx, seed.as_ptr()), 1);
            Ctx512(ctx)
        })
        .0
    }

    /// Calle's canonical `callebtc/secp384k1` (C).
    pub struct Secp384k1C;

    impl Scheme for Secp384k1C {
        const ID: &'static str = "secp384k1 (C)";
        const SCHEME: &'static str = "BIP-340-style (SHA-384, `BIP0340-384/*` tags)";
        const IMPLEMENTATION: &'static str = "`callebtc/secp384k1` (C)";
        const SECRET_KEY_LEN: usize = 48;
        const PUBLIC_KEY_LEN: usize = 48;
        const SIGNATURE_LEN: usize = 96;
        type SigningKey = calle_sys::secp384k1_keypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 48);
            let mut kp = calle_sys::secp384k1_keypair { data: [0; 144] };
            unsafe {
                assert_eq!(
                    calle_sys::secp384k1_keypair_create(ctx384(), &mut kp, secret.as_ptr()),
                    1
                );
            }
            kp
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut xonly = calle_sys::secp384k1_xonly_pubkey { data: [0; 96] };
            let mut parity = 0;
            let mut out = [0u8; 48];
            unsafe {
                assert_eq!(
                    calle_sys::secp384k1_keypair_xonly_pub(ctx384(), &mut xonly, &mut parity, sk),
                    1
                );
                assert_eq!(
                    calle_sys::secp384k1_xonly_pubkey_serialize(
                        ctx384(),
                        out.as_mut_ptr(),
                        &xonly
                    ),
                    1
                );
            }
            out.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = [0u8; 96];
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                assert_eq!(
                    calle_sys::secp384k1_schnorrsig_sign_custom(
                        ctx384(),
                        sig.as_mut_ptr(),
                        msg_ptr,
                        msg.len(),
                        sk,
                        ptr::null_mut(),
                    ),
                    1
                );
            }
            sig.to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != 48 || sig.len() != 96 {
                return false;
            }
            let mut xonly = calle_sys::secp384k1_xonly_pubkey { data: [0; 96] };
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                if calle_sys::secp384k1_xonly_pubkey_parse(ctx384(), &mut xonly, pk.as_ptr()) != 1 {
                    return false;
                }
                calle_sys::secp384k1_schnorrsig_verify(
                    ctx384(),
                    sig.as_ptr(),
                    msg_ptr,
                    msg.len(),
                    &xonly,
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            if pk.len() != 48 {
                return false;
            }
            let mut xonly = calle_sys::secp384k1_xonly_pubkey { data: [0; 96] };
            unsafe {
                calle_sys::secp384k1_xonly_pubkey_parse(ctx384(), &mut xonly, pk.as_ptr()) == 1
            }
        }
    }

    /// Calle's canonical `callebtc/libsecp512k1` (C).
    pub struct Secp512k1C;

    impl Scheme for Secp512k1C {
        const ID: &'static str = "secp512k1 (C)";
        const SCHEME: &'static str = "BIP-340-style (SHA-512, `BIP0340-512/*` tags)";
        const IMPLEMENTATION: &'static str = "`callebtc/libsecp512k1` (C)";
        const SECRET_KEY_LEN: usize = 64;
        const PUBLIC_KEY_LEN: usize = 64;
        const SIGNATURE_LEN: usize = 128;
        type SigningKey = calle_sys::secp512k1_keypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 64);
            let mut kp = calle_sys::secp512k1_keypair { data: [0; 192] };
            unsafe {
                assert_eq!(
                    calle_sys::secp512k1_keypair_create(ctx512(), &mut kp, secret.as_ptr()),
                    1
                );
            }
            kp
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut xonly = calle_sys::secp512k1_xonly_pubkey { data: [0; 128] };
            let mut parity = 0;
            let mut out = [0u8; 64];
            unsafe {
                assert_eq!(
                    calle_sys::secp512k1_keypair_xonly_pub(ctx512(), &mut xonly, &mut parity, sk),
                    1
                );
                assert_eq!(
                    calle_sys::secp512k1_xonly_pubkey_serialize(
                        ctx512(),
                        out.as_mut_ptr(),
                        &xonly
                    ),
                    1
                );
            }
            out.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = [0u8; 128];
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                assert_eq!(
                    calle_sys::secp512k1_schnorrsig_sign_custom(
                        ctx512(),
                        sig.as_mut_ptr(),
                        msg_ptr,
                        msg.len(),
                        sk,
                        ptr::null_mut(),
                    ),
                    1
                );
            }
            sig.to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != 64 || sig.len() != 128 {
                return false;
            }
            let mut xonly = calle_sys::secp512k1_xonly_pubkey { data: [0; 128] };
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                if calle_sys::secp512k1_xonly_pubkey_parse(ctx512(), &mut xonly, pk.as_ptr()) != 1 {
                    return false;
                }
                calle_sys::secp512k1_schnorrsig_verify(
                    ctx512(),
                    sig.as_ptr(),
                    msg_ptr,
                    msg.len(),
                    &xonly,
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            if pk.len() != 64 {
                return false;
            }
            let mut xonly = calle_sys::secp512k1_xonly_pubkey { data: [0; 128] };
            unsafe {
                calle_sys::secp512k1_xonly_pubkey_parse(ctx512(), &mut xonly, pk.as_ptr()) == 1
            }
        }
    }
}

#[cfg(feature = "calle-c")]
pub use calle_c::{Secp384k1C, Secp512k1C};

#[cfg(feature = "bk")]
mod bk_c {
    use super::Scheme;
    use std::ptr;
    use std::sync::OnceLock;

    struct Ctx383(*mut bkcurves_sys::bk383_context);
    unsafe impl Send for Ctx383 {}
    unsafe impl Sync for Ctx383 {}

    fn ctx383() -> *const bkcurves_sys::bk383_context {
        static CTX: OnceLock<Ctx383> = OnceLock::new();
        CTX.get_or_init(|| unsafe {
            let ctx = bkcurves_sys::bk383_context_create(bkcurves_sys::BK383_CONTEXT_NONE);
            assert!(!ctx.is_null());
            let seed = [0x42u8; 32];
            assert_eq!(bkcurves_sys::bk383_context_randomize(ctx, seed.as_ptr()), 1);
            Ctx383(ctx)
        })
        .0
    }

    struct Ctx511(*mut bkcurves_sys::bk511_context);
    unsafe impl Send for Ctx511 {}
    unsafe impl Sync for Ctx511 {}

    fn ctx511() -> *const bkcurves_sys::bk511_context {
        static CTX: OnceLock<Ctx511> = OnceLock::new();
        CTX.get_or_init(|| unsafe {
            let ctx = bkcurves_sys::bk511_context_create(bkcurves_sys::BK511_CONTEXT_NONE);
            assert!(!ctx.is_null());
            let seed = [0x42u8; 32];
            assert_eq!(bkcurves_sys::bk511_context_randomize(ctx, seed.as_ptr()), 1);
            Ctx511(ctx)
        })
        .0
    }

    /// Brandon Black's canonical `rbitcoin-org/libbkcurves` (`bk383`, C).
    pub struct Bk383;

    impl Scheme for Bk383 {
        const ID: &'static str = "bk383";
        const SCHEME: &'static str = "bip-bk-schnorr (paired SHA-256, parity bit)";
        const IMPLEMENTATION: &'static str = "`rbitcoin-org/libbkcurves` (C)";
        const SECRET_KEY_LEN: usize = 48;
        const PUBLIC_KEY_LEN: usize = 48;
        const SIGNATURE_LEN: usize = 96;
        type SigningKey = bkcurves_sys::bk383_keypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 48);
            let mut kp = bkcurves_sys::bk383_keypair { data: [0; 144] };
            unsafe {
                assert_eq!(
                    bkcurves_sys::bk383_keypair_create(ctx383(), &mut kp, secret.as_ptr()),
                    1
                );
            }
            kp
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut pk = bkcurves_sys::bk383_pubkey { data: [0; 96] };
            let mut out = [0u8; 48];
            let mut out_len = out.len();
            unsafe {
                assert_eq!(bkcurves_sys::bk383_keypair_pub(ctx383(), &mut pk, sk), 1);
                assert_eq!(
                    bkcurves_sys::bk383_ec_pubkey_serialize(
                        ctx383(),
                        out.as_mut_ptr(),
                        &mut out_len,
                        &pk,
                        bkcurves_sys::BK383_EC_COMPRESSED,
                    ),
                    1
                );
            }
            assert_eq!(out_len, 48);
            out.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = [0u8; 96];
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                assert_eq!(
                    bkcurves_sys::bk383_schnorrsig_sign_custom(
                        ctx383(),
                        sig.as_mut_ptr(),
                        msg_ptr,
                        msg.len(),
                        sk,
                        ptr::null_mut(),
                    ),
                    1
                );
            }
            sig.to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != 48 || sig.len() != 96 {
                return false;
            }
            let mut parsed = bkcurves_sys::bk383_pubkey { data: [0; 96] };
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                if bkcurves_sys::bk383_ec_pubkey_parse(ctx383(), &mut parsed, pk.as_ptr(), pk.len())
                    != 1
                {
                    return false;
                }
                bkcurves_sys::bk383_schnorrsig_verify(
                    ctx383(),
                    sig.as_ptr(),
                    msg_ptr,
                    msg.len(),
                    &parsed,
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            if pk.len() != 48 {
                return false;
            }
            let mut parsed = bkcurves_sys::bk383_pubkey { data: [0; 96] };
            unsafe {
                bkcurves_sys::bk383_ec_pubkey_parse(ctx383(), &mut parsed, pk.as_ptr(), pk.len())
                    == 1
            }
        }
    }

    /// Brandon Black's canonical `rbitcoin-org/libbkcurves` (`bk511`, C).
    pub struct Bk511;

    impl Scheme for Bk511 {
        const ID: &'static str = "bk511";
        const SCHEME: &'static str = "bip-bk-schnorr (paired SHA-256, parity bit)";
        const IMPLEMENTATION: &'static str = "`rbitcoin-org/libbkcurves` (C)";
        const SECRET_KEY_LEN: usize = 64;
        const PUBLIC_KEY_LEN: usize = 64;
        const SIGNATURE_LEN: usize = 128;
        type SigningKey = bkcurves_sys::bk511_keypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 64);
            let mut kp = bkcurves_sys::bk511_keypair { data: [0; 192] };
            unsafe {
                assert_eq!(
                    bkcurves_sys::bk511_keypair_create(ctx511(), &mut kp, secret.as_ptr()),
                    1
                );
            }
            kp
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut pk = bkcurves_sys::bk511_pubkey { data: [0; 128] };
            let mut out = [0u8; 64];
            let mut out_len = out.len();
            unsafe {
                assert_eq!(bkcurves_sys::bk511_keypair_pub(ctx511(), &mut pk, sk), 1);
                assert_eq!(
                    bkcurves_sys::bk511_ec_pubkey_serialize(
                        ctx511(),
                        out.as_mut_ptr(),
                        &mut out_len,
                        &pk,
                        bkcurves_sys::BK511_EC_COMPRESSED,
                    ),
                    1
                );
            }
            assert_eq!(out_len, 64);
            out.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = [0u8; 128];
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                assert_eq!(
                    bkcurves_sys::bk511_schnorrsig_sign_custom(
                        ctx511(),
                        sig.as_mut_ptr(),
                        msg_ptr,
                        msg.len(),
                        sk,
                        ptr::null_mut(),
                    ),
                    1
                );
            }
            sig.to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != 64 || sig.len() != 128 {
                return false;
            }
            let mut parsed = bkcurves_sys::bk511_pubkey { data: [0; 128] };
            let msg_ptr = if msg.is_empty() { ptr::null() } else { msg.as_ptr() };
            unsafe {
                if bkcurves_sys::bk511_ec_pubkey_parse(ctx511(), &mut parsed, pk.as_ptr(), pk.len())
                    != 1
                {
                    return false;
                }
                bkcurves_sys::bk511_schnorrsig_verify(
                    ctx511(),
                    sig.as_ptr(),
                    msg_ptr,
                    msg.len(),
                    &parsed,
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            if pk.len() != 64 {
                return false;
            }
            let mut parsed = bkcurves_sys::bk511_pubkey { data: [0; 128] };
            unsafe {
                bkcurves_sys::bk511_ec_pubkey_parse(ctx511(), &mut parsed, pk.as_ptr(), pk.len())
                    == 1
            }
        }
    }
}

#[cfg(feature = "bk")]
pub use bk_c::{Bk383, Bk511};

/// Calle's secp384k1 in pure Rust (`crates/finneycurves`).
pub struct Secp384k1Rust;
/// Calle's secp512k1 in pure Rust (`crates/finneycurves`).
pub struct Secp512k1Rust;
/// roasbeef's Finney-384 in pure Rust (`crates/finneycurves`).
#[cfg(feature = "finney")]
pub struct Finney384;
/// roasbeef's Finney-512 in pure Rust (`crates/finneycurves`).
#[cfg(feature = "finney")]
pub struct Finney512;

macro_rules! finney_like {
    ($ty:ident, $id:literal, $m:ident, $len:literal, $scheme:literal) => {
        impl Scheme for $ty {
            const ID: &'static str = $id;
            const SCHEME: &'static str = $scheme;
            const IMPLEMENTATION: &'static str = "`finneycurves` (Rust)";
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
    Secp384k1Rust,
    "secp384k1 (Rust)",
    secp384k1,
    48,
    "BIP-340-style (SHA-384, `BIP0340-384/*` tags)"
);
finney_like!(
    Secp512k1Rust,
    "secp512k1 (Rust)",
    secp512k1,
    64,
    "BIP-340-style (SHA-512, `BIP0340-512/*` tags)"
);
#[cfg(feature = "finney")]
finney_like!(
    Finney384,
    "finney384",
    finney384,
    48,
    "BIP-340-style (SHA-384, `secp384k1/*` tags)"
);
#[cfg(feature = "finney")]
finney_like!(
    Finney512,
    "finney512",
    finney512,
    64,
    "BIP-340-style (SHA-512, `secp512k1/*` tags)"
);

#[cfg(feature = "decaf")]
mod decaf_canonical {
    use super::Scheme;
    use bitcoin_decaf::rand_core::{TryCryptoRng, TryRng};
    use core::convert::Infallible;

    /// Deterministic PRNG for reproducible batch-verification benchmarks.
    struct BenchRng(u64);

    impl BenchRng {
        fn next_word(&mut self) -> u64 {
            // SplitMix64 for fast, deterministic non-zero batch weights in benchmarks.
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    impl TryRng for BenchRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.next_word() as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(self.next_word())
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in dst.chunks_mut(8) {
                let bytes = self.next_word().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl TryCryptoRng for BenchRng {}

    /// Canonical Decaf448 Schnorr (`erskingardner/bitcoin-decaf-rs`).
    pub struct Decaf448;

    impl Scheme for Decaf448 {
        const ID: &'static str = "decaf448";
        const SCHEME: &'static str = "Schnorr over Decaf448 (SHAKE256)";
        const IMPLEMENTATION: &'static str = "`erskingardner/bitcoin-decaf-rs` (Rust)";
        const SECRET_KEY_LEN: usize = bitcoin_decaf::KEY_LEN;
        const PUBLIC_KEY_LEN: usize = bitcoin_decaf::KEY_LEN;
        const SIGNATURE_LEN: usize = bitcoin_decaf::SIGNATURE_LEN;
        type SigningKey = bitcoin_decaf::SigningKey;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            bitcoin_decaf::SigningKey::from_bytes(secret).expect("valid secret key")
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
            let (Ok(vk), Ok(sig)) = (
                bitcoin_decaf::VerifyingKey::from_bytes(pk),
                bitcoin_decaf::Signature::from_bytes(sig),
            ) else {
                return false;
            };
            vk.verify(msg, &sig).is_ok()
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            bitcoin_decaf::VerifyingKey::from_bytes(pk).is_ok()
        }

        fn verify_batch(items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
            let mut parsed = Vec::with_capacity(items.len());
            for (pk, msg, sig) in items {
                let (Ok(vk), Ok(sig)) = (
                    bitcoin_decaf::VerifyingKey::from_bytes(pk),
                    bitcoin_decaf::Signature::from_bytes(sig),
                ) else {
                    return Some(false);
                };
                parsed.push((vk, *msg, sig));
            }
            let batch: Vec<bitcoin_decaf::BatchItem<'_>> = parsed
                .iter()
                .map(|(vk, msg, sig)| bitcoin_decaf::BatchItem {
                    key: vk,
                    message: msg,
                    signature: sig,
                })
                .collect();
            let mut rng = BenchRng(0x4242_4242_4242_4242);
            Some(bitcoin_decaf::verify_batch(&batch, &mut rng).is_ok())
        }
    }
}

#[cfg(feature = "decaf")]
pub use decaf_canonical::Decaf448;

#[cfg(feature = "p521-schnorr")]
mod p521_schnorr_c {
    use super::Scheme;
    use std::cell::RefCell;

    struct Ctx(*mut p521_schnorr_sys::p521_ctx_t);

    impl Drop for Ctx {
        fn drop(&mut self) {
            unsafe { p521_schnorr_sys::p521_ctx_destroy(self.0) };
        }
    }

    thread_local! {
        static CTX: RefCell<Ctx> = RefCell::new({
            let ctx = unsafe { p521_schnorr_sys::p521_ctx_create() };
            assert!(!ctx.is_null(), "p521_ctx_create failed");
            Ctx(ctx)
        });
    }

    fn with_ctx<R>(f: impl FnOnce(*mut p521_schnorr_sys::p521_ctx_t) -> R) -> R {
        CTX.with(|c| f(c.borrow().0))
    }

    /// NIST P-521 BIP-340-style Schnorr (`erskingardner/p521-schnorr`, C).
    pub struct P521Schnorr;

    impl Scheme for P521Schnorr {
        const ID: &'static str = "p521-schnorr";
        const SCHEME: &'static str = "BIP-340-style Schnorr over P-521 (SHAKE256, x-only)";
        const IMPLEMENTATION: &'static str = "`erskingardner/p521-schnorr` (C)";
        const SECRET_KEY_LEN: usize = p521_schnorr_sys::P521_SCALAR_SIZE;
        const PUBLIC_KEY_LEN: usize = p521_schnorr_sys::P521_XONLY_PUBKEY_SIZE;
        const SIGNATURE_LEN: usize = p521_schnorr_sys::P521_SIG_SIZE;
        type SigningKey = p521_schnorr_sys::p521_keypair_t;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), 66);
            let mut kp = p521_schnorr_sys::p521_keypair_t {
                seckey: [0; 66],
                pubkey: [0; 67],
            };
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_keypair_create(ctx, &mut kp, secret.as_ptr())
            });
            assert_eq!(rc, p521_schnorr_sys::P521_OK);
            kp
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut xonly_pk = [0u8; 66];
            let mut parity = 0;
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_keypair_xonly_pub(
                    ctx,
                    xonly_pk.as_mut_ptr(),
                    &mut parity,
                    sk,
                )
            });
            assert_eq!(rc, p521_schnorr_sys::P521_OK);
            xonly_pk.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = [0u8; 132];
            let aux = [0u8; p521_schnorr_sys::P521_AUX_RAND_SIZE];
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_schnorr_sign_keypair(
                    ctx,
                    sig.as_mut_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    sk,
                    aux.as_ptr(),
                )
            });
            assert_eq!(rc, p521_schnorr_sys::P521_OK);
            sig.to_vec()
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != 66 || sig.len() != 132 {
                return false;
            }
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_schnorr_verify(
                    ctx,
                    sig.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    pk.as_ptr(),
                )
            });
            rc == p521_schnorr_sys::P521_OK
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            if pk.len() != 66 {
                return false;
            }
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_xonly_pubkey_verify(ctx, pk.as_ptr())
            });
            rc == p521_schnorr_sys::P521_OK
        }

        fn verify_batch(items: &[(&[u8], &[u8], &[u8])]) -> Option<bool> {
            let mut sigs = Vec::with_capacity(items.len());
            let mut msgs = Vec::with_capacity(items.len());
            let mut msg_lens = Vec::with_capacity(items.len());
            let mut pks = Vec::with_capacity(items.len());
            for (pk, msg, sig) in items {
                if pk.len() != 66 || sig.len() != 132 {
                    return Some(false);
                }
                sigs.push(sig.as_ptr());
                msgs.push(msg.as_ptr());
                msg_lens.push(msg.len());
                pks.push(pk.as_ptr());
            }
            let rc = with_ctx(|ctx| unsafe {
                p521_schnorr_sys::p521_schnorr_batch_verify(
                    ctx,
                    items.len(),
                    sigs.as_ptr(),
                    msgs.as_ptr(),
                    msg_lens.as_ptr(),
                    pks.as_ptr(),
                )
            });
            Some(rc == p521_schnorr_sys::P521_OK)
        }
    }
}

#[cfg(feature = "p521-schnorr")]
pub use p521_schnorr_c::P521Schnorr;

#[cfg(feature = "shrincs")]
mod shrincs_cpp {
    use super::Scheme;

    pub struct ShrincsKeypair(*mut shrincs_sys::shrincs_keypair);

    impl Drop for ShrincsKeypair {
        fn drop(&mut self) {
            unsafe { shrincs_sys::shrincs_keypair_destroy(self.0) };
        }
    }

    /// Stateful SHRINCS (`SHRINCS_B32`, first spend `q = 0`) via `BlockstreamResearch/shrincs-cpp`.
    pub struct ShrincsStateful;

    impl Scheme for ShrincsStateful {
        const ID: &'static str = "shrincs (stateful, q=0)";
        const SCHEME: &'static str = "SHRINCS_B32 stateful (first spend q=0, hash-based PQ)";
        const IMPLEMENTATION: &'static str = "`BlockstreamResearch/shrincs-cpp` (C++)";
        const SECRET_KEY_LEN: usize = shrincs_sys::SHRINCS_SEED_LEN;
        const PUBLIC_KEY_LEN: usize = shrincs_sys::SHRINCS_PK_LEN;
        const SIGNATURE_LEN: usize = shrincs_sys::SHRINCS_SF_Q0_SIG_LEN;
        type SigningKey = ShrincsKeypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            assert_eq!(secret.len(), shrincs_sys::SHRINCS_SEED_LEN);
            let kp = unsafe { shrincs_sys::shrincs_keypair_from_seed(secret.as_ptr()) };
            assert!(!kp.is_null(), "shrincs_keypair_from_seed failed");
            ShrincsKeypair(kp)
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            let mut pk = [0u8; shrincs_sys::SHRINCS_PK_LEN];
            unsafe { shrincs_sys::shrincs_keypair_pubkey(sk.0, pk.as_mut_ptr()) };
            pk.to_vec()
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = vec![0u8; shrincs_sys::SHRINCS_SF_Q0_SIG_LEN];
            let mut len = 0usize;
            let ok = unsafe {
                shrincs_sys::shrincs_sign_stateful_q0(
                    sk.0,
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                    sig.len(),
                    &mut len,
                )
            };
            assert_eq!(ok, 1, "shrincs_sign_stateful_q0 failed");
            sig.truncate(len);
            sig
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != shrincs_sys::SHRINCS_PK_LEN {
                return false;
            }
            unsafe {
                shrincs_sys::shrincs_verify_stateful_c(
                    pk.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig.len(),
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            // A SHRINCS public key is `pk_seed || pk_root` (32 opaque bytes); no curve decoding.
            pk.len() == shrincs_sys::SHRINCS_PK_LEN
        }
    }

    /// Stateless SHRINCS (`SHRINCS_B32` fallback) via `BlockstreamResearch/shrincs-cpp`.
    pub struct ShrincsStateless;

    impl Scheme for ShrincsStateless {
        const ID: &'static str = "shrincs (stateless)";
        const SCHEME: &'static str = "SHRINCS_B32 stateless fallback (hash-based PQ)";
        const IMPLEMENTATION: &'static str = "`BlockstreamResearch/shrincs-cpp` (C++)";
        const SECRET_KEY_LEN: usize = shrincs_sys::SHRINCS_SEED_LEN;
        const PUBLIC_KEY_LEN: usize = shrincs_sys::SHRINCS_PK_LEN;
        const SIGNATURE_LEN: usize = shrincs_sys::SHRINCS_SL_SIG_LEN;
        type SigningKey = ShrincsKeypair;

        fn keygen(secret: &[u8]) -> Self::SigningKey {
            ShrincsStateful::keygen(secret)
        }

        fn public_key(sk: &Self::SigningKey) -> Vec<u8> {
            ShrincsStateful::public_key(sk)
        }

        fn sign(sk: &Self::SigningKey, msg: &[u8]) -> Vec<u8> {
            let mut sig = vec![0u8; shrincs_sys::SHRINCS_SL_SIG_LEN];
            let mut len = 0usize;
            let ok = unsafe {
                shrincs_sys::shrincs_sign_stateless_c(
                    sk.0,
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_mut_ptr(),
                    sig.len(),
                    &mut len,
                )
            };
            assert_eq!(ok, 1, "shrincs_sign_stateless_c failed");
            sig.truncate(len);
            sig
        }

        fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
            if pk.len() != shrincs_sys::SHRINCS_PK_LEN || sig.len() != shrincs_sys::SHRINCS_SL_SIG_LEN
            {
                return false;
            }
            unsafe {
                shrincs_sys::shrincs_verify_stateless_c(
                    pk.as_ptr(),
                    msg.as_ptr(),
                    msg.len(),
                    sig.as_ptr(),
                    sig.len(),
                ) == 1
            }
        }

        fn parse_public_key(pk: &[u8]) -> bool {
            pk.len() == shrincs_sys::SHRINCS_PK_LEN
        }
    }
}

#[cfg(feature = "shrincs")]
pub use shrincs_cpp::{ShrincsStateful, ShrincsStateless};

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
            "decaf448" => secret_bytes(seed, S::SECRET_KEY_LEN, 0x1f, false),
            // An Ed448 secret key is a 57-byte seed, not a scalar.
            "ed448" => secret_bytes(seed, S::SECRET_KEY_LEN, 0xff, true),
            // 66 big-endian bytes below n ~ 2^521.
            "p521 (ECDSA)" | "p521-schnorr" => secret_bytes(seed, S::SECRET_KEY_LEN, 0x00, true),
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
        if S::verify_batch(&[]).is_some() {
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
        }
        Ok(())
    }
}

fn wrap<S: Scheme + 'static>() -> Box<dyn DynScheme> {
    Box::new(Wrap::<S>(core::marker::PhantomData))
}

/// Every candidate, in display order (by security level, then by proposal).
pub fn all() -> Vec<Box<dyn DynScheme>> {
    let mut out: Vec<Box<dyn DynScheme>> = Vec::new();
    #[cfg(feature = "baselines")]
    {
        out.push(wrap::<Secp256k1>());
        out.push(wrap::<Secp256k1K256>());
    }
    #[cfg(feature = "calle-c")]
    out.push(wrap::<Secp384k1C>());
    out.push(wrap::<Secp384k1Rust>());
    #[cfg(feature = "finney")]
    out.push(wrap::<Finney384>());
    #[cfg(feature = "bk")]
    out.push(wrap::<Bk383>());
    #[cfg(feature = "decaf")]
    out.push(wrap::<Decaf448>());
    #[cfg(feature = "baselines")]
    out.push(wrap::<Ed448>());
    #[cfg(feature = "calle-c")]
    out.push(wrap::<Secp512k1C>());
    out.push(wrap::<Secp512k1Rust>());
    #[cfg(feature = "finney")]
    out.push(wrap::<Finney512>());
    #[cfg(feature = "bk")]
    out.push(wrap::<Bk511>());
    #[cfg(feature = "p521-schnorr")]
    out.push(wrap::<P521Schnorr>());
    #[cfg(feature = "baselines")]
    out.push(wrap::<P521>());
    #[cfg(feature = "shrincs")]
    {
        out.push(wrap::<ShrincsStateful>());
        out.push(wrap::<ShrincsStateless>());
    }
    out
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

    #[cfg(feature = "calle-c")]
    #[test]
    fn calle_c_and_rust_interoperate() {
        use super::{MESSAGE, Scheme, Secp384k1C, Secp384k1Rust, Secp512k1C, Secp512k1Rust};

        let sk384 = [0x11u8; 48];
        let c_sk = Secp384k1C::keygen(&sk384);
        let r_sk = Secp384k1Rust::keygen(&sk384);
        let c_pk = Secp384k1C::public_key(&c_sk);
        let r_pk = Secp384k1Rust::public_key(&r_sk);
        assert_eq!(c_pk, r_pk, "secp384k1 pubkey mismatch");
        let c_sig = Secp384k1C::sign(&c_sk, &MESSAGE);
        let r_sig = Secp384k1Rust::sign(&r_sk, &MESSAGE);
        assert_eq!(c_sig, r_sig, "secp384k1 deterministic sig mismatch");
        assert!(Secp384k1C::verify(&r_pk, &MESSAGE, &r_sig));
        assert!(Secp384k1Rust::verify(&c_pk, &MESSAGE, &c_sig));

        let sk512 = [0x22u8; 64];
        let c_sk = Secp512k1C::keygen(&sk512);
        let r_sk = Secp512k1Rust::keygen(&sk512);
        let c_pk = Secp512k1C::public_key(&c_sk);
        let r_pk = Secp512k1Rust::public_key(&r_sk);
        assert_eq!(c_pk, r_pk, "secp512k1 pubkey mismatch");
        let c_sig = Secp512k1C::sign(&c_sk, &MESSAGE);
        let r_sig = Secp512k1Rust::sign(&r_sk, &MESSAGE);
        assert_eq!(c_sig, r_sig, "secp512k1 deterministic sig mismatch");
        assert!(Secp512k1C::verify(&r_pk, &MESSAGE, &r_sig));
        assert!(Secp512k1Rust::verify(&c_pk, &MESSAGE, &c_sig));
    }
}
