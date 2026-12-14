//! Minimal C FFI bindings to `erskingardner/p521-schnorr`.

#![allow(non_camel_case_types)]

use core::ffi::c_int;

pub const P521_SCALAR_SIZE: usize = 66;
pub const P521_XONLY_PUBKEY_SIZE: usize = 66;
pub const P521_PUBKEY_SIZE: usize = 67;
pub const P521_SIG_SIZE: usize = 132;
pub const P521_AUX_RAND_SIZE: usize = 32;

pub const P521_OK: c_int = 0;

#[repr(C)]
pub struct p521_ctx_t {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct p521_keypair_t {
    pub seckey: [u8; P521_SCALAR_SIZE],
    pub pubkey: [u8; P521_PUBKEY_SIZE],
}

unsafe extern "C" {
    #[link_name = "p521_ctx_create_abi3"]
    pub fn p521_ctx_create() -> *mut p521_ctx_t;
    #[link_name = "p521_ctx_destroy_abi3"]
    pub fn p521_ctx_destroy(ctx: *mut p521_ctx_t);

    #[link_name = "p521_keypair_create_abi3"]
    pub fn p521_keypair_create(
        ctx: *mut p521_ctx_t,
        keypair: *mut p521_keypair_t,
        seckey: *const u8,
    ) -> c_int;

    #[link_name = "p521_keypair_xonly_pub_abi3"]
    pub fn p521_keypair_xonly_pub(
        ctx: *mut p521_ctx_t,
        xonly_pk: *mut u8,
        y_parity: *mut c_int,
        keypair: *const p521_keypair_t,
    ) -> c_int;

    #[link_name = "p521_xonly_pubkey_verify_abi3"]
    pub fn p521_xonly_pubkey_verify(ctx: *mut p521_ctx_t, xonly_pk: *const u8) -> c_int;

    #[link_name = "p521_schnorr_sign_keypair_abi3"]
    pub fn p521_schnorr_sign_keypair(
        ctx: *mut p521_ctx_t,
        sig: *mut u8,
        msg: *const u8,
        msg_len: usize,
        keypair: *const p521_keypair_t,
        aux_rand: *const u8,
    ) -> c_int;

    #[link_name = "p521_schnorr_verify_abi3"]
    pub fn p521_schnorr_verify(
        ctx: *mut p521_ctx_t,
        sig: *const u8,
        msg: *const u8,
        msg_len: usize,
        xonly_pk: *const u8,
    ) -> c_int;

    #[link_name = "p521_schnorr_batch_verify_abi3"]
    pub fn p521_schnorr_batch_verify(
        ctx: *mut p521_ctx_t,
        count: usize,
        sigs: *const *const u8,
        msgs: *const *const u8,
        msg_lens: *const usize,
        xonly_pks: *const *const u8,
    ) -> c_int;
}
