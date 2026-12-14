//! Minimal C FFI bindings to `callebtc/secp384k1` and `callebtc/libsecp512k1`.

#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_uchar, c_uint, c_void};

pub const SECP384K1_CONTEXT_NONE: c_uint = 1 << 0;
pub const SECP512K1_CONTEXT_NONE: c_uint = 1 << 0;

#[repr(C)]
pub struct secp384k1_context {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct secp384k1_xonly_pubkey {
    pub data: [c_uchar; 96],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct secp384k1_keypair {
    pub data: [c_uchar; 144],
}

#[repr(C)]
pub struct secp384k1_schnorrsig_extraparams {
    pub magic: [c_uchar; 4],
    pub noncefp: *const c_void,
    pub ndata: *mut c_void,
}

#[repr(C)]
pub struct secp512k1_context {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct secp512k1_xonly_pubkey {
    pub data: [c_uchar; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct secp512k1_keypair {
    pub data: [c_uchar; 192],
}

#[repr(C)]
pub struct secp512k1_schnorrsig_extraparams {
    pub magic: [c_uchar; 4],
    pub noncefp: *const c_void,
    pub ndata: *mut c_void,
}

unsafe extern "C" {
    pub fn secp384k1_context_create(flags: c_uint) -> *mut secp384k1_context;
    pub fn secp384k1_context_destroy(ctx: *mut secp384k1_context);
    pub fn secp384k1_context_randomize(ctx: *mut secp384k1_context, seed48: *const c_uchar) -> c_int;

    pub fn secp384k1_keypair_create(
        ctx: *const secp384k1_context,
        keypair: *mut secp384k1_keypair,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn secp384k1_keypair_xonly_pub(
        ctx: *const secp384k1_context,
        pubkey: *mut secp384k1_xonly_pubkey,
        pk_parity: *mut c_int,
        keypair: *const secp384k1_keypair,
    ) -> c_int;

    pub fn secp384k1_xonly_pubkey_parse(
        ctx: *const secp384k1_context,
        pubkey: *mut secp384k1_xonly_pubkey,
        input48: *const c_uchar,
    ) -> c_int;
    pub fn secp384k1_xonly_pubkey_serialize(
        ctx: *const secp384k1_context,
        output48: *mut c_uchar,
        pubkey: *const secp384k1_xonly_pubkey,
    ) -> c_int;

    pub fn secp384k1_schnorrsig_sign_custom(
        ctx: *const secp384k1_context,
        sig96: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        keypair: *const secp384k1_keypair,
        extraparams: *mut secp384k1_schnorrsig_extraparams,
    ) -> c_int;
    pub fn secp384k1_schnorrsig_verify(
        ctx: *const secp384k1_context,
        sig96: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const secp384k1_xonly_pubkey,
    ) -> c_int;

    pub fn secp512k1_context_create(flags: c_uint) -> *mut secp512k1_context;
    pub fn secp512k1_context_destroy(ctx: *mut secp512k1_context);
    pub fn secp512k1_context_randomize(ctx: *mut secp512k1_context, seed64: *const c_uchar) -> c_int;

    pub fn secp512k1_keypair_create(
        ctx: *const secp512k1_context,
        keypair: *mut secp512k1_keypair,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn secp512k1_keypair_xonly_pub(
        ctx: *const secp512k1_context,
        pubkey: *mut secp512k1_xonly_pubkey,
        pk_parity: *mut c_int,
        keypair: *const secp512k1_keypair,
    ) -> c_int;

    pub fn secp512k1_xonly_pubkey_parse(
        ctx: *const secp512k1_context,
        pubkey: *mut secp512k1_xonly_pubkey,
        input64: *const c_uchar,
    ) -> c_int;
    pub fn secp512k1_xonly_pubkey_serialize(
        ctx: *const secp512k1_context,
        output64: *mut c_uchar,
        pubkey: *const secp512k1_xonly_pubkey,
    ) -> c_int;

    pub fn secp512k1_schnorrsig_sign_custom(
        ctx: *const secp512k1_context,
        sig128: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        keypair: *const secp512k1_keypair,
        extraparams: *mut secp512k1_schnorrsig_extraparams,
    ) -> c_int;
    pub fn secp512k1_schnorrsig_verify(
        ctx: *const secp512k1_context,
        sig128: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const secp512k1_xonly_pubkey,
    ) -> c_int;
}
