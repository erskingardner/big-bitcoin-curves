//! Minimal C FFI bindings to `rbitcoin-org/libbkcurves` (`bk383` and `bk511`).

#![allow(non_camel_case_types)]

use core::ffi::{c_int, c_uchar, c_uint, c_void};

pub const BK383_CONTEXT_NONE: c_uint = 1 << 0;
pub const BK383_EC_COMPRESSED: c_uint = (1 << 1) | (1 << 8);
pub const BK383_SCHNORRSIG_EXTRAPARAMS_MAGIC: [c_uchar; 4] = [0xb3, 0x83, 0xda, 0x6f];

pub const BK511_CONTEXT_NONE: c_uint = 1 << 0;
pub const BK511_EC_COMPRESSED: c_uint = (1 << 1) | (1 << 8);
pub const BK511_SCHNORRSIG_EXTRAPARAMS_MAGIC: [c_uchar; 4] = [0xb5, 0x11, 0xda, 0x6f];

#[repr(C)]
pub struct bk383_context {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct bk383_pubkey {
    pub data: [c_uchar; 96],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct bk383_keypair {
    pub data: [c_uchar; 144],
}

#[repr(C)]
pub struct bk383_schnorrsig_extraparams {
    pub magic: [c_uchar; 4],
    pub noncefp: *const c_void,
    pub ndata: *mut c_void,
}

#[repr(C)]
pub struct bk511_context {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct bk511_pubkey {
    pub data: [c_uchar; 128],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct bk511_keypair {
    pub data: [c_uchar; 192],
}

#[repr(C)]
pub struct bk511_schnorrsig_extraparams {
    pub magic: [c_uchar; 4],
    pub noncefp: *const c_void,
    pub ndata: *mut c_void,
}

unsafe extern "C" {
    pub fn bk383_context_create(flags: c_uint) -> *mut bk383_context;
    pub fn bk383_context_destroy(ctx: *mut bk383_context);
    pub fn bk383_context_randomize(ctx: *mut bk383_context, seed32: *const c_uchar) -> c_int;

    pub fn bk383_keypair_create(
        ctx: *const bk383_context,
        keypair: *mut bk383_keypair,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn bk383_keypair_pub(
        ctx: *const bk383_context,
        pubkey: *mut bk383_pubkey,
        keypair: *const bk383_keypair,
    ) -> c_int;

    pub fn bk383_ec_pubkey_parse(
        ctx: *const bk383_context,
        pubkey: *mut bk383_pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    pub fn bk383_ec_pubkey_serialize(
        ctx: *const bk383_context,
        output: *mut c_uchar,
        outputlen: *mut usize,
        pubkey: *const bk383_pubkey,
        flags: c_uint,
    ) -> c_int;

    pub fn bk383_schnorrsig_sign_custom(
        ctx: *const bk383_context,
        sig96: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        keypair: *const bk383_keypair,
        extraparams: *mut bk383_schnorrsig_extraparams,
    ) -> c_int;
    pub fn bk383_schnorrsig_verify(
        ctx: *const bk383_context,
        sig96: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const bk383_pubkey,
    ) -> c_int;

    pub fn bk511_context_create(flags: c_uint) -> *mut bk511_context;
    pub fn bk511_context_destroy(ctx: *mut bk511_context);
    pub fn bk511_context_randomize(ctx: *mut bk511_context, seed32: *const c_uchar) -> c_int;

    pub fn bk511_keypair_create(
        ctx: *const bk511_context,
        keypair: *mut bk511_keypair,
        seckey: *const c_uchar,
    ) -> c_int;
    pub fn bk511_keypair_pub(
        ctx: *const bk511_context,
        pubkey: *mut bk511_pubkey,
        keypair: *const bk511_keypair,
    ) -> c_int;

    pub fn bk511_ec_pubkey_parse(
        ctx: *const bk511_context,
        pubkey: *mut bk511_pubkey,
        input: *const c_uchar,
        inputlen: usize,
    ) -> c_int;
    pub fn bk511_ec_pubkey_serialize(
        ctx: *const bk511_context,
        output: *mut c_uchar,
        outputlen: *mut usize,
        pubkey: *const bk511_pubkey,
        flags: c_uint,
    ) -> c_int;

    pub fn bk511_schnorrsig_sign_custom(
        ctx: *const bk511_context,
        sig128: *mut c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        keypair: *const bk511_keypair,
        extraparams: *mut bk511_schnorrsig_extraparams,
    ) -> c_int;
    pub fn bk511_schnorrsig_verify(
        ctx: *const bk511_context,
        sig128: *const c_uchar,
        msg: *const c_uchar,
        msglen: usize,
        pubkey: *const bk511_pubkey,
    ) -> c_int;
}
