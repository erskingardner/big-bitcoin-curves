//! Minimal C ABI bindings to `BlockstreamResearch/shrincs-cpp` (`SHRINCS_B32`).

#![allow(non_camel_case_types)]

use core::ffi::c_int;

/// `SHRINCS_B32` seed length (`3 * N = 48` bytes).
pub const SHRINCS_SEED_LEN: usize = 48;
/// `SHRINCS_B32` public key length (`2 * N = 32` bytes).
pub const SHRINCS_PK_LEN: usize = 32;
/// `SHRINCS_B32` stateful first-spend (`q = 0`) signature length (`324` bytes).
pub const SHRINCS_SF_Q0_SIG_LEN: usize = 324;
/// `SHRINCS_B32` stateless signature length (`3680` bytes).
pub const SHRINCS_SL_SIG_LEN: usize = 3680;

#[repr(C)]
pub struct shrincs_keypair {
    _private: [u8; 0],
}

unsafe extern "C" {
    pub fn shrincs_pk_len() -> usize;
    pub fn shrincs_seed_len() -> usize;
    pub fn shrincs_sf_q1_sig_len() -> usize;
    pub fn shrincs_sl_sig_len() -> usize;

    pub fn shrincs_keypair_from_seed(seed48: *const u8) -> *mut shrincs_keypair;
    pub fn shrincs_keypair_destroy(kp: *mut shrincs_keypair);
    pub fn shrincs_keypair_pubkey(kp: *const shrincs_keypair, out32: *mut u8);

    pub fn shrincs_sign_stateful_q0(
        kp: *const shrincs_keypair,
        msg: *const u8,
        msg_len: usize,
        sig_out: *mut u8,
        sig_cap: usize,
        sig_len_out: *mut usize,
    ) -> c_int;

    pub fn shrincs_sign_stateless_c(
        kp: *const shrincs_keypair,
        msg: *const u8,
        msg_len: usize,
        sig_out: *mut u8,
        sig_cap: usize,
        sig_len_out: *mut usize,
    ) -> c_int;

    pub fn shrincs_verify_stateful_c(
        pk32: *const u8,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> c_int;

    pub fn shrincs_verify_stateless_c(
        pk32: *const u8,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> c_int;
}
