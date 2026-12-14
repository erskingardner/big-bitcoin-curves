#include "shrincs.h"

#include <cstdint>
#include <cstring>
#include <vector>

struct shrincs_keypair {
    SHRINCS::PublicKey pk;
    SHRINCS::SecretKey sk;
    SHRINCS::State state;
};

extern "C" {

size_t shrincs_pk_len(void) {
    return static_cast<size_t>(2 * Parameters::N);
}

size_t shrincs_seed_len(void) {
    return static_cast<size_t>(3 * Parameters::N);
}

size_t shrincs_sf_q1_sig_len(void) {
    return static_cast<size_t>(Parameters::N + Parameters::WOTS_SIGN_LEN + Parameters::N);
}

size_t shrincs_sl_sig_len(void) {
    return static_cast<size_t>(Parameters::SL_SIZE);
}

shrincs_keypair* shrincs_keypair_from_seed(const uint8_t* seed48) {
    if (!seed48) return nullptr;
    auto* kp = new shrincs_keypair();
    SHRINCS::shrincs_restore(seed48, kp->pk, kp->sk, kp->state);
    kp->state.q = 0;
    kp->state.valid = true;
    return kp;
}

void shrincs_keypair_destroy(shrincs_keypair* kp) {
    delete kp;
}

void shrincs_keypair_pubkey(const shrincs_keypair* kp, uint8_t* out32) {
    if (!kp || !out32) return;
    std::memcpy(out32, kp->pk.seed.data(), Parameters::N);
    std::memcpy(out32 + Parameters::N, kp->pk.root.data(), Parameters::N);
}

// Signs at state q = 0 (first spend, 1-indexed q = 1) using a fresh copy of state
// so repeated benchmark calls measure consistent first-spend signing.
int shrincs_sign_stateful_q0(
    const shrincs_keypair* kp,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* sig_out,
    size_t sig_cap,
    size_t* sig_len_out
) {
    if (!kp || !sig_out || !sig_len_out) return 0;
    const size_t expected = static_cast<size_t>(Parameters::N + Parameters::WOTS_SIGN_LEN + Parameters::N);
    if (sig_cap < expected) return 0;

    std::vector<unsigned char> m(msg, msg + msg_len);
    SHRINCS::SecretKey sk = kp->sk;
    SHRINCS::State st;
    st.q = 0;
    st.valid = true;

    try {
        unsigned char* sig = SHRINCS::shrincs_sign_stateful(m, sk, st);
        if (!sig) return 0;
        std::memcpy(sig_out, sig, expected);
        delete[] sig;
        *sig_len_out = expected;
        return 1;
    } catch (...) {
        return 0;
    }
}

int shrincs_sign_stateless_c(
    const shrincs_keypair* kp,
    const uint8_t* msg,
    size_t msg_len,
    uint8_t* sig_out,
    size_t sig_cap,
    size_t* sig_len_out
) {
    if (!kp || !sig_out || !sig_len_out) return 0;
    const size_t expected = static_cast<size_t>(Parameters::SL_SIZE);
    if (sig_cap < expected) return 0;

    std::vector<unsigned char> m(msg, msg + msg_len);
    SHRINCS::SecretKey sk = kp->sk;

    try {
        unsigned char* sig = SHRINCS::shrincs_sign_stateless(m, sk);
        if (!sig) return 0;
        std::memcpy(sig_out, sig, expected);
        delete[] sig;
        *sig_len_out = expected;
        return 1;
    } catch (...) {
        return 0;
    }
}

int shrincs_verify_stateful_c(
    const uint8_t* pk32,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig,
    size_t sig_len
) {
    if (!pk32 || !sig) return 0;
    SHRINCS::PublicKey pk;
    std::memcpy(pk.seed.data(), pk32, Parameters::N);
    std::memcpy(pk.root.data(), pk32 + Parameters::N, Parameters::N);
    std::vector<unsigned char> m(msg, msg + msg_len);
    try {
        return SHRINCS::shrincs_verify_stateful(m, sig, static_cast<uint32_t>(sig_len), pk) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

int shrincs_verify_stateless_c(
    const uint8_t* pk32,
    const uint8_t* msg,
    size_t msg_len,
    const uint8_t* sig,
    size_t sig_len
) {
    if (!pk32 || !sig || sig_len != static_cast<size_t>(Parameters::SL_SIZE)) return 0;
    SHRINCS::PublicKey pk;
    std::memcpy(pk.seed.data(), pk32, Parameters::N);
    std::memcpy(pk.root.data(), pk32 + Parameters::N, Parameters::N);
    std::vector<unsigned char> m(msg, msg + msg_len);
    try {
        return SHRINCS::shrincs_verify_stateless(m, sig, pk) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

} // extern "C"
