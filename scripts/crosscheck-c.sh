#!/usr/bin/env bash
# Black-box cross-implementation equivalence check between finneycurves-rs
# (default JSON test vectors `vectors/secp384k1*_v1.json` and
# `vectors/secp512k1*_v1.json`) and the upstream C reference libraries:
#   - `github.com/callebtc/secp384k1`
#   - `github.com/callebtc/libsecp512k1`
#
# Clones and compiles both upstream C libraries in an isolated temporary
# directory outside this repository and links a thin C ABI wrapper strictly
# against their public `include/secp{384,512}k1*.h` headers — without
# reading, modifying, or vendoring upstream implementation source.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECP384K1_REV="${SECP384K1_C_REV:-5ec157929d09afa74906572a656eaaa05d9553a0}"
SECP512K1_REV="${SECP512K1_C_REV:-640118faa3d8931f16cd09d5de92882bbd5c8466}"

VEC384="${ROOT_DIR}/vectors/secp384k1_v1.json"
VEC512="${ROOT_DIR}/vectors/secp512k1_v1.json"
PROTO384="${ROOT_DIR}/vectors/secp384k1_protocols_v1.json"
PROTO512="${ROOT_DIR}/vectors/secp512k1_protocols_v1.json"

if [[ ! -f "${VEC384}" || ! -f "${VEC512}" || ! -f "${PROTO384}" || ! -f "${PROTO512}" ]]; then
    echo "ERROR: secp384k1 / secp512k1 vector files missing; run 'cargo run --release --example gen_vectors' first." >&2
    exit 1
fi

for tool in git cmake cc python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "ERROR: required tool '$tool' not found in PATH." >&2
        exit 1
    fi
done

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

clone_at_rev() {
    local url="$1"
    local rev="$2"
    local dest="$3"
    git init -q "$dest"
    git -C "$dest" remote add origin "$url"
    git -C "$dest" fetch -q --depth 1 origin "$rev"
    git -C "$dest" checkout -q FETCH_HEAD
}

echo "Fetching callebtc/secp384k1 @ ${SECP384K1_REV} ..." >&2
clone_at_rev "https://github.com/callebtc/secp384k1.git" "${SECP384K1_REV}" "${TMP_DIR}/secp384k1"

echo "Fetching callebtc/libsecp512k1 @ ${SECP512K1_REV} ..." >&2
clone_at_rev "https://github.com/callebtc/libsecp512k1.git" "${SECP512K1_REV}" "${TMP_DIR}/libsecp512k1"

echo "Building libsecp384k1 (static PIC, public modules) ..." >&2
cmake -S "${TMP_DIR}/secp384k1" -B "${TMP_DIR}/build384" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DSECP384K1_ENABLE_MODULE_ECDH=ON \
    -DSECP384K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP384K1_ENABLE_MODULE_SCHNORRSIG=ON \
    -DSECP384K1_ENABLE_MODULE_MUSIG=ON \
    -DSECP384K1_ENABLE_MODULE_ELLSWIFT=ON \
    -DSECP384K1_ENABLE_MODULE_SILENTPAYMENTS=OFF \
    -DSECP384K1_BUILD_BENCHMARK=OFF \
    -DSECP384K1_BUILD_TESTS=OFF \
    -DSECP384K1_BUILD_EXHAUSTIVE_TESTS=OFF \
    -DSECP384K1_BUILD_CTIME_TESTS=OFF \
    -DSECP384K1_BUILD_EXAMPLES=OFF >/dev/null
cmake --build "${TMP_DIR}/build384" --parallel >/dev/null

echo "Building libsecp512k1 (static PIC, public modules) ..." >&2
cmake -S "${TMP_DIR}/libsecp512k1" -B "${TMP_DIR}/build512" \
    -DCMAKE_BUILD_TYPE=Release \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DSECP512K1_ENABLE_MODULE_ECDH=ON \
    -DSECP512K1_ENABLE_MODULE_EXTRAKEYS=ON \
    -DSECP512K1_ENABLE_MODULE_SCHNORRSIG=ON \
    -DSECP512K1_ENABLE_MODULE_MUSIG=ON \
    -DSECP512K1_ENABLE_MODULE_ELLSWIFT=ON \
    -DSECP512K1_ENABLE_MODULE_SILENTPAYMENTS=OFF \
    -DSECP512K1_BUILD_BENCHMARK=OFF \
    -DSECP512K1_BUILD_TESTS=OFF \
    -DSECP512K1_BUILD_EXHAUSTIVE_TESTS=OFF \
    -DSECP512K1_BUILD_CTIME_TESTS=OFF \
    -DSECP512K1_BUILD_EXAMPLES=OFF >/dev/null
cmake --build "${TMP_DIR}/build512" --parallel >/dev/null

# Parameterized flat-byte-array C shim built strictly against public `include/secp*k1*.h` headers.
cat > "${TMP_DIR}/shim_template.c" <<'EOF'
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if WIDTH_BITS == 384
#include <secp384k1.h>
#include <secp384k1_ecdh.h>
#include <secp384k1_ellswift.h>
#include <secp384k1_extrakeys.h>
#include <secp384k1_musig.h>
#include <secp384k1_schnorrsig.h>
#define L 48
#define PFX(name) secp384k1_##name
#define UPPER_PFX(name) SECP384K1_##name
#define SIGN_FIXED secp384k1_schnorrsig_sign48
#elif WIDTH_BITS == 512
#include <secp512k1.h>
#include <secp512k1_ecdh.h>
#include <secp512k1_ellswift.h>
#include <secp512k1_extrakeys.h>
#include <secp512k1_musig.h>
#include <secp512k1_schnorrsig.h>
#define L 64
#define PFX(name) secp512k1_##name
#define UPPER_PFX(name) SECP512K1_##name
#define SIGN_FIXED secp512k1_schnorrsig_sign64
#else
#error "Unsupported WIDTH_BITS"
#endif

static void noop_callback(const char *message, void *data) {
    (void)message;
    (void)data;
}

static PFX(context) *make_ctx(void) {
    PFX(context) *ctx = PFX(context_create)(UPPER_PFX(CONTEXT_NONE));
    PFX(context_set_illegal_callback)(ctx, noop_callback, NULL);
    PFX(context_set_error_callback)(ctx, noop_callback, NULL);
    return ctx;
}

static void serialize_xy(const PFX(context) *ctx, const PFX(pubkey) *pk, unsigned char *out_x, unsigned char *out_y) {
    unsigned char uncomp[1 + 2 * L];
    size_t outlen = sizeof(uncomp);
    PFX(ec_pubkey_serialize)(ctx, uncomp, &outlen, pk, UPPER_PFX(EC_UNCOMPRESSED));
    memcpy(out_x, uncomp + 1, L);
    memcpy(out_y, uncomp + 1 + L, L);
}

int shim_seckey_verify(const unsigned char *sk) {
    PFX(context) *ctx = make_ctx();
    int ok = PFX(ec_seckey_verify)(ctx, sk);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_scalar_negate(const unsigned char *a, unsigned char *out) {
    PFX(context) *ctx = make_ctx();
    memcpy(out, a, L);
    int ok = PFX(ec_seckey_negate)(ctx, out);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_scalar_add(const unsigned char *a, const unsigned char *b, unsigned char *out) {
    PFX(context) *ctx = make_ctx();
    memcpy(out, a, L);
    int ok = PFX(ec_seckey_tweak_add)(ctx, out, b);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_scalar_mul(const unsigned char *a, const unsigned char *b, unsigned char *out) {
    PFX(context) *ctx = make_ctx();
    memcpy(out, a, L);
    int ok = PFX(ec_seckey_tweak_mul)(ctx, out, b);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_pubkey_from_seckey(const unsigned char *sk, unsigned char *out_comp, unsigned char *out_x, unsigned char *out_y) {
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) pk;
    int ok = PFX(ec_pubkey_create)(ctx, &pk, sk);
    if (ok) {
        size_t clen = 1 + L;
        PFX(ec_pubkey_serialize)(ctx, out_comp, &clen, &pk, UPPER_PFX(EC_COMPRESSED));
        serialize_xy(ctx, &pk, out_x, out_y);
    }
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_parse_compressed(const unsigned char *comp, unsigned char *out_x, unsigned char *out_y) {
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) pk;
    int ok = PFX(ec_pubkey_parse)(ctx, &pk, comp, 1 + L);
    if (ok) {
        serialize_xy(ctx, &pk, out_x, out_y);
    }
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_parse_xonly(const unsigned char *xonly, unsigned char *out_x, unsigned char *out_y) {
    PFX(context) *ctx = make_ctx();
    PFX(xonly_pubkey) xpk;
    int ok = PFX(xonly_pubkey_parse)(ctx, &xpk, xonly);
    if (ok) {
        unsigned char zero_tweak[L];
        PFX(pubkey) full_pk;
        memset(zero_tweak, 0, L);
        ok = PFX(xonly_pubkey_tweak_add)(ctx, &full_pk, &xpk, zero_tweak);
        if (ok) {
            serialize_xy(ctx, &full_pk, out_x, out_y);
        }
    }
    PFX(context_destroy)(ctx);
    return ok;
}

/* Compute a * (p_scalar * G) + b * G; sets *is_inf = 1 if result is point at infinity. */
int shim_lincomb(
    const unsigned char *p_scalar,
    const unsigned char *a_scalar,
    const unsigned char *b_scalar,
    int *is_inf,
    unsigned char *out_x,
    unsigned char *out_y
) {
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) term1, term2, sum;
    int has1 = 0, has2 = 0;

    if (PFX(ec_seckey_verify)(ctx, p_scalar) && PFX(ec_seckey_verify)(ctx, a_scalar)) {
        if (!PFX(ec_pubkey_create)(ctx, &term1, p_scalar) ||
            !PFX(ec_pubkey_tweak_mul)(ctx, &term1, a_scalar)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
        has1 = 1;
    }
    if (PFX(ec_seckey_verify)(ctx, b_scalar)) {
        if (!PFX(ec_pubkey_create)(ctx, &term2, b_scalar)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
        has2 = 1;
    }

    if (!has1 && !has2) {
        *is_inf = 1;
    } else if (has1 && !has2) {
        *is_inf = 0;
        serialize_xy(ctx, &term1, out_x, out_y);
    } else if (!has1 && has2) {
        *is_inf = 0;
        serialize_xy(ctx, &term2, out_x, out_y);
    } else {
        const PFX(pubkey) *ins[2];
        ins[0] = &term1;
        ins[1] = &term2;
        if (PFX(ec_pubkey_combine)(ctx, &sum, ins, 2)) {
            *is_inf = 0;
            serialize_xy(ctx, &sum, out_x, out_y);
        } else {
            *is_inf = 1;
        }
    }
    PFX(context_destroy)(ctx);
    return 1;
}

int shim_schnorr_sign(
    const unsigned char *sk,
    const unsigned char *msg,
    size_t msglen,
    const unsigned char *aux,
    int has_aux,
    unsigned char *out_xonly_pk,
    unsigned char *out_sig,
    int *fixed_matched
) {
    PFX(context) *ctx = make_ctx();
    PFX(keypair) kp;
    PFX(xonly_pubkey) xpk;
    if (!PFX(keypair_create)(ctx, &kp, sk)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    PFX(keypair_xonly_pub)(ctx, &xpk, NULL, &kp);
    PFX(xonly_pubkey_serialize)(ctx, out_xonly_pk, &xpk);

    unsigned char aux_buf[L];
    if (has_aux) {
        memcpy(aux_buf, aux, L);
    }
    PFX(schnorrsig_extraparams) extra = UPPER_PFX(SCHNORRSIG_EXTRAPARAMS_INIT);
    extra.ndata = has_aux ? (void *)aux_buf : NULL;
    const unsigned char *msg_ptr = (msglen == 0) ? NULL : msg;
    int ok = PFX(schnorrsig_sign_custom)(ctx, out_sig, msg_ptr, msglen, &kp, &extra);

    *fixed_matched = 1;
    if (ok && msglen == L) {
        unsigned char sig_fixed[2 * L];
        int ok2 = SIGN_FIXED(ctx, sig_fixed, msg, &kp, has_aux ? aux_buf : NULL);
        *fixed_matched = (ok2 == 1 && memcmp(out_sig, sig_fixed, 2 * L) == 0) ? 1 : 0;
    }
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_schnorr_verify(const unsigned char *xonly_pk, const unsigned char *msg, size_t msglen, const unsigned char *sig) {
    PFX(context) *ctx = make_ctx();
    PFX(xonly_pubkey) xpk;
    if (!PFX(xonly_pubkey_parse)(ctx, &xpk, xonly_pk)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    const unsigned char *msg_ptr = (msglen == 0) ? NULL : msg;
    int ok = PFX(schnorrsig_verify)(ctx, sig, msg_ptr, msglen, &xpk);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_xonly_tweak_and_sign(
    const unsigned char *base_sk,
    const unsigned char *base_xonly,
    const unsigned char *tweak,
    const unsigned char *msg,
    size_t msglen,
    unsigned char *out_tweaked_xonly,
    int *out_parity,
    int *out_check_ok,
    unsigned char *out_sig
) {
    PFX(context) *ctx = make_ctx();
    PFX(xonly_pubkey) base_xpk, tw_xpk;
    PFX(pubkey) tw_pk;
    PFX(keypair) kp;

    if (!PFX(xonly_pubkey_parse)(ctx, &base_xpk, base_xonly) ||
        !PFX(xonly_pubkey_tweak_add)(ctx, &tw_pk, &base_xpk, tweak) ||
        !PFX(xonly_pubkey_from_pubkey)(ctx, &tw_xpk, out_parity, &tw_pk)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    PFX(xonly_pubkey_serialize)(ctx, out_tweaked_xonly, &tw_xpk);
    *out_check_ok = PFX(xonly_pubkey_tweak_add_check)(ctx, out_tweaked_xonly, *out_parity, &base_xpk, tweak);

    if (!PFX(keypair_create)(ctx, &kp, base_sk) ||
        !PFX(keypair_xonly_tweak_add)(ctx, &kp, tweak)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    PFX(schnorrsig_extraparams) extra = UPPER_PFX(SCHNORRSIG_EXTRAPARAMS_INIT);
    const unsigned char *msg_ptr = (msglen == 0) ? NULL : msg;
    int ok = PFX(schnorrsig_sign_custom)(ctx, out_sig, msg_ptr, msglen, &kp, &extra);
    PFX(context_destroy)(ctx);
    return ok;
}

static int raw_ecdh_copy_xy(unsigned char *output, const unsigned char *x, const unsigned char *y, void *data) {
    (void)data;
    memcpy(output, x, L);
    memcpy(output + L, y, L);
    return 1;
}

int shim_ecdh(
    const unsigned char *sk,
    const unsigned char *peer_comp,
    unsigned char *out_x,
    unsigned char *out_y,
    unsigned char *out_kdf
) {
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) peer;
    unsigned char xy[2 * L];
    if (!PFX(ec_pubkey_parse)(ctx, &peer, peer_comp, 1 + L)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    int ok1 = PFX(ecdh)(ctx, xy, &peer, sk, raw_ecdh_copy_xy, NULL);
    int ok2 = PFX(ecdh)(ctx, out_kdf, &peer, sk, NULL, NULL);
    memcpy(out_x, xy, L);
    memcpy(out_y, xy + L, L);
    PFX(context_destroy)(ctx);
    return ok1 && ok2;
}

int shim_ellswift_decode(const unsigned char *ell, unsigned char *out_xonly) {
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) pk;
    PFX(xonly_pubkey) xpk;
    int ok = PFX(ellswift_decode)(ctx, &pk, ell) &&
             PFX(xonly_pubkey_from_pubkey)(ctx, &xpk, NULL, &pk) &&
             PFX(xonly_pubkey_serialize)(ctx, out_xonly, &xpk);
    PFX(context_destroy)(ctx);
    return ok;
}

int shim_ellswift_create_and_xdh(
    const unsigned char *alice_sk,
    const unsigned char *alice_aux,
    const unsigned char *alice_ell,
    const unsigned char *bob_sk,
    const unsigned char *bob_ell,
    unsigned char *out_c_created_xonly,
    unsigned char *out_xdh_init,
    unsigned char *out_xdh_resp
) {
    PFX(context) *ctx = make_ctx();
    unsigned char c_ell[2 * L];
    PFX(pubkey) pk;
    PFX(xonly_pubkey) xpk;

    if (!PFX(ellswift_create)(ctx, c_ell, alice_sk, alice_aux) ||
        !PFX(ellswift_decode)(ctx, &pk, c_ell) ||
        !PFX(xonly_pubkey_from_pubkey)(ctx, &xpk, NULL, &pk) ||
        !PFX(xonly_pubkey_serialize)(ctx, out_c_created_xonly, &xpk)) {
        PFX(context_destroy)(ctx);
        return 0;
    }

    int ok1 = PFX(ellswift_xdh)(
        ctx, out_xdh_init, alice_ell, bob_ell, alice_sk, 0,
        PFX(ellswift_xdh_hash_function_bip324), NULL
    );
    int ok2 = PFX(ellswift_xdh)(
        ctx, out_xdh_resp, alice_ell, bob_ell, bob_sk, 1,
        PFX(ellswift_xdh_hash_function_bip324), NULL
    );
    PFX(context_destroy)(ctx);
    return ok1 && ok2;
}

/* Verify a full MuSig2 vector (up to 8 signers) against the upstream C musig module. */
int shim_musig2_check(
    size_t n_pks,
    const unsigned char *sorted_pks_flat,   /* n_pks * (1 + L) */
    const unsigned char *plain_tweak,       /* NULL if absent */
    const unsigned char *xonly_tweak,       /* NULL if absent */
    const unsigned char *msg_fixed,         /* L bytes */
    size_t n_signers,
    const unsigned char *signer_sks_flat,   /* NULL or n_signers * L */
    const unsigned char *signer_pks_flat,   /* n_signers * (1 + L) */
    const unsigned char *rand_seeds_flat,   /* NULL or n_signers * L */
    const unsigned char *pubnonces_flat,    /* n_signers * 2*(1 + L) */
    const unsigned char *psigs_flat,        /* n_signers * L */
    unsigned char *out_agg_xonly,           /* L */
    unsigned char *out_aggnonce,            /* 2*(1 + L) */
    unsigned char *out_agg_sig,             /* 2*L */
    int *out_nonce_gen_matched,
    int *out_c_psign_matched
) {
    if (n_pks > 8 || n_signers > 8) {
        return 0;
    }
    PFX(context) *ctx = make_ctx();
    PFX(pubkey) pks[8];
    const PFX(pubkey) *pk_ptrs[8];
    for (size_t i = 0; i < n_pks; i++) {
        if (!PFX(ec_pubkey_parse)(ctx, &pks[i], sorted_pks_flat + i * (1 + L), 1 + L)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
        pk_ptrs[i] = &pks[i];
    }

    PFX(musig_keyagg_cache) cache;
    PFX(xonly_pubkey) agg_xpk;
    PFX(pubkey) tweaked_pk;
    if (!PFX(musig_pubkey_agg)(ctx, &agg_xpk, &cache, pk_ptrs, n_pks)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    if (plain_tweak != NULL) {
        if (!PFX(musig_pubkey_ec_tweak_add)(ctx, &tweaked_pk, &cache, plain_tweak) ||
            !PFX(xonly_pubkey_from_pubkey)(ctx, &agg_xpk, NULL, &tweaked_pk)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
    }
    if (xonly_tweak != NULL) {
        if (!PFX(musig_pubkey_xonly_tweak_add)(ctx, &tweaked_pk, &cache, xonly_tweak) ||
            !PFX(xonly_pubkey_from_pubkey)(ctx, &agg_xpk, NULL, &tweaked_pk)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
    }
    PFX(xonly_pubkey_serialize)(ctx, out_agg_xonly, &agg_xpk);

    PFX(pubkey) signer_pks[8];
    PFX(musig_pubnonce) pns[8];
    const PFX(musig_pubnonce) *pn_ptrs[8];
    PFX(musig_secnonce) c_secs[8];
    PFX(keypair) c_kps[8];

    *out_nonce_gen_matched = 1;
    for (size_t i = 0; i < n_signers; i++) {
        if (!PFX(ec_pubkey_parse)(ctx, &signer_pks[i], signer_pks_flat + i * (1 + L), 1 + L) ||
            !PFX(musig_pubnonce_parse)(ctx, &pns[i], pubnonces_flat + i * 2 * (1 + L))) {
            PFX(context_destroy)(ctx);
            return 0;
        }
        pn_ptrs[i] = &pns[i];

        if (rand_seeds_flat != NULL && signer_sks_flat != NULL) {
            unsigned char secrand[L];
            unsigned char c_pn_ser[2 * (1 + L)];
            PFX(musig_pubnonce) c_pn;
            memcpy(secrand, rand_seeds_flat + i * L, L);
            if (!PFX(keypair_create)(ctx, &c_kps[i], signer_sks_flat + i * L) ||
                !PFX(musig_nonce_gen)(
                    ctx, &c_secs[i], &c_pn, secrand,
                    signer_sks_flat + i * L, &signer_pks[i],
                    msg_fixed, &cache, NULL
                )) {
                PFX(context_destroy)(ctx);
                return 0;
            }
            PFX(musig_pubnonce_serialize)(ctx, c_pn_ser, &c_pn);
            if (memcmp(c_pn_ser, pubnonces_flat + i * 2 * (1 + L), 2 * (1 + L)) != 0) {
                *out_nonce_gen_matched = 0;
            }
        }
    }

    PFX(musig_aggnonce) aggnonce;
    if (!PFX(musig_nonce_agg)(ctx, &aggnonce, pn_ptrs, n_signers)) {
        PFX(context_destroy)(ctx);
        return 0;
    }
    PFX(musig_aggnonce_serialize)(ctx, out_aggnonce, &aggnonce);

    PFX(musig_session) session;
    if (!PFX(musig_nonce_process)(ctx, &session, &aggnonce, msg_fixed, &cache)) {
        PFX(context_destroy)(ctx);
        return 0;
    }

    PFX(musig_partial_sig) psigs[8];
    const PFX(musig_partial_sig) *psig_ptrs[8];
    *out_c_psign_matched = 1;
    for (size_t i = 0; i < n_signers; i++) {
        if (!PFX(musig_partial_sig_parse)(ctx, &psigs[i], psigs_flat + i * L) ||
            !PFX(musig_partial_sig_verify)(ctx, &psigs[i], &pns[i], &signer_pks[i], &cache, &session)) {
            PFX(context_destroy)(ctx);
            return 0;
        }
        psig_ptrs[i] = &psigs[i];

        if (rand_seeds_flat != NULL && signer_sks_flat != NULL) {
            PFX(musig_partial_sig) c_psig;
            unsigned char c_psig_ser[L];
            if (!PFX(musig_partial_sign)(ctx, &c_psig, &c_secs[i], &c_kps[i], &cache, &session)) {
                PFX(context_destroy)(ctx);
                return 0;
            }
            PFX(musig_partial_sig_serialize)(ctx, c_psig_ser, &c_psig);
            if (memcmp(c_psig_ser, psigs_flat + i * L, L) != 0) {
                *out_c_psign_matched = 0;
            }
        }
    }

    if (!PFX(musig_partial_sig_agg)(ctx, out_agg_sig, &session, psig_ptrs, n_signers) ||
        !PFX(schnorrsig_verify)(ctx, out_agg_sig, msg_fixed, L, &agg_xpk)) {
        PFX(context_destroy)(ctx);
        return 0;
    }

    PFX(context_destroy)(ctx);
    return 1;
}
EOF

SHLIB_EXT="so"
SHLIB_FLAGS="-shared -fPIC"
if [[ "$(uname -s)" == "Darwin" ]]; then
    SHLIB_EXT="dylib"
    SHLIB_FLAGS="-dynamiclib -fPIC"
fi

LIB384_A="$(find "${TMP_DIR}/build384" -name 'libsecp384k1.a' | head -n 1)"
LIB512_A="$(find "${TMP_DIR}/build512" -name 'libsecp512k1.a' | head -n 1)"

cc ${SHLIB_FLAGS} -O2 -DWIDTH_BITS=384 \
    -I"${TMP_DIR}/secp384k1/include" \
    "${TMP_DIR}/shim_template.c" "${LIB384_A}" \
    -o "${TMP_DIR}/libshim384.${SHLIB_EXT}"

cc ${SHLIB_FLAGS} -O2 -DWIDTH_BITS=512 \
    -I"${TMP_DIR}/libsecp512k1/include" \
    "${TMP_DIR}/shim_template.c" "${LIB512_A}" \
    -o "${TMP_DIR}/libshim512.${SHLIB_EXT}"

python3 - "${TMP_DIR}/libshim384.${SHLIB_EXT}" "${TMP_DIR}/libshim512.${SHLIB_EXT}" \
    "${VEC384}" "${VEC512}" "${PROTO384}" "${PROTO512}" <<'PY'
import ctypes as C
import json
import sys

u8p = C.POINTER(C.c_ubyte)
intp = C.POINTER(C.c_int)


def bind_shim(path):
    lib = C.CDLL(path)
    lib.shim_seckey_verify.argtypes = [u8p]
    lib.shim_seckey_verify.restype = C.c_int
    lib.shim_scalar_negate.argtypes = [u8p, u8p]
    lib.shim_scalar_negate.restype = C.c_int
    lib.shim_scalar_add.argtypes = [u8p, u8p, u8p]
    lib.shim_scalar_add.restype = C.c_int
    lib.shim_scalar_mul.argtypes = [u8p, u8p, u8p]
    lib.shim_scalar_mul.restype = C.c_int
    lib.shim_pubkey_from_seckey.argtypes = [u8p, u8p, u8p, u8p]
    lib.shim_pubkey_from_seckey.restype = C.c_int
    lib.shim_parse_compressed.argtypes = [u8p, u8p, u8p]
    lib.shim_parse_compressed.restype = C.c_int
    lib.shim_parse_xonly.argtypes = [u8p, u8p, u8p]
    lib.shim_parse_xonly.restype = C.c_int
    lib.shim_lincomb.argtypes = [u8p, u8p, u8p, intp, u8p, u8p]
    lib.shim_lincomb.restype = C.c_int
    lib.shim_schnorr_sign.argtypes = [u8p, u8p, C.c_size_t, u8p, C.c_int, u8p, u8p, intp]
    lib.shim_schnorr_sign.restype = C.c_int
    lib.shim_schnorr_verify.argtypes = [u8p, u8p, C.c_size_t, u8p]
    lib.shim_schnorr_verify.restype = C.c_int
    lib.shim_xonly_tweak_and_sign.argtypes = [u8p, u8p, u8p, u8p, C.c_size_t, u8p, intp, intp, u8p]
    lib.shim_xonly_tweak_and_sign.restype = C.c_int
    lib.shim_ecdh.argtypes = [u8p, u8p, u8p, u8p, u8p]
    lib.shim_ecdh.restype = C.c_int
    lib.shim_ellswift_decode.argtypes = [u8p, u8p]
    lib.shim_ellswift_decode.restype = C.c_int
    lib.shim_ellswift_create_and_xdh.argtypes = [u8p, u8p, u8p, u8p, u8p, u8p, u8p, u8p]
    lib.shim_ellswift_create_and_xdh.restype = C.c_int
    lib.shim_musig2_check.argtypes = [
        C.c_size_t, u8p, u8p, u8p, u8p,
        C.c_size_t, u8p, u8p, u8p, u8p, u8p,
        u8p, u8p, u8p, intp, intp,
    ]
    lib.shim_musig2_check.restype = C.c_int
    return lib


def cbuf(b: bytes):
    arr = (C.c_ubyte * max(len(b), 1))()
    for i, v in enumerate(b):
        arr[i] = v
    return arr


def outbuf(n: int):
    return (C.c_ubyte * n)()


def hexof(buf, n: int) -> str:
    return bytes(buf[:n]).hex()


def verify_core(lib, vec_path: str, L: int, label: str):
    data = json.load(open(vec_path))
    params = data["parameters"]
    assert params["field_bytes"] == L
    checks = 0

    # 1. Generator & endomorphism check against C's compiled basepoint
    sk1 = (1).to_bytes(L, "big")
    comp, gx, gy = outbuf(L + 1), outbuf(L), outbuf(L)
    assert lib.shim_pubkey_from_seckey(cbuf(sk1), comp, gx, gy) == 1
    assert hexof(comp, L + 1) == params["g_compressed"], f"{label}: G compressed mismatch"
    assert hexof(gx, L) == params["gx"], f"{label}: Gx mismatch"
    assert hexof(gy, L) == params["gy"], f"{label}: Gy mismatch"

    lam_b = bytes.fromhex(params["lambda"])
    p_int = int(params["p"], 16)
    beta_int = int(params["beta"], 16)
    phi_comp, phi_x, phi_y = outbuf(L + 1), outbuf(L), outbuf(L)
    assert lib.shim_pubkey_from_seckey(cbuf(lam_b), phi_comp, phi_x, phi_y) == 1
    assert int(hexof(phi_x, L), 16) == (beta_int * int(params["gx"], 16)) % p_int
    assert hexof(phi_y, L) == params["gy"]
    checks += 2

    # 2. scalar_encoding
    zero_hex = "00" * L
    for rec in data["scalar_encoding"]:
        raw = bytes.fromhex(rec["bytes"])
        want_c = 1 if (rec["valid"] and rec["bytes"] != zero_hex) else 0
        got_c = lib.shim_seckey_verify(cbuf(raw))
        assert got_c == want_c, f"{label} scalar_encoding/{rec['label']}: {got_c} != {want_c}"
        checks += 1

    # 3. scalar_ops
    one_hex = (1).to_bytes(L, "big").hex()
    for rec in data["scalar_ops"]:
        a = bytes.fromhex(rec["a"])
        b = bytes.fromhex(rec["b"])
        if rec["a"] != zero_hex:
            out = outbuf(L)
            assert lib.shim_scalar_negate(cbuf(a), out) == 1
            assert hexof(out, L) == rec["a_neg"], f"{label} sc_neg/{rec['label']}"

            ok_add = lib.shim_scalar_add(cbuf(a), cbuf(b), out)
            if rec["add"] == zero_hex:
                assert ok_add == 0
            else:
                assert ok_add == 1 and hexof(out, L) == rec["add"], f"{label} sc_add/{rec['label']}"

            ok_mul = lib.shim_scalar_mul(cbuf(a), cbuf(b), out)
            if rec["mul"] == zero_hex:
                assert ok_mul == 0
            else:
                assert ok_mul == 1 and hexof(out, L) == rec["mul"], f"{label} sc_mul/{rec['label']}"

            assert lib.shim_scalar_mul(cbuf(a), cbuf(a), out) == 1
            assert hexof(out, L) == rec["a_square"], f"{label} sc_sq/{rec['label']}"

            assert rec["a_inv"] is not None
            assert lib.shim_scalar_mul(cbuf(a), cbuf(bytes.fromhex(rec["a_inv"])), out) == 1
            assert hexof(out, L) == one_hex, f"{label} sc_inv/{rec['label']}"
        checks += 1

    # 4. point_validation (compressed & x-only)
    for rec in data["point_validation"]:
        comp_b = bytes.fromhex(rec["compressed"])
        xo_b = bytes.fromhex(rec["xonly"])
        ox, oy = outbuf(L), outbuf(L)
        got_comp = lib.shim_parse_compressed(cbuf(comp_b), ox, oy)
        assert (got_comp == 1) == rec["compressed_valid"], f"{label} pt_comp/{rec['label']}"
        if rec["compressed_valid"]:
            assert hexof(ox, L) == rec["compressed_x"] and hexof(oy, L) == rec["compressed_y"]

        got_xo = lib.shim_parse_xonly(cbuf(xo_b), ox, oy)
        assert (got_xo == 1) == rec["xonly_valid"], f"{label} pt_xonly/{rec['label']}"
        if rec["xonly_valid"]:
            assert hexof(ox, L) == rec["xonly_x"] and hexof(oy, L) == rec["xonly_y"]
        checks += 1

    # 5. group_law (P, Q, 2P, P + Q)
    zero_b = b"\x00" * L
    one_b = (1).to_bytes(L, "big")
    two_b = (2).to_bytes(L, "big")
    for rec in data["group_law"]:
        ps = bytes.fromhex(rec["p_scalar"])
        qs = bytes.fromhex(rec["q_scalar"])
        is_inf = C.c_int(0)
        ox, oy = outbuf(L), outbuf(L)

        # 2 * P == (2) * (ps * G) + 0 * G
        assert lib.shim_lincomb(cbuf(ps), cbuf(two_b), cbuf(zero_b), C.byref(is_inf), ox, oy) == 1
        assert (is_inf.value == 1) == rec["p_double_infinity"], f"{label} dbl_inf/{rec['label']}"
        if not rec["p_double_infinity"]:
            assert hexof(ox, L) == rec["p_double_x"] and hexof(oy, L) == rec["p_double_y"]

        # P + Q == 1 * (ps * G) + qs * G
        assert lib.shim_lincomb(cbuf(ps), cbuf(one_b), cbuf(qs), C.byref(is_inf), ox, oy) == 1
        assert (is_inf.value == 1) == rec["p_plus_q_infinity"], f"{label} add_inf/{rec['label']}"
        if not rec["p_plus_q_infinity"]:
            assert hexof(ox, L) == rec["p_plus_q_x"] and hexof(oy, L) == rec["p_plus_q_y"]
        checks += 1

    # 6. scalar_mul (k * G, a * P, and a * P + b * G across all GLV rounding cliffs!)
    for rec in data["scalar_mul"]:
        kb = bytes.fromhex(rec["k"])
        psb = bytes.fromhex(rec["p_scalar"])
        ab = bytes.fromhex(rec["a"])
        bb = bytes.fromhex(rec["b"])
        is_inf = C.c_int(0)
        ox, oy = outbuf(L), outbuf(L)

        assert lib.shim_lincomb(cbuf(zero_b), cbuf(zero_b), cbuf(kb), C.byref(is_inf), ox, oy) == 1
        assert (is_inf.value == 1) == rec["k_g_infinity"], f"{label} kg_inf/{rec['label']}"
        if not rec["k_g_infinity"]:
            assert hexof(ox, L) == rec["k_g_x"] and hexof(oy, L) == rec["k_g_y"], f"{label} kg/{rec['label']}"

        assert lib.shim_lincomb(cbuf(psb), cbuf(ab), cbuf(zero_b), C.byref(is_inf), ox, oy) == 1
        assert (is_inf.value == 1) == rec["a_p_infinity"], f"{label} ap_inf/{rec['label']}"
        if not rec["a_p_infinity"]:
            assert hexof(ox, L) == rec["a_p_x"] and hexof(oy, L) == rec["a_p_y"], f"{label} ap/{rec['label']}"

        assert lib.shim_lincomb(cbuf(psb), cbuf(ab), cbuf(bb), C.byref(is_inf), ox, oy) == 1
        assert (is_inf.value == 1) == rec["lincomb_infinity"], f"{label} lin_inf/{rec['label']}"
        if not rec["lincomb_infinity"]:
            assert hexof(ox, L) == rec["lincomb_x"] and hexof(oy, L) == rec["lincomb_y"], f"{label} lin/{rec['label']}"
        checks += 1

    return checks


def verify_protocols(lib, proto_path: str, L: int, label: str):
    data = json.load(open(proto_path))
    assert data["field_bytes"] == L
    checks = 0

    # 1. schnorr_sign_verify
    for rec in data["schnorr_sign_verify"]:
        sk = bytes.fromhex(rec["sk"])
        msg = bytes.fromhex(rec["msg"])
        has_aux = 1 if rec["aux"] is not None else 0
        aux = bytes.fromhex(rec["aux"]) if has_aux else (b"\x00" * L)
        out_pk, out_sig = outbuf(L), outbuf(2 * L)
        fixed_ok = C.c_int(0)

        assert lib.shim_schnorr_sign(
            cbuf(sk), cbuf(msg), len(msg), cbuf(aux), has_aux, out_pk, out_sig, C.byref(fixed_ok)
        ) == 1, f"{label} schnorr_sign/{rec['label']}"
        assert fixed_ok.value == 1, f"{label} schnorr_sign_fixed/{rec['label']}"
        assert hexof(out_pk, L) == rec["xonly_pk"], f"{label} schnorr_pk/{rec['label']}"
        assert hexof(out_sig, 2 * L) == rec["sig"], f"{label} schnorr_sig/{rec['label']}"
        assert lib.shim_schnorr_verify(cbuf(bytes.fromhex(rec["xonly_pk"])), cbuf(msg), len(msg), out_sig) == 1
        checks += 1

    # 2. schnorr_verify_only
    for rec in data["schnorr_verify_only"]:
        pk = bytes.fromhex(rec["xonly_pk"])
        msg = bytes.fromhex(rec["msg"])
        sig = bytes.fromhex(rec["sig"])
        got = lib.shim_schnorr_verify(cbuf(pk), cbuf(msg), len(msg), cbuf(sig))
        assert (got == 1) == rec["valid"], f"{label} schnorr_verify/{rec['label']}: {got} != {rec['valid']}"
        checks += 1

    # 3. xonly_tweak
    for rec in data["xonly_tweak"]:
        out_tw_pk, out_sig = outbuf(L), outbuf(2 * L)
        parity, check_ok = C.c_int(0), C.c_int(0)
        msg = bytes.fromhex(rec["msg"])
        assert lib.shim_xonly_tweak_and_sign(
            cbuf(bytes.fromhex(rec["base_sk"])),
            cbuf(bytes.fromhex(rec["base_xonly_pk"])),
            cbuf(bytes.fromhex(rec["tweak"])),
            cbuf(msg),
            len(msg),
            out_tw_pk,
            C.byref(parity),
            C.byref(check_ok),
            out_sig,
        ) == 1, f"{label} tweak/{rec['label']}"
        assert check_ok.value == 1
        assert hexof(out_tw_pk, L) == rec["tweaked_xonly_pk"]
        assert (parity.value == 1) == rec["y_was_odd"]
        assert hexof(out_sig, 2 * L) == rec["tweaked_sig"]
        checks += 1

    # 4. ecdh
    for rec in data["ecdh"]:
        ox, oy, okdf = outbuf(L), outbuf(L), outbuf(L)
        assert lib.shim_ecdh(
            cbuf(bytes.fromhex(rec["alice_sk"])),
            cbuf(bytes.fromhex(rec["bob_pk_compressed"])),
            ox, oy, okdf,
        ) == 1
        assert hexof(ox, L) == rec["shared_x"]
        assert hexof(oy, L) == rec["shared_y"]
        assert hexof(okdf, L) == rec["kdf_sha_compressed"]

        ox2, oy2, okdf2 = outbuf(L), outbuf(L), outbuf(L)
        assert lib.shim_ecdh(
            cbuf(bytes.fromhex(rec["bob_sk"])),
            cbuf(bytes.fromhex(rec["alice_pk_compressed"])),
            ox2, oy2, okdf2,
        ) == 1
        assert hexof(okdf2, L) == rec["kdf_sha_compressed"]
        checks += 1

    # 5. ellswift_decode
    for rec in data["ellswift_decode"]:
        out_xo = outbuf(L)
        assert lib.shim_ellswift_decode(cbuf(bytes.fromhex(rec["ellswift"])), out_xo) == 1
        assert hexof(out_xo, L) == rec["xonly_pk"], f"{label} ellswift_decode/{rec['label']}"
        checks += 1

    # 6. ellswift_xdh
    for rec in data["ellswift_xdh"]:
        out_a_xo, out_b_xo = outbuf(L), outbuf(L)
        assert lib.shim_ellswift_decode(cbuf(bytes.fromhex(rec["alice_ellswift"])), out_a_xo) == 1
        assert lib.shim_ellswift_decode(cbuf(bytes.fromhex(rec["bob_ellswift"])), out_b_xo) == 1
        assert hexof(out_a_xo, L) == rec["alice_xonly_pk"]
        assert hexof(out_b_xo, L) == rec["bob_xonly_pk"]

        c_created_xo, xdh_init, xdh_resp = outbuf(L), outbuf(L), outbuf(L)
        assert lib.shim_ellswift_create_and_xdh(
            cbuf(bytes.fromhex(rec["alice_sk"])),
            cbuf(bytes.fromhex(rec["alice_aux"])),
            cbuf(bytes.fromhex(rec["alice_ellswift"])),
            cbuf(bytes.fromhex(rec["bob_sk"])),
            cbuf(bytes.fromhex(rec["bob_ellswift"])),
            c_created_xo,
            xdh_init,
            xdh_resp,
        ) == 1
        assert hexof(c_created_xo, L) == rec["alice_xonly_pk"]
        assert hexof(xdh_init, L) == rec["bip324_xdh_shared_secret"], f"{label} ellswift_xdh_init/{rec['label']}"
        assert hexof(xdh_resp, L) == rec["bip324_xdh_shared_secret"], f"{label} ellswift_xdh_resp/{rec['label']}"
        checks += 1

    # 7. musig2
    for rec in data["musig2"]:
        sorted_pks = b"".join(bytes.fromhex(h) for h in rec["pubkeys_sorted"])
        signer_pks = b"".join(bytes.fromhex(h) for h in rec["signer_pks"])
        pubnonces = b"".join(bytes.fromhex(h) for h in rec["pubnonces"])
        psigs = b"".join(bytes.fromhex(h) for h in rec["partial_sigs"])
        msg = bytes.fromhex(rec["msg"])
        assert len(msg) == L

        pt_ptr = cbuf(bytes.fromhex(rec["plain_tweak"])) if rec["plain_tweak"] else None
        xt_ptr = cbuf(bytes.fromhex(rec["xonly_tweak"])) if rec["xonly_tweak"] else None
        sks_ptr = cbuf(b"".join(bytes.fromhex(h) for h in rec["signer_sks"])) if "signer_sks" in rec else None
        rnd_ptr = cbuf(b"".join(bytes.fromhex(h) for h in rec["rand_seeds"])) if "rand_seeds" in rec else None

        out_agg_xo = outbuf(L)
        out_aggnonce = outbuf(2 * (1 + L))
        out_agg_sig = outbuf(2 * L)
        ng_ok, ps_ok = C.c_int(0), C.c_int(0)

        assert lib.shim_musig2_check(
            len(rec["pubkeys_sorted"]),
            cbuf(sorted_pks),
            pt_ptr,
            xt_ptr,
            cbuf(msg),
            len(rec["partial_sigs"]),
            sks_ptr,
            cbuf(signer_pks),
            rnd_ptr,
            cbuf(pubnonces),
            cbuf(psigs),
            out_agg_xo,
            out_aggnonce,
            out_agg_sig,
            C.byref(ng_ok),
            C.byref(ps_ok),
        ) == 1, f"{label} musig2/{rec['label']}"
        assert ng_ok.value == 1, f"{label} musig2_nonce_gen/{rec['label']}"
        assert ps_ok.value == 1, f"{label} musig2_partial_sign/{rec['label']}"
        assert hexof(out_agg_xo, L) == rec["agg_xonly_pk"], f"{label} musig2_aggpk/{rec['label']}"
        assert hexof(out_aggnonce, 2 * (1 + L)) == rec["aggnonce"], f"{label} musig2_aggnonce/{rec['label']}"
        assert hexof(out_agg_sig, 2 * L) == rec["agg_sig"], f"{label} musig2_aggsig/{rec['label']}"
        checks += 1

    return checks


shim384 = bind_shim(sys.argv[1])
shim512 = bind_shim(sys.argv[2])

c384 = verify_core(shim384, sys.argv[3], 48, "secp384k1")
c512 = verify_core(shim512, sys.argv[4], 64, "secp512k1")
p384 = verify_protocols(shim384, sys.argv[5], 48, "secp384k1")
p512 = verify_protocols(shim512, sys.argv[6], 64, "secp512k1")

print(
    f"PASS: C cross-check verified {c384 + p384} secp384k1 records "
    f"({c384} core + {p384} protocol against callebtc/secp384k1) and "
    f"{c512 + p512} secp512k1 records "
    f"({c512} core + {p512} protocol against callebtc/libsecp512k1)."
)
PY
