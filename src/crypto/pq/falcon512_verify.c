/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/.
 *
 * Consensus wrapper around the vendored PQClean Falcon-512 "clean"
 * verifier. Mirrors do_verify() in falcon512/pqclean.c, minus acceptance of
 * the zero-padded encoding (see falcon512.h). */

#include "falcon512.h"

#include "falcon512/api.h"
#include "falcon512/inner.h"

#define FALCON_NONCELEN 40
#define FALCON_LOGN 9

int bitcoin_falcon512_verify(const uint8_t *sig, size_t siglen,
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *pk, size_t pklen)
{
    union {
        uint8_t b[2 * 512];
        uint64_t dummy_u64;
    } tmp;
    uint16_t h[512], hm[512];
    int16_t s2[512];
    inner_shake256_context sc;
    const uint8_t *nonce, *body;
    size_t bodylen;
    int ok;

    if (pklen != PQCLEAN_FALCON512_CLEAN_CRYPTO_PUBLICKEYBYTES) return 0;
    if (siglen < 2 + FALCON_NONCELEN || siglen > PQCLEAN_FALCON512_CLEAN_CRYPTO_BYTES) return 0;
    if (sig[0] != 0x30 + FALCON_LOGN) return 0;
    if (pk[0] != 0x00 + FALCON_LOGN) return 0;

    nonce = sig + 1;
    body = sig + 1 + FALCON_NONCELEN;
    bodylen = siglen - 1 - FALCON_NONCELEN;

    if (PQCLEAN_FALCON512_CLEAN_modq_decode(h, FALCON_LOGN, pk + 1, pklen - 1) != pklen - 1) return 0;
    PQCLEAN_FALCON512_CLEAN_to_ntt_monty(h, FALCON_LOGN);

    /* Exact consumption: no trailing bytes, padded or otherwise. */
    if (PQCLEAN_FALCON512_CLEAN_comp_decode(s2, FALCON_LOGN, body, bodylen) != bodylen) return 0;

    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, nonce, FALCON_NONCELEN);
    inner_shake256_inject(&sc, msg, msglen);
    inner_shake256_flip(&sc);
    PQCLEAN_FALCON512_CLEAN_hash_to_point_ct(&sc, hm, FALCON_LOGN, tmp.b);
    inner_shake256_ctx_release(&sc);

    ok = PQCLEAN_FALCON512_CLEAN_verify_raw(hm, s2, h, FALCON_LOGN, tmp.b);
    return ok ? 1 : 0;
}
