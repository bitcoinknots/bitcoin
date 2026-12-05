/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/.
 *
 * SLH-DSA signing glue for tests, bench and the regtest helper. */

#include "prefix.h"

#include "slhdsa.h"

#include "slhdsa/slh_dsa.h"

int bitcoin_slhdsa_sha2_128s_keygen(uint8_t *sk, uint8_t *pk,
                                    const uint8_t *sk_seed, const uint8_t *sk_prf,
                                    const uint8_t *pk_seed)
{
    return slh_keygen_internal(sk, pk, sk_seed, sk_prf, pk_seed, &slh_dsa_sha2_128s);
}

size_t bitcoin_slhdsa_sha2_128s_sign(uint8_t *sig,
                                     const uint8_t *msg, size_t msglen,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *sk, const uint8_t *addrnd)
{
    if (ctxlen > 255) return 0;
    return slh_sign(sig, msg, msglen, ctx, ctxlen, sk, addrnd, &slh_dsa_sha2_128s);
}
