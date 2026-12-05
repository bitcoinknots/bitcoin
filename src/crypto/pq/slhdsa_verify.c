/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

#include "prefix.h"

#include "slhdsa.h"

#include "slhdsa/slh_dsa.h"

int bitcoin_slhdsa_sha2_128s_verify(const uint8_t *sig, size_t siglen,
                                    const uint8_t *msg, size_t msglen,
                                    const uint8_t *ctx, size_t ctxlen,
                                    const uint8_t *pk, size_t pklen)
{
    if (pklen != BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES) return 0;
    if (siglen != BITCOIN_SLHDSA_SHA2_128S_SIGBYTES) return 0;
    if (ctxlen > 255) return 0;
    return slh_verify(msg, msglen, sig, siglen, ctx, ctxlen, pk, &slh_dsa_sha2_128s) == 1;
}
