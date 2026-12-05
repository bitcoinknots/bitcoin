/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/.
 *
 * Falcon-512 signing glue for tests, bench and the regtest helper. Not
 * linked into bitcoind. */

#include "falcon512.h"

#include "falcon512/api.h"
#include "fips202.h"
#include "randombytes.h"

static bitcoin_pq_shake256incctx g_stream;
static int g_stream_ready = 0;
static bitcoin_pq_rng_fn g_rng = 0;

void bitcoin_falcon512_rng_seed(const uint8_t *seed, size_t seedlen)
{
    bitcoin_pq_shake256_inc_init(&g_stream);
    bitcoin_pq_shake256_inc_absorb(&g_stream, (const uint8_t *)"bitcoin-pq-test-rng", 19);
    bitcoin_pq_shake256_inc_absorb(&g_stream, seed, seedlen);
    bitcoin_pq_shake256_inc_finalize(&g_stream);
    g_stream_ready = 1;
    g_rng = 0;
}

void bitcoin_pq_set_rng(bitcoin_pq_rng_fn fn)
{
    g_rng = fn;
}

int bitcoin_pq_randombytes(uint8_t *output, size_t n)
{
    if (g_rng) return g_rng(output, n);
    if (!g_stream_ready) {
        static const uint8_t zero = 0;
        bitcoin_falcon512_rng_seed(&zero, 1);
    }
    bitcoin_pq_shake256_inc_squeeze(output, n, &g_stream);
    return 0;
}

int bitcoin_falcon512_keypair(uint8_t *pk, uint8_t *sk)
{
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk, sk);
}

int bitcoin_falcon512_sign(uint8_t *sig, size_t *siglen,
                           const uint8_t *msg, size_t msglen,
                           const uint8_t *sk)
{
    return PQCLEAN_FALCON512_CLEAN_crypto_sign_signature(sig, siglen, msg, msglen, sk);
}
