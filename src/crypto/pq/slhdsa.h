/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

#ifndef BITCOIN_CRYPTO_PQ_SLHDSA_H
#define BITCOIN_CRYPTO_PQ_SLHDSA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SLH-DSA-SHA2-128s (FIPS 205), via the vendored slhdsa-c. */
#define BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES 32
#define BITCOIN_SLHDSA_SHA2_128S_SECRETKEYBYTES 64
#define BITCOIN_SLHDSA_SHA2_128S_SIGBYTES 7856
#define BITCOIN_SLHDSA_SHA2_128S_SEEDBYTES 16

/* FIPS 205 Algorithm 24 (pure SLH-DSA verify): checks sig over
 * M' = 0x00 || len(ctx) || ctx || msg. ctxlen must be at most 255.
 * No heap allocation. Returns 1 if valid, 0 otherwise. */
int bitcoin_slhdsa_sha2_128s_verify(const uint8_t *sig, size_t siglen,
                                    const uint8_t *msg, size_t msglen,
                                    const uint8_t *ctx, size_t ctxlen,
                                    const uint8_t *pk, size_t pklen);

/* ---- Signing side: bitcoin_pq_sign library only, never consensus. ---- */

/* FIPS 205 Algorithm 18 (slh_keygen_internal) from explicit seeds. */
int bitcoin_slhdsa_sha2_128s_keygen(uint8_t *sk, uint8_t *pk,
                                    const uint8_t *sk_seed, const uint8_t *sk_prf,
                                    const uint8_t *pk_seed);

/* FIPS 205 Algorithm 22 (pure SLH-DSA sign). addrnd NULL selects the
 * deterministic variant. Returns the signature length, 0 on error. */
size_t bitcoin_slhdsa_sha2_128s_sign(uint8_t *sig,
                                     const uint8_t *msg, size_t msglen,
                                     const uint8_t *ctx, size_t ctxlen,
                                     const uint8_t *sk, const uint8_t *addrnd);

#ifdef __cplusplus
}
#endif

#endif // BITCOIN_CRYPTO_PQ_SLHDSA_H
