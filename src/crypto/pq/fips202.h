/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

/* Replacement for PQClean's common/fips202.h, providing only the incremental
 * SHAKE256 interface the vendored Falcon code uses (see falcon512/inner.h).
 *
 * PQClean's version heap-allocates the Keccak state and calls exit() when
 * malloc fails. Here the context is a plain struct on the caller's stack and
 * the permutation is Bitcoin's KeccakF (src/crypto/sha3.cpp), so no
 * allocation, no exit(), and the symbols carry the bitcoin_pq_ prefix. */

#ifndef BITCOIN_CRYPTO_PQ_FIPS202_H
#define BITCOIN_CRYPTO_PQ_FIPS202_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t st[25];
    unsigned int pos;       /* byte position within the 136-byte rate */
    unsigned int squeezing; /* 0 while absorbing, 1 after finalize */
} bitcoin_pq_shake256incctx;

void bitcoin_pq_shake256_inc_init(bitcoin_pq_shake256incctx *state);
void bitcoin_pq_shake256_inc_absorb(bitcoin_pq_shake256incctx *state, const uint8_t *input, size_t inlen);
void bitcoin_pq_shake256_inc_finalize(bitcoin_pq_shake256incctx *state);
void bitcoin_pq_shake256_inc_squeeze(uint8_t *output, size_t outlen, bitcoin_pq_shake256incctx *state);
void bitcoin_pq_shake256_inc_ctx_release(bitcoin_pq_shake256incctx *state);

/* Names used by falcon512/inner.h */
#define shake256incctx bitcoin_pq_shake256incctx
#define shake256_inc_init bitcoin_pq_shake256_inc_init
#define shake256_inc_absorb bitcoin_pq_shake256_inc_absorb
#define shake256_inc_finalize bitcoin_pq_shake256_inc_finalize
#define shake256_inc_squeeze bitcoin_pq_shake256_inc_squeeze
#define shake256_inc_ctx_release bitcoin_pq_shake256_inc_ctx_release

#ifdef __cplusplus
}
#endif

#endif // BITCOIN_CRYPTO_PQ_FIPS202_H
