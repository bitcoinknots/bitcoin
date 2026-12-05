/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

/* Replacement for PQClean's common/randombytes.h. Only the Falcon signer
 * (never consensus code) draws randomness; see falcon512.h. */

#ifndef BITCOIN_CRYPTO_PQ_RANDOMBYTES_H
#define BITCOIN_CRYPTO_PQ_RANDOMBYTES_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define randombytes bitcoin_pq_randombytes
int bitcoin_pq_randombytes(uint8_t *output, size_t n);

#ifdef __cplusplus
}
#endif

#endif // BITCOIN_CRYPTO_PQ_RANDOMBYTES_H
