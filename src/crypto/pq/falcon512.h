/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

#ifndef BITCOIN_CRYPTO_PQ_FALCON512_H
#define BITCOIN_CRYPTO_PQ_FALCON512_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BITCOIN_FALCON512_PUBLICKEYBYTES 897
#define BITCOIN_FALCON512_SECRETKEYBYTES 1281
/* Maximum detached signature: header byte, 40-byte nonce, compressed s2. */
#define BITCOIN_FALCON512_MAX_SIGBYTES 752

/*
 * Strict Falcon-512 (round-3 specification, PQClean "clean") verification of
 * a detached signature in the compressed format: 0x39 header, 40-byte nonce,
 * compressed s2. Unlike PQClean's crypto_sign_verify this does NOT accept
 * the zero-padded ("falcon-padded-512") encoding: the compressed body must
 * be consumed exactly, so a signature has a single valid encoding.
 *
 * No heap allocation. Returns 1 if valid, 0 otherwise.
 */
int bitcoin_falcon512_verify(const uint8_t *sig, size_t siglen,
                             const uint8_t *msg, size_t msglen,
                             const uint8_t *pk, size_t pklen);

/* ---- Signing side: bitcoin_pq_sign library only, never consensus. ---- */

/* Randomness source for key generation and signing. The default is a
 * SHAKE256 stream from bitcoin_falcon512_rng_seed() (reproducible test keys,
 * NOT secure); tests may install another (e.g. the NIST KAT DRBG). */
typedef int (*bitcoin_pq_rng_fn)(uint8_t *out, size_t n);
void bitcoin_pq_set_rng(bitcoin_pq_rng_fn fn);
void bitcoin_falcon512_rng_seed(const uint8_t *seed, size_t seedlen);

int bitcoin_falcon512_keypair(uint8_t *pk, uint8_t *sk);
int bitcoin_falcon512_sign(uint8_t *sig, size_t *siglen,
                           const uint8_t *msg, size_t msglen,
                           const uint8_t *sk);

/* PQClean's own API (attached signatures, permissive verify) is in
 * falcon512/api.h; C++ callers include it inside extern "C". */

#ifdef __cplusplus
}
#endif

#endif // BITCOIN_CRYPTO_PQ_FALCON512_H
