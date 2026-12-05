/* Copyright (c) 2026 The Bitcoin Knots developers
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or https://opensource.org/license/mit/. */

/* Force-included (-include) into every vendored C file under src/crypto/pq,
 * and included first by the Bitcoin wrappers, so that the vendored code's
 * external symbols live under a bitcoin_pq_ prefix and cannot collide with
 * another copy of the same libraries in the process. */

#ifndef BITCOIN_CRYPTO_PQ_PREFIX_H
#define BITCOIN_CRYPTO_PQ_PREFIX_H

/* slhdsa-c (src/crypto/pq/slhdsa) */
#define sha2_224 bitcoin_pq_sha2_224
#define sha2_224_init bitcoin_pq_sha2_224_init
#define sha2_256 bitcoin_pq_sha2_256
#define sha2_256_compress bitcoin_pq_sha2_256_compress
#define sha2_256_copy bitcoin_pq_sha2_256_copy
#define sha2_256_final_len bitcoin_pq_sha2_256_final_len
#define sha2_256_final_pad bitcoin_pq_sha2_256_final_pad
#define sha2_256_init bitcoin_pq_sha2_256_init
#define sha2_256_update bitcoin_pq_sha2_256_update
#define sha2_384 bitcoin_pq_sha2_384
#define sha2_384_init bitcoin_pq_sha2_384_init
#define sha2_512 bitcoin_pq_sha2_512
#define sha2_512_224 bitcoin_pq_sha2_512_224
#define sha2_512_224_init bitcoin_pq_sha2_512_224_init
#define sha2_512_256 bitcoin_pq_sha2_512_256
#define sha2_512_256_init bitcoin_pq_sha2_512_256_init
#define sha2_512_compress bitcoin_pq_sha2_512_compress
#define sha2_512_copy bitcoin_pq_sha2_512_copy
#define sha2_512_final_len bitcoin_pq_sha2_512_final_len
#define sha2_512_final_pad bitcoin_pq_sha2_512_final_pad
#define sha2_512_init bitcoin_pq_sha2_512_init
#define sha2_512_update bitcoin_pq_sha2_512_update
#define slh_alg_id bitcoin_pq_slh_alg_id
#define slh_dsa_sha2_128f bitcoin_pq_slh_dsa_sha2_128f
#define slh_dsa_sha2_128s bitcoin_pq_slh_dsa_sha2_128s
#define slh_dsa_sha2_192f bitcoin_pq_slh_dsa_sha2_192f
#define slh_dsa_sha2_192s bitcoin_pq_slh_dsa_sha2_192s
#define slh_dsa_sha2_256f bitcoin_pq_slh_dsa_sha2_256f
#define slh_dsa_sha2_256s bitcoin_pq_slh_dsa_sha2_256s
#define slh_keygen bitcoin_pq_slh_keygen
#define slh_keygen_internal bitcoin_pq_slh_keygen_internal
#define slh_pk_sz bitcoin_pq_slh_pk_sz
#define slh_sign bitcoin_pq_slh_sign
#define slh_sign_internal bitcoin_pq_slh_sign_internal
#define slh_sig_sz bitcoin_pq_slh_sig_sz
#define slh_sk_sz bitcoin_pq_slh_sk_sz
#define slh_verify bitcoin_pq_slh_verify
#define slh_verify_internal bitcoin_pq_slh_verify_internal

/* PQClean's Falcon symbols already carry the PQCLEAN_FALCON512_CLEAN_
 * prefix; its SHAKE256 and randombytes are replaced (fips202.h,
 * randombytes.h) by bitcoin_pq_ functions. */

#endif // BITCOIN_CRYPTO_PQ_PREFIX_H
