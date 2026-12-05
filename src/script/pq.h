// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_PQ_H
#define BITCOIN_SCRIPT_PQ_H

#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <optional>

class CScript;

/** Post-quantum signature checking for OP_CHECKSIGPQVERIFY (REGTEST PROTOTYPE).
 *
 * See doc/pq-checksig-regtest.md for the opcode and stack layout. This file
 * holds the algorithm side (given a public key, the 32-byte signature hash
 * and a signature, is it valid) and the script templates policy accepts. */

/** Algorithm identifiers, pushed as a script number before the opcode. */
enum PQAlgorithm : int64_t {
    PQ_ALG_FALCON512 = 1,         //!< Falcon-512, round-3 specification (PQClean), strict encoding
    PQ_ALG_SLHDSA_SHA2_128S = 2,  //!< SLH-DSA-SHA2-128s, FIPS 205 pure, context PQ_SLHDSA_CONTEXT
};

/** Witness items carrying a signature or public key are cut into chunks of
 * exactly this many bytes, except the last chunk of each, which holds 1 to
 * PQ_CHUNK_SIZE bytes. This is the RDTS element limit, but defined separately:
 * the encoding must stay canonical (one way to chunk a value) whether or not
 * RDTS is still in force. */
static constexpr size_t PQ_CHUNK_SIZE{256};
/** Upper bound on chunks per signature and per public key. An SLH-DSA-SHA2-128s
 * signature plus hash type byte (7857 bytes) needs 31. */
static constexpr int64_t PQ_MAX_CHUNKS{32};

/** FIPS 205 context string for SLH-DSA signatures checked by the opcode, so a
 * key used elsewhere cannot have its signatures replayed here. */
static constexpr std::string_view PQ_SLHDSA_CONTEXT{"OP_CHECKSIGPQVERIFY"};

/** Signature operation cost charged per executed algorithm, counted against
 * the block sigop cost limit and the standardness limit when
 * SCRIPT_VERIFY_PQ_CHECKSIG applies. One sigop stands for one secp256k1
 * ECDSA verification. See doc/pq-checksig-regtest.md for the measurements.
 * Unknown algorithms are charged the maximum so that a future soft fork
 * assigning them can only lower it. */
static constexpr int PQ_SIGOP_COST_FALCON512{2};
static constexpr int PQ_SIGOP_COST_SLHDSA_SHA2_128S{16};
static constexpr int PQ_SIGOP_COST_UNKNOWN{16};

bool IsKnownPQAlgorithm(int64_t alg);
int PQSigOpCost(int64_t alg);

/** Whether an opcode counts as one of the four push opcodes that must come
 * right before OP_CHECKSIGPQVERIFY: a data push, OP_0, OP_1NEGATE or
 * OP_1..OP_16 (value <= OP_16, 0x60), but not OP_RESERVED (0x50), which
 * pushes nothing. Takes the opcode's byte value to keep this header free of
 * script.h. */
constexpr bool IsPQOperandPush(unsigned int opcode) { return opcode <= 0x60 && opcode != 0x50; }

/** Verify sig over msg (the 32-byte signature hash) with public key pk.
 * sig must NOT include the trailing hash type byte. */
bool PQVerifySignature(int64_t alg, Span<const unsigned char> sig, Span<const unsigned char> pk, const uint256& msg);

/** Public key and signature sizes (signature without hash type byte, and
 * its maximum for Falcon, whose signatures vary in length). */
size_t PQPubKeySize(int64_t alg);
size_t PQMaxSigSize(int64_t alg);

/** A witness script in one of the standard OP_CHECKSIGPQVERIFY templates:
 *
 *   PQ:     <alg> <m> <k> <H> OP_CHECKSIGPQVERIFY <drops> OP_1
 *   hybrid: <33-byte secp256k1 key> OP_CHECKSIGVERIFY
 *           <alg> <m> <k> <H> OP_CHECKSIGPQVERIFY <drops> OP_1
 *
 * where <drops> is (4+m+k)/2 OP_2DROP and, if 4+m+k is odd, one OP_DROP.
 * Only known algorithms whose m and k match the canonical chunk counts of
 * their maximum signature and exact public key sizes qualify. */
struct PQTemplate {
    int64_t alg;
    int64_t n_sig_chunks;
    int64_t n_pk_chunks;
    bool hybrid;
};
std::optional<PQTemplate> MatchPQTemplate(const CScript& witness_script);

/** Number of canonical chunks for a value of the given size. */
constexpr int64_t PQChunkCount(size_t size) { return (size + PQ_CHUNK_SIZE - 1) / PQ_CHUNK_SIZE; }

#endif // BITCOIN_SCRIPT_PQ_H
