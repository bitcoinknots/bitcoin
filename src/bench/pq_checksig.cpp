// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// OP_CHECKSIGPQVERIFY (regtest prototype): verification cost of each
// algorithm next to one secp256k1 ECDSA verification, the unit a sigop stands
// for. Used to choose PQ_SIGOP_COST_* in script/pq.h.

#include <bench/bench.h>
#include <crypto/pq/falcon512.h>
#include <crypto/pq/slhdsa.h>
#include <hash.h>
#include <key.h>
#include <pubkey.h>
#include <script/pq.h>
#include <uint256.h>

#include <cassert>
#include <vector>

static void PQVerifyECDSABaseline(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pubkey{key.GetPubKey()};
    const uint256 msg{Hash(std::vector<unsigned char>{1})};
    std::vector<unsigned char> sig;
    assert(key.Sign(msg, sig));
    bench.run([&] { assert(pubkey.Verify(msg, sig)); });
}

static void PQVerifyFalcon512(benchmark::Bench& bench)
{
    std::vector<unsigned char> pk(BITCOIN_FALCON512_PUBLICKEYBYTES), sk(BITCOIN_FALCON512_SECRETKEYBYTES);
    const unsigned char seed{42};
    bitcoin_falcon512_rng_seed(&seed, 1);
    assert(bitcoin_falcon512_keypair(pk.data(), sk.data()) == 0);
    const uint256 msg{Hash(std::vector<unsigned char>{1})};
    std::vector<unsigned char> sig(BITCOIN_FALCON512_MAX_SIGBYTES);
    size_t siglen{0};
    assert(bitcoin_falcon512_sign(sig.data(), &siglen, msg.data(), msg.size(), sk.data()) == 0);
    sig.resize(siglen);
    bench.run([&] { assert(PQVerifySignature(PQ_ALG_FALCON512, sig, pk, msg)); });
}

static void PQVerifySLHDSASHA2128s(benchmark::Bench& bench)
{
    std::vector<unsigned char> pk(BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES), sk(BITCOIN_SLHDSA_SHA2_128S_SECRETKEYBYTES);
    const std::vector<unsigned char> seed(BITCOIN_SLHDSA_SHA2_128S_SEEDBYTES, 7);
    assert(bitcoin_slhdsa_sha2_128s_keygen(sk.data(), pk.data(), seed.data(), seed.data(), seed.data()) == 0);
    const uint256 msg{Hash(std::vector<unsigned char>{1})};
    std::vector<unsigned char> sig(BITCOIN_SLHDSA_SHA2_128S_SIGBYTES);
    assert(bitcoin_slhdsa_sha2_128s_sign(sig.data(), msg.data(), msg.size(), UCharCast(PQ_SLHDSA_CONTEXT.data()),
                                         PQ_SLHDSA_CONTEXT.size(), sk.data(), nullptr) == sig.size());
    bench.run([&] { assert(PQVerifySignature(PQ_ALG_SLHDSA_SHA2_128S, sig, pk, msg)); });
}

BENCHMARK(PQVerifyECDSABaseline, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifyFalcon512, benchmark::PriorityLevel::HIGH);
BENCHMARK(PQVerifySLHDSASHA2128s, benchmark::PriorityLevel::HIGH);
