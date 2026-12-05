// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Key generation and signing for the regtest functional tests
// (test/functional/feature_pq_checksig.py). TEST KEYS ONLY: Falcon randomness
// is a SHAKE256 stream from the seed given on the command line, and SLH-DSA
// keys come straight from the given seeds.
//
//   bitcoin-pqsign falcon-keygen <seedhex>                      -> <pkhex> <skhex>
//   bitcoin-pqsign falcon-sign <seedhex> <skhex> <msghex>       -> <sighex>
//   bitcoin-pqsign slhdsa-keygen <48-byte seedhex>              -> <pkhex> <skhex>
//   bitcoin-pqsign slhdsa-sign <skhex> <msghex> <ctxhex>        -> <sighex>  (deterministic)

#include <crypto/pq/falcon512.h>
#include <crypto/pq/slhdsa.h>
#include <span.h>
#include <util/strencodings.h>

#include <iostream>
#include <optional>
#include <string>
#include <vector>

static bool FromHex(const char* s, std::vector<uint8_t>& out)
{
    const auto parsed{TryParseHex<uint8_t>(s)};
    if (!parsed) return false;
    out = *parsed;
    return true;
}

static void Print(Span<const uint8_t> a, std::optional<Span<const uint8_t>> b = std::nullopt)
{
    std::cout << HexStr(a);
    if (b) std::cout << ' ' << HexStr(*b);
    std::cout << '\n';
}

int main(int argc, char** argv)
{
    if (argc < 2) return 2;
    const std::string cmd{argv[1]};
    std::vector<uint8_t> a, b, c;
    if (cmd == "falcon-keygen" && argc == 3 && FromHex(argv[2], a)) {
        uint8_t pk[BITCOIN_FALCON512_PUBLICKEYBYTES], sk[BITCOIN_FALCON512_SECRETKEYBYTES];
        bitcoin_falcon512_rng_seed(a.data(), a.size());
        if (bitcoin_falcon512_keypair(pk, sk) != 0) return 1;
        Print(pk, Span<const uint8_t>{sk});
        return 0;
    }
    if (cmd == "falcon-sign" && argc == 5 && FromHex(argv[2], a) && FromHex(argv[3], b) && FromHex(argv[4], c) &&
        b.size() == BITCOIN_FALCON512_SECRETKEYBYTES) {
        uint8_t sig[BITCOIN_FALCON512_MAX_SIGBYTES];
        size_t siglen{0};
        bitcoin_falcon512_rng_seed(a.data(), a.size());
        if (bitcoin_falcon512_sign(sig, &siglen, c.data(), c.size(), b.data()) != 0) return 1;
        Print(Span{sig, siglen});
        return 0;
    }
    if (cmd == "slhdsa-keygen" && argc == 3 && FromHex(argv[2], a) && a.size() == 3 * BITCOIN_SLHDSA_SHA2_128S_SEEDBYTES) {
        uint8_t pk[BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES], sk[BITCOIN_SLHDSA_SHA2_128S_SECRETKEYBYTES];
        if (bitcoin_slhdsa_sha2_128s_keygen(sk, pk, a.data(), a.data() + 16, a.data() + 32) != 0) return 1;
        Print(pk, Span<const uint8_t>{sk});
        return 0;
    }
    if (cmd == "slhdsa-sign" && argc == 5 && FromHex(argv[2], a) && FromHex(argv[3], b) && FromHex(argv[4], c) &&
        a.size() == BITCOIN_SLHDSA_SHA2_128S_SECRETKEYBYTES) {
        std::vector<uint8_t> sig(BITCOIN_SLHDSA_SHA2_128S_SIGBYTES);
        if (bitcoin_slhdsa_sha2_128s_sign(sig.data(), b.data(), b.size(), c.data(), c.size(), a.data(), nullptr) != sig.size()) return 1;
        Print(sig);
        return 0;
    }
    std::cerr << "usage: see source\n";
    return 2;
}
