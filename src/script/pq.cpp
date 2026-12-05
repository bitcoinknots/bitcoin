// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/pq.h>

#include <crypto/pq/falcon512.h>
#include <crypto/pq/slhdsa.h>
#include <script/script.h>

#include <vector>

bool IsKnownPQAlgorithm(int64_t alg)
{
    return alg == PQ_ALG_FALCON512 || alg == PQ_ALG_SLHDSA_SHA2_128S;
}

int PQSigOpCost(int64_t alg)
{
    switch (alg) {
    case PQ_ALG_FALCON512: return PQ_SIGOP_COST_FALCON512;
    case PQ_ALG_SLHDSA_SHA2_128S: return PQ_SIGOP_COST_SLHDSA_SHA2_128S;
    }
    return PQ_SIGOP_COST_UNKNOWN;
}

size_t PQPubKeySize(int64_t alg)
{
    switch (alg) {
    case PQ_ALG_FALCON512: return BITCOIN_FALCON512_PUBLICKEYBYTES;
    case PQ_ALG_SLHDSA_SHA2_128S: return BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES;
    }
    return 0;
}

size_t PQMaxSigSize(int64_t alg)
{
    switch (alg) {
    case PQ_ALG_FALCON512: return BITCOIN_FALCON512_MAX_SIGBYTES;
    case PQ_ALG_SLHDSA_SHA2_128S: return BITCOIN_SLHDSA_SHA2_128S_SIGBYTES;
    }
    return 0;
}

bool PQVerifySignature(int64_t alg, Span<const unsigned char> sig, Span<const unsigned char> pk, const uint256& msg)
{
    switch (alg) {
    case PQ_ALG_FALCON512:
        return bitcoin_falcon512_verify(sig.data(), sig.size(), msg.data(), msg.size(), pk.data(), pk.size()) == 1;
    case PQ_ALG_SLHDSA_SHA2_128S:
        return bitcoin_slhdsa_sha2_128s_verify(sig.data(), sig.size(), msg.data(), msg.size(),
                                               UCharCast(PQ_SLHDSA_CONTEXT.data()), PQ_SLHDSA_CONTEXT.size(),
                                               pk.data(), pk.size()) == 1;
    }
    return false;
}

std::optional<PQTemplate> MatchPQTemplate(const CScript& script)
{
    std::vector<std::pair<opcodetype, std::vector<unsigned char>>> ops;
    CScript::const_iterator pc{script.begin()};
    while (pc < script.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!script.GetOp(pc, opcode, data)) return std::nullopt;
        ops.emplace_back(opcode, std::move(data));
    }

    PQTemplate t{};
    size_t i{0};
    if (ops.size() >= 2 && ops[0].second.size() == 33 && ops[0].first == 33 && ops[1].first == OP_CHECKSIGVERIFY) {
        if (ops[0].second[0] != 0x02 && ops[0].second[0] != 0x03) return std::nullopt;
        t.hybrid = true;
        i = 2;
    }
    if (ops.size() < i + 5) return std::nullopt;
    const auto small_int{[](opcodetype op) -> int64_t {
        return (op >= OP_1 && op <= OP_16) ? CScript::DecodeOP_N(op) : -1;
    }};
    t.alg = small_int(ops[i].first);
    if (!IsKnownPQAlgorithm(t.alg)) return std::nullopt;
    // m and k above 16 are pushed as data (CScriptNum, minimal), not OP_n.
    const auto num{[&](size_t j) -> int64_t {
        if (const int64_t v{small_int(ops[j].first)}; v >= 0) return v;
        if (ops[j].first < OP_PUSHDATA1 && !ops[j].second.empty() && ops[j].second.size() <= 4) {
            try {
                return CScriptNum(ops[j].second, /*fRequireMinimal=*/true).GetInt64();
            } catch (const scriptnum_error&) {
            }
        }
        return -1;
    }};
    t.n_sig_chunks = num(i + 1);
    t.n_pk_chunks = num(i + 2);
    if (t.n_sig_chunks != PQChunkCount(PQMaxSigSize(t.alg) + 1)) return std::nullopt;
    if (t.n_pk_chunks != PQChunkCount(PQPubKeySize(t.alg))) return std::nullopt;
    if (ops[i + 3].first != 32 || ops[i + 3].second.size() != 32) return std::nullopt;
    if (ops[i + 4].first != OP_CHECKSIGPQVERIFY) return std::nullopt;

    const int64_t drops{4 + t.n_sig_chunks + t.n_pk_chunks};
    size_t j{i + 5};
    for (int64_t d = 0; d < drops / 2; ++d, ++j) {
        if (j >= ops.size() || ops[j].first != OP_2DROP) return std::nullopt;
    }
    if (drops % 2) {
        if (j >= ops.size() || ops[j].first != OP_DROP) return std::nullopt;
        ++j;
    }
    if (j + 1 != ops.size() || ops[j].first != OP_1) return std::nullopt;
    return t;
}
