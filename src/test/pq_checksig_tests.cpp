// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// OP_CHECKSIGPQVERIFY (regtest prototype): known-answer tests for the
// vendored verifiers, interpreter behaviour, templates, sigops and the
// signature cache.

#include <addresstype.h>
#include <crypto/aes.h>
#include <crypto/pq/falcon512.h>
#include <crypto/pq/fips202.h>
#include <crypto/pq/slhdsa.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/pq.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <test/data/slh_dsa_sha2_128s_acvp.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

extern "C" {
#include <crypto/pq/falcon512/api.h>
}

namespace {

using Bytes = std::vector<unsigned char>;

// ---- NIST KAT DRBG (AES-256 CTR, as in PQClean test/common/nistkatrng.c) --

struct NistDrbg {
    unsigned char key[32]{};
    unsigned char v[16]{};

    static void Increment(unsigned char (&v)[16])
    {
        for (int j = 15; j >= 0; --j) {
            if (v[j] == 0xff) {
                v[j] = 0x00;
            } else {
                ++v[j];
                break;
            }
        }
    }

    void Update(const unsigned char* provided)
    {
        unsigned char temp[48];
        for (int i = 0; i < 3; ++i) {
            Increment(v);
            AES256Encrypt(key).Encrypt(temp + 16 * i, v);
        }
        if (provided) {
            for (int i = 0; i < 48; ++i) temp[i] ^= provided[i];
        }
        std::memcpy(key, temp, 32);
        std::memcpy(v, temp + 32, 16);
    }

    void Init(const unsigned char* entropy)
    {
        std::memset(key, 0, sizeof(key));
        std::memset(v, 0, sizeof(v));
        Update(entropy);
    }

    void Generate(unsigned char* buf, size_t n)
    {
        unsigned char block[16];
        size_t i{0};
        while (n > 0) {
            Increment(v);
            AES256Encrypt(key).Encrypt(block, v);
            const size_t take{std::min<size_t>(16, n)};
            std::memcpy(buf + i, block, take);
            i += take;
            n -= take;
        }
        Update(nullptr);
    }
};

NistDrbg g_drbg;
int DrbgRandomBytes(uint8_t* out, size_t n)
{
    g_drbg.Generate(out, n);
    return 0;
}

std::string HexUpper(Span<const unsigned char> b)
{
    std::string s{HexStr(b)};
    for (char& c : s) c = ToUpper(c);
    return s;
}

/** Detached signature (0x39 || nonce || body) from a PQClean signed message
 *  (len(2) || nonce(40) || msg || 0x29 || body). */
Bytes DetachedFromSM(const Bytes& sm, size_t mlen)
{
    const size_t bodylen{((size_t(sm[0]) << 8) | sm[1]) - 1};
    Bytes sig{0x39};
    sig.insert(sig.end(), sm.begin() + 2, sm.begin() + 42);
    BOOST_REQUIRE_EQUAL(sm[42 + mlen], 0x29);
    sig.insert(sig.end(), sm.begin() + 43 + mlen, sm.begin() + 43 + mlen + bodylen);
    BOOST_REQUIRE_EQUAL(43 + mlen + bodylen, sm.size());
    return sig;
}

// ---- signers --------------------------------------------------------------

void FalconKeyPair(Bytes& pk, Bytes& sk, unsigned char seed)
{
    pk.resize(BITCOIN_FALCON512_PUBLICKEYBYTES);
    sk.resize(BITCOIN_FALCON512_SECRETKEYBYTES);
    bitcoin_falcon512_rng_seed(&seed, 1);
    BOOST_REQUIRE_EQUAL(bitcoin_falcon512_keypair(pk.data(), sk.data()), 0);
}

Bytes FalconSign(const Bytes& sk, const uint256& msg, unsigned char seed)
{
    Bytes sig(BITCOIN_FALCON512_MAX_SIGBYTES);
    size_t siglen{0};
    bitcoin_falcon512_rng_seed(&seed, 1);
    BOOST_REQUIRE_EQUAL(bitcoin_falcon512_sign(sig.data(), &siglen, msg.data(), msg.size(), sk.data()), 0);
    sig.resize(siglen);
    return sig;
}

void SlhKeyPair(Bytes& pk, Bytes& sk, unsigned char seed)
{
    pk.resize(BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES);
    sk.resize(BITCOIN_SLHDSA_SHA2_128S_SECRETKEYBYTES);
    const Bytes s1(16, seed), s2(16, seed ^ 0x55), s3(16, seed ^ 0xaa);
    BOOST_REQUIRE_EQUAL(bitcoin_slhdsa_sha2_128s_keygen(sk.data(), pk.data(), s1.data(), s2.data(), s3.data()), 0);
}

Bytes SlhSign(const Bytes& sk, const uint256& msg)
{
    Bytes sig(BITCOIN_SLHDSA_SHA2_128S_SIGBYTES);
    const size_t n{bitcoin_slhdsa_sha2_128s_sign(sig.data(), msg.data(), msg.size(), UCharCast(PQ_SLHDSA_CONTEXT.data()),
                                                 PQ_SLHDSA_CONTEXT.size(), sk.data(), /*addrnd=*/nullptr)};
    BOOST_REQUIRE_EQUAL(n, sig.size());
    return sig;
}

// ---- script helpers -------------------------------------------------------

std::vector<Bytes> Chunks(const Bytes& data)
{
    std::vector<Bytes> out;
    for (size_t i = 0; i < data.size(); i += PQ_CHUNK_SIZE) {
        out.emplace_back(data.begin() + i, data.begin() + std::min(data.size(), i + PQ_CHUNK_SIZE));
    }
    return out;
}

CScript PQWitnessScript(int64_t alg, int64_t n_sig, int64_t n_pk, const Bytes& pk, const CPubKey* ec_key = nullptr)
{
    uint256 h;
    CSHA256().Write(pk.data(), pk.size()).Finalize(h.begin());
    CScript s;
    if (ec_key) s << ToByteVector(*ec_key) << OP_CHECKSIGVERIFY;
    s << alg << n_sig << n_pk << ToByteVector(h) << OP_CHECKSIGPQVERIFY;
    const int64_t drops{4 + n_sig + n_pk};
    for (int64_t i = 0; i < drops / 2; ++i) s << OP_2DROP;
    if (drops % 2) s << OP_DROP;
    s << OP_1;
    return s;
}

constexpr unsigned int BASE_FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_REDUCED_ELEMENT_SIZE};
constexpr unsigned int PQ_FLAGS{BASE_FLAGS | SCRIPT_VERIFY_PQ_CHECKSIG};

/** One P2WSH output and a transaction spending it. */
struct PQSpend {
    CScript witness_script;
    CMutableTransaction credit, spend;
    CAmount amount{100000};
    std::vector<Bytes> sig_chunks, pk_chunks;
    std::optional<Bytes> ec_sig;

    PQSpend(int64_t alg, const Bytes& pk, int64_t n_sig, const CPubKey* ec_key = nullptr)
    {
        pk_chunks = Chunks(pk);
        witness_script = PQWitnessScript(alg, n_sig, pk_chunks.size(), pk, ec_key);
        credit = BuildCreditingTransaction(GetScriptForDestination(WitnessV0ScriptHash(witness_script)), amount);
        spend = BuildSpendingTransaction(CScript(), CScriptWitness(), CTransaction(credit));
    }

    uint256 Sighash() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(spend, {credit.vout[0]});
        return SignatureHash(witness_script, spend, 0, SIGHASH_ALL, amount, SigVersion::WITNESS_V0, &txdata);
    }

    void SetSig(Bytes sig, unsigned char hashtype = SIGHASH_ALL)
    {
        sig.push_back(hashtype);
        sig_chunks = Chunks(sig);
    }

    void SignEC(const CKey& key)
    {
        Bytes sig;
        BOOST_REQUIRE(key.Sign(Sighash(), sig));
        sig.push_back(SIGHASH_ALL);
        ec_sig = sig;
    }

    CScriptWitness Witness() const
    {
        CScriptWitness w;
        for (const auto& c : sig_chunks) w.stack.push_back(c);
        for (const auto& c : pk_chunks) w.stack.push_back(c);
        if (ec_sig) w.stack.push_back(*ec_sig);
        w.stack.emplace_back(witness_script.begin(), witness_script.end());
        return w;
    }

    ScriptError Verify(unsigned int flags) const
    {
        CMutableTransaction tx{spend};
        tx.vin[0].scriptWitness = Witness();
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {credit.vout[0]});
        MutableTransactionSignatureChecker checker(&tx, 0, amount, txdata, MissingDataBehavior::ASSERT_FAIL);
        ScriptError err;
        VerifyScript(CScript(), credit.vout[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err);
        return err;
    }
};

/** A P2WSH output with an arbitrary witness script and a transaction spending
 * it, for scripts other than the templates. */
struct ScriptSpend {
    CScript witness_script;
    CMutableTransaction credit, spend;
    CAmount amount{100000};
    std::vector<Bytes> items; // witness items before the witness script

    explicit ScriptSpend(CScript ws) : witness_script{std::move(ws)}
    {
        credit = BuildCreditingTransaction(GetScriptForDestination(WitnessV0ScriptHash(witness_script)), amount);
        spend = BuildSpendingTransaction(CScript(), CScriptWitness(), CTransaction(credit));
    }

    uint256 Sighash() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(spend, {credit.vout[0]});
        return SignatureHash(witness_script, spend, 0, SIGHASH_ALL, amount, SigVersion::WITNESS_V0, &txdata);
    }

    CTransaction Tx() const
    {
        CMutableTransaction tx{spend};
        tx.vin[0].scriptWitness.stack = items;
        tx.vin[0].scriptWitness.stack.emplace_back(witness_script.begin(), witness_script.end());
        return CTransaction{tx};
    }

    ScriptError Verify(unsigned int flags) const
    {
        const CTransaction tx{Tx()};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {credit.vout[0]});
        TransactionSignatureChecker checker(&tx, 0, amount, txdata, MissingDataBehavior::ASSERT_FAIL);
        ScriptError err;
        VerifyScript(CScript(), credit.vout[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err);
        return err;
    }

    ScriptError VerifyCaching(unsigned int flags, SignatureCache& cache, bool store) const
    {
        const CTransaction tx{Tx()};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, {credit.vout[0]});
        CachingTransactionSignatureChecker checker(&tx, 0, amount, store, cache, txdata);
        ScriptError err;
        VerifyScript(CScript(), credit.vout[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err);
        return err;
    }
};

uint256 Sha256(const Bytes& b)
{
    uint256 h;
    CSHA256().Write(b.data(), b.size()).Finalize(h.begin());
    return h;
}

/** <alg> <m> <k> <SHA256(pk)> as script pushes. */
CScript& PushOperands(CScript& s, int64_t alg, int64_t n_sig, int64_t n_pk, const Bytes& pk)
{
    return s << alg << n_sig << n_pk << ToByteVector(Sha256(pk));
}

CScript& Drop(CScript& s, int64_t n)
{
    for (int64_t i = 0; i < n / 2; ++i) s << OP_2DROP;
    if (n % 2) s << OP_DROP;
    return s;
}

void AppendAll(std::vector<Bytes>& out, const std::vector<Bytes>& in) { out.insert(out.end(), in.begin(), in.end()); }

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_checksig_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(shake256_vectors)
{
    // The stack-only SHAKE256 that replaces PQClean's fips202.c.
    uint8_t out[200];
    bitcoin_pq_shake256incctx st;
    bitcoin_pq_shake256_inc_init(&st);
    bitcoin_pq_shake256_inc_finalize(&st);
    bitcoin_pq_shake256_inc_squeeze(out, 32, &st);
    BOOST_CHECK_EQUAL(HexStr(Span{out, 32}), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");

    // 300 bytes absorbed in uneven pieces, 200 squeezed in uneven pieces
    // (both cross the 136-byte rate).
    Bytes msg(300);
    for (size_t i = 0; i < msg.size(); ++i) msg[i] = i % 251;
    bitcoin_pq_shake256_inc_init(&st);
    bitcoin_pq_shake256_inc_absorb(&st, msg.data(), 7);
    bitcoin_pq_shake256_inc_absorb(&st, msg.data() + 7, 150);
    bitcoin_pq_shake256_inc_absorb(&st, msg.data() + 157, 143);
    bitcoin_pq_shake256_inc_finalize(&st);
    bitcoin_pq_shake256_inc_squeeze(out, 1, &st);
    bitcoin_pq_shake256_inc_squeeze(out + 1, 140, &st);
    bitcoin_pq_shake256_inc_squeeze(out + 141, 59, &st);
    bitcoin_pq_shake256_inc_ctx_release(&st);
    BOOST_CHECK_EQUAL(HexStr(Span{out + 168, 32}), "4c08df8a8590dbe1c1256d92134db25fb404467d974e601b20a2c34dca5d3b46");
    uint256 h;
    CSHA256().Write(out, sizeof(out)).Finalize(h.begin());
    BOOST_CHECK_EQUAL(HexStr(h), "5e3d5b167cd077dc0823935104d10bd39ccc8b5d53aa0af8b0b619fb98f081c8");
}

BOOST_AUTO_TEST_CASE(falcon512_nist_kat)
{
    // Rerun PQClean's test/crypto_sign/nistkat.c through this build (our
    // SHAKE256, PQClean key generation and signing, the NIST DRBG) and
    // compare with the nistkat-sha256 that PQClean's META.yml records.
    unsigned char entropy[48], seed[48];
    for (int i = 0; i < 48; ++i) entropy[i] = i;
    g_drbg.Init(entropy);
    bitcoin_pq_set_rng(DrbgRandomBytes);
    Bytes m(33), pk(BITCOIN_FALCON512_PUBLICKEYBYTES), sk(BITCOIN_FALCON512_SECRETKEYBYTES);
    DrbgRandomBytes(seed, 48);
    DrbgRandomBytes(m.data(), m.size());
    g_drbg.Init(seed);
    BOOST_REQUIRE_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_keypair(pk.data(), sk.data()), 0);
    Bytes sm(m.size() + BITCOIN_FALCON512_MAX_SIGBYTES);
    size_t smlen{0};
    BOOST_REQUIRE_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign(sm.data(), &smlen, m.data(), m.size(), sk.data()), 0);
    sm.resize(smlen);
    bitcoin_pq_set_rng(nullptr);

    const std::string rsp{strprintf("count = 0\nseed = %s\nmlen = 33\nmsg = %s\npk = %s\nsk = %s\nsmlen = %d\nsm = %s\n",
                                    HexUpper(seed), HexUpper(m), HexUpper(pk), HexUpper(sk), smlen, HexUpper(sm))};
    uint256 rsp_hash;
    CSHA256().Write(UCharCast(rsp.data()), rsp.size()).Finalize(rsp_hash.begin());
    BOOST_CHECK_EQUAL(HexStr(rsp_hash), "da27fe8a462de7307ddf1f9b00072a457d9c5b14e838c148fbe2662094b9a2ca");

    Bytes opened(sm.size());
    size_t opened_len{0};
    BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_open(opened.data(), &opened_len, sm.data(), sm.size(), pk.data()), 0);

    // The consensus verifier accepts the same signature in detached form.
    const auto sig{DetachedFromSM(sm, m.size())};
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(sig.data(), sig.size(), m.data(), m.size(), pk.data(), pk.size()), 1);

    for (size_t i : {size_t{0}, size_t{1}, size_t{20}, size_t{41}, size_t{42}, size_t{100}, sig.size() - 1}) {
        auto bad{sig};
        bad[i] ^= 0x01;
        BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(bad.data(), bad.size(), m.data(), m.size(), pk.data(), pk.size()), 0);
    }
    auto bad_msg{m};
    bad_msg[0] ^= 1;
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(sig.data(), sig.size(), bad_msg.data(), bad_msg.size(), pk.data(), pk.size()), 0);
    auto bad_pk{pk};
    bad_pk[500] ^= 1;
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(sig.data(), sig.size(), m.data(), m.size(), bad_pk.data(), bad_pk.size()), 0);
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(sig.data(), sig.size() - 1, m.data(), m.size(), pk.data(), pk.size()), 0);
    auto longer{sig};
    longer.push_back(0);
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(longer.data(), longer.size(), m.data(), m.size(), pk.data(), pk.size()), 0);

    // Zero padding to the falcon-padded-512 length (666 bytes): PQClean's
    // verify accepts this second encoding, the strict wrapper does not.
    BOOST_REQUIRE(sig.size() < 666);
    auto padded{sig};
    padded.resize(666, 0);
    BOOST_CHECK_EQUAL(PQCLEAN_FALCON512_CLEAN_crypto_sign_verify(padded.data(), padded.size(), m.data(), m.size(), pk.data()), 0);
    BOOST_CHECK_EQUAL(bitcoin_falcon512_verify(padded.data(), padded.size(), m.data(), m.size(), pk.data(), pk.size()), 0);
}

BOOST_AUTO_TEST_CASE(falcon512_roundtrip)
{
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 7);
    for (unsigned char i = 0; i < 8; ++i) {
        const uint256 msg{Hash(Bytes{i})};
        const auto sig{FalconSign(sk, msg, i)};
        BOOST_CHECK(sig.size() <= BITCOIN_FALCON512_MAX_SIGBYTES);
        BOOST_CHECK(PQVerifySignature(PQ_ALG_FALCON512, sig, pk, msg));
        BOOST_CHECK(!PQVerifySignature(PQ_ALG_FALCON512, sig, pk, Hash(msg)));
        BOOST_CHECK(!PQVerifySignature(PQ_ALG_SLHDSA_SHA2_128S, sig, pk, msg));
        BOOST_CHECK(!PQVerifySignature(99, sig, pk, msg));
    }
}

BOOST_AUTO_TEST_CASE(slhdsa_acvp)
{
    // NIST ACVP vectors for SLH-DSA-SHA2-128s, pure external interface.
    const UniValue tests{read_json(json_tests::slh_dsa_sha2_128s_acvp)};
    int keygen{0}, siggen{0}, sigver{0}, sigver_pass{0};
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& t{tests[i]};
        const std::string type{t["type"].get_str()};
        if (type == "keyGen") {
            Bytes sk(64), pk(32);
            const auto sk_seed{ParseHex(t["skSeed"].get_str())}, sk_prf{ParseHex(t["skPrf"].get_str())}, pk_seed{ParseHex(t["pkSeed"].get_str())};
            BOOST_REQUIRE_EQUAL(bitcoin_slhdsa_sha2_128s_keygen(sk.data(), pk.data(), sk_seed.data(), sk_prf.data(), pk_seed.data()), 0);
            BOOST_CHECK_EQUAL(HexUpper(sk), t["sk"].get_str());
            BOOST_CHECK_EQUAL(HexUpper(pk), t["pk"].get_str());
            ++keygen;
        } else if (type == "sigGen") {
            const auto sk{ParseHex(t["sk"].get_str())}, pk{ParseHex(t["pk"].get_str())};
            const auto msg{ParseHex(t["message"].get_str())}, ctx{ParseHex(t["context"].get_str())};
            Bytes sig(BITCOIN_SLHDSA_SHA2_128S_SIGBYTES);
            BOOST_REQUIRE_EQUAL(bitcoin_slhdsa_sha2_128s_sign(sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), sk.data(), nullptr), sig.size());
            BOOST_CHECK_EQUAL(HexUpper(sig), t["signature"].get_str());
            BOOST_CHECK_EQUAL(bitcoin_slhdsa_sha2_128s_verify(sig.data(), sig.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), pk.data(), pk.size()), 1);
            ++siggen;
        } else if (type == "sigVer") {
            const auto pk{ParseHex(t["pk"].get_str())}, msg{ParseHex(t["message"].get_str())};
            const auto ctx{ParseHex(t["context"].get_str())}, sig{ParseHex(t["signature"].get_str())};
            const bool expected{t["testPassed"].get_bool()};
            const int got{bitcoin_slhdsa_sha2_128s_verify(sig.data(), sig.size(), msg.data(), msg.size(), ctx.data(), ctx.size(), pk.data(), pk.size())};
            BOOST_CHECK_MESSAGE(got == (expected ? 1 : 0), strprintf("tcId %d (%s)", t["tcId"].getInt<int>(), t["reason"].get_str()));
            ++sigver;
            sigver_pass += expected;
        }
    }
    BOOST_CHECK_EQUAL(keygen, 10);
    BOOST_CHECK_EQUAL(siggen, 3);
    BOOST_CHECK_EQUAL(sigver, 14);
    BOOST_CHECK_EQUAL(sigver_pass, 2);
}

BOOST_AUTO_TEST_CASE(slhdsa_context)
{
    // The opcode signs with context PQ_SLHDSA_CONTEXT: the same key and
    // message under another context (or none) do not verify.
    Bytes pk, sk;
    SlhKeyPair(pk, sk, 3);
    const uint256 msg{Hash(Bytes{1})};
    const auto sig{SlhSign(sk, msg)};
    BOOST_CHECK(PQVerifySignature(PQ_ALG_SLHDSA_SHA2_128S, sig, pk, msg));
    BOOST_CHECK(!PQVerifySignature(PQ_ALG_SLHDSA_SHA2_128S, sig, pk, Hash(msg)));
    BOOST_CHECK_EQUAL(bitcoin_slhdsa_sha2_128s_verify(sig.data(), sig.size(), msg.data(), msg.size(), nullptr, 0, pk.data(), pk.size()), 0);
    const std::string other{"OP_CHECKSIGPQVERIFX"};
    BOOST_CHECK_EQUAL(bitcoin_slhdsa_sha2_128s_verify(sig.data(), sig.size(), msg.data(), msg.size(), UCharCast(other.data()), other.size(), pk.data(), pk.size()), 0);
    BOOST_CHECK(!PQVerifySignature(PQ_ALG_SLHDSA_SHA2_128S, Span{sig}.first(sig.size() - 1), pk, msg));
}

BOOST_AUTO_TEST_CASE(opcode_falcon)
{
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 1);
    PQSpend s(PQ_ALG_FALCON512, pk, 3);
    const auto sig{FalconSign(sk, s.Sighash(), 1)};
    s.SetSig(sig);
    BOOST_REQUIRE_EQUAL(s.sig_chunks.size(), 3U);
    BOOST_REQUIRE_EQUAL(s.pk_chunks.size(), 4U);

    BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS), SCRIPT_ERR_OK);

    // Before activation: a NOP. Policy refuses it; consensus accepts ANY
    // witness (see the hybrid test for the mitigation).
    BOOST_CHECK_EQUAL(s.Verify(BASE_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS);
    PQSpend garbage{s};
    auto junk{sig};
    junk[60] ^= 0xff;
    garbage.SetSig(junk);
    BOOST_CHECK_EQUAL(garbage.Verify(BASE_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(garbage.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_SIG);

    PQSpend other{s};
    other.spend.nLockTime = 1;
    BOOST_CHECK_EQUAL(other.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_SIG);

    for (unsigned char ht : {0x00, 0x02, 0x03, 0x81, 0x21}) {
        PQSpend t{s};
        t.SetSig(sig, ht);
        BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_HASHTYPE);
    }
    {
        // Same bytes, other split: move one byte from the second (full)
        // chunk into the last one.
        PQSpend t{s};
        BOOST_REQUIRE(t.sig_chunks[2].size() < PQ_CHUNK_SIZE);
        t.sig_chunks[2].insert(t.sig_chunks[2].begin(), t.sig_chunks[1].back());
        t.sig_chunks[1].pop_back();
        BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_CHUNKS);
    }
    {
        PQSpend t{s};
        t.pk_chunks.back().clear();
        BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_CHUNKS);
    }
    {
        Bytes pk2, sk2;
        FalconKeyPair(pk2, sk2, 2);
        PQSpend t{s};
        t.pk_chunks = Chunks(pk2);
        BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_PUBKEYHASH);
    }
    {
        // 257-byte item: refused by RDTS before the opcode runs.
        PQSpend t{s};
        t.sig_chunks[0].push_back(0);
        BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PUSH_SIZE);
    }
    {
        PQSpend t{s};
        t.sig_chunks.pop_back();
        BOOST_CHECK(t.Verify(PQ_FLAGS) != SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(opcode_slhdsa)
{
    Bytes pk, sk;
    SlhKeyPair(pk, sk, 9);
    PQSpend s(PQ_ALG_SLHDSA_SHA2_128S, pk, 31);
    s.SetSig(SlhSign(sk, s.Sighash()));
    BOOST_REQUIRE_EQUAL(s.sig_chunks.size(), 31U);
    BOOST_REQUIRE_EQUAL(s.pk_chunks.size(), 1U);
    BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS), SCRIPT_ERR_OK);
    BOOST_REQUIRE(MatchPQTemplate(s.witness_script));

    // Multi-use: a second signature from the same key, over a different
    // transaction (e.g. a fee bump), is equally valid.
    PQSpend bumped{s};
    bumped.spend.vout[0].nValue -= 1000;
    bumped.SetSig(SlhSign(sk, bumped.Sighash()));
    BOOST_CHECK_EQUAL(bumped.Verify(PQ_FLAGS), SCRIPT_ERR_OK);

    PQSpend other{s};
    other.spend.vout[0].nValue -= 1;
    BOOST_CHECK_EQUAL(other.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_SIG);

    // Chunk count in the script must match the witness.
    PQSpend wrong_n(PQ_ALG_SLHDSA_SHA2_128S, pk, 30);
    wrong_n.sig_chunks = s.sig_chunks;
    BOOST_CHECK(wrong_n.Verify(PQ_FLAGS) != SCRIPT_ERR_OK);
    // Above PQ_MAX_CHUNKS.
    PQSpend too_many(PQ_ALG_SLHDSA_SHA2_128S, pk, 33);
    too_many.sig_chunks = s.sig_chunks;
    BOOST_CHECK_EQUAL(too_many.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_CHUNKS);
}

BOOST_AUTO_TEST_CASE(opcode_hybrid)
{
    // <ec_pk> OP_CHECKSIGVERIFY + PQ: protected by secp256k1 before
    // activation and by both after.
    CKey ec_key, other_key;
    ec_key.MakeNewKey(true);
    other_key.MakeNewKey(true);
    const CPubKey ec_pub{ec_key.GetPubKey()};
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 5);
    PQSpend s(PQ_ALG_FALCON512, pk, 3, &ec_pub);
    const auto tmpl{MatchPQTemplate(s.witness_script)};
    BOOST_REQUIRE(tmpl);
    BOOST_CHECK(tmpl->hybrid);

    const auto pq_sig{FalconSign(sk, s.Sighash(), 5)};
    s.SetSig(pq_sig);
    s.SignEC(ec_key);
    BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(s.Verify(BASE_FLAGS), SCRIPT_ERR_OK);

    // Before activation the PQ part is a NOP but the EC signature is not.
    PQSpend no_ec{s};
    no_ec.SignEC(other_key);
    BOOST_CHECK_EQUAL(no_ec.Verify(BASE_FLAGS), SCRIPT_ERR_CHECKSIGVERIFY);
    BOOST_CHECK_EQUAL(no_ec.Verify(PQ_FLAGS), SCRIPT_ERR_CHECKSIGVERIFY);

    // After activation the EC signature alone is not enough.
    PQSpend no_pq{s};
    auto bad{pq_sig};
    bad[50] ^= 1;
    no_pq.SetSig(bad);
    BOOST_CHECK_EQUAL(no_pq.Verify(BASE_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(no_pq.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(opcode_unknown_alg_and_sigversion)
{
    PQSpend u(77, Bytes(10, 0xaa), 1);
    u.SetSig({0x01, 0x02});
    BOOST_CHECK_EQUAL(u.Verify(PQ_FLAGS), SCRIPT_ERR_OK);
    BOOST_CHECK_EQUAL(u.Verify(PQ_FLAGS | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS), SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_ALG);
    BOOST_CHECK(!MatchPQTemplate(u.witness_script));

    std::vector<Bytes> stack{{0x01}, {0x01}, {0x01}, Bytes(32)};
    ScriptError err;
    BOOST_CHECK(!EvalScript(stack, CScript() << OP_CHECKSIGPQVERIFY, PQ_FLAGS, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIGVERSION);
    BOOST_CHECK(!EvalScript(stack, CScript() << OP_CHECKSIGPQVERIFY, PQ_FLAGS, BaseSignatureChecker(), SigVersion::TAPSCRIPT, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_SIGVERSION);
    BOOST_CHECK(EvalScript(stack, CScript() << OP_CHECKSIGPQVERIFY, BASE_FLAGS, BaseSignatureChecker(), SigVersion::BASE, &err));
}

BOOST_AUTO_TEST_CASE(templates)
{
    const Bytes falcon_pk(BITCOIN_FALCON512_PUBLICKEYBYTES, 9), slh_pk(BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES, 9);
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub{key.GetPubKey()};
    for (const CPubKey* ec : {static_cast<const CPubKey*>(nullptr), &pub}) {
        const auto f{MatchPQTemplate(PQWitnessScript(PQ_ALG_FALCON512, 3, 4, falcon_pk, ec))};
        BOOST_REQUIRE(f);
        BOOST_CHECK_EQUAL(f->alg, PQ_ALG_FALCON512);
        BOOST_CHECK_EQUAL(f->hybrid, ec != nullptr);
        const auto s{MatchPQTemplate(PQWitnessScript(PQ_ALG_SLHDSA_SHA2_128S, 31, 1, slh_pk, ec))};
        BOOST_REQUIRE(s);
        BOOST_CHECK_EQUAL(s->n_sig_chunks, 31);
        // Wrong chunk counts for the algorithm.
        BOOST_CHECK(!MatchPQTemplate(PQWitnessScript(PQ_ALG_FALCON512, 4, 4, falcon_pk, ec)));
        BOOST_CHECK(!MatchPQTemplate(PQWitnessScript(PQ_ALG_SLHDSA_SHA2_128S, 31, 2, slh_pk, ec)));
    }
    CScript ws{PQWitnessScript(PQ_ALG_FALCON512, 3, 4, falcon_pk)};
    BOOST_CHECK(!MatchPQTemplate(ws << OP_DROP));                    // trailing opcode
    BOOST_CHECK(!MatchPQTemplate(CScript() << OP_1 << OP_CHECKSIGPQVERIFY));
    // Uncompressed EC key: not the hybrid template.
    CKey ukey;
    ukey.MakeNewKey(false);
    const CPubKey upub{ukey.GetPubKey()};
    BOOST_CHECK(!MatchPQTemplate(PQWitnessScript(PQ_ALG_FALCON512, 3, 4, falcon_pk, &upub)));
}

BOOST_AUTO_TEST_CASE(sigop_cost)
{
    const Bytes pk(64, 1);
    BOOST_CHECK_EQUAL(GetPQSigOpCost(PQWitnessScript(PQ_ALG_FALCON512, 3, 4, pk)), size_t(PQ_SIGOP_COST_FALCON512));
    BOOST_CHECK_EQUAL(GetPQSigOpCost(PQWitnessScript(PQ_ALG_SLHDSA_SHA2_128S, 31, 1, pk)), size_t(PQ_SIGOP_COST_SLHDSA_SHA2_128S));
    BOOST_CHECK_EQUAL(GetPQSigOpCost(PQWitnessScript(42, 1, 1, pk)), size_t(PQ_SIGOP_COST_UNKNOWN));
    BOOST_CHECK_EQUAL(GetPQSigOpCost(CScript() << OP_CHECKSIGPQVERIFY << OP_CHECKSIGPQVERIFY), size_t(2 * PQ_SIGOP_COST_UNKNOWN));
    BOOST_CHECK_EQUAL(GetPQSigOpCost(CScript() << OP_1), 0U);

    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub{key.GetPubKey()};
    const CScript ws{PQWitnessScript(PQ_ALG_FALCON512, 3, 4, pk, &pub)};
    CScriptWitness w;
    w.stack.emplace_back(ws.begin(), ws.end());
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(ws))};
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk, &w, BASE_FLAGS), 1U);
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript(), spk, &w, PQ_FLAGS), size_t(1 + PQ_SIGOP_COST_FALCON512));
}

BOOST_AUTO_TEST_CASE(signature_cache)
{
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 11);
    PQSpend s(PQ_ALG_FALCON512, pk, 3);
    const auto sig{FalconSign(sk, s.Sighash(), 11)};
    s.SetSig(sig);
    const CTransaction tx{[&] { CMutableTransaction m{s.spend}; m.vin[0].scriptWitness = s.Witness(); return m; }()};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, {s.credit.vout[0]});
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};

    uint256 entry;
    cache.ComputeEntryPQ(entry, PQ_ALG_FALCON512, s.Sighash(), sig, pk);
    BOOST_CHECK(!cache.Get(entry, /*erase=*/false));
    ScriptError err;
    CachingTransactionSignatureChecker storing(&tx, 0, s.amount, /*storeIn=*/true, cache, txdata);
    BOOST_CHECK(VerifyScript(CScript(), s.credit.vout[0].scriptPubKey, &tx.vin[0].scriptWitness, PQ_FLAGS, storing, &err));
    BOOST_CHECK(cache.Get(entry, /*erase=*/false));
    // A different algorithm number with the same bytes is a different entry.
    uint256 other;
    cache.ComputeEntryPQ(other, PQ_ALG_SLHDSA_SHA2_128S, s.Sighash(), sig, pk);
    BOOST_CHECK(!cache.Get(other, /*erase=*/false));
    // The cache is really consulted: an entry planted for an invalid
    // signature makes the caching checker accept it, the plain one does not.
    auto bad_sig{sig};
    bad_sig[100] ^= 1;
    PQSpend forged{s};
    forged.SetSig(bad_sig);
    BOOST_CHECK_EQUAL(forged.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_SIG);
    uint256 planted;
    cache.ComputeEntryPQ(planted, PQ_ALG_FALCON512, s.Sighash(), bad_sig, pk);
    cache.Set(planted);
    const CTransaction forged_tx{[&] { CMutableTransaction m{s.spend}; m.vin[0].scriptWitness = forged.Witness(); return m; }()};
    PrecomputedTransactionData forged_txdata;
    forged_txdata.Init(forged_tx, {s.credit.vout[0]});
    CachingTransactionSignatureChecker reading(&forged_tx, 0, s.amount, /*storeIn=*/false, cache, forged_txdata);
    BOOST_CHECK(VerifyScript(CScript(), s.credit.vout[0].scriptPubKey, &forged_tx.vin[0].scriptWitness, PQ_FLAGS, reading, &err));
}

BOOST_AUTO_TEST_CASE(signature_cache_pubkey_boundary)
{
    // Two checks in one witness script share the sighash. The second uses
    // pk2 = pk1 || sig1[0..10] and sig2 = sig1[10..]. Without the public key's
    // length in the cache entry, (pk2, sig2) hit the entry (pk1, sig1) stored
    // by the first check, so the spend was valid with a storing checker
    // (mempool) and invalid without one (ConnectBlock).
    //
    // sig1[0..10] is Falcon's header byte and the start of its nonce, which the
    // signer picks before it sees the message. So pk2, and the SHA256(pk2) the
    // script commits to, can be fixed before the sighash is known. Here the
    // same RNG seed gives the same nonce for any message.
    Bytes pk1, sk1;
    FalconKeyPair(pk1, sk1, 21);
    Bytes pk2{pk1};
    {
        const Bytes probe{FalconSign(sk1, uint256::ONE, 21)};
        pk2.insert(pk2.end(), probe.begin(), probe.begin() + 10);
    }
    BOOST_REQUIRE_EQUAL(Chunks(pk2).size(), 4U); // 907 bytes, a canonical split

    CScript ws;
    PushOperands(ws, PQ_ALG_FALCON512, 3, 4, pk1) << OP_CHECKSIGPQVERIFY;
    Drop(ws, 4 + 3 + 4);
    PushOperands(ws, PQ_ALG_FALCON512, 3, 4, pk2) << OP_CHECKSIGPQVERIFY;
    Drop(ws, 4 + 3 + 4);
    ws << OP_1;
    ScriptSpend t{ws};
    const uint256 h{t.Sighash()};
    const Bytes sig1{FalconSign(sk1, h, 21)};
    BOOST_REQUIRE(std::equal(sig1.begin(), sig1.begin() + 10, pk2.begin() + pk1.size()));
    const Bytes sig2(sig1.begin() + 10, sig1.end());

    // Entry level: the two splits are different entries.
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    uint256 e1, e2;
    cache.ComputeEntryPQ(e1, PQ_ALG_FALCON512, h, sig1, pk1);
    cache.ComputeEntryPQ(e2, PQ_ALG_FALCON512, h, sig2, pk2);
    BOOST_CHECK(e1 != e2);

    // Script level. Witness, bottom first: the second check's items, then the
    // first's.
    Bytes s1{sig1}, s2{sig2};
    s1.push_back(SIGHASH_ALL);
    s2.push_back(SIGHASH_ALL);
    BOOST_REQUIRE_EQUAL(Chunks(s1).size(), 3U);
    BOOST_REQUIRE_EQUAL(Chunks(s2).size(), 3U);
    AppendAll(t.items, Chunks(s2));
    AppendAll(t.items, Chunks(pk2));
    AppendAll(t.items, Chunks(s1));
    AppendAll(t.items, Chunks(pk1));

    // Refused for the public key's size, with or without the cache, and the
    // same whether the first check's entry is stored or not.
    BOOST_CHECK_EQUAL(t.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    BOOST_CHECK_EQUAL(t.VerifyCaching(PQ_FLAGS, cache, /*store=*/true), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    BOOST_CHECK(cache.Get(e1, /*erase=*/false)); // the first check ran and stored its entry
    BOOST_CHECK_EQUAL(t.VerifyCaching(PQ_FLAGS, cache, /*store=*/false), SCRIPT_ERR_PQ_PUBKEY_SIZE);

    // A public key of the wrong size in a template spend.
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 22);
    Bytes long_pk{pk};
    long_pk.push_back(0);
    PQSpend w(PQ_ALG_FALCON512, long_pk, 3);
    w.SetSig(FalconSign(sk, w.Sighash(), 22));
    BOOST_CHECK_EQUAL(w.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_PUBKEY_SIZE);
    // Unknown algorithms take any size (soft-fork upgradable).
    PQSpend u(77, long_pk, 1);
    u.SetSig({0x01});
    BOOST_CHECK_EQUAL(u.Verify(PQ_FLAGS), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(operands_in_script)
{
    // The operands come from the witness and the script only has filler
    // opcodes before OP_CHECKSIGPQVERIFY: the sigop counter read OP_1 (Falcon,
    // 2) while the interpreter ran SLH-DSA (16). Refused before verifying.
    const Bytes slh_pk(BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES, 3);
    CScript ws;
    ws << OP_1 << OP_DROP << OP_NOP << OP_NOP << OP_CHECKSIGPQVERIFY;
    Drop(ws, 4 + 31 + 1);
    ws << OP_1;
    ScriptSpend s{ws};
    AppendAll(s.items, Chunks(Bytes(BITCOIN_SLHDSA_SHA2_128S_SIGBYTES + 1, 5)));
    AppendAll(s.items, Chunks(slh_pk));
    s.items.push_back(CScriptNum(PQ_ALG_SLHDSA_SHA2_128S).getvch());
    s.items.push_back(CScriptNum(31).getvch());
    s.items.push_back(CScriptNum(1).getvch());
    s.items.push_back(ToByteVector(Sha256(slh_pk)));
    BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS), SCRIPT_ERR_PQ_OPERANDS);
    BOOST_CHECK_EQUAL(GetPQSigOpCost(ws), size_t(PQ_SIGOP_COST_UNKNOWN));
    // Before activation it is a NOP, as before.
    BOOST_CHECK_EQUAL(s.Verify(BASE_FLAGS), SCRIPT_ERR_OK);

    // Three operands in the script, one from the witness: refused too.
    {
        CScript ws3;
        ws3 << PQ_ALG_SLHDSA_SHA2_128S << 31 << 1 << OP_NOP << OP_CHECKSIGPQVERIFY;
        BOOST_CHECK_EQUAL(GetPQSigOpCost(ws3), size_t(PQ_SIGOP_COST_UNKNOWN));
        std::vector<Bytes> stack{ToByteVector(Sha256(slh_pk))};
        ScriptError err;
        BOOST_CHECK(!EvalScript(stack, ws3, PQ_FLAGS, BaseSignatureChecker(), SigVersion::WITNESS_V0, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_OPERANDS);
    }
    // The rule applies to unknown algorithms as well.
    {
        std::vector<Bytes> stack{{0x4d}, {0x01}, {0x01}, Bytes(32)};
        ScriptError err;
        BOOST_CHECK(!EvalScript(stack, CScript() << OP_NOP << OP_NOP << OP_NOP << OP_NOP << OP_CHECKSIGPQVERIFY, PQ_FLAGS, BaseSignatureChecker(), SigVersion::WITNESS_V0, &err));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_PQ_OPERANDS);
    }
}

BOOST_AUTO_TEST_CASE(repeated_checks)
{
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 31);
    const auto spend{[&](const CScript& ws) {
        ScriptSpend s{ws};
        Bytes sig{FalconSign(sk, s.Sighash(), 31)};
        sig.push_back(SIGHASH_ALL);
        AppendAll(s.items, Chunks(sig));
        AppendAll(s.items, Chunks(pk));
        return s;
    }};

    // The opcode leaves the stack unchanged, but a second one right after the
    // first has no operands of its own in the script.
    {
        CScript ws;
        PushOperands(ws, PQ_ALG_FALCON512, 3, 4, pk) << OP_CHECKSIGPQVERIFY << OP_CHECKSIGPQVERIFY;
        Drop(ws, 4 + 3 + 4);
        ws << OP_1;
        BOOST_CHECK_EQUAL(spend(ws).Verify(PQ_FLAGS), SCRIPT_ERR_PQ_OPERANDS);
    }
    // Checking the same signature again needs its operands written again
    // (36 bytes) and is charged again.
    {
        CScript ws;
        PushOperands(ws, PQ_ALG_FALCON512, 3, 4, pk) << OP_CHECKSIGPQVERIFY << OP_2DROP << OP_2DROP;
        PushOperands(ws, PQ_ALG_FALCON512, 3, 4, pk) << OP_CHECKSIGPQVERIFY;
        Drop(ws, 4 + 3 + 4);
        ws << OP_1;
        BOOST_CHECK_EQUAL(spend(ws).Verify(PQ_FLAGS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(GetPQSigOpCost(ws), size_t(2 * PQ_SIGOP_COST_FALCON512));
    }
    // The charge follows the algorithm that runs: an algorithm number pushed
    // as data rather than OP_1..OP_16 executes (without MINIMALDATA) and is
    // charged as unknown, the maximum.
    {
        CScript ws;
        ws << Bytes{0x01} << 3 << 4 << ToByteVector(Sha256(pk)) << OP_CHECKSIGPQVERIFY;
        Drop(ws, 4 + 3 + 4);
        ws << OP_1;
        BOOST_CHECK_EQUAL(spend(ws).Verify(PQ_FLAGS), SCRIPT_ERR_OK);
        BOOST_CHECK_EQUAL(GetPQSigOpCost(ws), size_t(PQ_SIGOP_COST_UNKNOWN));
    }
}

BOOST_AUTO_TEST_CASE(checks_per_witness_script)
{
    // n checks of the same signature: operands and the opcode for each,
    // OP_2DROP OP_2DROP between them, cleanup and OP_1 at the end.
    const auto script{[](int64_t alg, int64_t n_sig, int64_t n_pk, const Bytes& pk, int n) {
        CScript ws;
        for (int i = 0; i < n; ++i) {
            if (i) ws << OP_2DROP << OP_2DROP;
            PushOperands(ws, alg, n_sig, n_pk, pk) << OP_CHECKSIGPQVERIFY;
        }
        Drop(ws, 4 + n_sig + n_pk);
        ws << OP_1;
        return ws;
    }};
    // Every check is charged. The witness script is exempt from RDTS's 256-byte
    // element limit, so what bounds checks per input is the 201 non-push opcode
    // limit (three per extra check): 65 checks of one Falcon signature run,
    // 66 do not. The block sigop limit bounds them across inputs.
    Bytes pk, sk;
    FalconKeyPair(pk, sk, 41);
    for (int n : {10, 65, 66}) {
        ScriptSpend s{script(PQ_ALG_FALCON512, 3, 4, pk, n)};
        Bytes sig{FalconSign(sk, s.Sighash(), 41)};
        sig.push_back(SIGHASH_ALL);
        AppendAll(s.items, Chunks(sig));
        AppendAll(s.items, Chunks(pk));
        BOOST_CHECK_EQUAL(GetPQSigOpCost(s.witness_script), size_t(n * PQ_SIGOP_COST_FALCON512));
        BOOST_CHECK_EQUAL(s.Verify(PQ_FLAGS), n <= 65 ? SCRIPT_ERR_OK : SCRIPT_ERR_OP_COUNT);
    }
    const Bytes slh_pk(BITCOIN_SLHDSA_SHA2_128S_PUBLICKEYBYTES, 4);
    BOOST_CHECK_EQUAL(GetPQSigOpCost(script(PQ_ALG_SLHDSA_SHA2_128S, 31, 1, slh_pk, 61)), size_t(61 * PQ_SIGOP_COST_SLHDSA_SHA2_128S));
}

BOOST_AUTO_TEST_SUITE_END()
