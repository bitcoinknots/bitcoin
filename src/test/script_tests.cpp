// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <test/data/script_tests.json.h>
#include <test/data/bip341_wallet_vectors.json.h>

#include <coins.h>
#include <common/system.h>
#include <core_io.h>
#include <key.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <rpc/util.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/json.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <test/util/transaction_utils.h>
#include <util/fs.h>
#include <util/strencodings.h>

#if defined(HAVE_CONSENSUS_LIB)
#include <script/bitcoinconsensus.h>
#endif

#include <cstdint>
#include <fstream>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

// Uncomment if you want to output updated JSON tests.
// #define UPDATE_JSON_TESTS

using namespace util::hex_literals;

static const unsigned int gFlags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_STRICTENC;

unsigned int ParseScriptFlags(std::string strFlags);
std::string FormatScriptFlags(unsigned int flags);

struct ScriptErrorDesc
{
    ScriptError_t err;
    const char *name;
};

static ScriptErrorDesc script_errors[]={
    {SCRIPT_ERR_OK, "OK"},
    {SCRIPT_ERR_UNKNOWN_ERROR, "UNKNOWN_ERROR"},
    {SCRIPT_ERR_EVAL_FALSE, "EVAL_FALSE"},
    {SCRIPT_ERR_OP_RETURN, "OP_RETURN"},
    {SCRIPT_ERR_SCRIPT_SIZE, "SCRIPT_SIZE"},
    {SCRIPT_ERR_PUSH_SIZE, "PUSH_SIZE"},
    {SCRIPT_ERR_OP_COUNT, "OP_COUNT"},
    {SCRIPT_ERR_STACK_SIZE, "STACK_SIZE"},
    {SCRIPT_ERR_SIG_COUNT, "SIG_COUNT"},
    {SCRIPT_ERR_PUBKEY_COUNT, "PUBKEY_COUNT"},
    {SCRIPT_ERR_VERIFY, "VERIFY"},
    {SCRIPT_ERR_EQUALVERIFY, "EQUALVERIFY"},
    {SCRIPT_ERR_CHECKMULTISIGVERIFY, "CHECKMULTISIGVERIFY"},
    {SCRIPT_ERR_CHECKSIGVERIFY, "CHECKSIGVERIFY"},
    {SCRIPT_ERR_NUMEQUALVERIFY, "NUMEQUALVERIFY"},
    {SCRIPT_ERR_BAD_OPCODE, "BAD_OPCODE"},
    {SCRIPT_ERR_DISABLED_OPCODE, "DISABLED_OPCODE"},
    {SCRIPT_ERR_INVALID_STACK_OPERATION, "INVALID_STACK_OPERATION"},
    {SCRIPT_ERR_INVALID_ALTSTACK_OPERATION, "INVALID_ALTSTACK_OPERATION"},
    {SCRIPT_ERR_UNBALANCED_CONDITIONAL, "UNBALANCED_CONDITIONAL"},
    {SCRIPT_ERR_NEGATIVE_LOCKTIME, "NEGATIVE_LOCKTIME"},
    {SCRIPT_ERR_UNSATISFIED_LOCKTIME, "UNSATISFIED_LOCKTIME"},
    {SCRIPT_ERR_SIG_HASHTYPE, "SIG_HASHTYPE"},
    {SCRIPT_ERR_SIG_HASHTYPE_TOO_EARLY, "SIG_HASHTYPE_TOO_EARLY"},
    {SCRIPT_ERR_SIG_DER, "SIG_DER"},
    {SCRIPT_ERR_MINIMALDATA, "MINIMALDATA"},
    {SCRIPT_ERR_SIG_PUSHONLY, "SIG_PUSHONLY"},
    {SCRIPT_ERR_SIG_HIGH_S, "SIG_HIGH_S"},
    {SCRIPT_ERR_SIG_NULLDUMMY, "SIG_NULLDUMMY"},
    {SCRIPT_ERR_PUBKEYTYPE, "PUBKEYTYPE"},
    {SCRIPT_ERR_CLEANSTACK, "CLEANSTACK"},
    {SCRIPT_ERR_MINIMALIF, "MINIMALIF"},
    {SCRIPT_ERR_SIG_NULLFAIL, "NULLFAIL"},
    {SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS, "DISCOURAGE_UPGRADABLE_NOPS"},
    {SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"},
    {SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH, "WITNESS_PROGRAM_WRONG_LENGTH"},
    {SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY, "WITNESS_PROGRAM_WITNESS_EMPTY"},
    {SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH, "WITNESS_PROGRAM_MISMATCH"},
    {SCRIPT_ERR_WITNESS_MALLEATED, "WITNESS_MALLEATED"},
    {SCRIPT_ERR_WITNESS_MALLEATED_P2SH, "WITNESS_MALLEATED_P2SH"},
    {SCRIPT_ERR_WITNESS_UNEXPECTED, "WITNESS_UNEXPECTED"},
    {SCRIPT_ERR_WITNESS_PUBKEYTYPE, "WITNESS_PUBKEYTYPE"},
    {SCRIPT_ERR_OP_CODESEPARATOR, "OP_CODESEPARATOR"},
    {SCRIPT_ERR_SIG_FINDANDDELETE, "SIG_FINDANDDELETE"},
};

static std::string FormatScriptError(ScriptError_t err)
{
    for (const auto& se : script_errors)
        if (se.err == err)
            return se.name;
    BOOST_ERROR("Unknown scripterror enumeration value, update script_errors in script_tests.cpp.");
    return "";
}

static ScriptError_t ParseScriptError(const std::string& name)
{
    for (const auto& se : script_errors)
        if (se.name == name)
            return se.err;
    BOOST_ERROR("Unknown scripterror \"" << name << "\" in test description");
    return SCRIPT_ERR_UNKNOWN_ERROR;
}

struct ScriptTest : BasicTestingSetup {
void DoTest(const CScript& scriptPubKey, const CScript& scriptSig, const CScriptWitness& scriptWitness, uint32_t flags, const std::string& message, int scriptError, CAmount nValue = 0)
{
    bool expect = (scriptError == SCRIPT_ERR_OK);
    if (flags & SCRIPT_VERIFY_CLEANSTACK) {
        flags |= SCRIPT_VERIFY_P2SH;
        flags |= SCRIPT_VERIFY_WITNESS;
    }
    ScriptError err;
    const CTransaction txCredit{BuildCreditingTransaction(scriptPubKey, nValue)};
    CMutableTransaction tx = BuildSpendingTransaction(scriptSig, scriptWitness, txCredit);
#if defined(HAVE_CONSENSUS_LIB)
    CMutableTransaction tx2 = tx;
#endif
    BOOST_CHECK_MESSAGE(VerifyScript(scriptSig, scriptPubKey, &scriptWitness, flags, MutableTransactionSignatureChecker(&tx, 0, txCredit.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err) == expect, message);
    BOOST_CHECK_MESSAGE(err == scriptError, FormatScriptError(err) + " where " + FormatScriptError((ScriptError_t)scriptError) + " expected: " + message);

    // Verify that removing flags from a passing test or adding flags to a failing test does not change the result.
    for (int i = 0; i < 16; ++i) {
        uint32_t extra_flags(m_rng.randbits(16));
        uint32_t combined_flags{expect ? (flags & ~extra_flags) : (flags | extra_flags)};
        // Weed out some invalid flag combinations.
        if (combined_flags & SCRIPT_VERIFY_CLEANSTACK && ~combined_flags & (SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS)) continue;
        if (combined_flags & SCRIPT_VERIFY_WITNESS && ~combined_flags & SCRIPT_VERIFY_P2SH) continue;
        BOOST_CHECK_MESSAGE(VerifyScript(scriptSig, scriptPubKey, &scriptWitness, combined_flags, MutableTransactionSignatureChecker(&tx, 0, txCredit.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err) == expect, message + strprintf(" (with flags %x)", combined_flags));
    }

#if defined(HAVE_CONSENSUS_LIB)
    DataStream stream;
    stream << TX_WITH_WITNESS(tx2);
    uint32_t libconsensus_flags{flags & bitcoinconsensus_SCRIPT_FLAGS_VERIFY_ALL};
    if (libconsensus_flags == flags) {
        int expectedSuccessCode = expect ? 1 : 0;
        if (flags & bitcoinconsensus_SCRIPT_FLAGS_VERIFY_WITNESS) {
            BOOST_CHECK_MESSAGE(bitcoinconsensus_verify_script_with_amount(scriptPubKey.data(), scriptPubKey.size(), txCredit.vout[0].nValue, UCharCast(stream.data()), stream.size(), 0, libconsensus_flags, nullptr) == expectedSuccessCode, message);
        } else {
            BOOST_CHECK_MESSAGE(bitcoinconsensus_verify_script_with_amount(scriptPubKey.data(), scriptPubKey.size(), 0, UCharCast(stream.data()), stream.size(), 0, libconsensus_flags, nullptr) == expectedSuccessCode, message);
            BOOST_CHECK_MESSAGE(bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), 0, libconsensus_flags, nullptr) == expectedSuccessCode, message);
        }
    }
#endif
}
}; // struct ScriptTest

void static NegateSignatureS(std::vector<unsigned char>& vchSig) {
    // Parse the signature.
    std::vector<unsigned char> r, s;
    r = std::vector<unsigned char>(vchSig.begin() + 4, vchSig.begin() + 4 + vchSig[3]);
    s = std::vector<unsigned char>(vchSig.begin() + 6 + vchSig[3], vchSig.begin() + 6 + vchSig[3] + vchSig[5 + vchSig[3]]);

    // Really ugly to implement mod-n negation here, but it would be feature creep to expose such functionality from libsecp256k1.
    static const unsigned char order[33] = {
        0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
        0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41
    };
    while (s.size() < 33) {
        s.insert(s.begin(), 0x00);
    }
    int carry = 0;
    for (int p = 32; p >= 1; p--) {
        int n = (int)order[p] - s[p] - carry;
        s[p] = (n + 256) & 0xFF;
        carry = (n < 0);
    }
    assert(carry == 0);
    if (s.size() > 1 && s[0] == 0 && s[1] < 0x80) {
        s.erase(s.begin());
    }

    // Reconstruct the signature.
    vchSig.clear();
    vchSig.push_back(0x30);
    vchSig.push_back(4 + r.size() + s.size());
    vchSig.push_back(0x02);
    vchSig.push_back(r.size());
    vchSig.insert(vchSig.end(), r.begin(), r.end());
    vchSig.push_back(0x02);
    vchSig.push_back(s.size());
    vchSig.insert(vchSig.end(), s.begin(), s.end());
}

namespace
{
const unsigned char vchKey0[32] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
const unsigned char vchKey1[32] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0};
const unsigned char vchKey2[32] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0};

struct KeyData
{
    CKey key0, key0C, key1, key1C, key2, key2C;
    CPubKey pubkey0, pubkey0C, pubkey0H;
    CPubKey pubkey1, pubkey1C;
    CPubKey pubkey2, pubkey2C;

    KeyData()
    {
        key0.Set(vchKey0, vchKey0 + 32, false);
        key0C.Set(vchKey0, vchKey0 + 32, true);
        pubkey0 = key0.GetPubKey();
        pubkey0H = key0.GetPubKey();
        pubkey0C = key0C.GetPubKey();
        *const_cast<unsigned char*>(pubkey0H.data()) = 0x06 | (pubkey0H[64] & 1);

        key1.Set(vchKey1, vchKey1 + 32, false);
        key1C.Set(vchKey1, vchKey1 + 32, true);
        pubkey1 = key1.GetPubKey();
        pubkey1C = key1C.GetPubKey();

        key2.Set(vchKey2, vchKey2 + 32, false);
        key2C.Set(vchKey2, vchKey2 + 32, true);
        pubkey2 = key2.GetPubKey();
        pubkey2C = key2C.GetPubKey();
    }
};

enum class WitnessMode {
    NONE,
    PKH,
    SH
};

class TestBuilder
{
private:
    //! Actually executed script
    CScript script;
    //! The P2SH redeemscript
    CScript redeemscript;
    //! The Witness embedded script
    CScript witscript;
    CScriptWitness scriptWitness;
    CTransactionRef creditTx;
    CMutableTransaction spendTx;
    bool havePush{false};
    std::vector<unsigned char> push;
    std::string comment;
    uint32_t flags;
    int scriptError{SCRIPT_ERR_OK};
    CAmount nValue;

    void DoPush()
    {
        if (havePush) {
            spendTx.vin[0].scriptSig << push;
            havePush = false;
        }
    }

    void DoPush(const std::vector<unsigned char>& data)
    {
        DoPush();
        push = data;
        havePush = true;
    }

public:
    TestBuilder(const CScript& script_, const std::string& comment_, uint32_t flags_, bool P2SH = false, WitnessMode wm = WitnessMode::NONE, int witnessversion = 0, CAmount nValue_ = 0) : script(script_), comment(comment_), flags(flags_), nValue(nValue_)
    {
        CScript scriptPubKey = script;
        if (wm == WitnessMode::PKH) {
            uint160 hash;
            CHash160().Write(Span{script}.subspan(1)).Finalize(hash);
            script = CScript() << OP_DUP << OP_HASH160 << ToByteVector(hash) << OP_EQUALVERIFY << OP_CHECKSIG;
            scriptPubKey = CScript() << witnessversion << ToByteVector(hash);
        } else if (wm == WitnessMode::SH) {
            witscript = scriptPubKey;
            uint256 hash;
            CSHA256().Write(witscript.data(), witscript.size()).Finalize(hash.begin());
            scriptPubKey = CScript() << witnessversion << ToByteVector(hash);
        }
        if (P2SH) {
            redeemscript = scriptPubKey;
            scriptPubKey = CScript() << OP_HASH160 << ToByteVector(CScriptID(redeemscript)) << OP_EQUAL;
        }
        creditTx = MakeTransactionRef(BuildCreditingTransaction(scriptPubKey, nValue));
        spendTx = BuildSpendingTransaction(CScript(), CScriptWitness(), *creditTx);
    }

    TestBuilder& ScriptError(ScriptError_t err)
    {
        scriptError = err;
        return *this;
    }

    TestBuilder& Opcode(const opcodetype& _op)
    {
        DoPush();
        spendTx.vin[0].scriptSig << _op;
        return *this;
    }

    TestBuilder& Num(int num)
    {
        DoPush();
        spendTx.vin[0].scriptSig << num;
        return *this;
    }

    TestBuilder& Push(const std::string& hex)
    {
        DoPush(ParseHex(hex));
        return *this;
    }

    TestBuilder& Push(const CScript& _script)
    {
        DoPush(std::vector<unsigned char>(_script.begin(), _script.end()));
        return *this;
    }

    TestBuilder& PushSig(const CKey& key, int nHashType = SIGHASH_ALL, unsigned int lenR = 32, unsigned int lenS = 32, SigVersion sigversion = SigVersion::BASE, CAmount amount = 0)
    {
        uint256 hash = SignatureHash(script, spendTx, 0, nHashType, amount, sigversion);
        std::vector<unsigned char> vchSig, r, s;
        uint32_t iter = 0;
        do {
            key.Sign(hash, vchSig, false, iter++);
            if ((lenS == 33) != (vchSig[5 + vchSig[3]] == 33)) {
                NegateSignatureS(vchSig);
            }
            r = std::vector<unsigned char>(vchSig.begin() + 4, vchSig.begin() + 4 + vchSig[3]);
            s = std::vector<unsigned char>(vchSig.begin() + 6 + vchSig[3], vchSig.begin() + 6 + vchSig[3] + vchSig[5 + vchSig[3]]);
        } while (lenR != r.size() || lenS != s.size());
        vchSig.push_back(static_cast<unsigned char>(nHashType));
        DoPush(vchSig);
        return *this;
    }

    TestBuilder& PushWitSig(const CKey& key, CAmount amount = -1, int nHashType = SIGHASH_ALL, unsigned int lenR = 32, unsigned int lenS = 32, SigVersion sigversion = SigVersion::WITNESS_V0)
    {
        if (amount == -1)
            amount = nValue;
        return PushSig(key, nHashType, lenR, lenS, sigversion, amount).AsWit();
    }

    TestBuilder& Push(const CPubKey& pubkey)
    {
        DoPush(std::vector<unsigned char>(pubkey.begin(), pubkey.end()));
        return *this;
    }

    TestBuilder& PushRedeem()
    {
        DoPush(std::vector<unsigned char>(redeemscript.begin(), redeemscript.end()));
        return *this;
    }

    TestBuilder& PushWitRedeem()
    {
        DoPush(std::vector<unsigned char>(witscript.begin(), witscript.end()));
        return AsWit();
    }

    TestBuilder& EditPush(unsigned int pos, const std::string& hexin, const std::string& hexout)
    {
        assert(havePush);
        std::vector<unsigned char> datain = ParseHex(hexin);
        std::vector<unsigned char> dataout = ParseHex(hexout);
        assert(pos + datain.size() <= push.size());
        BOOST_CHECK_MESSAGE(std::vector<unsigned char>(push.begin() + pos, push.begin() + pos + datain.size()) == datain, comment);
        push.erase(push.begin() + pos, push.begin() + pos + datain.size());
        push.insert(push.begin() + pos, dataout.begin(), dataout.end());
        return *this;
    }

    TestBuilder& DamagePush(unsigned int pos)
    {
        assert(havePush);
        assert(pos < push.size());
        push[pos] ^= 1;
        return *this;
    }

    TestBuilder& Test(ScriptTest& test)
    {
        TestBuilder copy = *this; // Make a copy so we can rollback the push.
        DoPush();
        test.DoTest(creditTx->vout[0].scriptPubKey, spendTx.vin[0].scriptSig, scriptWitness, flags, comment, scriptError, nValue);
        *this = copy;
        return *this;
    }

    TestBuilder& AsWit()
    {
        assert(havePush);
        scriptWitness.stack.push_back(push);
        havePush = false;
        return *this;
    }

    UniValue GetJSON()
    {
        DoPush();
        UniValue array(UniValue::VARR);
        if (!scriptWitness.stack.empty()) {
            UniValue wit(UniValue::VARR);
            for (unsigned i = 0; i < scriptWitness.stack.size(); i++) {
                wit.push_back(HexStr(scriptWitness.stack[i]));
            }
            wit.push_back(ValueFromAmount(nValue));
            array.push_back(std::move(wit));
        }
        array.push_back(FormatScript(spendTx.vin[0].scriptSig));
        array.push_back(FormatScript(creditTx->vout[0].scriptPubKey));
        array.push_back(FormatScriptFlags(flags));
        array.push_back(FormatScriptError((ScriptError_t)scriptError));
        array.push_back(comment);
        return array;
    }

    std::string GetComment() const
    {
        return comment;
    }
};

std::string JSONPrettyPrint(const UniValue& univalue)
{
    std::string ret = univalue.write(4);
    // Workaround for libunivalue pretty printer, which puts a space between commas and newlines
    size_t pos = 0;
    while ((pos = ret.find(" \n", pos)) != std::string::npos) {
        ret.replace(pos, 2, "\n");
        pos++;
    }
    return ret;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(script_tests, ScriptTest)

BOOST_AUTO_TEST_CASE(script_build)
{
    const KeyData keys;

    std::vector<TestBuilder> tests;

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2PK", 0
                               ).PushSig(keys.key0));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2PK, bad sig", 0
                               ).PushSig(keys.key0).DamagePush(10).ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << OP_DUP << OP_HASH160 << ToByteVector(keys.pubkey1C.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG,
                                "P2PKH", 0
                               ).PushSig(keys.key1).Push(keys.pubkey1C));
    tests.push_back(TestBuilder(CScript() << OP_DUP << OP_HASH160 << ToByteVector(keys.pubkey2C.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG,
                                "P2PKH, bad pubkey", 0
                               ).PushSig(keys.key2).Push(keys.pubkey2C).DamagePush(5).ScriptError(SCRIPT_ERR_EQUALVERIFY));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "P2PK anyonecanpay", 0
                               ).PushSig(keys.key1, SIGHASH_ALL | SIGHASH_ANYONECANPAY));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "P2PK anyonecanpay marked with normal hashtype", 0
                               ).PushSig(keys.key1, SIGHASH_ALL | SIGHASH_ANYONECANPAY).EditPush(70, "81", "01").ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C) << OP_CHECKSIG,
                                "P2SH(P2PK)", SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key0).PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C) << OP_CHECKSIG,
                                "P2SH(P2PK), bad redeemscript", SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key0).PushRedeem().DamagePush(10).ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << OP_DUP << OP_HASH160 << ToByteVector(keys.pubkey0.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG,
                                "P2SH(P2PKH)", SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key0).Push(keys.pubkey0).PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_DUP << OP_HASH160 << ToByteVector(keys.pubkey1.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG,
                                "P2SH(P2PKH), bad sig but no VERIFY_P2SH", 0, true
                               ).PushSig(keys.key0).DamagePush(10).PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_DUP << OP_HASH160 << ToByteVector(keys.pubkey1.GetID()) << OP_EQUALVERIFY << OP_CHECKSIG,
                                "P2SH(P2PKH), bad sig", SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key0).DamagePush(10).PushRedeem().ScriptError(SCRIPT_ERR_EQUALVERIFY));

    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "3-of-3", 0
                               ).Num(0).PushSig(keys.key0).PushSig(keys.key1).PushSig(keys.key2));
    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "3-of-3, 2 sigs", 0
                               ).Num(0).PushSig(keys.key0).PushSig(keys.key1).Num(0).ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "P2SH(2-of-3)", SCRIPT_VERIFY_P2SH, true
                               ).Num(0).PushSig(keys.key1).PushSig(keys.key2).PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "P2SH(2-of-3), 1 sig", SCRIPT_VERIFY_P2SH, true
                               ).Num(0).PushSig(keys.key1).Num(0).PushRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too much R padding but no DERSIG", 0
                               ).PushSig(keys.key1, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000"));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too much R padding", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key1, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too much S padding but no DERSIG", 0
                               ).PushSig(keys.key1, SIGHASH_ALL).EditPush(1, "44", "45").EditPush(37, "20", "2100"));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too much S padding", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key1, SIGHASH_ALL).EditPush(1, "44", "45").EditPush(37, "20", "2100").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too little R padding but no DERSIG", 0
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220"));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "P2PK with too little R padding", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with bad sig with too much R padding but no DERSIG", 0
                               ).PushSig(keys.key2, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000").DamagePush(10));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with bad sig with too much R padding", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key2, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000").DamagePush(10).ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with too much R padding but no DERSIG", 0
                               ).PushSig(keys.key2, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000").ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with too much R padding", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key2, SIGHASH_ALL, 31, 32).EditPush(1, "43021F", "44022000").ScriptError(SCRIPT_ERR_SIG_DER));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 1, without DERSIG", 0
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220"));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 1, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 2, without DERSIG", 0
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 2, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 3, without DERSIG", 0
                               ).Num(0).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 3, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 4, without DERSIG", 0
                               ).Num(0));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 4, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 5, without DERSIG", 0
                               ).Num(1).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG,
                                "BIP66 example 5, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(1).ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 6, without DERSIG", 0
                               ).Num(1));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1C) << OP_CHECKSIG << OP_NOT,
                                "BIP66 example 6, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(1).ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 7, without DERSIG", 0
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").PushSig(keys.key2));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 7, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").PushSig(keys.key2).ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 8, without DERSIG", 0
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").PushSig(keys.key2).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 8, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").PushSig(keys.key2).ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 9, without DERSIG", 0
                               ).Num(0).Num(0).PushSig(keys.key2, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 9, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).Num(0).PushSig(keys.key2, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 10, without DERSIG", 0
                               ).Num(0).Num(0).PushSig(keys.key2, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220"));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 10, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).Num(0).PushSig(keys.key2, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").ScriptError(SCRIPT_ERR_SIG_DER));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 11, without DERSIG", 0
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").Num(0).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG,
                                "BIP66 example 11, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").Num(0).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 12, without DERSIG", 0
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").Num(0));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_2 << OP_CHECKMULTISIG << OP_NOT,
                                "BIP66 example 12, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL, 33, 32).EditPush(1, "45022100", "440220").Num(0));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2PK with multi-byte hashtype, without DERSIG", 0
                               ).PushSig(keys.key2, SIGHASH_ALL).EditPush(70, "01", "0101"));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2PK with multi-byte hashtype, with DERSIG", SCRIPT_VERIFY_DERSIG
                               ).PushSig(keys.key2, SIGHASH_ALL).EditPush(70, "01", "0101").ScriptError(SCRIPT_ERR_SIG_DER));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2PK with high S but no LOW_S", 0
                               ).PushSig(keys.key2, SIGHASH_ALL, 32, 33));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2PK with high S", SCRIPT_VERIFY_LOW_S
                               ).PushSig(keys.key2, SIGHASH_ALL, 32, 33).ScriptError(SCRIPT_ERR_SIG_HIGH_S));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG,
                                "P2PK with hybrid pubkey but no STRICTENC", 0
                               ).PushSig(keys.key0, SIGHASH_ALL));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG,
                                "P2PK with hybrid pubkey", SCRIPT_VERIFY_STRICTENC
                               ).PushSig(keys.key0, SIGHASH_ALL).ScriptError(SCRIPT_ERR_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with hybrid pubkey but no STRICTENC", 0
                               ).PushSig(keys.key0, SIGHASH_ALL).ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with hybrid pubkey", SCRIPT_VERIFY_STRICTENC
                               ).PushSig(keys.key0, SIGHASH_ALL).ScriptError(SCRIPT_ERR_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with invalid hybrid pubkey but no STRICTENC", 0
                               ).PushSig(keys.key0, SIGHASH_ALL).DamagePush(10));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0H) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with invalid hybrid pubkey", SCRIPT_VERIFY_STRICTENC
                               ).PushSig(keys.key0, SIGHASH_ALL).DamagePush(10).ScriptError(SCRIPT_ERR_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey0H) << ToByteVector(keys.pubkey1C) << OP_2 << OP_CHECKMULTISIG,
                                "1-of-2 with the second 1 hybrid pubkey and no STRICTENC", 0
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey0H) << ToByteVector(keys.pubkey1C) << OP_2 << OP_CHECKMULTISIG,
                                "1-of-2 with the second 1 hybrid pubkey", SCRIPT_VERIFY_STRICTENC
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0H) << OP_2 << OP_CHECKMULTISIG,
                                "1-of-2 with the first 1 hybrid pubkey", SCRIPT_VERIFY_STRICTENC
                               ).Num(0).PushSig(keys.key1, SIGHASH_ALL).ScriptError(SCRIPT_ERR_PUBKEYTYPE));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "P2PK with undefined hashtype but no STRICTENC", 0
                               ).PushSig(keys.key1, 5));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "P2PK with undefined hashtype", SCRIPT_VERIFY_STRICTENC
                               ).PushSig(keys.key1, 5).ScriptError(SCRIPT_ERR_SIG_HASHTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with invalid sig and undefined hashtype but no STRICTENC", 0
                               ).PushSig(keys.key1, 5).DamagePush(10));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG << OP_NOT,
                                "P2PK NOT with invalid sig and undefined hashtype", SCRIPT_VERIFY_STRICTENC
                               ).PushSig(keys.key1, 5).DamagePush(10).ScriptError(SCRIPT_ERR_SIG_HASHTYPE));

    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "3-of-3 with nonzero dummy but no NULLDUMMY", 0
                               ).Num(1).PushSig(keys.key0).PushSig(keys.key1).PushSig(keys.key2));
    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG,
                                "3-of-3 with nonzero dummy", SCRIPT_VERIFY_NULLDUMMY
                               ).Num(1).PushSig(keys.key0).PushSig(keys.key1).PushSig(keys.key2).ScriptError(SCRIPT_ERR_SIG_NULLDUMMY));
    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG << OP_NOT,
                                "3-of-3 NOT with invalid sig and nonzero dummy but no NULLDUMMY", 0
                               ).Num(1).PushSig(keys.key0).PushSig(keys.key1).PushSig(keys.key2).DamagePush(10));
    tests.push_back(TestBuilder(CScript() << OP_3 << ToByteVector(keys.pubkey0C) << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey2C) << OP_3 << OP_CHECKMULTISIG << OP_NOT,
                                "3-of-3 NOT with invalid sig with nonzero dummy", SCRIPT_VERIFY_NULLDUMMY
                               ).Num(1).PushSig(keys.key0).PushSig(keys.key1).PushSig(keys.key2).DamagePush(10).ScriptError(SCRIPT_ERR_SIG_NULLDUMMY));

    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey1C) << OP_2 << OP_CHECKMULTISIG,
                                "2-of-2 with two identical keys and sigs pushed using OP_DUP but no SIGPUSHONLY", 0
                               ).Num(0).PushSig(keys.key1).Opcode(OP_DUP));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey1C) << OP_2 << OP_CHECKMULTISIG,
                                "2-of-2 with two identical keys and sigs pushed using OP_DUP", SCRIPT_VERIFY_SIGPUSHONLY
                               ).Num(0).PushSig(keys.key1).Opcode(OP_DUP).ScriptError(SCRIPT_ERR_SIG_PUSHONLY));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2SH(P2PK) with non-push scriptSig but no P2SH or SIGPUSHONLY", 0, true
                               ).PushSig(keys.key2).Opcode(OP_NOP8).PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2PK with non-push scriptSig but with P2SH validation", 0
                               ).PushSig(keys.key2).Opcode(OP_NOP8));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2SH(P2PK) with non-push scriptSig but no SIGPUSHONLY", SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key2).Opcode(OP_NOP8).PushRedeem().ScriptError(SCRIPT_ERR_SIG_PUSHONLY));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey2C) << OP_CHECKSIG,
                                "P2SH(P2PK) with non-push scriptSig but not P2SH", SCRIPT_VERIFY_SIGPUSHONLY, true
                               ).PushSig(keys.key2).Opcode(OP_NOP8).PushRedeem().ScriptError(SCRIPT_ERR_SIG_PUSHONLY));
    tests.push_back(TestBuilder(CScript() << OP_2 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey1C) << OP_2 << OP_CHECKMULTISIG,
                                "2-of-2 with two identical keys and sigs pushed", SCRIPT_VERIFY_SIGPUSHONLY
                               ).Num(0).PushSig(keys.key1).PushSig(keys.key1));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2PK with unnecessary input but no CLEANSTACK", SCRIPT_VERIFY_P2SH
                               ).Num(11).PushSig(keys.key0));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2PK with unnecessary input", SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_P2SH
                               ).Num(11).PushSig(keys.key0).ScriptError(SCRIPT_ERR_CLEANSTACK));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2SH with unnecessary input but no CLEANSTACK", SCRIPT_VERIFY_P2SH, true
                               ).Num(11).PushSig(keys.key0).PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2SH with unnecessary input", SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_P2SH, true
                               ).Num(11).PushSig(keys.key0).PushRedeem().ScriptError(SCRIPT_ERR_CLEANSTACK));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2SH with CLEANSTACK", SCRIPT_VERIFY_CLEANSTACK | SCRIPT_VERIFY_P2SH, true
                               ).PushSig(keys.key0).PushRedeem());

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2WSH", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2WPKH", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH)", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2SH(P2WPKH)", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "Basic P2WSH with the wrong key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH
                               ).PushWitSig(keys.key0).PushWitRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1),
                                "Basic P2WPKH with the wrong key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey1).AsWit().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH) with the wrong key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH
                               ).PushWitSig(keys.key0).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1),
                                "Basic P2SH(P2WPKH) with the wrong key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey1).AsWit().PushRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "Basic P2WSH with the wrong key but no WITNESS", SCRIPT_VERIFY_P2SH, false, WitnessMode::SH
                               ).PushWitSig(keys.key0).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1),
                                "Basic P2WPKH with the wrong key but no WITNESS", SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey1).AsWit());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH) with the wrong key but no WITNESS", SCRIPT_VERIFY_P2SH, true, WitnessMode::SH
                               ).PushWitSig(keys.key0).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1),
                                "Basic P2SH(P2WPKH) with the wrong key but no WITNESS", SCRIPT_VERIFY_P2SH, true, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey1).AsWit().PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2WSH with wrong value", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 0).PushWitSig(keys.key0, 1).PushWitRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2WPKH with wrong value", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH,
                                0, 0).PushWitSig(keys.key0, 1).Push(keys.pubkey0).AsWit().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH) with wrong value", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 0).PushWitSig(keys.key0, 1).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2SH(P2WPKH) with wrong value", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::PKH,
                                0, 0).PushWitSig(keys.key0, 1).Push(keys.pubkey0).AsWit().PushRedeem().ScriptError(SCRIPT_ERR_EVAL_FALSE));

    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "P2WPKH with future witness version", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH |
                                SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM, false, WitnessMode::PKH, 1
                               ).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().ScriptError(SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM));
    {
        CScript witscript = CScript() << ToByteVector(keys.pubkey0);
        uint256 hash;
        CSHA256().Write(witscript.data(), witscript.size()).Finalize(hash.begin());
        std::vector<unsigned char> hashBytes = ToByteVector(hash);
        hashBytes.pop_back();
        tests.push_back(TestBuilder(CScript() << OP_0 << hashBytes,
                                    "P2WPKH with wrong witness program length", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false
                                   ).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().ScriptError(SCRIPT_ERR_WITNESS_PROGRAM_WRONG_LENGTH));
    }
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2WSH with empty witness", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH
                               ).ScriptError(SCRIPT_ERR_WITNESS_PROGRAM_WITNESS_EMPTY));
    {
        CScript witscript = CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG;
        tests.push_back(TestBuilder(witscript,
                                    "P2WSH with witness program mismatch", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH
                                   ).PushWitSig(keys.key0).Push(witscript).DamagePush(0).AsWit().ScriptError(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH));
    }
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "P2WPKH with witness program mismatch", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().Push("0").AsWit().ScriptError(SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "P2WPKH with non-empty scriptSig", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().Num(11).ScriptError(SCRIPT_ERR_WITNESS_MALLEATED));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey1),
                                "P2SH(P2WPKH) with superfluous push in scriptSig", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::PKH
                               ).PushWitSig(keys.key0).Push(keys.pubkey1).AsWit().Num(11).PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_MALLEATED_P2SH));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "P2PK with witness", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH
                               ).PushSig(keys.key0).Push("0").AsWit().ScriptError(SCRIPT_ERR_WITNESS_UNEXPECTED));

    // Compressed keys should pass SCRIPT_VERIFY_WITNESS_PUBKEYTYPE
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C) << OP_CHECKSIG,
                                "Basic P2WSH with compressed key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C),
                                "Basic P2WPKH with compressed key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0C).Push(keys.pubkey0C).AsWit());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH) with compressed key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0C).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0C),
                                "Basic P2SH(P2WPKH) with compressed key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0C).Push(keys.pubkey0C).AsWit().PushRedeem());

    // Testing uncompressed key in witness with SCRIPT_VERIFY_WITNESS_PUBKEYTYPE
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2WSH", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0).PushWitRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2WPKH", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0) << OP_CHECKSIG,
                                "Basic P2SH(P2WSH)", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).PushWitSig(keys.key0).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << ToByteVector(keys.pubkey0),
                                "Basic P2SH(P2WPKH)", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::PKH,
                                0, 1).PushWitSig(keys.key0).Push(keys.pubkey0).AsWit().PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));

    // P2WSH 1-of-2 multisig with compressed keys
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with compressed keys", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with compressed keys", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with compressed keys", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with compressed keys", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem().PushRedeem());

    // P2WSH 1-of-2 multisig with first key uncompressed
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with first key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG first key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with first key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0).PushWitRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with first key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with first key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with first key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with first key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1C) << ToByteVector(keys.pubkey0) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with first key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1C).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    // P2WSH 1-of-2 multisig with second key uncompressed
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with second key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG second key uncompressed and signing with the first key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with second key uncompressed and signing with the first key should pass as the uncompressed key is not used", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with second key uncompressed and signing with the first key should pass as the uncompressed key is not used", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key0C).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with second key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1).PushWitRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with second key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1).PushWitRedeem().PushRedeem());
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2WSH CHECKMULTISIG with second key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, false, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1).PushWitRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));
    tests.push_back(TestBuilder(CScript() << OP_1 << ToByteVector(keys.pubkey1) << ToByteVector(keys.pubkey0C) << OP_2 << OP_CHECKMULTISIG,
                                "P2SH(P2WSH) CHECKMULTISIG with second key uncompressed and signing with the second key", SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS_PUBKEYTYPE, true, WitnessMode::SH,
                                0, 1).Push(CScript()).AsWit().PushWitSig(keys.key1).PushWitRedeem().PushRedeem().ScriptError(SCRIPT_ERR_WITNESS_PUBKEYTYPE));

    std::set<std::string> tests_set;

    {
        UniValue json_tests = read_json(json_tests::script_tests);

        for (unsigned int idx = 0; idx < json_tests.size(); idx++) {
            const UniValue& tv = json_tests[idx];
            tests_set.insert(JSONPrettyPrint(tv.get_array()));
        }
    }

#ifdef UPDATE_JSON_TESTS
    std::string strGen;
#endif
    for (TestBuilder& test : tests) {
        test.Test(*this);
        std::string str = JSONPrettyPrint(test.GetJSON());
#ifdef UPDATE_JSON_TESTS
        strGen += str + ",\n";
#else
        if (tests_set.count(str) == 0) {
            BOOST_CHECK_MESSAGE(false, "Missing auto script_valid test: " + test.GetComment());
        }
#endif
    }

#ifdef UPDATE_JSON_TESTS
    FILE* file = fsbridge::fopen("script_tests.json.gen", "w");
    fputs(strGen.c_str(), file);
    fclose(file);
#endif
}

BOOST_AUTO_TEST_CASE(script_json_test)
{
    // Read tests from test/data/script_tests.json
    // Format is an array of arrays
    // Inner arrays are [ ["wit"..., nValue]?, "scriptSig", "scriptPubKey", "flags", "expected_scripterror" ]
    // ... where scriptSig and scriptPubKey are stringified
    // scripts.
    // If a witness is given, then the last value in the array should be the
    // amount (nValue) to use in the crediting tx
    UniValue tests = read_json(json_tests::script_tests);

    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& test = tests[idx];
        std::string strTest = test.write();
        CScriptWitness witness;
        CAmount nValue = 0;
        unsigned int pos = 0;
        if (test.size() > 0 && test[pos].isArray()) {
            unsigned int i=0;
            for (i = 0; i < test[pos].size()-1; i++) {
                witness.stack.push_back(ParseHex(test[pos][i].get_str()));
            }
            nValue = AmountFromValue(test[pos][i]);
            pos++;
        }
        if (test.size() < 4 + pos) // Allow size > 3; extra stuff ignored (useful for comments)
        {
            if (test.size() != 1) {
                BOOST_ERROR("Bad test: " << strTest);
            }
            continue;
        }
        std::string scriptSigString = test[pos++].get_str();
        CScript scriptSig = ParseScript(scriptSigString);
        std::string scriptPubKeyString = test[pos++].get_str();
        CScript scriptPubKey = ParseScript(scriptPubKeyString);
        unsigned int scriptflags = ParseScriptFlags(test[pos++].get_str());
        int scriptError = ParseScriptError(test[pos++].get_str());

        DoTest(scriptPubKey, scriptSig, witness, scriptflags, strTest, scriptError, nValue);
    }
}

BOOST_AUTO_TEST_CASE(script_PushData)
{
    // Check that PUSHDATA1, PUSHDATA2, and PUSHDATA4 create the same value on
    // the stack as the 1-75 opcodes do.
    static const unsigned char direct[] = { 1, 0x5a };
    static const unsigned char pushdata1[] = { OP_PUSHDATA1, 1, 0x5a };
    static const unsigned char pushdata2[] = { OP_PUSHDATA2, 1, 0, 0x5a };
    static const unsigned char pushdata4[] = { OP_PUSHDATA4, 1, 0, 0, 0, 0x5a };

    ScriptError err;
    std::vector<std::vector<unsigned char> > directStack;
    BOOST_CHECK(EvalScript(directStack, CScript(direct, direct + sizeof(direct)), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    std::vector<std::vector<unsigned char> > pushdata1Stack;
    BOOST_CHECK(EvalScript(pushdata1Stack, CScript(pushdata1, pushdata1 + sizeof(pushdata1)), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK(pushdata1Stack == directStack);
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    std::vector<std::vector<unsigned char> > pushdata2Stack;
    BOOST_CHECK(EvalScript(pushdata2Stack, CScript(pushdata2, pushdata2 + sizeof(pushdata2)), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK(pushdata2Stack == directStack);
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    std::vector<std::vector<unsigned char> > pushdata4Stack;
    BOOST_CHECK(EvalScript(pushdata4Stack, CScript(pushdata4, pushdata4 + sizeof(pushdata4)), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK(pushdata4Stack == directStack);
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    const std::vector<unsigned char> pushdata1_trunc{OP_PUSHDATA1, 1};
    const std::vector<unsigned char> pushdata2_trunc{OP_PUSHDATA2, 1, 0};
    const std::vector<unsigned char> pushdata4_trunc{OP_PUSHDATA4, 1, 0, 0, 0};

    std::vector<std::vector<unsigned char>> stack_ignore;
    BOOST_CHECK(!EvalScript(stack_ignore, CScript(pushdata1_trunc.begin(), pushdata1_trunc.end()), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK(!EvalScript(stack_ignore, CScript(pushdata2_trunc.begin(), pushdata2_trunc.end()), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
    BOOST_CHECK(!EvalScript(stack_ignore, CScript(pushdata4_trunc.begin(), pushdata4_trunc.end()), SCRIPT_VERIFY_P2SH, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_BAD_OPCODE);
}

BOOST_AUTO_TEST_CASE(script_cltv_truncated)
{
    const auto script_cltv_trunc = CScript() << OP_CHECKLOCKTIMEVERIFY;

    std::vector<std::vector<unsigned char>> stack_ignore;
    ScriptError err;
    BOOST_CHECK(!EvalScript(stack_ignore, script_cltv_trunc, SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY, BaseSignatureChecker(), SigVersion::BASE, &err));
    BOOST_CHECK_EQUAL(err, SCRIPT_ERR_INVALID_STACK_OPERATION);
}

static CScript
sign_multisig(const CScript& scriptPubKey, const std::vector<CKey>& keys, const CTransaction& transaction)
{
    uint256 hash = SignatureHash(scriptPubKey, transaction, 0, SIGHASH_ALL, 0, SigVersion::BASE);

    CScript result;
    //
    // NOTE: CHECKMULTISIG has an unfortunate bug; it requires
    // one extra item on the stack, before the signatures.
    // Putting OP_0 on the stack is the workaround;
    // fixing the bug would mean splitting the block chain (old
    // clients would not accept new CHECKMULTISIG transactions,
    // and vice-versa)
    //
    result << OP_0;
    for (const CKey &key : keys)
    {
        std::vector<unsigned char> vchSig;
        BOOST_CHECK(key.Sign(hash, vchSig));
        vchSig.push_back((unsigned char)SIGHASH_ALL);
        result << vchSig;
    }
    return result;
}
static CScript
sign_multisig(const CScript& scriptPubKey, const CKey& key, const CTransaction& transaction)
{
    std::vector<CKey> keys;
    keys.push_back(key);
    return sign_multisig(scriptPubKey, keys, transaction);
}

BOOST_AUTO_TEST_CASE(script_CHECKMULTISIG12)
{
    ScriptError err;
    CKey key1 = GenerateRandomKey();
    CKey key2 = GenerateRandomKey(/*compressed=*/false);
    CKey key3 = GenerateRandomKey();

    CScript scriptPubKey12;
    scriptPubKey12 << OP_1 << ToByteVector(key1.GetPubKey()) << ToByteVector(key2.GetPubKey()) << OP_2 << OP_CHECKMULTISIG;

    const CTransaction txFrom12{BuildCreditingTransaction(scriptPubKey12)};
    CMutableTransaction txTo12 = BuildSpendingTransaction(CScript(), CScriptWitness(), txFrom12);

    CScript goodsig1 = sign_multisig(scriptPubKey12, key1, CTransaction(txTo12));
    BOOST_CHECK(VerifyScript(goodsig1, scriptPubKey12, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo12, 0, txFrom12.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));
    txTo12.vout[0].nValue = 2;
    BOOST_CHECK(!VerifyScript(goodsig1, scriptPubKey12, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo12, 0, txFrom12.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    CScript goodsig2 = sign_multisig(scriptPubKey12, key2, CTransaction(txTo12));
    BOOST_CHECK(VerifyScript(goodsig2, scriptPubKey12, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo12, 0, txFrom12.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    CScript badsig1 = sign_multisig(scriptPubKey12, key3, CTransaction(txTo12));
    BOOST_CHECK(!VerifyScript(badsig1, scriptPubKey12, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo12, 0, txFrom12.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));
}

BOOST_AUTO_TEST_CASE(script_CHECKMULTISIG23)
{
    ScriptError err;
    CKey key1 = GenerateRandomKey();
    CKey key2 = GenerateRandomKey(/*compressed=*/false);
    CKey key3 = GenerateRandomKey();
    CKey key4 = GenerateRandomKey(/*compressed=*/false);

    CScript scriptPubKey23;
    scriptPubKey23 << OP_2 << ToByteVector(key1.GetPubKey()) << ToByteVector(key2.GetPubKey()) << ToByteVector(key3.GetPubKey()) << OP_3 << OP_CHECKMULTISIG;

    const CTransaction txFrom23{BuildCreditingTransaction(scriptPubKey23)};
    CMutableTransaction txTo23 = BuildSpendingTransaction(CScript(), CScriptWitness(), txFrom23);

    std::vector<CKey> keys;
    keys.push_back(key1); keys.push_back(key2);
    CScript goodsig1 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(VerifyScript(goodsig1, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key1); keys.push_back(key3);
    CScript goodsig2 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(VerifyScript(goodsig2, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key2); keys.push_back(key3);
    CScript goodsig3 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(VerifyScript(goodsig3, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key2); keys.push_back(key2); // Can't reuse sig
    CScript badsig1 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig1, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key2); keys.push_back(key1); // sigs must be in correct order
    CScript badsig2 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig2, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key3); keys.push_back(key2); // sigs must be in correct order
    CScript badsig3 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig3, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key4); keys.push_back(key2); // sigs must match pubkeys
    CScript badsig4 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig4, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    keys.clear();
    keys.push_back(key1); keys.push_back(key4); // sigs must match pubkeys
    CScript badsig5 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig5, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_EVAL_FALSE, ScriptErrorString(err));

    keys.clear(); // Must have signatures
    CScript badsig6 = sign_multisig(scriptPubKey23, keys, CTransaction(txTo23));
    BOOST_CHECK(!VerifyScript(badsig6, scriptPubKey23, nullptr, gFlags, MutableTransactionSignatureChecker(&txTo23, 0, txFrom23.vout[0].nValue, MissingDataBehavior::ASSERT_FAIL), &err));
    BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_INVALID_STACK_OPERATION, ScriptErrorString(err));
}

/** Return the TxoutType of a script without exposing Solver details. */
static TxoutType GetTxoutType(const CScript& output_script)
{
    std::vector<std::vector<uint8_t>> unused;
    return Solver(output_script, unused);
}

#define CHECK_SCRIPT_STATIC_SIZE(script, expected_size)                   \
    do {                                                                  \
        BOOST_CHECK_EQUAL((script).size(), (expected_size));              \
        BOOST_CHECK_EQUAL((script).capacity(), CScriptBase::STATIC_SIZE); \
        BOOST_CHECK_EQUAL((script).allocated_memory(), 0);                \
    } while (0)

#define CHECK_SCRIPT_DYNAMIC_SIZE(script, expected_size, expected_extra)                 \
    do {                                                                 \
        BOOST_CHECK_EQUAL((script).size(), (expected_size));             \
        BOOST_CHECK_EQUAL((script).capacity(), (expected_extra));         \
        BOOST_CHECK_EQUAL((script).allocated_memory(), (expected_extra)); \
    } while (0)

BOOST_AUTO_TEST_CASE(script_size_and_capacity_test)
{
    BOOST_CHECK_EQUAL(sizeof(CompressedScript), 40);
    BOOST_CHECK_EQUAL(sizeof(CScriptBase), 40);
    BOOST_CHECK_NE(sizeof(CScriptBase), sizeof(prevector<CScriptBase::STATIC_SIZE + 1, uint8_t>)); // CScriptBase size should be set to avoid wasting space in padding
    BOOST_CHECK_EQUAL(sizeof(CScript), 40);
    BOOST_CHECK_EQUAL(sizeof(CTxOut), 48);

    CKey dummy_key;
    dummy_key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey dummy_pubkey{dummy_key.GetPubKey()};

    // Small OP_RETURN has direct allocation
    {
        const auto script{CScript() << OP_RETURN << std::vector<uint8_t>(10, 0xaa)};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::NULL_DATA);
        CHECK_SCRIPT_STATIC_SIZE(script, 12);
    }

    // P2WPKH has direct allocation
    {
        const auto script{GetScriptForDestination(WitnessV0KeyHash{PKHash{dummy_pubkey}})};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::WITNESS_V0_KEYHASH);
        CHECK_SCRIPT_STATIC_SIZE(script, 22);
    }

    // P2SH has direct allocation
    {
        const auto script{GetScriptForDestination(ScriptHash{CScript{} << OP_TRUE})};
        BOOST_CHECK(script.IsPayToScriptHash());
        CHECK_SCRIPT_STATIC_SIZE(script, 23);
    }

    // P2PKH has direct allocation
    {
        const auto script{GetScriptForDestination(PKHash{dummy_pubkey})};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::PUBKEYHASH);
        CHECK_SCRIPT_STATIC_SIZE(script, 25);
    }

    // P2WSH has direct allocation
    {
        const auto script{GetScriptForDestination(WitnessV0ScriptHash{CScript{} << OP_TRUE})};
        BOOST_CHECK(script.IsPayToWitnessScriptHash());
        CHECK_SCRIPT_STATIC_SIZE(script, 34);
    }

    // P2TR has direct allocation
    {
        const auto script{GetScriptForDestination(WitnessV1Taproot{XOnlyPubKey{dummy_pubkey}})};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::WITNESS_V1_TAPROOT);
        CHECK_SCRIPT_STATIC_SIZE(script, 34);
    }

    // Compressed P2PK has direct allocation
    {
        const auto script{GetScriptForRawPubKey(dummy_pubkey)};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::PUBKEY);
        CHECK_SCRIPT_STATIC_SIZE(script, 35);
    }

    // Uncompressed P2PK needs extra allocation
    {
        CKey uncompressed_key;
        uncompressed_key.MakeNewKey(/*fCompressed=*/false);
        const CPubKey uncompressed_pubkey{uncompressed_key.GetPubKey()};

        const auto script{GetScriptForRawPubKey(uncompressed_pubkey)};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::PUBKEY);
        CHECK_SCRIPT_DYNAMIC_SIZE(script, 67, 67);
    }

    // Bare multisig needs extra allocation
    {
        const auto script{GetScriptForMultisig(1, std::vector{2, dummy_pubkey})};
        BOOST_CHECK_EQUAL(GetTxoutType(script), TxoutType::MULTISIG);
        CHECK_SCRIPT_DYNAMIC_SIZE(script, 71, 103);
    }
}

/* Wrapper around ProduceSignature to combine two scriptsigs */
SignatureData CombineSignatures(const CTxOut& txout, const CMutableTransaction& tx, const SignatureData& scriptSig1, const SignatureData& scriptSig2)
{
    SignatureData data;
    data.MergeSignatureData(scriptSig1);
    data.MergeSignatureData(scriptSig2);
    ProduceSignature(DUMMY_SIGNING_PROVIDER, MutableTransactionSignatureCreator(tx, 0, txout.nValue, SIGHASH_DEFAULT), txout.scriptPubKey, data);
    return data;
}

BOOST_AUTO_TEST_CASE(script_combineSigs)
{
    // Test the ProduceSignature's ability to combine signatures function
    FillableSigningProvider keystore;
    std::vector<CKey> keys;
    std::vector<CPubKey> pubkeys;
    for (int i = 0; i < 3; i++)
    {
        CKey key = GenerateRandomKey(/*compressed=*/i%2 == 1);
        keys.push_back(key);
        pubkeys.push_back(key.GetPubKey());
        BOOST_CHECK(keystore.AddKey(key));
    }

    CMutableTransaction txFrom = BuildCreditingTransaction(GetScriptForDestination(PKHash(keys[0].GetPubKey())));
    CMutableTransaction txTo = BuildSpendingTransaction(CScript(), CScriptWitness(), CTransaction(txFrom));
    CScript& scriptPubKey = txFrom.vout[0].scriptPubKey;
    SignatureData scriptSig;

    SignatureData empty;
    SignatureData combined = CombineSignatures(txFrom.vout[0], txTo, empty, empty);
    BOOST_CHECK(combined.scriptSig.empty());

    // Single signature case:
    SignatureData dummy;
    BOOST_CHECK(SignSignature(keystore, CTransaction(txFrom), txTo, 0, SIGHASH_ALL, dummy)); // changes scriptSig
    scriptSig = DataFromTransaction(txTo, 0, txFrom.vout[0]);
    combined = CombineSignatures(txFrom.vout[0], txTo, scriptSig, empty);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);
    combined = CombineSignatures(txFrom.vout[0], txTo, empty, scriptSig);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);
    SignatureData scriptSigCopy = scriptSig;
    // Signing again will give a different, valid signature:
    SignatureData dummy_b;
    BOOST_CHECK(SignSignature(keystore, CTransaction(txFrom), txTo, 0, SIGHASH_ALL, dummy_b));
    scriptSig = DataFromTransaction(txTo, 0, txFrom.vout[0]);
    combined = CombineSignatures(txFrom.vout[0], txTo, scriptSigCopy, scriptSig);
    BOOST_CHECK(combined.scriptSig == scriptSigCopy.scriptSig || combined.scriptSig == scriptSig.scriptSig);

    // P2SH, single-signature case:
    CScript pkSingle; pkSingle << ToByteVector(keys[0].GetPubKey()) << OP_CHECKSIG;
    BOOST_CHECK(keystore.AddCScript(pkSingle));
    scriptPubKey = GetScriptForDestination(ScriptHash(pkSingle));
    SignatureData dummy_c;
    BOOST_CHECK(SignSignature(keystore, CTransaction(txFrom), txTo, 0, SIGHASH_ALL, dummy_c));
    scriptSig = DataFromTransaction(txTo, 0, txFrom.vout[0]);
    combined = CombineSignatures(txFrom.vout[0], txTo, scriptSig, empty);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);
    combined = CombineSignatures(txFrom.vout[0], txTo, empty, scriptSig);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);
    scriptSigCopy = scriptSig;
    SignatureData dummy_d;
    BOOST_CHECK(SignSignature(keystore, CTransaction(txFrom), txTo, 0, SIGHASH_ALL, dummy_d));
    scriptSig = DataFromTransaction(txTo, 0, txFrom.vout[0]);
    combined = CombineSignatures(txFrom.vout[0], txTo, scriptSigCopy, scriptSig);
    BOOST_CHECK(combined.scriptSig == scriptSigCopy.scriptSig || combined.scriptSig == scriptSig.scriptSig);

    // Hardest case:  Multisig 2-of-3
    scriptPubKey = GetScriptForMultisig(2, pubkeys);
    BOOST_CHECK(keystore.AddCScript(scriptPubKey));
    SignatureData dummy_e;
    BOOST_CHECK(SignSignature(keystore, CTransaction(txFrom), txTo, 0, SIGHASH_ALL, dummy_e));
    scriptSig = DataFromTransaction(txTo, 0, txFrom.vout[0]);
    combined = CombineSignatures(txFrom.vout[0], txTo, scriptSig, empty);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);
    combined = CombineSignatures(txFrom.vout[0], txTo, empty, scriptSig);
    BOOST_CHECK(combined.scriptSig == scriptSig.scriptSig);

    // A couple of partially-signed versions:
    std::vector<unsigned char> sig1;
    uint256 hash1 = SignatureHash(scriptPubKey, txTo, 0, SIGHASH_ALL, 0, SigVersion::BASE);
    BOOST_CHECK(keys[0].Sign(hash1, sig1));
    sig1.push_back(SIGHASH_ALL);
    std::vector<unsigned char> sig2;
    uint256 hash2 = SignatureHash(scriptPubKey, txTo, 0, SIGHASH_NONE, 0, SigVersion::BASE);
    BOOST_CHECK(keys[1].Sign(hash2, sig2));
    sig2.push_back(SIGHASH_NONE);
    std::vector<unsigned char> sig3;
    uint256 hash3 = SignatureHash(scriptPubKey, txTo, 0, SIGHASH_SINGLE, 0, SigVersion::BASE);
    BOOST_CHECK(keys[2].Sign(hash3, sig3));
    sig3.push_back(SIGHASH_SINGLE);

    // Not fussy about order (or even existence) of placeholders or signatures:
    CScript partial1a = CScript() << OP_0 << sig1 << OP_0;
    CScript partial1b = CScript() << OP_0 << OP_0 << sig1;
    CScript partial2a = CScript() << OP_0 << sig2;
    CScript partial2b = CScript() << sig2 << OP_0;
    CScript partial3a = CScript() << sig3;
    CScript partial3b = CScript() << OP_0 << OP_0 << sig3;
    CScript partial3c = CScript() << OP_0 << sig3 << OP_0;
    CScript complete12 = CScript() << OP_0 << sig1 << sig2;
    CScript complete13 = CScript() << OP_0 << sig1 << sig3;
    CScript complete23 = CScript() << OP_0 << sig2 << sig3;
    SignatureData partial1_sigs;
    partial1_sigs.signatures.emplace(keys[0].GetPubKey().GetID(), SigPair(keys[0].GetPubKey(), sig1));
    SignatureData partial2_sigs;
    partial2_sigs.signatures.emplace(keys[1].GetPubKey().GetID(), SigPair(keys[1].GetPubKey(), sig2));
    SignatureData partial3_sigs;
    partial3_sigs.signatures.emplace(keys[2].GetPubKey().GetID(), SigPair(keys[2].GetPubKey(), sig3));

    combined = CombineSignatures(txFrom.vout[0], txTo, partial1_sigs, partial1_sigs);
    BOOST_CHECK(combined.scriptSig == partial1a);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial1_sigs, partial2_sigs);
    BOOST_CHECK(combined.scriptSig == complete12);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial2_sigs, partial1_sigs);
    BOOST_CHECK(combined.scriptSig == complete12);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial1_sigs, partial2_sigs);
    BOOST_CHECK(combined.scriptSig == complete12);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial3_sigs, partial1_sigs);
    BOOST_CHECK(combined.scriptSig == complete13);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial2_sigs, partial3_sigs);
    BOOST_CHECK(combined.scriptSig == complete23);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial3_sigs, partial2_sigs);
    BOOST_CHECK(combined.scriptSig == complete23);
    combined = CombineSignatures(txFrom.vout[0], txTo, partial3_sigs, partial3_sigs);
    BOOST_CHECK(combined.scriptSig == partial3c);
}

/**
 * Reproduction of an exception incorrectly raised when parsing a public key inside a TapMiniscript.
 */
BOOST_AUTO_TEST_CASE(sign_invalid_miniscript)
{
    FillableSigningProvider keystore;
    SignatureData sig_data;
    CMutableTransaction prev, curr;

    // Create a Taproot output which contains a leaf in which a non-32 bytes push is used where a public key is expected
    // by the Miniscript parser. This offending Script was found by the RPC fuzzer.
    const auto invalid_pubkey{"173d36c8c9c9c9ffffffffffff0200000000021e1e37373721361818181818181e1e1e1e19000000000000000000b19292929292926b006c9b9b9292"_hex_u8};
    TaprootBuilder builder;
    builder.Add(0, {invalid_pubkey}, 0xc0);
    builder.Finalize(XOnlyPubKey::NUMS_H);
    prev.vout.emplace_back(0, GetScriptForDestination(builder.GetOutput()));
    curr.vin.emplace_back(COutPoint{prev.GetHash(), 0});
    sig_data.tr_spenddata = builder.GetSpendData();

    // SignSignature can fail but it shouldn't raise an exception (nor crash).
    BOOST_CHECK(!SignSignature(keystore, CTransaction(prev), curr, 0, SIGHASH_ALL, sig_data));
}

/* P2A input should be considered signed. */
BOOST_AUTO_TEST_CASE(sign_paytoanchor)
{
    FillableSigningProvider keystore;
    SignatureData sig_data;
    CMutableTransaction prev, curr;
    prev.vout.emplace_back(0, GetScriptForDestination(PayToAnchor{}));

    curr.vin.emplace_back(COutPoint{prev.GetHash(), 0});

    BOOST_CHECK(SignSignature(keystore, CTransaction(prev), curr, 0, SIGHASH_ALL, sig_data));
}

BOOST_AUTO_TEST_CASE(script_standard_push)
{
    ScriptError err;
    for (int i=0; i<67000; i++) {
        CScript script;
        script << i;
        BOOST_CHECK_MESSAGE(script.IsPushOnly(), "Number " << i << " is not pure push.");
        BOOST_CHECK_MESSAGE(VerifyScript(script, CScript() << OP_1, nullptr, SCRIPT_VERIFY_MINIMALDATA, BaseSignatureChecker(), &err), "Number " << i << " push is not minimal data.");
        BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));
    }

    for (unsigned int i=0; i<=MAX_SCRIPT_ELEMENT_SIZE; i++) {
        std::vector<unsigned char> data(i, '\111');
        CScript script;
        script << data;
        BOOST_CHECK_MESSAGE(script.IsPushOnly(), "Length " << i << " is not pure push.");
        BOOST_CHECK_MESSAGE(VerifyScript(script, CScript() << OP_1, nullptr, SCRIPT_VERIFY_MINIMALDATA, BaseSignatureChecker(), &err), "Length " << i << " push is not minimal data.");
        BOOST_CHECK_MESSAGE(err == SCRIPT_ERR_OK, ScriptErrorString(err));
    }
}

BOOST_AUTO_TEST_CASE(script_IsPushOnly_on_invalid_scripts)
{
    // IsPushOnly returns false when given a script containing only pushes that
    // are invalid due to truncation. IsPushOnly() is consensus critical
    // because P2SH evaluation uses it, although this specific behavior should
    // not be consensus critical as the P2SH evaluation would fail first due to
    // the invalid push. Still, it doesn't hurt to test it explicitly.
    static const unsigned char direct[] = { 1 };
    BOOST_CHECK(!CScript(direct, direct+sizeof(direct)).IsPushOnly());
}

BOOST_AUTO_TEST_CASE(script_GetScriptAsm)
{
    BOOST_CHECK_EQUAL("OP_CHECKLOCKTIMEVERIFY", ScriptToAsmStr(CScript() << OP_NOP2, true));
    BOOST_CHECK_EQUAL("OP_CHECKLOCKTIMEVERIFY", ScriptToAsmStr(CScript() << OP_CHECKLOCKTIMEVERIFY, true));
    BOOST_CHECK_EQUAL("OP_CHECKLOCKTIMEVERIFY", ScriptToAsmStr(CScript() << OP_NOP2));
    BOOST_CHECK_EQUAL("OP_CHECKLOCKTIMEVERIFY", ScriptToAsmStr(CScript() << OP_CHECKLOCKTIMEVERIFY));

    std::string derSig("304502207fa7a6d1e0ee81132a269ad84e68d695483745cde8b541e3bf630749894e342a022100c1f7ab20e13e22fb95281a870f3dcf38d782e53023ee313d741ad0cfbc0c5090");
    std::string pubKey("03b0da749730dc9b4b1f4a14d6902877a92541f5368778853d9c4a0cb7802dcfb2");
    std::vector<unsigned char> vchPubKey = ToByteVector(ParseHex(pubKey));

    BOOST_CHECK_EQUAL(derSig + "00 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "00")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "80 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "80")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[ALL] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "01")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[NONE] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "02")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[SINGLE] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "03")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[ALL|ANYONECANPAY] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "81")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[NONE|ANYONECANPAY] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "82")) << vchPubKey, true));
    BOOST_CHECK_EQUAL(derSig + "[SINGLE|ANYONECANPAY] " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "83")) << vchPubKey, true));

    BOOST_CHECK_EQUAL(derSig + "00 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "00")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "80 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "80")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "01 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "01")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "02 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "02")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "03 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "03")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "81 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "81")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "82 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "82")) << vchPubKey));
    BOOST_CHECK_EQUAL(derSig + "83 " + pubKey, ScriptToAsmStr(CScript() << ToByteVector(ParseHex(derSig + "83")) << vchPubKey));
}

template <typename T>
CScript ToScript(const T& byte_container)
{
    auto span{MakeUCharSpan(byte_container)};
    return {span.begin(), span.end()};
}

static CScript ScriptFromHex(const std::string& str)
{
    return ToScript(*Assert(TryParseHex(str)));
}

BOOST_AUTO_TEST_CASE(script_byte_array_u8_vector_equivalence)
{
    const CScript scriptPubKey1 = CScript() << "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"_hex_v_u8 << OP_CHECKSIG;
    const CScript scriptPubKey2 = CScript() << "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"_hex << OP_CHECKSIG;
    BOOST_CHECK(scriptPubKey1 == scriptPubKey2);
}

BOOST_AUTO_TEST_CASE(script_FindAndDelete)
{
    // Exercise the FindAndDelete functionality
    CScript s;
    CScript d;
    CScript expect;

    s = CScript() << OP_1 << OP_2;
    d = CScript(); // delete nothing should be a no-op
    expect = s;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 0);
    BOOST_CHECK(s == expect);

    s = CScript() << OP_1 << OP_2 << OP_3;
    d = CScript() << OP_2;
    expect = CScript() << OP_1 << OP_3;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = CScript() << OP_3 << OP_1 << OP_3 << OP_3 << OP_4 << OP_3;
    d = CScript() << OP_3;
    expect = CScript() << OP_1 << OP_4;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 4);
    BOOST_CHECK(s == expect);

    s = ToScript("0302ff03"_hex); // PUSH 0x02ff03 onto stack
    d = ToScript("0302ff03"_hex);
    expect = CScript();
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = ToScript("0302ff030302ff03"_hex); // PUSH 0x02ff03 PUSH 0x02ff03
    d = ToScript("0302ff03"_hex);
    expect = CScript();
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 2);
    BOOST_CHECK(s == expect);

    s = ToScript("0302ff030302ff03"_hex);
    d = ToScript("02"_hex);
    expect = s; // FindAndDelete matches entire opcodes
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 0);
    BOOST_CHECK(s == expect);

    s = ToScript("0302ff030302ff03"_hex);
    d = ToScript("ff"_hex);
    expect = s;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 0);
    BOOST_CHECK(s == expect);

    // This is an odd edge case: strip of the push-three-bytes
    // prefix, leaving 02ff03 which is push-two-bytes:
    s = ToScript("0302ff030302ff03"_hex);
    d = ToScript("03"_hex);
    expect = CScript() << "ff03"_hex << "ff03"_hex;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 2);
    BOOST_CHECK(s == expect);

    // Byte sequence that spans multiple opcodes:
    s = ToScript("02feed5169"_hex); // PUSH(0xfeed) OP_1 OP_VERIFY
    d = ToScript("feed51"_hex);
    expect = s;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 0); // doesn't match 'inside' opcodes
    BOOST_CHECK(s == expect);

    s = ToScript("02feed5169"_hex); // PUSH(0xfeed) OP_1 OP_VERIFY
    d = ToScript("02feed51"_hex);
    expect = ToScript("69"_hex);
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = ToScript("516902feed5169"_hex);
    d = ToScript("feed51"_hex);
    expect = s;
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 0);
    BOOST_CHECK(s == expect);

    s = ToScript("516902feed5169"_hex);
    d = ToScript("02feed51"_hex);
    expect = ToScript("516969"_hex);
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = CScript() << OP_0 << OP_0 << OP_1 << OP_1;
    d = CScript() << OP_0 << OP_1;
    expect = CScript() << OP_0 << OP_1; // FindAndDelete is single-pass
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = CScript() << OP_0 << OP_0 << OP_1 << OP_0 << OP_1 << OP_1;
    d = CScript() << OP_0 << OP_1;
    expect = CScript() << OP_0 << OP_1; // FindAndDelete is single-pass
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 2);
    BOOST_CHECK(s == expect);

    // Another weird edge case:
    // End with invalid push (not enough data)...
    s = ToScript("0003feed"_hex);
    d = ToScript("03feed"_hex); // ... can remove the invalid push
    expect = ToScript("00"_hex);
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);

    s = ToScript("0003feed"_hex);
    d = ToScript("00"_hex);
    expect = ToScript("03feed"_hex);
    BOOST_CHECK_EQUAL(FindAndDelete(s, d), 1);
    BOOST_CHECK(s == expect);
}

BOOST_AUTO_TEST_CASE(script_HasValidOps)
{
    // Exercise the HasValidOps functionality
    CScript script;
    script = ToScript("76a9141234567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac"_hex); // Normal script
    BOOST_CHECK(script.HasValidOps());
    script = ToScript("76a914ff34567890abcdefa1a2a3a4a5a6a7a8a9a0aaab88ac"_hex);
    BOOST_CHECK(script.HasValidOps());
    script = ToScript("ff88ac"_hex); // Script with OP_INVALIDOPCODE explicit
    BOOST_CHECK(!script.HasValidOps());
    script = ToScript("88acc0"_hex); // Script with undefined opcode
    BOOST_CHECK(!script.HasValidOps());
}

static std::string DatacarrierBytesStr(const CScript &script, const size_t remaining_outputs = 0, const bool dead_branches = true) {
    auto dcb = script.DatacarrierBytes(remaining_outputs, nullptr, dead_branches);
    return strprintf("%s+%s", dcb.first, dcb.second);
}

static std::string DatacarrierBytesStr(const CScript& script, const CScriptWitness& witness)
{
    auto dcb = script.DatacarrierBytes(0, &witness);
    return strprintf("%s+%s", dcb.first, dcb.second);
}

/** <m> <pubkey>*n <n> OP_CHECKMULTISIG, with distinct keys of the given size. */
static CScript MultisigScript(const int m, const int n, const size_t key_size = 33)
{
    // CScript's operator<< encodes an int above 16 as a minimal push, as a real multisig does.
    CScript script{CScript() << m};
    for (int i{0}; i < n; ++i) {
        script << std::vector<unsigned char>(key_size, i + 1);
    }
    return script << n << OP_CHECKMULTISIG;
}

/** A witness offering sigs signatures, as a spend of the given script would. */
static CScriptWitness MultisigWitness(const int sigs, const CScript& script)
{
    CScriptWitness witness;
    witness.stack.emplace_back(); // the CHECKMULTISIG dummy
    for (int i{0}; i < sigs; ++i) {
        witness.stack.emplace_back(72, i + 1);
    }
    witness.stack.emplace_back(script.begin(), script.end());
    return witness;
}

/** <pubkey> OP_CHECKSIG (<pubkey> OP_CHECKSIGADD)*(n-1) <k> OP_NUMEQUAL, tapscript's k-of-n. */
static CScript MultiAScript(const int k, const int n, const size_t key_size = 32,
                            const opcodetype terminator = OP_NUMEQUAL)
{
    CScript script{CScript() << std::vector<unsigned char>(key_size, 1) << OP_CHECKSIG};
    for (int i{1}; i < n; ++i) {
        script << std::vector<unsigned char>(key_size, static_cast<unsigned char>(i + 1)) << OP_CHECKSIGADD;
    }
    return script << k << terminator;
}

/** A tapscript witness offering sigs signatures, as a spend of the given k-of-n would. */
static CScriptWitness TapscriptWitness(const int sigs, const int n, const CScript& script)
{
    CScriptWitness witness;
    // A key the spend does not sign for leaves an empty stack item in place of its signature.
    for (int i{0}; i < n - sigs; ++i) {
        witness.stack.emplace_back();
    }
    for (int i{0}; i < sigs; ++i) {
        witness.stack.emplace_back(64, i + 1); // a BIP340 signature, which carries no sighash byte
    }
    witness.stack.emplace_back(script.begin(), script.end());
    witness.stack.emplace_back(33, 0xc0); // the control block of a depth zero taproot leaf
    return witness;
}

BOOST_AUTO_TEST_CASE(script_DataCarrierBytes)
{
    using zeros = std::vector<unsigned char>;

    // empty script
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript()));
    // series of pushes are not data
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_0 << OP_0 << OP_0));
    // unspendable if first op is OP_RETURN, then length(1), zeros(11)
    BOOST_CHECK_EQUAL("13+0", DatacarrierBytesStr(CScript() << OP_RETURN << zeros(11)));
    // invalid script (no data following PUSHDATA) makes it all data
    BOOST_CHECK_EQUAL("0+2", DatacarrierBytesStr(CScript() << OP_0 << OP_PUSHDATA4));
    // no data here
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_TRUE << OP_IF << OP_ENDIF));
    // specific data pattern, entire script is data
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << OP_7 << OP_ENDIF));
    // consecutive data
    BOOST_CHECK_EQUAL("0+6", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << OP_ENDIF << OP_FALSE << OP_IF << OP_ENDIF));
    // nested data (all is data)
    BOOST_CHECK_EQUAL("0+6", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << OP_TRUE << OP_IF << OP_ENDIF << OP_ENDIF));
    // pushing then immediately dropping is data: length(1), zero(11), OP_DROP
    BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(CScript() << zeros(11) << OP_DROP));
    // bare/BIP-110 envelope: a run of pushes balanced by OP_2DROP is all data
    BOOST_CHECK_EQUAL("0+25", DatacarrierBytesStr(CScript() << zeros(11) << zeros(11) << OP_2DROP));
    // pushnums interleaved in the run don't strand earlier pushes: 12 + 1 (OP_7) + 12 + 1 (OP_2DROP)
    BOOST_CHECK_EQUAL("0+26", DatacarrierBytesStr(CScript() << zeros(11) << OP_7 << zeros(11) << OP_2DROP));
    // OLGA data obfuscated as p2wsh
    const auto olga_header = CScript() << OP_0 << "003e7374616d703a000000000000000000000000000000000000000000000000"_hex;
    BOOST_CHECK_EQUAL("0+82", DatacarrierBytesStr(olga_header, 2));
    // OLGA missing a second output is p2wsh, not OLGA
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(olga_header, 1));
    // OGLA with extra outputs still is OLGA
    BOOST_CHECK_EQUAL("0+82", DatacarrierBytesStr(olga_header, 3));

    // A dead branch guarded by a true constant before OP_NOTIF is data, the
    // mirror of the OP_FALSE OP_IF envelope above (JXL-n-hide witness shape).
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_16 << OP_NOTIF << OP_7 << OP_ENDIF));
    // Empty dead branch counts its span, same as OP_FALSE OP_IF OP_ENDIF.
    BOOST_CHECK_EQUAL("0+3", DatacarrierBytesStr(CScript() << OP_TRUE << OP_NOTIF << OP_ENDIF));
    // A live branch is not data: false before OP_NOTIF, or true before OP_IF.
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_0 << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_1 << OP_IF << OP_7 << OP_ENDIF));
    // A guard that depends on the witness or a signature is not counted: this
    // is how spendable scripts branch (Lightning, miniscript)
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_DUP << OP_IF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_SIZE << 32 << OP_EQUAL << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_1 << OP_CHECKSIG << OP_NOTIF << OP_7 << OP_ENDIF));
    // A guard that constants decide is counted however it is computed
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_NOP << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_DUP << OP_DROP << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_TOALTSTACK << OP_FROMALTSTACK << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_2 << OP_EQUAL << OP_IF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_1 << OP_1 << OP_EQUAL << OP_IF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_2 << OP_3 << OP_ADD << OP_5 << OP_NUMNOTEQUAL << OP_IF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_1 << OP_16 << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_NOTIF << OP_7 << OP_ENDIF));
    // A constant pushed before a witness-dependent conditional is still known inside it
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_DUP << OP_IF << OP_1 << OP_NOTIF << OP_7 << OP_ENDIF << OP_ENDIF));
    // Lightning scripts (BOLT 3) count nothing
    const std::vector<unsigned char> key(33, 0x02), hash(20, 0x11);
    const CScript to_local{CScript() << OP_IF << key << OP_ELSE << 144 << OP_CHECKSEQUENCEVERIFY << OP_DROP << key << OP_ENDIF << OP_CHECKSIG};
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(to_local));
    const CScript offered_htlc{CScript() << OP_DUP << OP_HASH160 << hash << OP_EQUAL << OP_IF << OP_CHECKSIG << OP_ELSE << key << OP_SWAP
        << OP_SIZE << 32 << OP_EQUAL << OP_NOTIF << OP_DROP << 2 << OP_SWAP << key << 2 << OP_CHECKMULTISIG << OP_ELSE << OP_HASH160
        << hash << OP_EQUALVERIFY << OP_CHECKSIG << OP_ENDIF << OP_ENDIF};
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(offered_htlc));
    const CScript anchor{CScript() << key << OP_CHECKSIG << OP_IFDUP << OP_NOTIF << OP_16 << OP_CHECKSEQUENCEVERIFY << OP_ENDIF};
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(anchor));
    // The guard can be a data push, judged by its value: a zero push is false
    // (dead OP_IF), a one push is true (dead OP_NOTIF); the reverse is live.
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << "00"_hex << OP_IF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << "01"_hex << OP_NOTIF << OP_7 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << "01"_hex << OP_IF << OP_7 << OP_ENDIF));
    // The witness script shape from JXL-n-hide tx 23e8f946...: OP_1 OP_NOTIF,
    // six 255-byte pushes, OP_ENDIF OP_1. The whole dead branch is counted.
    CScript jxl_witness = CScript() << OP_1 << OP_NOTIF;
    for (int i = 0; i < 6; ++i) jxl_witness << std::vector<unsigned char>(255, 0xab);
    jxl_witness << OP_ENDIF << OP_1;
    BOOST_CHECK_EQUAL("0+1545", DatacarrierBytesStr(jxl_witness));

    // OP_ELSE switches between the counted and the live part: the live else of
    // a dead branch is not data, and the dead else of a live one is
    BOOST_CHECK_EQUAL("0+3", DatacarrierBytesStr(CScript() << OP_0 << OP_IF << OP_7 << OP_ELSE << OP_8 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+3", DatacarrierBytesStr(CScript() << OP_1 << OP_IF << OP_7 << OP_ELSE << OP_8 << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(CScript() << OP_1 << OP_IF << OP_ELSE << zeros(10) << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(CScript() << OP_0 << OP_NOTIF << OP_ELSE << zeros(10) << OP_ENDIF));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_DUP << OP_IF << OP_7 << OP_ELSE << OP_8 << OP_ENDIF));
    // Repeated OP_ELSE keeps toggling, as the interpreter does
    BOOST_CHECK_EQUAL("0+6", DatacarrierBytesStr(CScript() << OP_0 << OP_IF << OP_7 << OP_ELSE << OP_8 << OP_ELSE << OP_9 << OP_ENDIF));
    // A dead branch nested in a live else is found
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_DUP << OP_IF << OP_ELSE << OP_0 << OP_IF << OP_7 << OP_ENDIF << OP_ENDIF));

    // With -rejectdeadbranches=0 only the OP_FALSE OP_IF envelope counts, as before, through its OP_ENDIF
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(jxl_witness, 0, false));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_1 << OP_NOTIF << OP_7 << OP_ENDIF, 0, false));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << "00"_hex << OP_IF << OP_7 << OP_ENDIF, 0, false));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << OP_7 << OP_ENDIF, 0, false));
    BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(CScript() << zeros(11) << OP_DROP, 0, false));
    BOOST_CHECK_EQUAL("0+6", DatacarrierBytesStr(CScript() << OP_0 << OP_IF << OP_7 << OP_ELSE << OP_8 << OP_ENDIF, 0, false));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_1 << OP_IF << OP_ELSE << zeros(10) << OP_ENDIF, 0, false));

    // OP_ROLL may move at most four items per byte of the script. Past that a roll forgets
    // what is known instead, and a guard after it is still followed
    const CScript dead_tail = CScript() << OP_1 << OP_NOTIF << OP_7 << OP_ENDIF;
    const auto deep_rolls = [&](int rolls) {
        CScript s;
        for (int i{0}; i < 999; ++i) s << OP_1;
        for (int i{0}; i < rolls; ++i) s << CScriptNum{998} << OP_ROLL;
        s.insert(s.end(), dead_tail.begin(), dead_tail.end());
        return s;
    };
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(deep_rolls(1)));
    BOOST_CHECK_EQUAL("0+4", DatacarrierBytesStr(deep_rolls(10)));
}

BOOST_AUTO_TEST_CASE(script_DataCarrierBytes_unproven_pubkeys)
{
    using zeros = std::vector<unsigned char>;

    // A key a signature is offered for is a spending condition, not data
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(33) << OP_CHECKSIG));
    // Ordinary multisig is charged nothing, however wide, because the budget is per transaction
    // and any per-input charge would accumulate across the inputs of a real spend
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(2, 3)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(3, 5)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(1, 3)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(2, 5)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(2, 6)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(3, 9)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(11, 15)));
    // Above 16 the key count is a minimal one byte push rather than an OP_N, and still counts
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(17, 20)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(20, 20)));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(19, 20)));
    // The boundary: eleven keys behind one signature is free, twelve starts paying
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(1, 11)));
    BOOST_CHECK_EQUAL("33+0", DatacarrierBytesStr(MultisigScript(1, 12)));
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(MultisigScript(1, 15)));
    // Uncompressed keys carry no more payload, so they are charged the same
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(MultisigScript(1, 15, 65)));

    // Naming signatures the spend does not offer earns nothing: OP_CHECKSIG in a branch that
    // never runs would otherwise buy off the whole count for one byte each
    CScript evasion{MultisigScript(1, 15)};
    evasion << OP_IF << OP_1 << OP_ELSE;
    for (int i{0}; i < 15; ++i) {
        evasion << OP_CHECKSIG;
    }
    evasion << OP_ENDIF;
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(evasion));
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(evasion, MultisigWitness(1, evasion)));
    // A real 11-of-15 spend is charged nothing whether or not the witness is seen
    const CScript multisig{MultisigScript(11, 15)};
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(multisig, MultisigWitness(11, multisig)));
    // An empty witness means the signatures are elsewhere (P2SH), so the script is believed
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(multisig, CScriptWitness()));
    // The witnessScript itself is not a signature, however close to one in size
    BOOST_CHECK_EQUAL("165+0", DatacarrierBytesStr(MultisigScript(1, 15), MultisigWitness(0, MultisigScript(1, 15))));
    // ... whereas offering one signature for the same script leaves fourteen keys unproven
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(multisig, MultisigWitness(1, multisig)));

    // Breaking the key run forfeits the m credit rather than earning one
    CScript padded{CScript() << OP_1};
    for (int i{0}; i < 15; ++i) {
        padded << zeros(33) << OP_NOP;
    }
    padded << CScript::EncodeOP_N(15) << OP_CHECKMULTISIG;
    BOOST_CHECK_EQUAL("165+0", DatacarrierBytesStr(padded));

    // A dropped key is already counted as dropped data; it is not charged twice
    BOOST_CHECK_EQUAL("0+35", DatacarrierBytesStr(CScript() << zeros(33) << OP_DROP));
    // A drop balancing the run discounts every key in it, whatever sits at the end of the run
    BOOST_CHECK_EQUAL("0+105", DatacarrierBytesStr(CScript() << zeros(33) << zeros(33) << zeros(33) << 20 << OP_DROP));
    BOOST_CHECK_EQUAL("0+36", DatacarrierBytesStr(CScript() << zeros(33) << OP_1 << OP_DROP));
    // Keys inside an OP_FALSE OP_IF envelope are counted with the envelope, once
    BOOST_CHECK_EQUAL("0+37", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << zeros(33) << OP_ENDIF));
    // An envelope that never closes is counted by neither rule. It cannot execute, so it is
    // unspendable as a witness or redeem script and nonstandard as a scriptPubKey.
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << zeros(33)
                                                           << zeros(33) << zeros(33)));
    // A bare envelope carries no pubkeys at all, so this rule must charge nothing for it
    BOOST_CHECK_EQUAL("0+90", DatacarrierBytesStr(CScript() << std::vector<unsigned char>{'o', 'r', 'd'}
                                                            << zeros(83) << OP_2DROP << OP_1));
    // A run of keys balanced by drops is counted as dropped data, so it is not charged again
    BOOST_CHECK_EQUAL("0+171", DatacarrierBytesStr(CScript() << zeros(33) << zeros(33) << zeros(33)
                                                             << zeros(33) << zeros(33)
                                                             << OP_2DROP << OP_2DROP << OP_DROP));
}

BOOST_AUTO_TEST_CASE(script_DataCarrierBytes_odd_key_slots)
{
    using zeros = std::vector<unsigned char>;
    const zeros key(33, 2);
    // 1-of-15 with the signing key last: consensus never examines the 14 slots before it, so they
    // take any push. Each odd push counts in full.
    auto slots = [&](const size_t size, const opcodetype between = OP_INVALIDOPCODE) {
        CScript script{CScript() << OP_1};
        for (int i{0}; i < 14; ++i) {
            script << zeros(size);
            if (between != OP_INVALIDOPCODE) script << between;
        }
        return script << key << CScript::EncodeOP_N(15) << OP_CHECKMULTISIG;
    };
    BOOST_CHECK_EQUAL("518+0", DatacarrierBytesStr(slots(37)));
    BOOST_CHECK_EQUAL("1400+0", DatacarrierBytesStr(slots(100)));
    BOOST_CHECK_EQUAL("518+0", DatacarrierBytesStr(slots(37), MultisigWitness(1, slots(37))));
    // No way of writing the multisig hides them: a computed key count, or a no-op between the slots
    {
        CScript computed{CScript() << OP_1};
        for (int i{0}; i < 14; ++i) computed << zeros(37);
        computed << key << OP_8 << OP_7 << OP_ADD << OP_CHECKMULTISIG;
        BOOST_CHECK_EQUAL("518+0", DatacarrierBytesStr(computed));
    }
    BOOST_CHECK_EQUAL("518+0", DatacarrierBytesStr(slots(37, OP_NOP)));
    // Slots shorter than 6 bytes count too, since another push follows each of them, even across
    // no-ops. Any other opcode after them leaves them alone, as a timelock check does.
    BOOST_CHECK_EQUAL("70+0", DatacarrierBytesStr(slots(5)));
    BOOST_CHECK_EQUAL("14+0", DatacarrierBytesStr(slots(1)));
    BOOST_CHECK_EQUAL("70+0", DatacarrierBytesStr(slots(5, OP_NOP)));
    BOOST_CHECK_EQUAL("70+0", DatacarrierBytesStr(slots(5, OP_CODESEPARATOR)));
    BOOST_CHECK_EQUAL("70+0", DatacarrierBytesStr(slots(5), MultisigWitness(1, slots(5))));
    {
        CScript computed{CScript() << OP_1};
        for (int i{0}; i < 14; ++i) computed << zeros(5);
        computed << key << OP_8 << OP_7 << OP_ADD << OP_CHECKMULTISIG;
        BOOST_CHECK_EQUAL("70+0", DatacarrierBytesStr(computed));
    }
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(slots(5, OP_CHECKSEQUENCEVERIFY)));
    // Real keys among the slots still count past the allowance, and the odd push breaks the
    // run, so m is not credited
    {
        CScript mixed{CScript() << OP_1};
        for (int i{0}; i < 12; ++i) mixed << key;
        mixed << zeros(37) << key << CScript::EncodeOP_N(14) << OP_CHECKMULTISIG;
        BOOST_CHECK_EQUAL("136+0", DatacarrierBytesStr(mixed));
    }
    // A 32 byte push in a slot is no key there either
    BOOST_CHECK_EQUAL("448+0", DatacarrierBytesStr(slots(32)));

    // What real multisig scripts carry besides keys is left alone
    // ... a hash lock: a digest the size its hash opcode outputs, compared with OP_EQUAL(VERIFY)
    {
        CScript htlc{CScript() << OP_HASH160 << zeros(20) << OP_EQUALVERIFY};
        const CScript multisig{MultisigScript(2, 2)};
        htlc.insert(htlc.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(htlc));
        CScript sha{CScript() << OP_SHA256 << zeros(32) << OP_EQUAL << OP_NOTIF};
        sha.insert(sha.end(), multisig.begin(), multisig.end());
        sha << OP_ENDIF;
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(sha));
    }
    // ... a tag in an OP_FALSE OP_IF envelope after a 3-of-5, counted once, as the envelope
    {
        CScript tagged{MultisigScript(3, 5)};
        tagged << OP_FALSE << OP_IF << zeros(32) << OP_ENDIF;
        BOOST_CHECK_EQUAL("0+36", DatacarrierBytesStr(tagged));
    }
    // ... a dropped push, counted once, by the drop rule
    {
        CScript dropped{CScript() << zeros(32) << OP_DROP};
        const CScript multisig{MultisigScript(2, 3)};
        dropped.insert(dropped.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+34", DatacarrierBytesStr(dropped));
    }
    // ... numbers, up to the 5 bytes a timelock reads; a 6 byte push is no number
    {
        CScript timelocked{MultisigScript(2, 3)};
        timelocked << OP_NOTIF << zeros(5, 1) << OP_CHECKSEQUENCEVERIFY << OP_ENDIF;
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(timelocked));
        CScript six{MultisigScript(2, 3)};
        six << OP_NOTIF << zeros(6, 1) << OP_CHECKSEQUENCEVERIFY << OP_ENDIF;
        BOOST_CHECK_EQUAL("6+0", DatacarrierBytesStr(six));
    }
    // ... a timelock number with a multisig after the check, which reads it
    {
        CScript timelock_first{CScript() << zeros(3, 1) << OP_CHECKSEQUENCEVERIFY};
        const CScript multisig{MultisigScript(2, 3)};
        timelock_first.insert(timelock_first.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(timelock_first));
    }
    // ... a key count above 16, a one byte push with a key after it
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(17, 20)));
    // ... uncompressed keys
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultisigScript(2, 3, 65)));
    // ... a run of pushes an OP_2DROP balances, counted once, as dropped data
    {
        CScript two{CScript() << zeros(20) << zeros(20) << OP_2DROP};
        const CScript multisig{MultisigScript(2, 3)};
        two.insert(two.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+43", DatacarrierBytesStr(two));
        // Short pushes in a dropped run are the drop rule's alone, and one a no-op keeps out of
        // the run is this rule's
        CScript short_two{CScript() << zeros(5) << zeros(5) << OP_2DROP};
        short_two.insert(short_two.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(short_two));
        CScript short_one{CScript() << zeros(5) << zeros(5) << OP_DROP};
        short_one.insert(short_one.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("0+13", DatacarrierBytesStr(short_one));
        CScript short_nop{CScript() << zeros(5) << OP_NOP << zeros(5) << OP_2DROP};
        short_nop.insert(short_nop.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("5+7", DatacarrierBytesStr(short_nop));
    }
    // OP_EQUAL alone makes no hash lock: a push it compares counts unless a hash opcode of its size
    // comes before it, so OP_EQUAL OP_DROP cannot carry data past the rule
    {
        CScript equal;
        for (int i{0}; i < 5; ++i) equal << OP_1 << zeros(255) << OP_EQUAL << OP_DROP;
        const CScript multisig{MultisigScript(1, 1)};
        equal.insert(equal.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("1275+0", DatacarrierBytesStr(equal));
        CScript dup{CScript() << OP_DUP << zeros(20) << OP_EQUALVERIFY};
        dup.insert(dup.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("20+0", DatacarrierBytesStr(dup));
        CScript wrong_size{CScript() << OP_SHA256 << zeros(20) << OP_EQUALVERIFY};
        wrong_size.insert(wrong_size.end(), multisig.begin(), multisig.end());
        BOOST_CHECK_EQUAL("20+0", DatacarrierBytesStr(wrong_size));
    }
    // OP_CHECKMULTISIGVERIFY makes it a multisig script as OP_CHECKMULTISIG does
    {
        CScript verify{CScript() << OP_1};
        for (int i{0}; i < 14; ++i) verify << zeros(37);
        verify << key << CScript::EncodeOP_N(15) << OP_CHECKMULTISIGVERIFY << OP_1;
        BOOST_CHECK_EQUAL("518+0", DatacarrierBytesStr(verify));
    }
    // In a witness script 65 bytes is no key either, since segwit policy refuses an uncompressed key
    // it checks: ten such slots before the signing key count in full. A redeem script may use them.
    {
        CScript wide{CScript() << OP_1};
        for (int i{0}; i < 10; ++i) wide << zeros(65, 4);
        wide << key << CScript::EncodeOP_N(11) << OP_CHECKMULTISIG;
        BOOST_CHECK_EQUAL("650+0", DatacarrierBytesStr(wide, MultisigWitness(1, wide)));
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(wide));
        // A P2SH spend passes an empty witness: that is a redeem script, where 65 bytes is a key
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(wide, CScriptWitness()));
    }
    // A script without OP_CHECKMULTISIG is not this rule's to judge
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(37) << zeros(37) << OP_EQUAL));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(5) << zeros(5) << OP_EQUAL));
}

BOOST_AUTO_TEST_CASE(script_DataCarrierBytes_tapscript_unproven_pubkeys)
{
    using zeros = std::vector<unsigned char>;

    // The same payload costs the same whichever way it is written. A 1-of-15 under P2WSH and
    // the taproot leaf that says the same thing are charged alike, where once the leaf was free
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(MultisigScript(1, 15), MultisigWitness(1, MultisigScript(1, 15))));
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(MultiAScript(1, 15), TapscriptWitness(1, 15, MultiAScript(1, 15))));

    // An x-only key a signature is offered for is a spending condition, not data
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(32) << OP_CHECKSIG));
    // Ordinary tapscript multisig keeps its spare keys, exactly as OP_CHECKMULTISIG does
    for (const auto& [k, n] : {std::pair{2, 3}, std::pair{3, 5}, std::pair{1, 2}, std::pair{1, 3},
                               std::pair{3, 3}, std::pair{5, 5}, std::pair{11, 15}, std::pair{20, 20}}) {
        const CScript script{MultiAScript(k, n)};
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(MultisigScript(k, n)),
                          DatacarrierBytesStr(script, TapscriptWitness(k, n, script)));
    }
    // Eleven keys behind one signature are free, as under OP_CHECKMULTISIG; past the tolerance
    // every further key is payload, however honest the spend that offers it
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultiAScript(1, 11), TapscriptWitness(1, 11, MultiAScript(1, 11))));
    BOOST_CHECK_EQUAL("33+0", DatacarrierBytesStr(MultiAScript(1, 12), TapscriptWitness(1, 12, MultiAScript(1, 12))));
    BOOST_CHECK_EQUAL("66+0", DatacarrierBytesStr(MultiAScript(1, 13), TapscriptWitness(1, 13, MultiAScript(1, 13))));
    BOOST_CHECK_EQUAL("33+0", DatacarrierBytesStr(MultiAScript(5, 16), TapscriptWitness(5, 16, MultiAScript(5, 16))));
    for (const auto& [k, n] : {std::pair{1, 11}, std::pair{1, 12}, std::pair{1, 13}, std::pair{5, 16}}) {
        const CScript script{MultiAScript(k, n)};
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(MultisigScript(k, n), MultisigWitness(k, MultisigScript(k, n))),
                          DatacarrierBytesStr(script, TapscriptWitness(k, n, script)));
    }
    // Above 16 the key count is a minimal push rather than an OP_N, and still counts. A leaf may
    // hold far more keys than OP_CHECKMULTISIG, so it is read up to MAX_PUBKEYS_PER_MULTI_A
    BOOST_CHECK_EQUAL("33+0", DatacarrierBytesStr(MultiAScript(17, 28), TapscriptWitness(17, 28, MultiAScript(17, 28))));
    // From 128 the minimal push carries a zero high byte to keep the sign clear, as in 80 00
    for (const int k : {127, 128, 255, 256}) {
        const CScript script{MultiAScript(k, k + 2)};
        BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(script, TapscriptWitness(k, k + 2, script)));
    }
    // ... while a zero high byte nothing needs is not minimal, and forfeits the credit
    CScript non_minimal{CScript() << zeros(32) << OP_CHECKSIG};
    for (int i{1}; i < 28; ++i) {
        non_minimal << zeros(32) << OP_CHECKSIGADD;
    }
    non_minimal << std::vector<unsigned char>{17, 0} << OP_NUMEQUAL;
    BOOST_CHECK_EQUAL("561+0", DatacarrierBytesStr(non_minimal, TapscriptWitness(17, 28, non_minimal)));
    // The credit is the shape of the run, not the size of its keys: a leaf may hold either
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultiAScript(3, 5, 33), TapscriptWitness(3, 5, MultiAScript(3, 5, 33))));
    // A run closed by OP_NUMEQUALVERIFY says the same thing as one closed by OP_NUMEQUAL
    const CScript verify{MultiAScript(3, 5, 32, OP_NUMEQUALVERIFY)};
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(verify, TapscriptWitness(3, 5, verify)));

    // A 32 byte push is only a key where something spends it. The preimage of a hashlock and
    // the hash it is checked against are neither of them keys, in a leaf or anywhere else
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << OP_SHA256 << zeros(32) << OP_EQUALVERIFY
                                                           << zeros(33) << OP_CHECKSIG));
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(32) << OP_SHA256 << zeros(32)
                                                           << OP_EQUALVERIFY << zeros(32) << OP_CHECKSIG));

    // Padding the run forfeits the credit rather than earning one, so an 11-of-15 written the
    // long way round is charged as though it proved nothing but the key it opens on
    CScript padded{CScript() << zeros(32) << OP_CHECKSIG};
    for (int i{1}; i < 15; ++i) {
        padded << zeros(32) << OP_NOP << OP_CHECKSIGADD;
    }
    padded << 11 << OP_NUMEQUAL;
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(padded, TapscriptWitness(11, 15, padded)));
    // ... while an OP_NOP does not hide the key beneath it from the opcode that spends it
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(CScript() << zeros(32) << OP_NOP << OP_CHECKSIG));

    // Naming a k the run cannot satisfy forfeits the credit too
    CScript inflated{CScript() << zeros(32) << OP_CHECKSIG};
    for (int i{1}; i < 15; ++i) {
        inflated << zeros(32) << OP_CHECKSIGADD;
    }
    inflated << 20 << OP_NUMEQUAL;
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(inflated, TapscriptWitness(11, 15, inflated)));

    // The OP_CHECKSIG a run opens on credits one of the k already, so a 1-of-n is credited once
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(MultiAScript(1, 3), TapscriptWitness(1, 3, MultiAScript(1, 3))));
    // Naming more signatures than the spend offers earns nothing here as it does elsewhere
    BOOST_CHECK_EQUAL("132+0", DatacarrierBytesStr(MultiAScript(11, 15), TapscriptWitness(1, 15, MultiAScript(11, 15))));

    // A key inside an OP_FALSE OP_IF envelope is counted with the envelope, once
    BOOST_CHECK_EQUAL("0+37", DatacarrierBytesStr(CScript() << OP_FALSE << OP_IF << zeros(32)
                                                            << OP_CHECKSIG << OP_ENDIF));
    // A dropped key is already counted as dropped data; it is not charged twice, and no credit
    // drives the count below zero
    BOOST_CHECK_EQUAL("0+35", DatacarrierBytesStr(CScript() << zeros(32) << OP_CHECKSIG << zeros(33) << OP_DROP));
    CScript over_credited{MultiAScript(3, 3)};
    over_credited << OP_3 << OP_NUMEQUAL << OP_3 << OP_NUMEQUAL;
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(over_credited));

    // A 32 byte push nothing spends and no drop balances is reached by neither rule. It is
    // stranded on the stack, which leaves the leaf unspendable, so it buys nothing.
    CScript stranded;
    for (int i{0}; i < 15; ++i) {
        stranded << zeros(32);
    }
    BOOST_CHECK_EQUAL("0+0", DatacarrierBytesStr(stranded));
    // Balance the same pushes with drops and the run rule charges them whole
    BOOST_CHECK_EQUAL("0+496", DatacarrierBytesStr(CScript{stranded} << OP_2DROP << OP_2DROP << OP_2DROP
                                                                     << OP_2DROP << OP_2DROP << OP_2DROP
                                                                     << OP_2DROP << OP_DROP));
}

/** Unproven-key bytes of a script, given the keys a signature verified against (or none observed). */
static size_t UnprovenBytes(const CScript& script, const CScriptWitness& witness, const VerifiedKeys* verified = nullptr)
{
    return script.DatacarrierBytes(0, &witness, /*dead_branches=*/false, verified).first;
}

/** The keys MultisigScript and MultiAScript use, numbered from first to last inclusive, from 1. */
static VerifiedKeys KeysUpTo(const int last, const size_t key_size = 33, const int first = 1)
{
    VerifiedKeys keys;
    for (int i{first}; i <= last; ++i) keys.insert(std::vector<unsigned char>(key_size, i));
    return keys;
}

/**
 * A decoy that credits every key of an n-key multisig but never runs, which a witness of
 * signature-shaped items then pays for. OP_1 OP_NOTIF <n-1 checks> OP_ENDIF <drops> <1-of-n>.
 */
static CScript DecoyMultisig(const int n, const int m = 1, const size_t key_size = 33)
{
    CScript script{CScript() << OP_1 << OP_NOTIF};
    for (int i{0}; i < n - 1; ++i) script << OP_CHECKSIG;
    script << OP_ENDIF;
    for (int i{0}; i < (n - 1) / 2; ++i) script << OP_2DROP;
    if ((n - 1) % 2) script << OP_DROP;
    const CScript multisig{MultisigScript(m, n, key_size)};
    script.insert(script.end(), multisig.begin(), multisig.end());
    return script;
}

BOOST_AUTO_TEST_CASE(script_DatacarrierBytes_verified_keys)
{
    // The posted proof of concept: 14 checks that never run credit 15 keys, one signature is real.
    const CScript poc{DecoyMultisig(15)};
    const CScriptWitness poc_witness{MultisigWitness(15, poc)};
    // Static count alone is fooled.
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(poc, poc_witness));
    // Only the key that signed is credited: 14 unproven, 4 beyond the allowance of 10.
    VerifiedKeys one{KeysUpTo(1)};
    BOOST_CHECK_EQUAL(132U, UnprovenBytes(poc, poc_witness, &one));
    // Observing nothing verified at all is an observation, and it is charged more, not less.
    VerifiedKeys none;
    BOOST_CHECK_EQUAL(165U, UnprovenBytes(poc, poc_witness, &none));
    // Not observing anything (nullptr) falls back to the static count and never reads as verified.
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(poc, poc_witness, nullptr));
    // Keys that are not in the script, or differ in a single byte, earn nothing.
    VerifiedKeys foreign{KeysUpTo(30, 33, 16)};
    BOOST_CHECK_EQUAL(165U, UnprovenBytes(poc, poc_witness, &foreign));
    VerifiedKeys off_by_one;
    off_by_one.insert(std::vector<unsigned char>(32, 1));
    off_by_one.insert(std::vector<unsigned char>(34, 1));
    BOOST_CHECK_EQUAL(165U, UnprovenBytes(poc, poc_witness, &off_by_one));
    // All keys verified is free, and so is a spend within the allowance of 10 unverified keys.
    VerifiedKeys all{KeysUpTo(15)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(poc, poc_witness, &all));
    VerifiedKeys five{KeysUpTo(5)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(poc, poc_witness, &five));
    VerifiedKeys four{KeysUpTo(4)};
    BOOST_CHECK_EQUAL(33U, UnprovenBytes(poc, poc_witness, &four));

    // The live shape from the #422 review: junk dropped up front, then 14 live OP_CHECKSIG OP_DROP pairs
    // that take a key and an empty signature from the witness, then a 1-of-15 with one real signature.
    // No pushed key sits beside a signature check, so the static count finds nothing to charge.
    {
        CScript live{CScript() << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP << OP_2DROP};
        for (int i{0}; i < 14; ++i) live << OP_CHECKSIG << OP_DROP;
        const CScript multisig{MultisigScript(1, 15)};
        live.insert(live.end(), multisig.begin(), multisig.end());
        CScriptWitness live_witness;
        live_witness.stack.emplace_back();                       // the CHECKMULTISIG dummy
        live_witness.stack.emplace_back(72, 1);                  // the one real signature
        for (int i{0}; i < 14; ++i) {
            live_witness.stack.emplace_back();                   // an empty signature
            live_witness.stack.emplace_back(33, 0x80 + i);       // the key CHECKSIG takes
        }
        for (int i{0}; i < 14; ++i) live_witness.stack.emplace_back(72, 2); // junk, dropped up front
        live_witness.stack.emplace_back(live.begin(), live.end());
        BOOST_CHECK_EQUAL(0U, UnprovenBytes(live, live_witness));
        BOOST_CHECK_EQUAL(132U, UnprovenBytes(live, live_witness, &one));
        BOOST_CHECK_EQUAL(0U, live.DatacarrierBytes(0, &live_witness, /*dead_branches=*/false, &one).second);
        // The junk is 14 * 72 witness bytes that nothing charges.
    }

    // Allowance edge: 10 unverified is free, 11 costs one key, alone or beside verified keys.
    for (const int verified_count : {1, 3}) {
        const VerifiedKeys verified{KeysUpTo(verified_count)};
        for (const int unproven : {9, 10, 11, 12}) {
            const CScript script{DecoyMultisig(verified_count + unproven, verified_count)};
            const CScriptWitness witness{MultisigWitness(verified_count + unproven, script)};
            BOOST_CHECK_EQUAL(0U, UnprovenBytes(script, witness));
            BOOST_CHECK_EQUAL(size_t(unproven > 10 ? unproven - 10 : 0) * 33, UnprovenBytes(script, witness, &verified));
        }
    }

    // Key count boundaries of CHECKMULTISIG: 0, 1, 16, 17, 20.
    const CScript empty_multisig{MultisigScript(0, 0)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(empty_multisig, MultisigWitness(0, empty_multisig), &none));
    for (const auto& [n, expected] : std::vector<std::pair<int, size_t>>{{1, 0}, {16, 165}, {17, 198}, {20, 297}}) {
        const CScript script{DecoyMultisig(n)};
        const CScriptWitness witness{MultisigWitness(n, script)};
        BOOST_CHECK_EQUAL(0U, UnprovenBytes(script, witness));
        BOOST_CHECK_EQUAL(expected, UnprovenBytes(script, witness, &one));
    }

    // Honest multisig is free whenever the signing keys are what was verified.
    const CScript m11{MultisigScript(11, 15)};
    VerifiedKeys eleven{KeysUpTo(11)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(m11, MultisigWitness(11, m11), &eleven));
    const CScript m2{MultisigScript(2, 3)};
    VerifiedKeys two{KeysUpTo(2)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(m2, MultisigWitness(2, m2), &two));
    // A 65 byte push in a witness multisig script is never a key: segwit policy refuses an uncompressed
    // key wherever it checks one, so the odd-push rule counts every such slot as data in full, outside the
    // allowance, whether or not a signature was observed against it. All 15 slots of this 1-of-15 are 65
    // byte pushes, so the whole 15 * 65 = 975 bytes are charged, by the static count alone and unchanged by
    // any set of verified keys. The allowance (10 compressed keys) applies only to key-sized pushes.
    const CScript wide_poc{DecoyMultisig(15, 1, 65)};
    VerifiedKeys wide_one{KeysUpTo(1, 65)};
    BOOST_CHECK_EQUAL(975U, UnprovenBytes(wide_poc, MultisigWitness(15, wide_poc)));
    BOOST_CHECK_EQUAL(975U, UnprovenBytes(wide_poc, MultisigWitness(15, wide_poc), &wide_one));
    // A verified set never rescues a 65 byte witness slot, so a 33 byte entry (or any entry) leaves it full.
    VerifiedKeys narrow_one{KeysUpTo(1, 33)};
    BOOST_CHECK_EQUAL(975U, UnprovenBytes(wide_poc, MultisigWitness(15, wide_poc), &narrow_one));
    // 1-of-11 and 1-of-6 of 65 byte slots: all 11 * 65 = 715 and all 6 * 65 = 390 bytes are data in full.
    const CScript wide_11{DecoyMultisig(11, 1, 65)};
    BOOST_CHECK_EQUAL(715U, UnprovenBytes(wide_11, MultisigWitness(11, wide_11), &wide_one));
    const CScript wide_6{DecoyMultisig(6, 1, 65)};
    BOOST_CHECK_EQUAL(390U, UnprovenBytes(wide_6, MultisigWitness(6, wide_6), &wide_one));
    const CScript narrow_11{DecoyMultisig(11)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(narrow_11, MultisigWitness(11, narrow_11), &one));

    // One key named many times and verified once: every push has the same bytes, so all are credited.
    // This carries no data, since only one key's worth of bytes is repeated. Where the static count
    // already charges for it, the larger of the two stands.
    const std::vector<unsigned char> key(33, 7);
    CScript repeated{CScript() << 1};
    for (int i{0}; i < 15; ++i) repeated << key;
    repeated << 15 << OP_CHECKMULTISIG;
    VerifiedKeys the_key;
    the_key.insert(key);
    BOOST_CHECK_EQUAL(132U, UnprovenBytes(repeated, MultisigWitness(1, repeated)));
    BOOST_CHECK_EQUAL(132U, UnprovenBytes(repeated, MultisigWitness(1, repeated), &the_key));
    CScript repeated_decoy{CScript() << OP_1 << OP_NOTIF};
    for (int i{0}; i < 14; ++i) repeated_decoy << key << OP_CHECKSIG;
    repeated_decoy << OP_ENDIF;
    for (int i{0}; i < 7; ++i) repeated_decoy << OP_2DROP;
    repeated_decoy << key << OP_CHECKSIG;
    CScriptWitness repeated_witness;
    repeated_witness.stack.emplace_back(72, 1);
    for (int i{0}; i < 14; ++i) repeated_witness.stack.emplace_back(72, 2);
    repeated_witness.stack.emplace_back(repeated_decoy.begin(), repeated_decoy.end());
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(repeated_decoy, repeated_witness));
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(repeated_decoy, repeated_witness, &the_key));
    BOOST_CHECK_EQUAL(165U, UnprovenBytes(repeated_decoy, repeated_witness, &none));

    // A dropped run of keys is counted whole by the caller as data, and is not charged again here,
    // with or without a verified set, whatever it holds.
    const CScript dropped{CScript() << std::vector<unsigned char>(33, 1) << std::vector<unsigned char>(33, 2) << OP_2DROP};
    VerifiedKeys first_dropped{KeysUpTo(1)};
    for (const VerifiedKeys* verified : std::initializer_list<const VerifiedKeys*>{nullptr, &none, &first_dropped}) {
        const auto dcb{dropped.DatacarrierBytes(0, nullptr, /*dead_branches=*/false, verified)};
        BOOST_CHECK_EQUAL(0U, dcb.first);
        BOOST_CHECK_EQUAL(dropped.DatacarrierBytes(0).second, dcb.second);
    }

    // Tapscript k-of-n. Honest 2-of-3 is free, and near the wide end a witness claiming more
    // signatures than verified is caught.
    const CScript multi_a{MultiAScript(2, 3)};
    VerifiedKeys first_two{KeysUpTo(2, 32)};
    BOOST_CHECK_EQUAL(0U, UnprovenBytes(multi_a, TapscriptWitness(2, 3, multi_a), &first_two));
    for (const int n : {127, 128}) {
        const CScript wide_a{MultiAScript(n, n)};
        const CScriptWitness all_signed{TapscriptWitness(n, n, wide_a)};
        VerifiedKeys everyone{KeysUpTo(n, 32)};
        BOOST_CHECK_EQUAL(0U, UnprovenBytes(wide_a, all_signed));
        BOOST_CHECK_EQUAL(0U, UnprovenBytes(wide_a, all_signed, &everyone));
        // 117 of the n keys verified, so n - 117 are unproven: 10 or 11 for these n. They are 32 byte
        // pushes, so ten of them (320) fit the allowance of 330 bytes and eleven (352) are over by 22.
        VerifiedKeys most_of_them{KeysUpTo(117, 32)};
        BOOST_CHECK_EQUAL(size_t(n - 117) * 32 > 330 ? size_t(n - 117) * 32 - 330 : 0, UnprovenBytes(wide_a, all_signed, &most_of_them));
    }
    // 128 keys, a witness showing 128 signatures, but only 117 keys verified: 11 unproven, 22 bytes over.
    const CScript wide_a{MultiAScript(128, 128)};
    VerifiedKeys most{KeysUpTo(117, 32)};
    BOOST_CHECK_EQUAL(22U, UnprovenBytes(wide_a, TapscriptWitness(128, 128, wide_a), &most));
}

BOOST_AUTO_TEST_CASE(script_CountUnprovenPubkeys)
{
    // The counts behind the unproven-pubkey bytes, before any allowance
    const CScript two_of_three{MultisigScript(2, 3)};
    const CScriptWitness two_sigs{MultisigWitness(2, two_of_three)};
    UnprovenPubkeys count{CountUnprovenPubkeys(two_of_three, &two_sigs, /*verified_keys=*/nullptr)};
    BOOST_CHECK_EQUAL(count.pubkeys, 3U);
    BOOST_CHECK_EQUAL(count.provable, 2U);
    // With no keys observed every counted push is unverified
    BOOST_CHECK_EQUAL(count.unverified_keys, 3U);
    BOOST_CHECK_EQUAL(count.unverified_bytes, 99U);
    BOOST_CHECK_EQUAL(count.odd_bytes, 0U);
    // Two keys verified leave one
    const VerifiedKeys two{KeysUpTo(2)};
    count = CountUnprovenPubkeys(two_of_three, &two_sigs, &two);
    BOOST_CHECK_EQUAL(count.provable, 2U);
    BOOST_CHECK_EQUAL(count.unverified_keys, 1U);
    BOOST_CHECK_EQUAL(count.unverified_bytes, 33U);

    // One signature over eleven keys leaves ten unproven, and the per-script allowance is 10
    const CScript one_of_eleven{MultisigScript(1, 11)};
    const CScriptWitness one_sig{MultisigWitness(1, one_of_eleven)};
    const VerifiedKeys top{KeysUpTo(11, 33, 11)};
    count = CountUnprovenPubkeys(one_of_eleven, &one_sig, &top);
    BOOST_CHECK_EQUAL(count.pubkeys, 11U);
    BOOST_CHECK_EQUAL(count.provable, 1U);
    BOOST_CHECK_EQUAL(count.unverified_keys, 10U);
    BOOST_CHECK_EQUAL(count.unverified_bytes, 330U);
    BOOST_CHECK_EQUAL(UnprovenBytes(one_of_eleven, one_sig, &top), 0U);
    // DatacarrierBytes and DatacarrierBytesReusing hand back the same counts
    UnprovenPubkeys reported;
    bool normal{false};
    BOOST_CHECK_EQUAL(one_of_eleven.DatacarrierBytes(0, &one_sig, /*dead_branches=*/false, &top, &normal, &reported).first, 0U);
    BOOST_CHECK(normal);
    BOOST_CHECK_EQUAL(reported.pubkeys, 11U);
    BOOST_CHECK_EQUAL(reported.provable, 1U);
    BOOST_CHECK_EQUAL(reported.unverified_keys, 10U);
    BOOST_CHECK_EQUAL(reported.unverified_bytes, 330U);
    reported = {};
    BOOST_CHECK_EQUAL(one_of_eleven.DatacarrierBytesReusing(0, &one_sig, /*verified_keys=*/nullptr, 0, &reported).first, 0U);
    BOOST_CHECK_EQUAL(reported.unverified_keys, 11U);

    // Tapscript counts an x-only key where OP_CHECKSIG or OP_CHECKSIGADD claims it
    const CScript multi_a{MultiAScript(1, 11)};
    const CScriptWitness multi_a_spend{TapscriptWitness(1, 11, multi_a)};
    count = CountUnprovenPubkeys(multi_a, &multi_a_spend, /*verified_keys=*/nullptr);
    BOOST_CHECK_EQUAL(count.pubkeys, 11U);
    BOOST_CHECK_EQUAL(count.provable, 1U);
    BOOST_CHECK_EQUAL(count.unverified_keys, 11U);
    BOOST_CHECK_EQUAL(count.unverified_bytes, 11U * 32);

    // A dropped key is the drop rule's, so it is not counted here
    CScript dropped{CScript() << std::vector<unsigned char>(33, 1) << OP_DROP};
    const CScript one_of_two{MultisigScript(1, 2)};
    dropped.insert(dropped.end(), one_of_two.begin(), one_of_two.end());
    count = CountUnprovenPubkeys(dropped, nullptr, /*verified_keys=*/nullptr);
    BOOST_CHECK_EQUAL(count.pubkeys, 2U);
    BOOST_CHECK_EQUAL(count.unverified_keys, 2U);

    // An unparsable script counts nothing; its caller counts it whole
    CScript truncated{MultisigScript(1, 11)};
    truncated.push_back(OP_PUSHDATA1);
    count = CountUnprovenPubkeys(truncated, &one_sig, /*verified_keys=*/nullptr);
    BOOST_CHECK_EQUAL(count.pubkeys, 0U);
    BOOST_CHECK_EQUAL(count.unverified_keys, 0U);
    // and DatacarrierBytes counts it whole without reaching the normal return, so it reports no counts
    reported = UnprovenPubkeys{7, 7, 7, 7, 7};
    BOOST_CHECK_EQUAL(truncated.DatacarrierBytes(0, &one_sig, /*dead_branches=*/false, /*verified_keys=*/nullptr, &normal, &reported).second, truncated.size());
    BOOST_CHECK(!normal);
    BOOST_CHECK_EQUAL(reported.pubkeys, 7U);
}

BOOST_AUTO_TEST_CASE(script_DatacarrierBytes_tx_verified_keys)
{
    // A transaction of P2WSH inputs, each spending the given script with the given witness.
    const CScript honest{MultisigScript(1, 3)};
    const CScript decoy{DecoyMultisig(15)};
    const CScriptWitness honest_witness{MultisigWitness(1, honest)};
    const CScriptWitness decoy_witness{MultisigWitness(15, decoy)};
    const CScript p2wsh{CScript() << OP_0 << std::vector<unsigned char>(32, 1)};

    CCoinsView dummy;
    CCoinsViewCache view{&dummy};
    const auto make_tx{[&](const std::vector<const CScriptWitness*>& witnesses) {
        CMutableTransaction mtx;
        for (size_t i{0}; i < witnesses.size(); ++i) {
            const COutPoint prevout{Txid::FromUint256(uint256{static_cast<unsigned char>(i + 1)}), 0};
            view.AddCoin(prevout, Coin{CTxOut{COIN, p2wsh}, 1, false}, true);
            mtx.vin.emplace_back(prevout);
            mtx.vin.back().scriptWitness = *witnesses[i];
        }
        mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
        return CTransaction{mtx};
    }};
    VerifiedKeys one{KeysUpTo(1)};
    const std::vector<VerifiedKeys> verified_both{one, one};

    // The decoy sits in input 1 only. The set of input 1 is the one that is consulted for it, and the
    // honest input 0 with its own set adds nothing.
    {
        const CTransaction tx{make_tx({&honest_witness, &decoy_witness})};
        BOOST_CHECK_EQUAL(0U, DatacarrierBytes(tx, view).first);
        BOOST_CHECK_EQUAL(132U, DatacarrierBytes(tx, view, &verified_both).first);
        // Sets crossed over the inputs: input 1 verified all of its keys, input 0 verified none of its own.
        // An input that verified no signature at all keeps one key free and counts the rest in full
        // (UNPROVEN_KEYS_WITHOUT_SIGNATURE): two of the 1-of-3's keys, and 14 of the decoy's 15.
        const std::vector<VerifiedKeys> crossed{VerifiedKeys{}, KeysUpTo(15)};
        BOOST_CHECK_EQUAL(66U, DatacarrierBytes(tx, view, &crossed).first);
        const std::vector<VerifiedKeys> only_first_input{KeysUpTo(15), VerifiedKeys{}};
        BOOST_CHECK_EQUAL(14U * 33, DatacarrierBytes(tx, view, &only_first_input).first);
    }
    // And in input 0 only, with the honest one after it.
    {
        const CTransaction tx{make_tx({&decoy_witness, &honest_witness})};
        BOOST_CHECK_EQUAL(132U, DatacarrierBytes(tx, view, &verified_both).first);
    }
    // Two decoys add up.
    {
        const CTransaction tx{make_tx({&decoy_witness, &decoy_witness})};
        BOOST_CHECK_EQUAL(264U, DatacarrierBytes(tx, view, &verified_both).first);
    }
    // Nothing observed (an empty vector) or a vector that does not have one set per input is not an
    // observation, whatever it holds, and the static count stands.
    {
        const CTransaction tx{make_tx({&honest_witness, &decoy_witness})};
        const std::vector<VerifiedKeys> empty;
        BOOST_CHECK(DatacarrierBytes(tx, view, &empty) == DatacarrierBytes(tx, view));
        const std::vector<VerifiedKeys> too_short{one};
        BOOST_CHECK(DatacarrierBytes(tx, view, &too_short) == DatacarrierBytes(tx, view));
        const std::vector<VerifiedKeys> too_long{one, one, one};
        BOOST_CHECK(DatacarrierBytes(tx, view, &too_long) == DatacarrierBytes(tx, view));
        BOOST_CHECK_EQUAL(0U, DatacarrierBytes(tx, view, &empty).first);
    }

    // The cached recount (fill the cache from the static count, then recount reusing it) equals the
    // recount with no cache, for every shape and key set, including the crossed, partial and empty ones.
    // This is the invariant the dead-branch-reuse optimisation rests on.
    {
        // A witness script that carries dead-branch data (a push/2drop run) as well as decoy keys, so its
        // .second (the dead-branch count the recount reuses) is non-zero, not only its key-dependent
        // .first. The other shapes all have .second == 0, so without this the reuse of a non-zero count
        // would go untested.
        CScript data_and_keys{CScript() << std::vector<unsigned char>(40, 7) << std::vector<unsigned char>(40, 8) << OP_2DROP};
        const CScript decoy_tail{DecoyMultisig(15)};
        data_and_keys.insert(data_and_keys.end(), decoy_tail.begin(), decoy_tail.end());
        const CScriptWitness data_witness{MultisigWitness(15, data_and_keys)};
        // Guard: the added shape really does carry a non-zero dead-branch count for the recount to reuse.
        BOOST_CHECK(DatacarrierBytes(make_tx({&data_witness}), view).second > 0);

        const std::vector<std::vector<const CScriptWitness*>> shapes{
            {&honest_witness, &decoy_witness},
            {&decoy_witness, &honest_witness},
            {&decoy_witness, &decoy_witness},
            {&honest_witness, &honest_witness},
            {&data_witness, &honest_witness},
            {&decoy_witness, &data_witness},
            {&data_witness, &data_witness},
        };
        const std::vector<std::vector<VerifiedKeys>> key_sets{
            {one, one},
            {VerifiedKeys{}, KeysUpTo(15)},
            {KeysUpTo(15), VerifiedKeys{}},
            {VerifiedKeys{}, VerifiedKeys{}},
            {KeysUpTo(15), KeysUpTo(15)},
        };
        for (const auto& shape : shapes) {
            const CTransaction tx{make_tx(shape)};
            for (const auto& keys : key_sets) {
                std::vector<DatacarrierInputCache> cache;
                DatacarrierBytes(tx, view, /*verified_keys=*/nullptr, &cache); // populate from the static count
                BOOST_CHECK(DatacarrierBytes(tx, view, &keys, &cache) == DatacarrierBytes(tx, view, &keys));
            }
        }
    }
}

/**
 * Add `inputs` inputs of a k-of-n multisig to tx and their coins to coins, each spent with k signatures.
 * kind 0 is P2WSH, 1 P2SH-P2WSH, 2 P2SH. Every input has its own keys, as an HD wallet's do, unless
 * same_script, which spends one address again.
 */
static void AddMultisigInputs(CMutableTransaction& tx, CCoinsViewCache& coins, const int k, const int n, const size_t inputs, const int kind = 0, const bool same_script = false)
{
    for (size_t i{0}; i < inputs; ++i) {
        CScript script{CScript() << k};
        for (int j{0}; j < n; ++j) {
            std::vector<unsigned char> key(33, uint8_t(j + 1));
            key[0] = 0x02;
            if (!same_script) {
                key[1] = uint8_t(i);
                key[2] = uint8_t(i >> 8);
                key[3] = uint8_t(n);
            }
            script << key;
        }
        script << n << OP_CHECKMULTISIG;
        CTxIn& txin{tx.vin.emplace_back()};
        txin.prevout = COutPoint{Txid::FromUint256(uint256::ONE), uint32_t(tx.vin.size() - 1)};
        std::vector<std::vector<unsigned char>> items{{}};
        for (int s{0}; s < k; ++s) items.emplace_back(72, 1);
        CScript spk;
        if (kind == 2) {
            CScript sig;
            for (const auto& item : items) sig << item;
            txin.scriptSig = sig << std::vector<unsigned char>(script.begin(), script.end());
            spk = GetScriptForDestination(ScriptHash{script});
        } else {
            items.emplace_back(script.begin(), script.end());
            txin.scriptWitness.stack = items;
            const CScript program{GetScriptForDestination(WitnessV0ScriptHash{script})};
            if (kind == 1) {
                txin.scriptSig = CScript() << std::vector<unsigned char>(program.begin(), program.end());
                spk = GetScriptForDestination(ScriptHash{program});
            } else {
                spk = program;
            }
        }
        coins.AddCoin(txin.prevout, Coin{CTxOut{1000, spk}, 1, false}, false);
    }
}

/** Coins paying the P2WSH of each input's witness script, for a mined transaction whose prevouts are not at hand. */
static void AddP2WSHCoins(const CTransaction& tx, CCoinsViewCache& coins)
{
    for (const CTxIn& txin : tx.vin) {
        const auto& script{txin.scriptWitness.stack.back()};
        coins.AddCoin(txin.prevout, Coin{CTxOut{1000, GetScriptForDestination(WitnessV0ScriptHash{CScript(script.begin(), script.end())})}, 1, false}, false);
    }
}

BOOST_AUTO_TEST_CASE(script_DatacarrierBytes_tx_unproven_keys)
{
    // UNPROVEN_KEYS_PER_SCRIPT and MAX_UNPROVEN_KEYS_PER_TX
    constexpr size_t floor_keys{7}, tx_keys{16};
    BOOST_CHECK_EQUAL(UNPROVEN_KEYS_PER_SCRIPT, floor_keys);
    BOOST_CHECK_EQUAL(MAX_UNPROVEN_KEYS_PER_TX, tx_keys);
    const auto first = [](const CMutableTransaction& mtx, const CCoinsViewCache& coins) {
        return DatacarrierBytes(CTransaction{mtx}, coins).first;
    };
    CCoinsView dummy;
    BOOST_REQUIRE(g_reject_unproven_keys);

    // A consolidation of ordinary multisig adds nothing, however many inputs it has
    for (const auto& [k, n] : std::vector<std::pair<int, int>>{{2, 3}, {2, 2}, {1, 2}, {3, 5}, {11, 15}}) {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction tx;
        AddMultisigInputs(tx, coins, k, n, 500);
        BOOST_CHECK_EQUAL(first(tx, coins), 0U);
    }

    // Block 966,515, tx 9cb369b0cc44f250367f49be004f99e0710f839ce7e33c5cca8b5960a2c9d065: two inputs of a
    // vault whose 2-of-3 has a timelocked 2-of-3 and a 3-of-6 behind it, 12 keys and two signatures, so
    // 10 unproven keys in each script, the most any real wallet left from block 961640 to 983836. 3 past
    // the floor each, 6 in all.
    CMutableTransaction vault;
    BOOST_REQUIRE(DecodeHexTx(vault, "020000000001025501896960521b4a5e80e9e9e908a15518d167c43749a1889100a0d5d0218bdb0000000000401400005dd7c29fcf4aec53b4ccd1ba9f6e003effa3552718b8c3232a1e3ee900ff2612000000000040140000015745000000000000220020cec7736617737876d759424a5139ac6460fce8a6f89cd4e078f720cb277aceea0700483045022100de286185e3c11321327a2d83e5ce91ed422b74d8a8a539f11742f186c18526a90220632a7693f7243975137cfbe72c1a9ec3dac975913498a341c47b87ef1762e13e01473044022043d5ab0eebd1e0a0ee59e1f04113ddf4e676afbf17d8dba7b7d2861677c2360c02200cb4d495455d901a46a8665f57efbb3b1f2b1de5721ca58f053f8b1bef50c20401000000fda801522103afb06de3ab812244151eb990dae79e52539e752fc0c19754f5b8be1db50af1b6210277a18fa4d441acbfe50f21e821725192c0f9c951180d17fcf52816dee1be391a2103bc1d143e61b5b5cdf39ec6ba14f73390aaf4ddd4889f991e7dc3990013f7de2253ae645221036c5d6e4f523bddce6ed5d674702f5079419dbcaad9427972f9cedb233829e4802102d90d573926e8895a1d67da9cce8da68b1fd5f4ab6e2e5eeb63f82c12526a78192103a1fb0c561351c093b25d520e44b446e42eb7d701a87840e37feeda3dacd6029c53af024014b267532102164971e6d2c3413908d248abea9df87f59346a2d9a61a7c392219dde1d9e042721032c1fe51e85ac21f69a60e14377fb82d2eb9c18bb563c585e7837dbcbf2c64bd221029cc0226db529c616a8d4d931e4381fcdacaf52b0a7552f00d72e12926841c4df21036c1c915e1db19c49704df0237f86149dd4893788fa8074b35bff03bfb95afcd621032064a75279bc622db8e67652d007b378dad7518b18b1e5f12a2ff235fdb7aedb2103195c1b78119e9f6f896fd233046aae4a7eedaeafedbc02884f74f133acdf956656ae6807004730440220532c44c756f860e6433805bf3d8d0e4075ba50cd82c882c11083116ff2b1b474022027755522c24e5d3da0e96173244810464cf1889590794b4544e48fe050e3bcef01473044022049c63f4cefef2888a3e6ea6ddbd3c3eff48e64ca0ff7d567ac0b573426c0f5d5022077879d492362d6c89608a885d0c6a5058e6acce468b59b8c607a9344b302d77601000000fda801522102c553b9bd687dd7899a472849cb7f3bb328d8f1003663269b3191f95dfb23da542103fdac07fd5bf311fe26db85e938a229c6c0f28b6805cb33be63dd75f11393f2a4210231344ba62499197c103a80b57c08ab7e3b0213f94a7d288fb6e152d10bfaa81253ae64522103e2e9e9b53e2ae5f9bba8fb53b095baa0382fdbc26d55e5072355b1b878e95af6210227c1d77c9f540b6087b5147f09887455b3c9e3b19a087cb2ed38ceb81f01c18c2102558cf6331740668f282953ed26005e2794c1f9a84d64c0154cb833df27dd933c53af024014b267532103e403af751f9a9d602748095ee51dafe356a8660ec692764538fc94a6f69f45902102446c27fe51c14a2e9b65b9b980dc2b7dc1df9b57962aaa466bff262e27a137572102b82094ef8976e96a8837f4afc773582bacc8f5c94d022a22aa398fb0217f054a21034dccbf51fe1ec8bad523daf9ba9a8609a0746037e191d6a39af1a340c203de77210241923c51f389928055b5270dd8964195687d11eb66a6a464abe2927af08985d52103ca4d25ce97c50b29ca0cd5c5f105e7b45cf516c38c3f7fa11e60a1e39badce0556ae6800000000"));
    // Block 974,953, tx e7b51bb99f3ed8a0a239670860c39e9c5dcccce27cd60bddd168a65a3cae0151: a Liquid
    // federation spend, 11-of-15 with a timelocked 2-of-3 recovery, 18 keys and 11 signatures, 7
    // unproven. The federation sweeps in batches (34 such inputs at block 962007), so 34 copies.
    CMutableTransaction liquid_one, liquid;
    BOOST_REQUIRE(DecodeHexTx(liquid_one, "010000000001016f72f85cac6ce9bef242b0fc934c614d7d64b372572bd2db1c6c5bca1a7f78270100000000ffffffff01a5212004000000002200206ffedd766bdb2a6e2155565a7883d6a8c0ea3f0e4ce113c046a838a4d64ee98d0d00483045022100e543438fa433f9174aee0fd1d87673b7bb3a0a0943849f75c33b256dbc7341d7022026a3dd62d9d789e5d615f968563b883653534cc259aaa9f06192d5f9d8f0915101483045022100fdd7ed43678b7495388d5fe2e98f48713300e75713141256d550ab76d15b1750022040e1114393ad7339a6da54e1d9765d3cf942409669f6cdfa8146b23776610fe401473044022073c13fcd875ed2fee558bc22cbbc16911f304b3f6ff22ff3898eca5c843041660220363ab8ea50634b92abbc93ca940a9487f9dcafd50b7c65846883a1ba716191f001483045022100e99359ce1768db56ac870582dacc4d66f1eccab8c968062f86e10db64b6740a5022054232a266c062574151b241f995d3406abafb566f403608e725f6b8b0acaf94701483045022100cd856ec625411bb738b0f3fae91a36503fd2cd5c11f7bc237ff8dce52b351eba02204f0f6173570dac4c0aa9b38e76637f8ce00679a4e92656ec8a834b3d71da6df2014730440220318ce7200575a24707a7eb63cdfac7b884d308b484ddf3836ba7f09241b299c3022077ea5e763cfad6a51d3143f0035537f32b284601654bd84094462812e3a753660147304402206bd573506e96e2a46a4e105a8cc4ffbf85e62044e6d1d67f00e9c4330ee2a5b70220074a688e2c4c450045019ddf209546f3923bdffae4d28312240469c93a262c6401473044022037e8762e7a9c840069256eeac386fcc64ec564cfb85a04f0de6ce495ebda5d1a0220664b011a754624452de6908af0705d5308d695caf8c375b3101d84c08292fdcd014730440220475a18ed3b58ab0bae1c7626525890c96f5ca1c81549ba8c43ece0e79c82910b02202d1171d542d28a58c833e983f2cd1122b4df0c3621da316a90431229d78e12f80147304402203c9c47aa2a497c73a8306b3b1c484fa03eb761b51d586c76f9138ebd500f49d10220426ea9b767a75adf977ae64a6d2d5012bb2ae1caeb03a31d56a376837f868e5301483045022100a65684b8a0b9c2309c0c2fa1e1417bf0a87694ce958494ba5cda3ef40770298f02206d8861c5114bfecf27fee6cfd2c351f8df7c68dd00acb7a0ae9e6b32182404ad01fd72025b21020e0338c96a8870479f2396c373cc7696ba124e8635d41b0ea581112b678172612103101440dac1411f7561dbcabedf1827b6517b4a78127c78fa5bc0f28d7f80c35821021fad939f956beae2e6765b450552f1a75236c8b7314ec30474d8f4978b252ab22103db6f3d90f9820cb7aa1c58f0ed84cca7a84bfe166e68061af1063834342c4c9d2102a4e1a9638d46923272c266631d94d36bdb03a64ee0e14c7518e49d2f29bc401021031c41fdbcebe17bec8d49816e00ca1b5ac34766b91c9f2ac37d39c63e5e008afb2102e323a079079582cf6bb68583df94bd68c9590e5904062b503ef5476109ad739e2103111cf405b627e22135b3b3733a4a34aa5723fb0f58379a16d32861bf576b0ec2210318f331b3e5d38156da6633b31929c5b220349859cc9ca3d33fb4e68aa08401742103230dae6b4ac93480aeab26d000841298e3b8f6157028e47b0897c1e025165de121035abff4281ff00660f99ab27bb53e6b33689c2cd8dcd364bc3c90ca5aea0d71a62103bd45cddfacf2083b14310ae4a84e25de61e451637346325222747b157446614c2103cc297026b06c71cbfa52089149157b5ff23de027ac5ab781800a578192d175462103d3bde5d63bdb3a6379b461be64dad45eabff42f758543a9645afd42f6d4248282103ed1e8d5109c9ed66f7941bc53cc71137baa76d50d274bda8d5e8ffbd6e61fe9a5fae736402801fb269522103aab896d53a8e7d6433137bbba940f9c521e085dd07e60994579b64a6d992cf79210291b7d0b1b692f8f524516ed950872e5da10fb1b808b5a526dedc6fed1cf29807210386aa9372fbab374593466bc5451dc59954e90787f08060964d95c87ef34ca5bb53ae6800000000"));
    for (uint32_t i{0}; i < 34; ++i) {
        liquid.vin.push_back(liquid_one.vin[0]);
        liquid.vin.back().prevout.n = i;
    }
    liquid.vout = liquid_one.vout;
    for (const auto& [mtx, unproven] : std::vector<std::pair<const CMutableTransaction*, size_t>>{{&vault, 10}, {&liquid, 7}}) {
        for (const CTxIn& txin : mtx->vin) {
            const auto& item{txin.scriptWitness.stack.back()};
            const UnprovenPubkeys count{CountUnprovenPubkeys(CScript(item.begin(), item.end()), &txin.scriptWitness, /*verified_keys=*/nullptr)};
            BOOST_CHECK_EQUAL(count.pubkeys - count.provable, unproven);
        }
        CCoinsViewCache coins{&dummy};
        AddP2WSHCoins(CTransaction{*mtx}, coins);
        const size_t on{first(*mtx, coins)};
        g_reject_unproven_keys = false;
        BOOST_CHECK_EQUAL(first(*mtx, coins), on);
        g_reject_unproven_keys = true;
    }

    // 10 unproven keys an input, each within its script's allowance of 10, add up past the floor: 3
    // an input, and the keys past the transaction's 16 are data, 33 bytes each, in P2WSH, P2SH-P2WSH
    // and P2SH alike. -rejectunprovenkeys=0 counts none of it.
    for (const int kind : {0, 1, 2}) {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction tx;
        AddMultisigInputs(tx, coins, 1, 11, 326, kind);
        const size_t keys{326 * (10 - floor_keys)};
        BOOST_CHECK_EQUAL(first(tx, coins), (keys - tx_keys) * 33);
        g_reject_unproven_keys = false;
        BOOST_CHECK_EQUAL(first(tx, coins), 0U);
        g_reject_unproven_keys = true;
    }

    // Spending one address again counts each input, since each leaves its keys unproven again: six
    // inputs are 18 keys past the floor, 2 past the transaction's 16
    {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction tx;
        AddMultisigInputs(tx, coins, 1, 11, 6, /*kind=*/0, /*same_script=*/true);
        BOOST_CHECK_EQUAL(first(tx, coins), 2U * 33);
    }

    // The boundary, however the inputs share it: five inputs of 3 and one of 1 are 16 and count nothing,
    // one more of 1 is 17, one key of 33 bytes
    {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction tx;
        AddMultisigInputs(tx, coins, 1, 11, 5);
        AddMultisigInputs(tx, coins, 1, 9, 1);
        BOOST_CHECK_EQUAL(first(tx, coins), 0U);
        AddMultisigInputs(tx, coins, 1, 9, 1);
        BOOST_CHECK_EQUAL(first(tx, coins), 33U);
    }

    // The recount counts the keys a signature verified against, and only adds: the last key verified
    // leaves the same 10 unproven, nothing verified leaves all 11. The cached recount gives the same.
    {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction mtx;
        AddMultisigInputs(mtx, coins, 1, 11, 100);
        const CTransaction tx{mtx};
        std::vector<VerifiedKeys> last(tx.vin.size()), none(tx.vin.size());
        for (size_t i{0}; i < tx.vin.size(); ++i) {
            const auto& script{tx.vin[i].scriptWitness.stack.back()};
            last[i].emplace(script.end() - 2 - 33, script.end() - 2);
        }
        std::vector<DatacarrierInputCache> cache;
        const size_t static_first{DatacarrierBytes(tx, coins, /*verified_keys=*/nullptr, &cache).first};
        BOOST_CHECK_EQUAL(static_first, (100 * (10 - floor_keys) - tx_keys) * 33);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &last, &cache).first, static_first);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &last).first, static_first);
        // With nothing verified no signature ran, so each input keeps one key free and counts the other
        // 10 in full, outside the floor and the transaction's 16
        const size_t none_first{100 * 10 * 33};
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &none, &cache).first, none_first);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &none).first, none_first);
    }

    // In the recount a P2SH input, its script from the scriptSig, has no verified keys and keeps its static
    // figure from the cache, while a P2WSH input is counted again against its keys. Four P2SH and three P2WSH
    // inputs of 1-of-11 are 21 past the floor with the last key verified; with nothing verified each P2WSH
    // input leaves 11, and the count within its script adds one key too.
    {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction mtx;
        AddMultisigInputs(mtx, coins, 1, 11, 4, /*kind=*/2);
        AddMultisigInputs(mtx, coins, 1, 11, 3, /*kind=*/0);
        const CTransaction tx{mtx};
        std::vector<VerifiedKeys> last(tx.vin.size()), none(tx.vin.size());
        for (size_t i{4}; i < tx.vin.size(); ++i) {
            const auto& script{tx.vin[i].scriptWitness.stack.back()};
            last[i].emplace(script.end() - 2 - 33, script.end() - 2);
        }
        std::vector<DatacarrierInputCache> cache;
        const size_t static_first{DatacarrierBytes(tx, coins, /*verified_keys=*/nullptr, &cache).first};
        BOOST_CHECK_EQUAL(static_first, (7 * (10 - floor_keys) - tx_keys) * 33);
        BOOST_CHECK_EQUAL(cache[0].unproven_keys, 10 - floor_keys);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &last, &cache).first, static_first);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &last).first, static_first);
        // With nothing verified each P2WSH input verified no signature: 10 of its keys count in full, and
        // only the P2SH inputs' 12 past the floor are left to the transaction's 16
        const size_t none_first{3 * 10 * 33};
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &none, &cache).first, none_first);
        BOOST_CHECK_EQUAL(DatacarrierBytes(tx, coins, &none).first, none_first);
    }
}

/** 33 byte pushes numbered first to last inclusive, the keys MultisigScript and KeysUpTo use. */
static std::vector<std::vector<unsigned char>> KeyPushes(const int last, const int first = 1, const size_t key_size = 33)
{
    std::vector<std::vector<unsigned char>> keys;
    for (int i{first}; i <= last; ++i) keys.emplace_back(key_size, i);
    return keys;
}

BOOST_AUTO_TEST_CASE(script_DatacarrierBytes_tx_no_signature)
{
    BOOST_CHECK_EQUAL(UNPROVEN_KEYS_WITHOUT_SIGNATURE, 1U);
    BOOST_REQUIRE(g_reject_unproven_keys);
    CCoinsView dummy;

    // One spend of a witness script: the items before the script, P2WSH or a depth-0 tapscript leaf, and the
    // keys a signature verified against while it ran.
    struct Spend {
        CScript script;
        std::vector<std::vector<unsigned char>> items;
        VerifiedKeys verified;
        bool tapscript{false};
    };
    // The recount of a transaction of these spends, cached and uncached alike, and its static count
    const auto first = [&](const std::vector<Spend>& spends, size_t* static_first = nullptr) {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction mtx;
        std::vector<VerifiedKeys> keys;
        for (const Spend& spend : spends) {
            const COutPoint prevout{Txid::FromUint256(uint256::ONE), uint32_t(mtx.vin.size())};
            CTxIn& txin{mtx.vin.emplace_back(prevout)};
            txin.scriptWitness.stack = spend.items;
            txin.scriptWitness.stack.emplace_back(spend.script.begin(), spend.script.end());
            CScript spk;
            if (spend.tapscript) {
                txin.scriptWitness.stack.emplace_back(33, 0xc0);
                spk = CScript() << OP_1 << std::vector<unsigned char>(32, 9);
            } else {
                spk = GetScriptForDestination(WitnessV0ScriptHash{spend.script});
            }
            coins.AddCoin(prevout, Coin{CTxOut{1000, spk}, 1, false}, false);
            keys.push_back(spend.verified);
        }
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        const CTransaction tx{mtx};
        std::vector<DatacarrierInputCache> cache;
        const size_t s{DatacarrierBytes(tx, coins, /*verified_keys=*/nullptr, &cache).first};
        if (static_first) *static_first = s;
        const size_t recount{DatacarrierBytes(tx, coins, &keys, &cache).first};
        BOOST_CHECK_EQUAL(recount, DatacarrierBytes(tx, coins, &keys).first);
        return recount;
    };
    const auto copies = [](const Spend& spend, const size_t n) { return std::vector<Spend>(n, spend); };
    const std::vector<unsigned char> none{};
    const std::vector<unsigned char> sig(72, 1);

    // A 0-of-k: one key stays free, the rest count 33 bytes each. #527 alone lets 0-of-7 through, the static
    // count too, since 7 is within both allowances.
    for (const auto& [k, want] : std::vector<std::pair<int, size_t>>{{1, 0}, {2, 33}, {3, 66}, {7, 198}, {10, 297}}) {
        size_t static_first{0};
        BOOST_CHECK_EQUAL(first({{MultisigScript(0, k), {none}, {}}}, &static_first), want);
        BOOST_CHECK_EQUAL(static_first, 0U);
    }
    // Block 982753's 0-of-3, one input, stays under -datacarriersize's 83 bytes; two of them do not
    BOOST_CHECK_EQUAL(first(copies({MultisigScript(0, 3), {none}, {}}, 2)), 132U);
    // 0-of-1 inputs are the anchor's case, one key each, and stay free however many there are
    BOOST_CHECK_EQUAL(first(copies({MultisigScript(0, 1), {none}, {}}, 500)), 0U);
    // -rejectunprovenkeys=0 turns it off with the rest of #527
    g_reject_unproven_keys = false;
    BOOST_CHECK_EQUAL(first({{MultisigScript(0, 7), {none}, {}}}), 0U);
    g_reject_unproven_keys = true;

    // However the 0 is written: from the witness, computed, or a failed check turned around
    {
        CScript witness_m;
        for (const auto& key : KeyPushes(7)) witness_m << key;
        witness_m << 7 << OP_CHECKMULTISIG;
        BOOST_CHECK_EQUAL(first({{witness_m, {none, none}, {}}}), 198U);
        CScript computed{CScript() << OP_1 << OP_1 << OP_SUB};
        computed.insert(computed.end(), witness_m.begin(), witness_m.end());
        BOOST_CHECK_EQUAL(first({{computed, {none}, {}}}), 198U);
        CScript negated{MultisigScript(1, 7)};
        negated << OP_NOT;
        BOOST_CHECK_EQUAL(first({{negated, {none, none}, {}}}), 198U);
    }

    // Tapscript multi_a at threshold 0, and with OP_NOT for the threshold: 32 byte keys, 7 x 32 less 33
    {
        BOOST_CHECK_EQUAL(first({{MultiAScript(0, 7), std::vector<std::vector<unsigned char>>(7), {}, true}}), 7U * 32 - 33);
        CScript not_a{CScript() << std::vector<unsigned char>(32, 1) << OP_CHECKSIG};
        for (int i{2}; i <= 7; ++i) not_a << std::vector<unsigned char>(32, i) << OP_CHECKSIGADD;
        not_a << OP_NOT;
        BOOST_CHECK_EQUAL(first({{not_a, std::vector<std::vector<unsigned char>>(7), {}, true}}), 7U * 32 - 33);
        // multi_a 0-of-1 is one key: free
        BOOST_CHECK_EQUAL(first(copies({MultiAScript(0, 1), {none}, {}, true}, 50)), 0U);
        // and a real 1-of-7 with its signature verified keeps #527's allowance: 6 unproven, under the floor
        std::vector<std::vector<unsigned char>> one_sig(6);
        one_sig.emplace_back(64, 1);
        BOOST_CHECK_EQUAL(first(copies({MultiAScript(1, 7), one_sig, KeysUpTo(1, 32), true}, 50)), 0U);
    }

    // One verified signature anywhere in the input restores #527's allowance: the same 0-of-7 behind a
    // signed key, and a 1-of-8 whose one signature verified (7 unproven, the floor)
    {
        CScript signed_zero{CScript() << std::vector<unsigned char>(33, 99) << OP_CHECKSIGVERIFY};
        const CScript zero_of_seven{MultisigScript(0, 7)};
        signed_zero.insert(signed_zero.end(), zero_of_seven.begin(), zero_of_seven.end());
        VerifiedKeys key99;
        key99.emplace(33, 99);
        BOOST_CHECK_EQUAL(first(copies({signed_zero, {none, sig}, key99}, 50)), 0U);
        BOOST_CHECK_EQUAL(first(copies({MultisigScript(1, 8), {none, sig}, KeysUpTo(8, 33, 8)}, 50)), 0U);
        // the same 1-of-8 with nothing verified is the anyone-can-spend case: 7 keys in full an input
        BOOST_CHECK_EQUAL(first({{MultisigScript(1, 8), {none, none}, {}}}), 7U * 33);
    }

    // The lightning anchor, swept by anyone with an empty signature: one key, untouched, 30 to a transaction
    {
        CScript anchor{CScript() << std::vector<unsigned char>(33, 2) << OP_CHECKSIG << OP_IFDUP << OP_NOTIF << 16 << OP_CHECKSEQUENCEVERIFY << OP_ENDIF};
        BOOST_CHECK_EQUAL(first(copies({anchor, {none}, {}}, 30)), 0U);
    }

    // Keys in a branch that did not run. With a signature verified elsewhere in the input they stay under
    // #527's allowance: Liquid's 2-of-3 recovery, behind the 11-of-15 it signs, 34 to a transaction.
    // With no signature verified the input proves none of its keys, run or not, so they count in full.
    {
        CScript liquid{CScript() << 11};
        for (const auto& key : KeyPushes(15)) liquid << key;
        liquid << 15 << OP_CHECKMULTISIG << OP_IFDUP << OP_NOTIF << 8064 << OP_CHECKSEQUENCEVERIFY << OP_VERIFY << 2;
        for (const auto& key : KeyPushes(18, 16)) liquid << key;
        liquid << 3 << OP_CHECKMULTISIG << OP_ENDIF;
        std::vector<std::vector<unsigned char>> sigs{none};
        for (int i{0}; i < 11; ++i) sigs.push_back(sig);
        BOOST_CHECK_EQUAL(first(copies({liquid, sigs, KeysUpTo(11)}, 34)), 0U);

        CScript untaken_signed{CScript() << OP_IF << OP_0};
        for (const auto& key : KeyPushes(7)) untaken_signed << key;
        untaken_signed << 7 << OP_CHECKMULTISIG << OP_ELSE << std::vector<unsigned char>(33, 99) << OP_CHECKSIG << OP_ENDIF;
        VerifiedKeys key99;
        key99.emplace(33, 99);
        BOOST_CHECK_EQUAL(first(copies({untaken_signed, {sig, none}, key99}, 2)), 0U);

        CScript untaken_unsigned{CScript() << OP_IF << OP_0};
        for (const auto& key : KeyPushes(7)) untaken_unsigned << key;
        untaken_unsigned << 7 << OP_CHECKMULTISIG << OP_ELSE << OP_1 << OP_ENDIF;
        BOOST_CHECK_EQUAL(first({{untaken_unsigned, {none}, {}}}), 198U);
    }

    // Block 980198's vault, spent by its timelocked 2-of-3 after the first 2-of-3 failed: two signatures
    // verified, 10 unproven, 3 past the floor, so two inputs stay within the transaction's 16
    {
        CScript vault{CScript() << 2};
        for (const auto& key : KeyPushes(3)) vault << key;
        vault << 3 << OP_CHECKMULTISIG << OP_NOTIF << 2;
        for (const auto& key : KeyPushes(6, 4)) vault << key;
        vault << 3 << OP_CHECKMULTISIGVERIFY << 10 << OP_CHECKSEQUENCEVERIFY << OP_ELSE << 3;
        for (const auto& key : KeyPushes(12, 7)) vault << key;
        vault << 6 << OP_CHECKMULTISIG << OP_ENDIF;
        BOOST_CHECK_EQUAL(first(copies({vault, {none, sig, sig, none, none, none}, KeysUpTo(5, 33, 4)}, 2)), 0U);
    }

    // A 1-of-1 multisig, signed
    BOOST_CHECK_EQUAL(first(copies({MultisigScript(1, 1), {none, sig}, KeysUpTo(1)}, 100)), 0U);

    // The keys of an input that verified nothing are counted in full and not left to the transaction's 16:
    // five 1-of-11 inputs with their key verified are 15 past the floor and count nothing, and a 0-of-10
    // beside them counts its 9 in full without pushing them over
    {
        std::vector<Spend> spends{copies({MultisigScript(1, 11), {none, sig}, KeysUpTo(11, 33, 11)}, 5)};
        BOOST_CHECK_EQUAL(first(spends), 0U);
        spends.push_back({MultisigScript(0, 10), {none}, {}});
        BOOST_CHECK_EQUAL(first(spends), 9U * 33);
    }

    // A legacy P2SH input takes its script from the scriptSig and is never recounted, so it keeps the static
    // count: not covered
    {
        CCoinsViewCache coins{&dummy};
        CMutableTransaction mtx;
        const CScript redeem{MultisigScript(0, 7)};
        const COutPoint prevout{Txid::FromUint256(uint256::ONE), 0};
        mtx.vin.emplace_back(prevout);
        mtx.vin.back().scriptSig = CScript() << OP_0 << std::vector<unsigned char>(redeem.begin(), redeem.end());
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 1});
        const CScript zero_of_one{MultisigScript(0, 1)};
        mtx.vin.back().scriptWitness.stack = {none, std::vector<unsigned char>(zero_of_one.begin(), zero_of_one.end())};
        coins.AddCoin(prevout, Coin{CTxOut{1000, GetScriptForDestination(ScriptHash{redeem})}, 1, false}, false);
        coins.AddCoin(mtx.vin.back().prevout, Coin{CTxOut{1000, GetScriptForDestination(WitnessV0ScriptHash{zero_of_one})}, 1, false}, false);
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        const std::vector<VerifiedKeys> keys(2);
        BOOST_CHECK_EQUAL(DatacarrierBytes(CTransaction{mtx}, coins, &keys).first, 0U);
    }
}

/** A checker that answers as told, so the recorder can be seen to change nothing. */
class FixedAnswerChecker : public BaseSignatureChecker
{
public:
    bool answer;
    explicit FixedAnswerChecker(bool a) : answer{a} {}
    bool CheckECDSASignature(const std::vector<unsigned char>&, const std::vector<unsigned char>&, const CScript&, SigVersion, SighashRules) const override { return answer; }
    bool CheckSchnorrSignature(Span<const unsigned char>, Span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError*, SighashRules) const override { return answer; }
    bool CheckLockTime(const CScriptNum&) const override { return answer; }
    bool CheckSequence(const CScriptNum&) const override { return answer; }
};

/** A checker that accepts a signature only under the given signature hash rules. */
class RulesOnlyChecker : public BaseSignatureChecker
{
public:
    SighashRules accepted;
    explicit RulesOnlyChecker(SighashRules r) : accepted{r} {}
    bool CheckECDSASignature(const std::vector<unsigned char>&, const std::vector<unsigned char>&, const CScript&, SigVersion, SighashRules rules) const override { return rules == accepted; }
    bool CheckSchnorrSignature(Span<const unsigned char>, Span<const unsigned char>, SigVersion, ScriptExecutionData&, ScriptError*, SighashRules rules) const override { return rules == accepted; }
};

BOOST_AUTO_TEST_CASE(key_recording_signature_checker)
{
    const std::vector<unsigned char> sig(72, 1), key(33, 2), xonly(32, 3);
    const CScript code;
    ScriptExecutionData execdata;
    for (const bool answer : {true, false}) {
        FixedAnswerChecker inner{answer};
        VerifiedKeys keys;
        KeyRecordingSignatureChecker recorder{inner, keys};
        // Answers pass through unchanged, and only the keys that verified are noted.
        BOOST_CHECK_EQUAL(answer, recorder.CheckECDSASignature(sig, key, code, SigVersion::WITNESS_V0));
        BOOST_CHECK_EQUAL(answer, recorder.CheckSchnorrSignature(sig, xonly, SigVersion::TAPSCRIPT, execdata));
        BOOST_CHECK_EQUAL(answer, recorder.CheckLockTime(CScriptNum{1}));
        BOOST_CHECK_EQUAL(answer, recorder.CheckSequence(CScriptNum{1}));
        BOOST_CHECK_EQUAL(keys.size(), answer ? 2U : 0U);
        if (answer) {
            BOOST_CHECK(keys.count(key));
            BOOST_CHECK(keys.count(xonly));
        }
    }

    // Past the cap further keys go unnoticed, but every answer is still passed through.
    FixedAnswerChecker inner{true};
    VerifiedKeys keys;
    KeyRecordingSignatureChecker recorder{inner, keys};
    for (unsigned int i{0}; i < MAX_PUBKEYS_PER_MULTI_A + 10; ++i) {
        std::vector<unsigned char> k(33, 2);
        k[1] = i & 0xff;
        k[2] = i >> 8;
        BOOST_CHECK(recorder.CheckECDSASignature(sig, k, code, SigVersion::WITNESS_V0));
    }
    BOOST_CHECK_EQUAL(keys.size(), size_t{MAX_PUBKEYS_PER_MULTI_A});

    // The signature hash rules reach the wrapped checker as given, and a key is noted under either set.
    for (const SighashRules accepted : {SighashRules::LEGACY, SighashRules::UNIFIED}) {
        RulesOnlyChecker rules_inner{accepted};
        for (const SighashRules asked : {SighashRules::LEGACY, SighashRules::UNIFIED}) {
            VerifiedKeys rules_keys;
            KeyRecordingSignatureChecker rules_recorder{rules_inner, rules_keys};
            const bool expected{asked == accepted};
            BOOST_CHECK_EQUAL(expected, rules_recorder.CheckECDSASignature(sig, key, code, SigVersion::WITNESS_V0, asked));
            BOOST_CHECK_EQUAL(expected, rules_recorder.CheckSchnorrSignature(sig, xonly, SigVersion::TAPSCRIPT, execdata, nullptr, asked));
            BOOST_CHECK_EQUAL(rules_keys.size(), expected ? 2U : 0U);
        }
    }
}

BOOST_AUTO_TEST_CASE(script_GetScriptForTransactionInput)
{
    using zeros = std::vector<unsigned char>;

    { // P2PK - no datacarrier bytes (tx_in doesn't matter)
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << zeros(65) << OP_CHECKSIG;
        tx_in.scriptSig = CScript();
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == tx_in.scriptSig);
        BOOST_CHECK_EQUAL(scale, WITNESS_SCALE_FACTOR);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2PKH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_DUP << OP_HASH160 << zeros(20) << OP_EQUALVERIFY << OP_CHECKSIG;
        // signature, pubkey
        tx_in.scriptSig = CScript() << zeros(72) << zeros(33);
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == tx_in.scriptSig);
        BOOST_CHECK_EQUAL(scale, WITNESS_SCALE_FACTOR);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2SH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        CScript redeem_script = CScript() << OP_DROP << OP_TRUE;
        prev_script = CScript() << OP_HASH160 << zeros(20) << OP_EQUAL;
        // signature, pubkey, redeem_script
        tx_in.scriptSig = CScript() << OP_7 << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == redeem_script);
        BOOST_CHECK_EQUAL(scale, WITNESS_SCALE_FACTOR);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2SH - with datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        // arbitrary amount of data (27 bytes)
        CScript redeem_script = CScript() << OP_RETURN << zeros(27);
        prev_script = CScript() << OP_HASH160 << zeros(20) << OP_EQUAL;
        // signature, pubkey, redeem_script
        tx_in.scriptSig = CScript() << OP_7 << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == redeem_script);
        BOOST_CHECK_EQUAL(scale, WITNESS_SCALE_FACTOR);
        // OP_RETURN(1), length(1), zeros(27) = 29
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "29+0");
    }
    { // P2WPKH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        // P2WPKH is [OP_0, hash160(pubkey)]
        prev_script = CScript() << OP_0 << zeros(20);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        tx_in.scriptWitness.stack.emplace_back(65); // signature
        tx_in.scriptWitness.stack.emplace_back(33); // pubkey
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        // should have no script at all since it's wrapped P2WPKH
        BOOST_CHECK(ret_script == CScript());
        BOOST_CHECK_EQUAL(scale, 0);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2WSH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_0 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        tx_in.scriptWitness.stack.emplace_back(65); // arbitrary value to satisfy redeem script
        CScript redeem_script = CScript() << OP_0;
        auto redeem_vec{std::vector<unsigned char>(redeem_script.begin(), redeem_script.end())};
        tx_in.scriptWitness.stack.push_back(redeem_vec);
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == redeem_script);
        BOOST_CHECK_EQUAL(scale, 1);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2WSH - some datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_0 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        tx_in.scriptWitness.stack.emplace_back(65); // arbitrary value to satisfy redeem script
        CScript redeem_script = CScript() << OP_FALSE << OP_IF << zeros(10) << OP_ENDIF;
        auto redeem_vec{std::vector<unsigned char>(redeem_script.begin(), redeem_script.end())};
        tx_in.scriptWitness.stack.push_back(redeem_vec);
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == redeem_script);
        BOOST_CHECK_EQUAL(scale, 1);
        // OP_FALSE(1), OP_IF(1), length(1), zeros(10), OP_ENDIF(1)
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+14");
    }
    { // P2SH-P2WPKH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        // P2WPKH is [OP_0, hash160(pubkey)]
        CScript redeem_script = CScript() << OP_0 << zeros(20);
        prev_script = CScript() << OP_HASH160 << zeros(20) << OP_EQUAL;
        tx_in.scriptSig = CScript() << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
        // this should return the redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        // should have no script at all since it's wrapped P2WPKH
        BOOST_CHECK(ret_script == CScript());
        // data bytes in the witness get discounted (*1 instead of *4)
        BOOST_CHECK_EQUAL(scale, 0);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2SH-P2WSH - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        // P2WSH is [OP_0, sha256(redeem_script)]
        CScript redeem_script = CScript() << OP_0 << zeros(32);
        prev_script = CScript() << OP_HASH160 << zeros(20) << OP_EQUAL;
        tx_in.scriptSig = CScript() << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
        CScript witness_redeem_script = CScript() << OP_TRUE << OP_IF << zeros(10) << OP_ENDIF;

        // in real life, one or more values (to satisfy the redeem script) would be pushed to the stack
        CScript wit = CScript() << OP_7;
        tx_in.scriptWitness.stack.emplace_back(wit.begin(), wit.end());
        // and then finally the redeem script itself (as the last stack element)
        auto redeem_vec{std::vector<unsigned char>(witness_redeem_script.begin(), witness_redeem_script.end())};
        tx_in.scriptWitness.stack.push_back(redeem_vec);

        // this should return the witness redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        // should have no script at all since it's wrapped P2WPKH
        BOOST_CHECK(ret_script == witness_redeem_script);
        // data bytes in the witness get discounted (*1 instead of *4)
        BOOST_CHECK_EQUAL(scale, 1);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2SH-P2WSH - some datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        // P2WSH is [OP_0, sha256(redeem_script)]
        CScript redeem_script = CScript() << OP_0 << zeros(32);
        prev_script = CScript() << OP_HASH160 << zeros(20) << OP_EQUAL;
        tx_in.scriptSig = CScript() << std::vector<unsigned char>(redeem_script.begin(), redeem_script.end());
        CScript witness_redeem_script = CScript() << OP_FALSE << OP_IF << zeros(10) << OP_ENDIF;

        // in real life, one or more values (to satisfy the redeem script) would be pushed to the stack
        CScript wit = CScript() << OP_7;
        tx_in.scriptWitness.stack.emplace_back(wit.begin(), wit.end());
        // and then finally the redeem script itself (as the last stack element)
        auto redeem_vec{std::vector<unsigned char>(witness_redeem_script.begin(), witness_redeem_script.end())};
        tx_in.scriptWitness.stack.push_back(redeem_vec);

        // this should return the witness redeem script
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        // should have no script at all since it's wrapped P2WPKH
        BOOST_CHECK(ret_script == witness_redeem_script);
        // data bytes in the witness get discounted (*1 instead of *4)
        BOOST_CHECK_EQUAL(scale, 1);
        // OP_FALSE(1), OP_IF(1), length(1), zeros(10), OP_ENDIF(1) = 14
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+14");
    }
    { // P2TR keypath - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_1 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        tx_in.scriptWitness.stack.emplace_back(65); // signature
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == CScript());
        BOOST_CHECK_EQUAL(scale, 0);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2TR keypath - annex but no script - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_1 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        tx_in.scriptWitness.stack.emplace_back(65); // signature
        std::vector<unsigned char> annex{0x50, 0, 0};
        tx_in.scriptWitness.stack.push_back(annex);
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == CScript());
        BOOST_CHECK_EQUAL(scale, 0);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2TR scriptpath - no datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_1 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        // stack: zero or more arbitrary values (script arguments); script; control block
        // (here we have two arbitrary values)
        tx_in.scriptWitness.stack.emplace_back(85); // arbitrary value
        tx_in.scriptWitness.stack.emplace_back(10); // arbitrary value
        CScript script = CScript() << OP_7 << OP_8;
        auto script_vec{std::vector<unsigned char>(script.begin(), script.end())};
        tx_in.scriptWitness.stack.push_back(script_vec);
        tx_in.scriptWitness.stack.emplace_back(33); // control block
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == script);
        BOOST_CHECK_EQUAL(scale, 1);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "0+0");
    }
    { // P2TR scriptpath - some datacarrier bytes
        CScript prev_script; // scriptPubKey
        CTxIn tx_in;
        prev_script = CScript() << OP_1 << zeros(32);
        // segwit: empty scriptsig
        tx_in.scriptSig = CScript();
        // stack: zero or more arbitrary values (script arguments); script; control block
        // (here we have one arbitrary value)
        tx_in.scriptWitness.stack.emplace_back(85); // arbitrary value
        CScript script = CScript() << OP_RETURN << OP_7 << OP_8;
        auto script_vec{std::vector<unsigned char>(script.begin(), script.end())};
        tx_in.scriptWitness.stack.push_back(script_vec);
        tx_in.scriptWitness.stack.emplace_back(33); // control block
        auto [ret_script, scale] = GetScriptForTransactionInput(prev_script, tx_in);
        BOOST_CHECK(ret_script == script);
        BOOST_CHECK_EQUAL(scale, 1);
        BOOST_CHECK_EQUAL(DatacarrierBytesStr(ret_script), "3+0");
    }
}

static CMutableTransaction TxFromHex(const std::string& str)
{
    CMutableTransaction tx;
    SpanReader{ParseHex(str)} >> TX_NO_WITNESS(tx);
    return tx;
}

static std::vector<CTxOut> TxOutsFromJSON(const UniValue& univalue)
{
    assert(univalue.isArray());
    std::vector<CTxOut> prevouts;
    for (size_t i = 0; i < univalue.size(); ++i) {
        CTxOut txout;
        SpanReader{ParseHex(univalue[i].get_str())} >> txout;
        prevouts.push_back(std::move(txout));
    }
    return prevouts;
}

static CScriptWitness ScriptWitnessFromJSON(const UniValue& univalue)
{
    assert(univalue.isArray());
    CScriptWitness scriptwitness;
    for (size_t i = 0; i < univalue.size(); ++i) {
        auto bytes = ParseHex(univalue[i].get_str());
        scriptwitness.stack.push_back(std::move(bytes));
    }
    return scriptwitness;
}

#if defined(HAVE_CONSENSUS_LIB)

/* Test simple (successful) usage of bitcoinconsensus_verify_script */
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_returns_true)
{
    unsigned int libconsensus_flags = 0;
    int nIn = 0;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_1;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 1);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_OK);
}

/* Test bitcoinconsensus_verify_script returns invalid tx index err*/
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_tx_index_err)
{
    unsigned int libconsensus_flags = 0;
    int nIn = 3;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_TX_INDEX);
}

/* Test bitcoinconsensus_verify_script returns tx size mismatch err*/
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_tx_size)
{
    unsigned int libconsensus_flags = 0;
    int nIn = 0;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size() * 2, nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_TX_SIZE_MISMATCH);
}

/* Test bitcoinconsensus_verify_script returns invalid tx serialization error */
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_tx_serialization)
{
    unsigned int libconsensus_flags = 0;
    int nIn = 0;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << 0xffffffff;

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_TX_DESERIALIZE);
}

/* Test bitcoinconsensus_verify_script returns amount required error */
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_amount_required_err)
{
    unsigned int libconsensus_flags = bitcoinconsensus_SCRIPT_FLAGS_VERIFY_WITNESS;
    int nIn = 0;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_AMOUNT_REQUIRED);
}

/* Test bitcoinconsensus_verify_script returns invalid flags err */
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_invalid_flags)
{
    unsigned int libconsensus_flags = 1 << 3;
    int nIn = 0;

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_INVALID_FLAGS);
}

/* Test bitcoinconsensus_verify_script returns spent outputs required err */
BOOST_AUTO_TEST_CASE(bitcoinconsensus_verify_script_spent_outputs_required_err)
{
    unsigned int libconsensus_flags{bitcoinconsensus_SCRIPT_FLAGS_VERIFY_TAPROOT};
    const int nIn{0};

    CScript scriptPubKey;
    CScript scriptSig;
    CScriptWitness wit;

    scriptPubKey << OP_EQUAL;
    CTransaction creditTx{BuildCreditingTransaction(scriptPubKey, 1)};
    CTransaction spendTx{BuildSpendingTransaction(scriptSig, wit, creditTx)};

    DataStream stream;
    stream << TX_WITH_WITNESS(spendTx);

    bitcoinconsensus_error err;
    int result{bitcoinconsensus_verify_script_with_spent_outputs(scriptPubKey.data(), scriptPubKey.size(), creditTx.vout[0].nValue, UCharCast(stream.data()), stream.size(), nullptr, 0, nIn, libconsensus_flags, &err)};
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_SPENT_OUTPUTS_REQUIRED);

    result = bitcoinconsensus_verify_script_with_amount(scriptPubKey.data(), scriptPubKey.size(), creditTx.vout[0].nValue, UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_SPENT_OUTPUTS_REQUIRED);

    result = bitcoinconsensus_verify_script(scriptPubKey.data(), scriptPubKey.size(), UCharCast(stream.data()), stream.size(), nIn, libconsensus_flags, &err);
    BOOST_CHECK_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(err, bitcoinconsensus_ERR_SPENT_OUTPUTS_REQUIRED);
}

#endif // defined(HAVE_CONSENSUS_LIB)

static std::vector<unsigned int> AllConsensusFlags()
{
    std::vector<unsigned int> ret;

    for (unsigned int i = 0; i < 128; ++i) {
        unsigned int flag = 0;
        if (i & 1) flag |= SCRIPT_VERIFY_P2SH;
        if (i & 2) flag |= SCRIPT_VERIFY_DERSIG;
        if (i & 4) flag |= SCRIPT_VERIFY_NULLDUMMY;
        if (i & 8) flag |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
        if (i & 16) flag |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
        if (i & 32) flag |= SCRIPT_VERIFY_WITNESS;
        if (i & 64) flag |= SCRIPT_VERIFY_TAPROOT;

        // SCRIPT_VERIFY_WITNESS requires SCRIPT_VERIFY_P2SH
        if (flag & SCRIPT_VERIFY_WITNESS && !(flag & SCRIPT_VERIFY_P2SH)) continue;
        // SCRIPT_VERIFY_TAPROOT requires SCRIPT_VERIFY_WITNESS
        if (flag & SCRIPT_VERIFY_TAPROOT && !(flag & SCRIPT_VERIFY_WITNESS)) continue;

        ret.push_back(flag);
    }

    return ret;
}

/** Precomputed list of all valid combinations of consensus-relevant script validation flags. */
static const std::vector<unsigned int> ALL_CONSENSUS_FLAGS = AllConsensusFlags();

static void AssetTest(const UniValue& test, SignatureCache& signature_cache)
{
    BOOST_CHECK(test.isObject());

    CMutableTransaction mtx = TxFromHex(test["tx"].get_str());
    const std::vector<CTxOut> prevouts = TxOutsFromJSON(test["prevouts"]);
    BOOST_CHECK(prevouts.size() == mtx.vin.size());
    size_t idx = test["index"].getInt<int64_t>();
    uint32_t test_flags{ParseScriptFlags(test["flags"].get_str())};
    bool fin = test.exists("final") && test["final"].get_bool();

    if (test.exists("success")) {
        mtx.vin[idx].scriptSig = ScriptFromHex(test["success"]["scriptSig"].get_str());
        mtx.vin[idx].scriptWitness = ScriptWitnessFromJSON(test["success"]["witness"]);
        CTransaction tx(mtx);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>(prevouts));
        CachingTransactionSignatureChecker txcheck(&tx, idx, prevouts[idx].nValue, true, signature_cache, txdata);

#if defined(HAVE_CONSENSUS_LIB)
        DataStream stream;
        stream << TX_WITH_WITNESS(tx);
        std::vector<UTXO> utxos;
        utxos.resize(prevouts.size());
        for (size_t i = 0; i < prevouts.size(); i++) {
            utxos[i].scriptPubKey = prevouts[i].scriptPubKey.data();
            utxos[i].scriptPubKeySize = prevouts[i].scriptPubKey.size();
            utxos[i].value = prevouts[i].nValue;
        }
#endif

        for (const auto flags : ALL_CONSENSUS_FLAGS) {
            // "final": true tests are valid for all flags. Others are only valid with flags that are
            // a subset of test_flags.
            if (fin || ((flags & test_flags) == flags)) {
                bool ret = VerifyScript(tx.vin[idx].scriptSig, prevouts[idx].scriptPubKey, &tx.vin[idx].scriptWitness, flags, txcheck, nullptr);
                BOOST_CHECK(ret);
#if defined(HAVE_CONSENSUS_LIB)
                int lib_ret = bitcoinconsensus_verify_script_with_spent_outputs(prevouts[idx].scriptPubKey.data(), prevouts[idx].scriptPubKey.size(), prevouts[idx].nValue, UCharCast(stream.data()), stream.size(), utxos.data(), utxos.size(), idx, flags, nullptr);
                BOOST_CHECK(lib_ret == 1);
#endif
            }
        }
    }

    if (test.exists("failure")) {
        mtx.vin[idx].scriptSig = ScriptFromHex(test["failure"]["scriptSig"].get_str());
        mtx.vin[idx].scriptWitness = ScriptWitnessFromJSON(test["failure"]["witness"]);
        CTransaction tx(mtx);
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>(prevouts));
        CachingTransactionSignatureChecker txcheck(&tx, idx, prevouts[idx].nValue, true, signature_cache, txdata);

#if defined(HAVE_CONSENSUS_LIB)
        DataStream stream;
        stream << TX_WITH_WITNESS(tx);
        std::vector<UTXO> utxos;
        utxos.resize(prevouts.size());
        for (size_t i = 0; i < prevouts.size(); i++) {
            utxos[i].scriptPubKey = prevouts[i].scriptPubKey.data();
            utxos[i].scriptPubKeySize = prevouts[i].scriptPubKey.size();
            utxos[i].value = prevouts[i].nValue;
        }
#endif

        for (const auto flags : ALL_CONSENSUS_FLAGS) {
            // If a test is supposed to fail with test_flags, it should also fail with any superset thereof.
            if ((flags & test_flags) == test_flags) {
                bool ret = VerifyScript(tx.vin[idx].scriptSig, prevouts[idx].scriptPubKey, &tx.vin[idx].scriptWitness, flags, txcheck, nullptr);
                BOOST_CHECK(!ret);
#if defined(HAVE_CONSENSUS_LIB)
                int lib_ret = bitcoinconsensus_verify_script_with_spent_outputs(prevouts[idx].scriptPubKey.data(), prevouts[idx].scriptPubKey.size(), prevouts[idx].nValue, UCharCast(stream.data()), stream.size(), utxos.data(), utxos.size(), idx, flags, nullptr);
                BOOST_CHECK(lib_ret == 0);
#endif
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(script_assets_test)
{
    // See src/test/fuzz/script_assets_test_minimizer.cpp for information on how to generate
    // the script_assets_test.json file used by this test.
    SignatureCache signature_cache{DEFAULT_SIGNATURE_CACHE_BYTES};

    const char* dir = std::getenv("DIR_UNIT_TEST_DATA");
    BOOST_WARN_MESSAGE(dir != nullptr, "Variable DIR_UNIT_TEST_DATA unset, skipping script_assets_test");
    if (dir == nullptr) return;
    auto path = fs::path(dir) / "script_assets_test.json";
    bool exists = fs::exists(path);
    BOOST_WARN_MESSAGE(exists, "File $DIR_UNIT_TEST_DATA/script_assets_test.json not found, skipping script_assets_test");
    if (!exists) return;
    std::ifstream file{path};
    BOOST_CHECK(file.is_open());
    file.seekg(0, std::ios::end);
    size_t length = file.tellg();
    file.seekg(0, std::ios::beg);
    std::string data(length, '\0');
    file.read(data.data(), data.size());
    UniValue tests = read_json(data);
    BOOST_CHECK(tests.isArray());
    BOOST_CHECK(tests.size() > 0);

    for (size_t i = 0; i < tests.size(); i++) {
        AssetTest(tests[i], signature_cache);
    }
    file.close();
}

BOOST_AUTO_TEST_CASE(bip341_keypath_test_vectors)
{
    UniValue tests;
    tests.read(json_tests::bip341_wallet_vectors);

    const auto& vectors = tests["keyPathSpending"];

    for (const auto& vec : vectors.getValues()) {
        auto txhex = ParseHex(vec["given"]["rawUnsignedTx"].get_str());
        CMutableTransaction tx;
        SpanReader{txhex} >> TX_WITH_WITNESS(tx);
        std::vector<CTxOut> utxos;
        for (const auto& utxo_spent : vec["given"]["utxosSpent"].getValues()) {
            auto script_bytes = ParseHex(utxo_spent["scriptPubKey"].get_str());
            CScript script{script_bytes.begin(), script_bytes.end()};
            CAmount amount{utxo_spent["amountSats"].getInt<int>()};
            utxos.emplace_back(amount, script);
        }

        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{utxos}, true);

        BOOST_CHECK(txdata.m_bip341_taproot_ready);
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_amounts_single_hash), vec["intermediary"]["hashAmounts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_outputs_single_hash), vec["intermediary"]["hashOutputs"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_prevouts_single_hash), vec["intermediary"]["hashPrevouts"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_spent_scripts_single_hash), vec["intermediary"]["hashScriptPubkeys"].get_str());
        BOOST_CHECK_EQUAL(HexStr(txdata.m_sequences_single_hash), vec["intermediary"]["hashSequences"].get_str());

        for (const auto& input : vec["inputSpending"].getValues()) {
            int txinpos = input["given"]["txinIndex"].getInt<int>();
            int hashtype = input["given"]["hashType"].getInt<int>();

            // Load key.
            auto privkey = ParseHex(input["given"]["internalPrivkey"].get_str());
            CKey key;
            key.Set(privkey.begin(), privkey.end(), true);

            // Load Merkle root.
            uint256 merkle_root;
            if (!input["given"]["merkleRoot"].isNull()) {
                merkle_root = uint256{ParseHex(input["given"]["merkleRoot"].get_str())};
            }

            // Compute and verify (internal) public key.
            XOnlyPubKey pubkey{key.GetPubKey()};
            BOOST_CHECK_EQUAL(HexStr(pubkey), input["intermediary"]["internalPubkey"].get_str());

            // Sign and verify signature.
            FlatSigningProvider provider;
            provider.keys[key.GetPubKey().GetID()] = key;
            MutableTransactionSignatureCreator creator(tx, txinpos, utxos[txinpos].nValue, &txdata, hashtype);
            std::vector<unsigned char> signature;
            BOOST_CHECK(creator.CreateSchnorrSig(provider, signature, pubkey, nullptr, &merkle_root, SigVersion::TAPROOT));
            BOOST_CHECK_EQUAL(HexStr(signature), input["expected"]["witness"][0].get_str());

            // We can't observe the tweak used inside the signing logic, so verify by recomputing it.
            BOOST_CHECK_EQUAL(HexStr(pubkey.ComputeTapTweakHash(merkle_root.IsNull() ? nullptr : &merkle_root)), input["intermediary"]["tweak"].get_str());

            // We can't observe the sighash used inside the signing logic, so verify by recomputing it.
            ScriptExecutionData sed;
            sed.m_annex_init = true;
            sed.m_annex_present = false;
            uint256 sighash;
            BOOST_CHECK(SignatureHashSchnorr(sighash, sed, tx, txinpos, hashtype, SigVersion::TAPROOT, txdata, MissingDataBehavior::FAIL));
            BOOST_CHECK_EQUAL(HexStr(sighash), input["intermediary"]["sigHash"].get_str());

            // To verify the sigmsg, hash the expected sigmsg, and compare it with the (expected) sighash.
            BOOST_CHECK_EQUAL(HexStr((HashWriter{HASHER_TAPSIGHASH} << std::span<const uint8_t>{ParseHex(input["intermediary"]["sigMsg"].get_str())}).GetSHA256()), input["intermediary"]["sigHash"].get_str());
        }
    }
}

BOOST_AUTO_TEST_CASE(compute_tapbranch)
{
    constexpr uint256 hash1{"8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7"};
    constexpr uint256 hash2{"f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a"};
    constexpr uint256 result{"a64c5b7b943315f9b805d7a7296bedfcfd08919270a1f7a1466e98f8693d8cd9"};
    BOOST_CHECK_EQUAL(ComputeTapbranchHash(hash1, hash2), result);
}

BOOST_AUTO_TEST_CASE(compute_tapleaf)
{
    constexpr uint8_t script[6] = {'f','o','o','b','a','r'};
    constexpr uint256 tlc0{"edbc10c272a1215dcdcc11d605b9027b5ad6ed97cd45521203f136767b5b9c06"};
    constexpr uint256 tlc2{"8b5c4f90ae6bf76e259dbef5d8a59df06359c391b59263741b25eca76451b27a"};

    BOOST_CHECK_EQUAL(ComputeTapleafHash(0xc0, Span(script)), tlc0);
    BOOST_CHECK_EQUAL(ComputeTapleafHash(0xc2, Span(script)), tlc2);
}

BOOST_AUTO_TEST_SUITE_END()
