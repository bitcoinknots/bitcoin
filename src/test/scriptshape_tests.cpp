// Copyright (c) 2026 The Bitcoin Knots developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <addresstype.h>
#include <coins.h>
#include <policy/policy.h>
#include <policy/scriptshape.h>
#include <policy/settings.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <script/solver.h>
#include <test/data/scriptshape_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <set>
#include <string>
#include <vector>

using namespace scriptshape;

namespace {
//! The policy is off by default (-rejectunknowninputscripts); these tests run with it on.
struct ScriptShapeSetup : BasicTestingSetup {
    const bool m_prev{g_reject_unknown_scripts};
    ScriptShapeSetup() { g_reject_unknown_scripts = true; }
    ~ScriptShapeSetup() { g_reject_unknown_scripts = m_prev; }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(scriptshape_tests, ScriptShapeSetup)

namespace {

using Item = std::vector<unsigned char>;
using Items = std::vector<Item>;

Item Key33(unsigned char i) { Item k(33, i); k[0] = 0x02; return k; }
Item Key32(unsigned char i) { return Item(32, i); }
Item Hash20(unsigned char i) { return Item(20, i); }
Item Hash32(unsigned char i) { return Item(32, i); }
//! A DER-shaped ECDSA signature with a sighash byte, 71 bytes.
Item Der() { Item s(71, 0x11); s[0] = 0x30; s[1] = 68; s[2] = 0x02; return s; }
Item Schnorr() { return Item(64, 0x22); }
//! What a node knows once the scripts have run: these keys had a signature verified against them, and these exact
//! items were the signatures that verified.
VerifiedKeys WithSigs(const std::set<Item>& keys, const std::set<Item>& sigs)
{
    VerifiedKeys v;
    v.insert(keys.begin(), keys.end());
    v.sigs = sigs;
    return v;
}
//! A DER-shaped item of n bytes (9 to 73): the form of a signature, whatever it holds.
Item DerShaped(size_t n)
{
    Item item(n, 0x33);
    item[0] = 0x30; item[1] = n - 3; item[2] = 0x02;
    return item;
}

Kind KindOf(const std::string& k)
{
    if (k == "p2sh") return Kind::P2SH;
    if (k == "tapscript") return Kind::TAPSCRIPT;
    return Kind::P2WSH;
}

} // namespace

// Real mainnet inputs, two per shape (trimmed to the revealed
// script and the items it consumes). Shapes 27 to 29 are spam and must be unknown; the rest are the
// template list and must be known with every witness item typed.
BOOST_AUTO_TEST_CASE(mainnet_vectors)
{
    const UniValue tests = read_json(json_tests::scriptshape_vectors);
    BOOST_CHECK_EQUAL(tests.size(), 65U);
    for (unsigned int idx = 0; idx < tests.size(); idx++) {
        const UniValue& t = tests[idx];
        const std::string name{t["name"].get_str()};
        const auto script_bytes{ParseHex(t["script"].get_str())};
        const CScript script(script_bytes.begin(), script_bytes.end());
        Items items;
        for (const UniValue& it : t["items"].getValues()) items.push_back(ParseHex(it.get_str()));
        const Analysis a{Analyze(script, KindOf(t["kind"].get_str()), items, DEFAULT_UNPROVEN_FIELD_ALLOWANCE)};
        BOOST_CHECK_MESSAGE(a.known == t["known"].get_bool(), name << ": known=" << a.known << " shape=" << a.shape << " txid " << t["txid"].get_str());
        if (t.exists("expect_shape")) {
            BOOST_CHECK_MESSAGE(a.shape == t["expect_shape"].get_str(), name << ": shape " << a.shape << " expected " << t["expect_shape"].get_str());
        }
        if (t["known"].get_bool()) {
            // Once the scripts have run, a spend whose keys all verified is charged no more than before: every key
            // the script names and every key-sized witness item is taken to have verified.
            const Kind kind{KindOf(t["kind"].get_str())};
            VerifiedKeys all_keys;
            CScript::const_iterator pc{script.begin()};
            opcodetype op;
            std::vector<unsigned char> push;
            while (script.GetOp(pc, op, push)) {
                if (push.size() == (kind == Kind::TAPSCRIPT ? 32U : 33U) || (kind == Kind::P2SH && push.size() == 65)) all_keys.insert(push);
            }
            for (const Item& it : items) {
                if (it.size() == (kind == Kind::TAPSCRIPT ? 32U : 33U)) all_keys.insert(it);
                // and every signature-shaped item is taken to have been the signature that verified
                if (kind == Kind::TAPSCRIPT ? (it.size() == 64 || it.size() == 65) : (it.size() >= 9 && it.size() <= 73 && it[0] == 0x30)) all_keys.sigs.insert(it);
            }
            const Analysis after{Analyze(script, kind, items, DEFAULT_UNPROVEN_FIELD_ALLOWANCE, &all_keys)};
            BOOST_CHECK_MESSAGE(after.data_bytes <= a.data_bytes, name << ": charged " << after.data_bytes << " after the scripts ran, "
                                << a.data_bytes << " before, txid " << t["txid"].get_str());
            BOOST_CHECK_MESSAGE(a.items_typed, name << ": untyped witness item, txid " << t["txid"].get_str());
            if (t.exists("data_bytes")) {
                BOOST_CHECK_MESSAGE(a.data_bytes == t["data_bytes"].getInt<size_t>(), name << ": data_bytes " << a.data_bytes);
            } else if (name.find("emergency") != std::string::npos) {
                // the Liquid emergency path leaves the 15 federation keys unsigned: priced, like any copy of the layout
                BOOST_CHECK_MESSAGE(a.data_bytes > 0, name << ": data_bytes " << a.data_bytes);
            } else if (t["shape"].getInt<int>() != 14) {
                // every legit template carries no free bytes; the tagged leaf (14) carries its tag
                BOOST_CHECK_MESSAGE(a.data_bytes == 0, name << ": data_bytes " << a.data_bytes << " fields " << a.fields << " proven " << a.proven);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(multisig_budget)
{
    // m-of-n P2WSH with m signatures: unproven keys past the allowance are charged at 33 bytes each
    const auto multisig = [](int m, int n) {
        CScript s;
        s << CScript::EncodeOP_N(m);
        for (int i = 0; i < n; ++i) s << Key33(i + 1);
        s << CScript::EncodeOP_N(n) << OP_CHECKMULTISIG;
        return s;
    };
    const auto sigs = [](int m) { Items it{Item{}}; for (int i = 0; i < m; ++i) it.push_back(Der()); return it; };

    Analysis a{Analyze(multisig(2, 3), Kind::P2WSH, sigs(2), 5)};
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "miniscript");
    BOOST_CHECK_EQUAL(a.fields, 3U);
    BOOST_CHECK_EQUAL(a.proven, 2U);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    a = Analyze(multisig(1, 6), Kind::P2WSH, sigs(1), 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U); // 5 unproven, at the allowance

    a = Analyze(multisig(1, 7), Kind::P2WSH, sigs(1), 5);
    BOOST_CHECK_EQUAL(a.data_bytes, 33U);

    a = Analyze(multisig(1, 15), Kind::P2WSH, sigs(1), 5);
    BOOST_CHECK(a.known); // the bpub reveal is sane miniscript; the budget prices it
    BOOST_CHECK_EQUAL(a.data_bytes, 9U * 33U);

    a = Analyze(multisig(1, 15), Kind::P2WSH, sigs(1), 10);
    BOOST_CHECK_EQUAL(a.data_bytes, 4U * 33U); // #422's allowance, for comparison

    a = Analyze(multisig(1, 15), Kind::P2WSH, sigs(1), 3);
    BOOST_CHECK_EQUAL(a.data_bytes, 11U * 33U);

    // each signature beyond the first frees one more field: large legit multisig spent on its main path pays nothing
    BOOST_CHECK_EQUAL(Analyze(multisig(8, 15), Kind::P2WSH, sigs(8), 5).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(3, 9), Kind::P2WSH, sigs(3), 5).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(2, 8), Kind::P2WSH, sigs(2), 5).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(2, 9), Kind::P2WSH, sigs(2), 5).data_bytes, 33U);
    // at allowance 1: 2-of-3 and 3-of-5 are free, 1-of-3 and 2-of-5 pay one key, 1-of-2 is free
    BOOST_CHECK_EQUAL(Analyze(multisig(2, 3), Kind::P2WSH, sigs(2), 1).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(3, 5), Kind::P2WSH, sigs(3), 1).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(1, 2), Kind::P2WSH, sigs(1), 1).data_bytes, 0U);
    BOOST_CHECK_EQUAL(Analyze(multisig(1, 3), Kind::P2WSH, sigs(1), 1).data_bytes, 33U);
    BOOST_CHECK_EQUAL(Analyze(multisig(2, 5), Kind::P2WSH, sigs(2), 1).data_bytes, 33U);

    // multi_a(1, 8) in tapscript: 8 keys, one signature, 7 empty items
    CScript multi_a;
    multi_a << Key32(1) << OP_CHECKSIG;
    for (int i = 2; i <= 8; ++i) multi_a << Key32(i) << OP_CHECKSIGADD;
    multi_a << OP_1 << OP_NUMEQUAL;
    Items items(7, Item{});
    items.push_back(Schnorr());
    a = Analyze(multi_a, Kind::TAPSCRIPT, items, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.fields, 8U);
    BOOST_CHECK_EQUAL(a.proven, 1U);
    BOOST_CHECK_EQUAL(a.data_bytes, 2U * 32U);
}

BOOST_AUTO_TEST_CASE(input_hook)
{
    CScript one_of_15;
    one_of_15 << OP_1;
    for (int i = 0; i < 15; ++i) one_of_15 << Key33(i + 1);
    one_of_15 << OP_15 << OP_CHECKMULTISIG;
    CTxIn txin;
    txin.scriptWitness.stack = {Item{}, Der(), Item(one_of_15.begin(), one_of_15.end())};
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(one_of_15))};
    const auto revealed{RevealedScript(spk, txin)};
    BOOST_REQUIRE(revealed.has_value());
    BOOST_CHECK(revealed->kind == Kind::P2WSH);
    BOOST_CHECK_EQUAL(revealed->items.size(), 2U);
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin), 9U * 33U);

    // a key spend reveals nothing
    CTxIn keyspend;
    keyspend.scriptWitness.stack = {Der(), Key33(1)};
    BOOST_CHECK(!RevealedScript(GetScriptForDestination(WitnessV0KeyHash(CKeyID{})), keyspend).has_value());
}

BOOST_AUTO_TEST_CASE(verified_keys_are_not_witness_bytes)
{
    // Input 0 of mainnet 24da1028593d4109a28561d6d71edb24b021d9cd5802a15a71b8701568c0054d: a miniscript vault whose
    // pkh() fragments reveal three keys, two of which sign. 99 bytes of keys used to count 33 past the free 66.
    const auto script_24da{ParseHex("5221027d58d48d87a77456a94cf85897a269560748bdcec31949cc8c859b3aa3787efe210394740e9aaa1faee42c8d0722b693d3917b236c4f114555fdf20082b0e0f63e6b21039a84f56c0dba53c62618b6209a7df6bd26d50524fd38d396c1d3fa0161fe142753ae6476a914f668a3a9130a77c1064833f9c36a89411502560f88ac6b76a914bfa0673214d14ac88d3910461342e58785c5862e88ac6c936b76a91446b6db6649feb3c91f55e0f00977da475f781ebf88ac6c93528804004e656ab1676376a914ca56c858651b241a40386c64ad63147cb6eeb39188ad0480fa296ab1672103e24e312f53aeaa59a3e3e080b168689c871d4b2f33b54781ef2b97d9116d1726ac7c2102611a65d7c856ba335b445adb3b5e27a128ef1d3f9f1089d81c495362e2f6969fac937c21020a71a5efc3c89fbc56c4ddeb6970d4019f558f7c63e40c5880a31c51606f3c0aac937c6300670400a25d69b168929352876868")};
    const Item unsigned_24da{ParseHex("02a1e5c330278c376e4cb07f1213aa946f1057de0fa85cbe4304938790574c631e")};
    const Item signer1_24da{ParseHex("03b049a1cf30e8a3cd9ed24123f3b0cda613d53224d9fefd464258f2dbce90b57a")};
    const Item signer2_24da{ParseHex("0240380d29cc0b2a6f2c68b86d99cad51db5e474541e17333e70a5e590bb1ee35e")};
    const Items items_24da{Item{}, unsigned_24da, Der(), signer1_24da, Der(), signer2_24da, Item{}, Item{}, Item{}};
    const CScript s24da(script_24da.begin(), script_24da.end());
    // Before the scripts run, one revealed key per signature is taken to be the one it verified against.
    Analysis a{Analyze(s24da, Kind::P2WSH, items_24da, 5)};
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);
    // After, the keys that verified are left out: the third key is 33 bytes, within the free 66.
    const VerifiedKeys signed_24da{WithSigs({signer1_24da, signer2_24da}, {Der()})};
    BOOST_CHECK_EQUAL(Analyze(s24da, Kind::P2WSH, items_24da, 5, &signed_24da).data_bytes, 0U);
    // Had the two signatures verified against two of the script's own keys, the revealed keys would have verified
    // nothing, and they are witness bytes like any other: 99 bytes, 33 past the free 66.
    const VerifiedKeys script_keys_24da{WithSigs({ParseHex("027d58d48d87a77456a94cf85897a269560748bdcec31949cc8c859b3aa3787efe"),
                                                  ParseHex("0394740e9aaa1faee42c8d0722b693d3917b236c4f114555fdf20082b0e0f63e6b")}, {Der()})};
    BOOST_CHECK_EQUAL(Analyze(s24da, Kind::P2WSH, items_24da, 5, &script_keys_24da).data_bytes, 33U);

    // Input 0 of mainnet e349492a18157519e7559d182b7b67de4cd0352fa7644978586a49a74e6c7efa: three keys revealed, one signs.
    const auto script_e349{ParseHex("52210210582ed3c89aa3091530d152363e8dd08be3f0ed22d46af0e2c81f49029ca7dc210235dab66303a3fb99619e377fdab44ea233380bfc97b60d57aad663bbfcb913c121034a0605bad989c330eedaa309bf3afc830b41808b7afdc2cf002bc140e6df68af53ae736476a914b88bfd5456643347509b692c2ca70274e98e9aba88ac6b76a91406fb9aefedc7af04af605f4002689e10ee4201c388ac6c936b76a9140d10f0a9e74060c3e8108858998a6d2dcfb66af388ac6c93518853b268")};
    const Item signer_e349{ParseHex("0271df6b87edadd73e7887b82f257f59a242682fe3ea119213832c6e7708ad18ca")};
    const Items items_e349{Der(), signer_e349, Item{}, ParseHex("033c77c91ba85ecccf47ef6ab0730d0db20ab6877a1380b5e3ab5b661100c6bc66"), Item{},
                           ParseHex("02403e413ae915964eb362b3a58d41557b27e5e982bb964376c8db7a4f6e253090"), Item{}, Item{}, Item{}};
    const CScript se349(script_e349.begin(), script_e349.end());
    CTxIn txin;
    txin.scriptWitness.stack = items_e349;
    txin.scriptWitness.stack.emplace_back(script_e349.begin(), script_e349.end());
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(se349))};
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin), 0U);
    const VerifiedKeys signed_e349{WithSigs({signer_e349}, {Der()})};
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin, &signed_e349), 0U);
    // The recount charges the larger of the guess and what verified, so a revealed key that signed nothing is still
    // counted: here the signature verified against a key in the script instead.
    const VerifiedKeys script_key_e349{WithSigs({ParseHex("0210582ed3c89aa3091530d152363e8dd08be3f0ed22d46af0e2c81f49029ca7dc")}, {Der()})};
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin, &script_key_e349), 33U);

    // Keys given to hash checks are preimages, not keys a signature verified against, whatever the set holds: the
    // script hashes none of them for a signature check, so they stay witness bytes.
    CScript pkh_chain;
    for (int i = 1; i <= 3; ++i) pkh_chain << OP_HASH160 << Hash20(i) << OP_EQUALVERIFY;
    pkh_chain << Key33(9) << OP_CHECKSIG;
    const Items chain_items{Der(), Key33(1), Key33(2), Key33(3)};
    BOOST_CHECK_EQUAL(Analyze(pkh_chain, Kind::P2WSH, chain_items, 5).data_bytes, 3U * 33U - 66U);
    const VerifiedKeys all{WithSigs({Key33(1), Key33(2), Key33(3), Key33(9)}, {Der()})};
    BOOST_CHECK_EQUAL(Analyze(pkh_chain, Kind::P2WSH, chain_items, 5, &all).data_bytes, 3U * 33U - 66U);
}

BOOST_AUTO_TEST_CASE(only_verified_signatures_are_credited)
{
    // `IF <k1> CHECKSIG ELSE HASH160 <h> EQUALVERIFY <k2> CHECKSIG ENDIF`, spent on the ELSE path with k2's signature
    // and a signature-shaped preimage for the hash check. The CHECKSIG in the IF branch gives the script room for two
    // signatures, so by shape both items are credited. Only k2 verified, so the preimage proves nothing.
    for (const Kind kind : {Kind::P2WSH, Kind::TAPSCRIPT}) {
        const bool tap{kind == Kind::TAPSCRIPT};
        const Item k1{tap ? Key32(1) : Key33(1)}, k2{tap ? Key32(2) : Key33(2)};
        CScript s;
        s << OP_IF << k1 << OP_CHECKSIG << OP_ELSE << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << k2 << OP_CHECKSIG << OP_ENDIF;
        const VerifiedKeys signed_k2{WithSigs({k2}, {tap ? Schnorr() : Der()})};
        // 3 fields of 29 bytes (28 in tapscript), at allowance 0 so that each credit shows
        const size_t avg{tap ? 28U : 29U};
        for (const size_t n : tap ? std::vector<size_t>{64, 65} : std::vector<size_t>{71, 72}) {
            Item preimage(n, 0x44);
            if (!tap) { preimage[0] = 0x30; preimage[1] = n - 3; preimage[2] = 0x02; }
            const Items items{tap ? Schnorr() : Der(), preimage, Item{}};
            const Analysis by_shape{Analyze(s, kind, items, 0)};
            BOOST_CHECK(by_shape.known);
            BOOST_CHECK_EQUAL(by_shape.proven, 2U);
            BOOST_CHECK_EQUAL(by_shape.data_bytes, 0U); // 1 unproven field, free with the second signature
            const Analysis verified{Analyze(s, kind, items, 0, &signed_k2)};
            // the preimage is witness bytes: within the free 66 it proves a field, past them it is counted
            const size_t excess{n > MAX_FREE_WITNESS_BYTES ? n - MAX_FREE_WITNESS_BYTES : 0};
            BOOST_CHECK_EQUAL(verified.proven, excess ? 1U : 2U);
            BOOST_CHECK_EQUAL(verified.data_bytes, (excess ? 2 : 1) * avg + excess);
        }
    }

    // Capacity from a CHECKMULTISIG in the branch not taken: two DER-shaped preimages and one real signature.
    CScript cms;
    cms << OP_IF << OP_2 << Key33(1) << Key33(2) << OP_2 << OP_CHECKMULTISIG << OP_ELSE
        << OP_HASH160 << Hash20(1) << OP_EQUALVERIFY << OP_HASH160 << Hash20(2) << OP_EQUALVERIFY << Key33(3) << OP_CHECKSIG << OP_ENDIF;
    Item pre(72, 0x55);
    pre[0] = 0x30; pre[1] = 69; pre[2] = 0x02;
    const Items cms_items{Der(), pre, pre, Item{}};
    BOOST_CHECK(Analyze(cms, Kind::P2WSH, cms_items, 5).known);
    BOOST_CHECK_EQUAL(Analyze(cms, Kind::P2WSH, cms_items, 5).data_bytes, 0U);
    const VerifiedKeys signed_k3{WithSigs({Key33(3)}, {Der()})};
    BOOST_CHECK_EQUAL(Analyze(cms, Kind::P2WSH, cms_items, 5, &signed_k3).data_bytes, 2U * 72U - MAX_FREE_WITNESS_BYTES);

    // Copies of the key that verified, pushed in the witness for nothing to hash, buy no credit: the DER-shaped
    // preimage is charged the same with or without them.
    CScript copies;
    copies << OP_IF << Key33(1) << OP_CHECKSIG << OP_ELSE << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << Key33(2) << OP_CHECKSIG << OP_ENDIF;
    Item der_pre(71, 0x44);
    der_pre[0] = 0x30; der_pre[1] = 68; der_pre[2] = 0x02;
    const VerifiedKeys signed_2{WithSigs({Key33(2)}, {Der()})};
    const size_t charged{Analyze(copies, Kind::P2WSH, {Der(), der_pre, Item{}}, 0, &signed_2).data_bytes};
    BOOST_CHECK_GT(charged, 0U);
    for (const size_t n : {1, 2}) {
        Items with_copies{Der(), der_pre};
        for (size_t i = 0; i < n; ++i) with_copies.push_back(Key33(2));
        with_copies.emplace_back();
        BOOST_CHECK_GE(Analyze(copies, Kind::P2WSH, with_copies, 0, &signed_2).data_bytes, charged);
    }

    // An honest spend keeps its credit: a 2-of-3 whose two keys verified.
    CScript multisig23;
    multisig23 << OP_2 << Key33(1) << Key33(2) << Key33(3) << OP_3 << OP_CHECKMULTISIG;
    const VerifiedKeys two{WithSigs({Key33(1), Key33(2)}, {Der()})};
    const Analysis a23{Analyze(multisig23, Kind::P2WSH, {Item{}, Der(), Der()}, 1, &two)};
    BOOST_CHECK_EQUAL(a23.proven, 2U);
    BOOST_CHECK_EQUAL(a23.data_bytes, 0U);
    // A key pushed twice that verified is credited for each push, as the unproven-pubkey count does: the same bytes
    // twice carry nothing.
    CScript dup_key;
    dup_key << Key32(1) << OP_CHECKSIGVERIFY << Key32(1) << OP_CHECKSIG;
    const VerifiedKeys one{WithSigs({Key32(1)}, {Schnorr()})};
    BOOST_CHECK_EQUAL(Analyze(dup_key, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 0, &one).proven, 2U);
    BOOST_CHECK_EQUAL(Analyze(dup_key, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 0, &one).data_bytes, 0U);
}

BOOST_AUTO_TEST_CASE(only_items_that_verified_prove_signatures)
{
    // Eight hash checks, then a 1-of-9 multi_a: `<k> CHECKSIG (<k> CHECKSIGADD)x8 1 NUMEQUAL`, spent with one real
    // signature, eight empty slots and eight 64-byte preimages. A 64-byte item is shaped like a BIP340 signature, and
    // the script can check nine, but only the real one verified: the preimages are not signatures, whatever keys the
    // script names, so each is a witness item and the spend is charged as it would be with nine different keys.
    const auto tap_leaf = [](bool same_key) {
        CScript leaf;
        for (int i = 0; i < 8; ++i) leaf << OP_HASH160 << Hash20(i + 1) << OP_EQUALVERIFY;
        for (int i = 0; i < 9; ++i) leaf << Key32(same_key ? 1 : i + 1) << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
        leaf << OP_1 << OP_NUMEQUAL;
        return leaf;
    };
    Items tap_items{Schnorr()};
    for (int i = 0; i < 8; ++i) tap_items.emplace_back(64, 0x33);
    for (int i = 0; i < 8; ++i) tap_items.emplace_back();
    const VerifiedKeys signed_k1{WithSigs({Key32(1)}, {Schnorr()})};
    const Analysis same{Analyze(tap_leaf(true), Kind::TAPSCRIPT, tap_items, 5, &signed_k1)};
    const Analysis distinct{Analyze(tap_leaf(false), Kind::TAPSCRIPT, tap_items, 5, &signed_k1)};
    BOOST_CHECK(same.known);
    BOOST_CHECK(distinct.known);
    // 1 signature and the first preimage within the free 66 bytes prove 2 of the 17 fields, which leaves 15 past
    // the allowance of 5: 10 fields at the average of 26 bytes, and 7 more preimages of 64 bytes past the free 66.
    BOOST_CHECK_EQUAL(distinct.proven, 2U);
    BOOST_CHECK_EQUAL(distinct.data_bytes, 716U);
    BOOST_CHECK_EQUAL(same.proven, 2U);
    BOOST_CHECK_EQUAL(same.data_bytes, 716U);
    // Before the scripts have run nothing says which items are signatures, and the guess is by shape, as it was.
    BOOST_CHECK_EQUAL(Analyze(tap_leaf(true), Kind::TAPSCRIPT, tap_items, 5).data_bytes, 0U);
    // A signature that verified is a signature wherever it sits, and a key that verified makes nothing else one:
    // with the preimages among the verified signatures (they would have had to verify), they are credited.
    VerifiedKeys everything{signed_k1};
    for (const Item& it : tap_items) {
        if (it.size() == 64) everything.sigs.insert(it);
    }
    BOOST_CHECK_EQUAL(Analyze(tap_leaf(true), Kind::TAPSCRIPT, tap_items, 5, &everything).data_bytes, 0U);

    // The same in P2WSH, with DER-shaped preimages and the keys in a thresh: `<k> CHECKSIG (SWAP <k> CHECKSIG ADD)x8
    // 1 EQUAL`.
    const auto wsh_script = [](bool same_key) {
        CScript script;
        for (int i = 0; i < 8; ++i) script << OP_HASH160 << Hash20(i + 1) << OP_EQUALVERIFY;
        script << Key33(1) << OP_CHECKSIG;
        for (int i = 1; i < 9; ++i) script << OP_SWAP << Key33(same_key ? 1 : i + 1) << OP_CHECKSIG << OP_ADD;
        script << OP_1 << OP_EQUAL;
        return script;
    };
    Items wsh_items;
    for (int i = 0; i < 8; ++i) wsh_items.push_back(DerShaped(71));
    wsh_items.push_back(Der());
    for (int i = 0; i < 8; ++i) wsh_items.emplace_back();
    const VerifiedKeys wsh_signed{WithSigs({Key33(1)}, {Der()})};
    const Analysis wsh_same{Analyze(wsh_script(true), Kind::P2WSH, wsh_items, 5, &wsh_signed)};
    const Analysis wsh_distinct{Analyze(wsh_script(false), Kind::P2WSH, wsh_items, 5, &wsh_signed)};
    BOOST_CHECK(wsh_same.known);
    BOOST_CHECK(wsh_distinct.known);
    BOOST_CHECK_EQUAL(wsh_distinct.data_bytes, 799U);
    BOOST_CHECK_EQUAL(wsh_same.data_bytes, 799U);

    // And for a key the witness supplies to be hashed: nine pkh checks of one key, spent with nine copies of it.
    const auto pkh_script = [](bool same_key) {
        CScript script;
        for (int i = 0; i < 8; ++i) script << OP_HASH160 << Hash20(i + 1) << OP_EQUALVERIFY;
        for (int i = 0; i < 9; ++i) {
            if (i) script << OP_TOALTSTACK;
            script << OP_DUP << OP_HASH160 << Hash20(same_key ? 9 : 9 + i) << OP_EQUALVERIFY << OP_CHECKSIG;
            if (i) script << OP_FROMALTSTACK << OP_ADD;
        }
        script << OP_1 << OP_EQUAL;
        return script;
    };
    const auto pkh_items = [](bool same_key) {
        Items items;
        for (int i = 0; i < 8; ++i) items.push_back(DerShaped(71));
        items.push_back(Der());
        for (int i = 0; i < 8; ++i) items.emplace_back();
        for (int i = 0; i < 9; ++i) items.push_back(Key33(same_key ? 1 : 1 + i));
        return items;
    };
    const Analysis pkh_same{Analyze(pkh_script(true), Kind::P2WSH, pkh_items(true), 5, &wsh_signed)};
    const Analysis pkh_distinct{Analyze(pkh_script(false), Kind::P2WSH, pkh_items(false), 5, &wsh_signed)};
    BOOST_CHECK(pkh_same.known);
    BOOST_CHECK(pkh_distinct.known);
    BOOST_CHECK_EQUAL(pkh_distinct.data_bytes, 966U);
    BOOST_CHECK_EQUAL(pkh_same.data_bytes, 966U);

    // Copies of a signature that verified carry nothing chosen, so all of them are credited: one key and one
    // signature checked 14 times.
    CScript checked14;
    for (int i = 0; i < 13; ++i) checked14 << Key33(1) << OP_CHECKSIGVERIFY;
    checked14 << Key33(1) << OP_CHECKSIG;
    const Items copies14(14, Der());
    const Analysis c14{Analyze(checked14, Kind::P2WSH, copies14, 5, &wsh_signed)};
    BOOST_CHECK(c14.known);
    BOOST_CHECK_EQUAL(c14.proven, 14U);
    BOOST_CHECK_EQUAL(c14.data_bytes, 0U);
    // and many signatures from a few keys, as Core's tapscript/bigmulti test spends: 3 keys, 30 checks, 5 distinct
    // signatures among them (different sighash types)
    CScript many;
    for (int i = 0; i < 29; ++i) many << Key32(1 + i % 3) << OP_CHECKSIGVERIFY;
    many << OP_1;
    Items many_items;
    VerifiedKeys many_verified;
    for (int i = 0; i < 29; ++i) {
        Item sig(64, 0x40 + i % 5);
        many_items.push_back(sig);
        many_verified.sigs.insert(sig);
    }
    for (int i = 0; i < 3; ++i) many_verified.insert(Key32(1 + i));
    const Analysis many_a{Analyze(many, Kind::TAPSCRIPT, many_items, 5, &many_verified)};
    BOOST_CHECK(many_a.known);
    BOOST_CHECK_EQUAL(many_a.data_bytes, 0U);

    // An unknown shape keeps its cap of one signature per key that verified however often the script names it: the
    // script can drop what its witness holds, so copies of a signature in a branch that never runs would otherwise
    // prove fields for free. Eight copies of the one signature that verified, behind eight checks of its key.
    CScript unknown_copies;
    unknown_copies << OP_IF;
    for (int i = 0; i < 8; ++i) unknown_copies << Key33(1) << OP_CHECKSIG;
    for (int i = 0; i < 7; ++i) unknown_copies << Hash32(i + 1);
    unknown_copies << OP_ELSE << OP_DROP;
    for (int i = 0; i < 4; ++i) unknown_copies << OP_2DROP;
    unknown_copies << Key33(1) << OP_CHECKSIG << OP_ENDIF;
    Items copies_items(9, Der());
    copies_items.emplace_back(66, 0x66);
    copies_items.emplace_back();
    const Analysis uc{Analyze(unknown_copies, Kind::P2WSH, copies_items, 5, &wsh_signed)};
    BOOST_CHECK(!uc.known);
    BOOST_CHECK_EQUAL(uc.proven, 1U);
    BOOST_CHECK_GT(uc.data_bytes, 0U);
}

BOOST_AUTO_TEST_CASE(inputs_without_verified_keys_keep_static_crediting)
{
    // The keys a signature verified against are recorded and recounted only for scripts taken from the witness (#470's
    // gates: a transaction with a witness, and an input whose counted script comes from it). A legacy P2SH input is not
    // recounted, so the budget keeps crediting it from the scriptSig as before, whatever sets the recount is handed.
    CScript redeem;
    redeem << OP_1;
    for (int i = 0; i < 7; ++i) redeem << Key33(i + 1);
    redeem << OP_7 << OP_CHECKMULTISIG;
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vin[0].scriptSig = CScript() << OP_0 << Der() << Item(redeem.begin(), redeem.end());
    mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    const CTransaction tx{mtx};
    const CScript spk{GetScriptForDestination(ScriptHash(redeem))};
    CCoinsView dummy;
    CCoinsViewCache view{&dummy};
    view.AddCoin(tx.vin[0].prevout, Coin{CTxOut{COIN, spk}, 1, false}, false);

    // 7 keys, one signature credited by shape: one key past the allowance of 5
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, tx.vin[0]), 33U);
    BOOST_CHECK_EQUAL(DatacarrierBytes(tx, view).first, 33U);
    // An empty set would take that credit away from a recounted input (66 bytes); this input is not recounted.
    const std::vector<VerifiedKeys> none(1);
    BOOST_CHECK_EQUAL(DatacarrierBytes(tx, view, &none).first, 33U);
    const std::vector<VerifiedKeys> all{VerifiedKeys{Key33(1), Key33(2), Key33(3), Key33(4), Key33(5), Key33(6), Key33(7)}};
    BOOST_CHECK_EQUAL(DatacarrierBytes(tx, view, &all).first, 33U);
    // Nor is a key in a P2SH scriptSig ever taken for a verified witness key, even before the scripts run.
    CScript pkh;
    pkh << OP_DUP << OP_HASH160 << Hash20(1) << OP_EQUALVERIFY << OP_CHECKSIG;
    BOOST_CHECK_EQUAL(Analyze(pkh, Kind::P2SH, {Der(), Key33(1), Key33(2), Key33(3)}, 5).data_bytes, 3U * 33U - 66U);
    BOOST_CHECK_EQUAL(Analyze(pkh, Kind::P2WSH, {Der(), Key33(1), Key33(2), Key33(3)}, 5).data_bytes, 0U);
}

BOOST_AUTO_TEST_CASE(fee_weight_charges_the_stricter_count)
{
    // A 1-of-12 at allowance 10: #422's unproven-key count and the field budget each charge 33 bytes, for the same
    // spare key. Relay counts the larger, and -datacarriercost prices the same, so the key is priced once.
    const unsigned int prev_allowance{g_unproven_field_allowance};
    g_unproven_field_allowance = 10;
    CScript one_of_12;
    one_of_12 << OP_1;
    for (int i = 0; i < 12; ++i) one_of_12 << Key33(i + 1);
    one_of_12 << OP_12 << OP_CHECKMULTISIG;
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(one_of_12))};
    CMutableTransaction mtx;
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    mtx.vin[0].scriptWitness.stack = {Item{}, Der(), Item(one_of_12.begin(), one_of_12.end())};
    mtx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    const CTransaction tx{mtx};
    CCoinsView dummy;
    CCoinsViewCache view{&dummy};
    view.AddCoin(tx.vin[0].prevout, Coin{CTxOut{COIN, spk}, 1, false}, false);

    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, tx.vin[0]), 33U);
    BOOST_CHECK_EQUAL(DatacarrierBytes(tx, view).first, 33U);
    // 33 bytes at 4 WU each, less the 1 WU a witness byte already weighs: 99 WU, not 198
    BOOST_CHECK_EQUAL(CalculateExtraTxWeight(tx, view, 4), 33 * 3);
    g_unproven_field_allowance = prev_allowance;
}

BOOST_AUTO_TEST_CASE(spam_shapes_unknown)
{
    // bpub's dummy-push fallback from the #422 review: 13 dropped items, a 1-of-15, and a dead branch of CHECKSIGs
    CScript fallback;
    for (int i = 0; i < 13; ++i) fallback << OP_DROP;
    fallback << OP_1;
    for (int i = 0; i < 15; ++i) fallback << Key33(i + 1);
    fallback << OP_15 << OP_CHECKMULTISIG << OP_IF << OP_1 << OP_ELSE;
    for (int i = 0; i < 13; ++i) fallback << OP_CHECKSIG;
    fallback << OP_ENDIF;
    Items items(13, Item(65, 0xaa));
    items.emplace_back();
    items.push_back(Der());
    Analysis a{Analyze(fallback, Kind::P2WSH, items, 5)};
    BOOST_CHECK(!a.known);

    // or_i(pk, sha256): a hash branch nobody can satisfy with a signature is not sane miniscript
    CScript or_i;
    or_i << OP_IF << Key33(1) << OP_CHECKSIG << OP_ELSE << OP_SIZE << Item{32} << OP_EQUALVERIFY << OP_SHA256 << Hash32(9) << OP_EQUAL << OP_ENDIF;
    a = Analyze(or_i, Kind::P2WSH, {Der(), Item{1}}, 5);
    BOOST_CHECK(!a.known);

    // dead pushes before a key: `<data> OP_DROP <key> CHECKSIG` is Knots' datacarrier case, never a shape
    CScript dead;
    dead << Item(30, 0x55) << OP_DROP << Key32(1) << OP_CHECKSIG;
    a = Analyze(dead, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK(!a.known);

    // a bare inscription: key check then pushes dropped in pairs
    CScript bare;
    bare << Key32(1) << OP_CHECKSIG << Item{'o', 'r', 'd'} << OP_1 << Item(10, 'x') << OP_0 << Item(255, 0x77) << Item(255, 0x77) << OP_2DROP << OP_2DROP << OP_2DROP;
    a = Analyze(bare, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK(!a.known);

    // witness stuffing: a plain key check with 80-byte items the script never reads
    CScript pk;
    pk << Key33(1) << OP_CHECKSIG;
    Items stuffed(99, Item(80, 0x99));
    stuffed.push_back(Der());
    a = Analyze(pk, Kind::P2WSH, stuffed, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK(!a.items_typed);
}

BOOST_AUTO_TEST_CASE(unknown_shapes_are_charged)
{
    // BIP 199 HTLC checking a RIPEMD160 preimage, not on the list. Its claim proves the key hash with the key that
    // signs; the preimage proves nothing, since nothing in an unknown shape says which field it matches: one 20-byte
    // field is charged, and its 17 bytes of opcodes and the timelock fit the free script bytes.
    const Item key{Key33(1)}, secret(32, 0x24);
    CScript htlc;
    htlc << OP_IF << OP_RIPEMD160 << Hash20(1) << OP_EQUALVERIFY << OP_DUP << OP_HASH160 << Hash20(2) << OP_ELSE << 10
         << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_DUP << OP_HASH160 << Hash20(3) << OP_ENDIF << OP_EQUALVERIFY << OP_CHECKSIG;
    const VerifiedKeys signer{WithSigs({key}, {Der()})};
    Analysis a{Analyze(htlc, Kind::P2WSH, {Der(), key, secret, Item{1}}, 5, &signer)};
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 20U);

    // A spender-chosen dead branch of pushes, which no constant-following count can see: its script bytes are data.
    CScript dead_else;
    dead_else << OP_IF << Key33(1) << OP_CHECKSIG << OP_ELSE << Item(75, 0x61) << Item(75, 0x62) << Item(75, 0x63) << OP_ENDIF;
    a = Analyze(dead_else, Kind::P2WSH, {Der(), Item{1}}, 5);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, dead_else.size() - 33 - UNKNOWN_FREE_SCRIPT_BYTES);

    // Opcodes in a branch that never runs carry data as well as pushes do.
    CScript dead_ops;
    dead_ops << OP_0 << OP_IF;
    for (int i{0}; i < 100; ++i) dead_ops << OP_ADD;
    dead_ops << OP_ENDIF << Key33(1) << OP_CHECKSIG;
    a = Analyze(dead_ops, Kind::P2WSH, {Der()}, 5);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, dead_ops.size() - 33 - UNKNOWN_FREE_SCRIPT_BYTES);

    // Small dropped items count: 50 four-byte items, 200 bytes, 134 past the free 66.
    CScript drops;
    for (int i{0}; i < 25; ++i) drops << OP_2DROP;
    drops << Key33(1) << OP_CHECKSIG;
    Items small(50, Item(4, 0x5a));
    small.push_back(Der());
    a = Analyze(drops, Kind::P2WSH, small, 5);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 200U - MAX_FREE_WITNESS_BYTES);

    // Junk items do not prove junk fields: two key-sized pushes the script drops, fed two 33-byte items, pay for
    // both fields, though the items themselves fit the free witness bytes.
    CScript junk_fields;
    junk_fields << OP_2DROP << Key33(7) << Key33(8) << OP_2DROP << OP_1;
    a = Analyze(junk_fields, Kind::P2WSH, {Item(33, 0x01), Item(33, 0x02)}, 5);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 66U);

    // In an unknown shape, one key that signed, named again in a branch that never runs, proves one signature: the
    // other signature-shaped items are witness bytes, and the hash fields their credit would have freed are charged.
    const Item k0{Key33(9)};
    CScript repeated;
    repeated << OP_IF;
    for (int i{0}; i < 8; ++i) repeated << k0 << OP_CHECKSIG;
    for (int i{0}; i < 7; ++i) repeated << Hash32(i + 1);
    repeated << OP_ELSE << OP_DROP;
    for (int i{0}; i < 4; ++i) repeated << OP_2DROP;
    repeated << k0 << OP_CHECKSIG << OP_ENDIF;
    Item junk73(73, 0x77);
    junk73[0] = 0x30; junk73[1] = 70; junk73[2] = 0x02;
    Items junk_sigs{Der()};
    for (int i{0}; i < 8; ++i) junk_sigs.push_back(junk73);
    junk_sigs.emplace_back(66, 0x66);
    junk_sigs.emplace_back();
    const VerifiedKeys only_k0{WithSigs({k0}, {Der()})};
    a = Analyze(repeated, Kind::P2WSH, junk_sigs, 5, &only_k0);
    BOOST_CHECK(!a.known);
    // 8 * 73 + 66 = 650 witness bytes, 584 past the free 66; 15 of the 16 fields unproven at 33 bytes on average, 495;
    // and 1 script byte past the free 32. Counting each push of k0 would have proven 9 signatures and charged 1.
    BOOST_CHECK_EQUAL(a.data_bytes, 584U + 495U + 1U);

    // The same in tapscript, where keys and the junk are 32 and 64 bytes: 8 * 64 + 66 = 578 witness bytes, 512 past the
    // free 66; 15 of 16 fields of 32 bytes unproven, 480; 1 script byte past the free 32.
    const Item x0{Key32(9)};
    CScript repeated_leaf;
    repeated_leaf << OP_IF;
    for (int i{0}; i < 8; ++i) repeated_leaf << x0 << OP_CHECKSIG;
    for (int i{0}; i < 7; ++i) repeated_leaf << Hash32(i + 1);
    repeated_leaf << OP_ELSE << OP_DROP;
    for (int i{0}; i < 4; ++i) repeated_leaf << OP_2DROP;
    repeated_leaf << x0 << OP_CHECKSIG << OP_ENDIF;
    Items junk_schnorr{Schnorr()};
    for (int i{0}; i < 8; ++i) junk_schnorr.emplace_back(64, 0x5c);
    junk_schnorr.emplace_back(66, 0x66);
    junk_schnorr.emplace_back();
    const VerifiedKeys only_x0{WithSigs({x0}, {Schnorr()})};
    a = Analyze(repeated_leaf, Kind::TAPSCRIPT, junk_schnorr, 5, &only_x0);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 512U + 480U + 1U);

    // Witness copies of that key behind cheap key-hash checks (`OP_OVER OP_HASH160`) count once too: one copy is the key
    // that signed, and the other 8 and 8 junk signatures are witness bytes, 8 * 33 + 8 * 73 = 848, 782 past the free 66.
    CScript copied;
    copied << OP_IF;
    for (int i{0}; i < 9; ++i) copied << OP_CHECKSIG;
    copied << OP_ELSE;
    for (int i{0}; i < 9; ++i) copied << OP_OVER << OP_HASH160 << OP_DROP;
    for (int i{0}; i < 8; ++i) copied << OP_2DROP;
    copied << OP_DROP << k0 << OP_CHECKSIG << OP_ENDIF;
    Items copies{Der()};
    for (int i{0}; i < 9; ++i) copies.push_back(k0);
    for (int i{0}; i < 8; ++i) copies.push_back(junk73);
    a = Analyze(copied, Kind::P2WSH, copies, 5, &only_k0);
    BOOST_CHECK(!a.known);
    BOOST_CHECK_GE(a.data_bytes, 8U * 33 + 8 * 73 - MAX_FREE_WITNESS_BYTES);

    // Anyone-can-spend behind a hash check holds at most the preimage, as one branch of a script too, when the spend
    // takes that branch. The selector, the last item, says which that is: the other branch is spent with a signature,
    // which is larger than a preimage may be.
    CScript open_branch;
    open_branch << OP_IF << OP_SHA256 << Hash32(3) << OP_EQUALVERIFY << OP_1 << OP_ELSE << Key33(4) << OP_CHECKSIG << OP_ENDIF;
    a = Analyze(open_branch, Kind::P2WSH, {Item(32, 0x31), Item{1}}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "branches(anyone-after-checks,miniscript)");
    a = Analyze(open_branch, Kind::P2WSH, {Item(40, 0x31), Item{1}}, 5);
    BOOST_CHECK(!a.known);
    // the key branch, with a signature of any size: 71 to 73 bytes with the sighash byte
    for (const size_t n : {71, 72, 73}) {
        a = Analyze(open_branch, Kind::P2WSH, {DerShaped(n), Item{}}, 5);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
    }
    // a selector that is not minimal, or zero by another encoding, still picks the branch OP_IF would
    BOOST_CHECK(!Analyze(open_branch, Kind::P2WSH, {Item(40, 0x31), Item{1, 0}}, 5).known);
    BOOST_CHECK(Analyze(open_branch, Kind::P2WSH, {Der(), Item{0}}, 5).known);
    BOOST_CHECK(Analyze(open_branch, Kind::P2WSH, {Der(), Item{0x80}}, 5).known);
    // no selector at all: nothing says the other branch runs
    BOOST_CHECK(!Analyze(open_branch, Kind::P2WSH, {Item(40, 0x31)}, 5).known);
    // OP_NOTIF takes its first branch on an empty selector
    CScript open_notif;
    open_notif << OP_NOTIF << Key33(4) << OP_CHECKSIG << OP_ELSE << OP_SHA256 << Hash32(3) << OP_EQUALVERIFY << OP_1 << OP_ENDIF;
    BOOST_CHECK(Analyze(open_notif, Kind::P2WSH, {Der(), Item{}}, 5).known);
    BOOST_CHECK(Analyze(open_notif, Kind::P2WSH, {Item(32, 0x31), Item{1}}, 5).known);
    BOOST_CHECK(!Analyze(open_notif, Kind::P2WSH, {Item(40, 0x31), Item{1}}, 5).known);
    // tapscript: a 64-byte Schnorr signature on the key branch
    CScript open_tap;
    open_tap << OP_IF << OP_SHA256 << Hash32(3) << OP_EQUALVERIFY << OP_1 << OP_ELSE << Key32(4) << OP_CHECKSIG << OP_ENDIF;
    BOOST_CHECK(Analyze(open_tap, Kind::TAPSCRIPT, {Schnorr(), Item{}}, 5).known);
    BOOST_CHECK(Analyze(open_tap, Kind::TAPSCRIPT, {Item(32, 0x31), Item{1}}, 5).known);
    BOOST_CHECK(!Analyze(open_tap, Kind::TAPSCRIPT, {Item(40, 0x31), Item{1}}, 5).known);
    // Nested deeper, the selector that matters is not the last item, and the limit applies whichever branch is taken.
    CScript nested;
    nested << OP_IF << OP_IF << OP_SHA256 << Hash32(3) << OP_EQUALVERIFY << OP_1 << OP_ELSE << Key33(4) << OP_CHECKSIG << OP_ENDIF
           << OP_ELSE << Key33(5) << OP_CHECKSIG << OP_ENDIF;
    a = Analyze(nested, Kind::P2WSH, {Der(), Item{}, Item{1}}, 5);
    BOOST_CHECK(a.shape.find("anyone-after-checks") != std::string::npos);
    BOOST_CHECK(!a.known);
    BOOST_CHECK(Analyze(nested, Kind::P2WSH, {Item(32, 0x31), Item{1}, Item{1}}, 5).known);

    // A known shape keeps its allowance and its item proofs: or_d(pk, and_v(v:pkh, older)) recovery spend.
    CScript liana;
    liana << Key33(1) << OP_CHECKSIG << OP_IFDUP << OP_NOTIF << OP_DUP << OP_HASH160 << Hash20(2) << OP_EQUALVERIFY << OP_CHECKSIGVERIFY << 144 << OP_CHECKSEQUENCEVERIFY << OP_ENDIF;
    a = Analyze(liana, Kind::P2WSH, {Der(), Key33(2), Item{}}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);
}

// The swap and HTLC layouts users have on the network that no template covered: the Boltz-form swap with a SHA256
// preimage and the TUCK layout, both from mainnet, and the BIP 199 HTLC with a HASH160 preimage.
BOOST_AUTO_TEST_CASE(swap_htlc_templates)
{
    const auto script_of = [](const std::string& hex) {
        const auto bytes{ParseHex(hex)};
        return CScript(bytes.begin(), bytes.end());
    };
    // Mainnet 0a15095b35b9, 976a14b5739e and 3283ec393b83, P2WSH:
    // SIZE 32 EQUAL IF SHA256 <32> EQUALVERIFY <key> ELSE DROP <n> CLTV DROP <key> ENDIF CHECKSIG
    const CScript boltz{script_of("8201208763a820b97df9868e91fa46237b2819a27834ceb901462c9ba05a5a09bc09cacf9a8852882102cae0918e9946b9b1bdc47408a41fa33bdb1429ec5fa8b61a623de23929c92aff677503f2de0eb17521030086a6179feaa77ce81c5c0d0c6d829805ba00460330439e383288543fca21a668ac")};
    // Mainnet 111bc4efd991, P2SH:
    // TUCK CHECKSIGVERIFY HASH160 DUP <20> EQUAL IF DROP <n> CLTV ELSE <20> EQUALVERIFY HASH160 <20> EQUAL ENDIF
    const CScript tuck{script_of("7dada976142bbfc573b03aa0c28762c7493163d9d63c4ea60987637504257ca36ab1671424535cd375ae8fbdb6cfc329a5b486856710ebba88a91469042cccf202ab168e16481f5fde165f3dc27ef68768")};
    const Item preimage(32, 0x24);

    for (const Kind kind : {Kind::P2WSH, Kind::P2SH}) {
        // Boltz-form swap: claim with the signature and the preimage, refund with the signature and an empty item
        Analysis a{Analyze(boltz, kind, {Der(), preimage}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE)};
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.shape, "boltz-swap-sha256");
        BOOST_CHECK(a.items_typed);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        a = Analyze(boltz, kind, {Der(), Item{}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        // The field budget is the one every known shape has: three fields (two keys and the hash), one signature
        // proves one and the preimage the hash, so the key that did not sign is the one unproven field, 33 bytes with
        // no allowance. On the refund path the preimage is missing and two fields are unproven.
        a = Analyze(boltz, kind, {Der(), preimage}, 0);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 33U);
        a = Analyze(boltz, kind, {Der(), Item{}}, 0);
        BOOST_CHECK_EQUAL(a.data_bytes, 66U);
        // Its SIZE 32 guard makes the preimage exactly 32 bytes, inside the free witness bytes. The one extra item the
        // guard would refuse in a spend is charged here as any witness bytes are: 100 bytes, 34 past the free 66.
        a = Analyze(boltz, kind, {Der(), Item(100, 0x24)}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 100U - MAX_FREE_WITNESS_BYTES);

        // TUCK layout: claim with the preimage, the signature and the key, refund with the signature and the key
        a = Analyze(tuck, kind, {preimage, Der(), Key33(1)}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.shape, "tuck-hash-swap");
        BOOST_CHECK(a.items_typed);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        a = Analyze(tuck, kind, {Der(), Key33(1)}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        // No allowance: the signature, the key and the preimage prove the three hashes of a claim; a refund leaves one.
        a = Analyze(tuck, kind, {preimage, Der(), Key33(1)}, 0);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        a = Analyze(tuck, kind, {Der(), Key33(1)}, 0);
        BOOST_CHECK_EQUAL(a.data_bytes, 20U);
        // The preimage is not size-checked by a HASH160 compare, so a long one is witness bytes: 65 + 33 past the
        // free 66; one the item types do not allow makes the witness refused as well, and its bytes are charged.
        a = Analyze(tuck, kind, {Item(65, 0x24), Der(), Key33(1)}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK(a.items_typed);
        BOOST_CHECK_EQUAL(a.data_bytes, 65U + 33U - MAX_FREE_WITNESS_BYTES);
        a = Analyze(tuck, kind, {Item(500, 0x24), Der(), Key33(1)}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK(!a.items_typed);
        BOOST_CHECK_EQUAL(a.data_bytes, 500U + 33U - MAX_FREE_WITNESS_BYTES);
    }

    // BIP 199 HTLC, SHA256 and HASH160, with a CLTV or CSV refund: claim <sig> <key> <preimage> 1, refund <sig> <key> 0
    const auto htlc{[](opcodetype hash_op, const Item& hash, opcodetype lock_op) {
        CScript s;
        s << OP_IF << hash_op << hash << OP_EQUALVERIFY << OP_DUP << OP_HASH160 << Hash20(1) << OP_ELSE << 10 << lock_op
          << OP_DROP << OP_DUP << OP_HASH160 << Hash20(2) << OP_ENDIF << OP_EQUALVERIFY << OP_CHECKSIG;
        return s;
    }};
    for (const Kind kind : {Kind::P2WSH, Kind::P2SH}) {
        for (const auto& [hash_op, hash] : {std::pair{OP_SHA256, Hash32(3)}, std::pair{OP_HASH160, Hash20(3)}}) {
            for (const opcodetype lock_op : {OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY}) {
                const CScript s{htlc(hash_op, hash, lock_op)};
                const std::string label{strprintf("%s %s", GetOpName(hash_op), GetOpName(lock_op))};
                Analysis a{Analyze(s, kind, {Der(), Key33(1), preimage, Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE)};
                BOOST_CHECK_MESSAGE(a.known, label << " claim " << a.shape);
                BOOST_CHECK_MESSAGE(a.items_typed, label);
                BOOST_CHECK_EQUAL(a.data_bytes, 0U);
                a = Analyze(s, kind, {Der(), Key33(2), Item{}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
                BOOST_CHECK_MESSAGE(a.known, label << " refund " << a.shape);
                BOOST_CHECK_EQUAL(a.data_bytes, 0U);
                // A 65-byte preimage is a witness item like any other: the free 66 bytes take it, with the key too in P2SH,
                // where it is not credited as the key that signed (98 bytes, 32 past the free 66), and 100 bytes of
                // preimage are charged past them in either.
                a = Analyze(s, kind, {Der(), Key33(1), Item(65, 0x24), Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
                BOOST_CHECK_MESSAGE(a.known, label);
                BOOST_CHECK_EQUAL(a.data_bytes, kind == Kind::P2WSH ? 0U : 65U + 33U - MAX_FREE_WITNESS_BYTES);
                a = Analyze(s, kind, {Der(), Key33(1), Item(100, 0x24), Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
                BOOST_CHECK_MESSAGE(a.known, label);
                BOOST_CHECK(!a.items_typed);
                BOOST_CHECK_EQUAL(a.data_bytes, kind == Kind::P2WSH ? 100U - MAX_FREE_WITNESS_BYTES : 100U + 33U - MAX_FREE_WITNESS_BYTES);
            }
        }
    }

    // The shared-CHECKSIG HTLC with the preimage's size checked (mainnet blocks 984642 to 984864):
    // IF SIZE 32 EQUALVERIFY SHA256 <32> EQUALVERIFY <key> ELSE <n> CLTV DROP <key> ENDIF CHECKSIG
    // claim <sig> <preimage> 1, refund <sig> 0
    const auto size_htlc{[](bool size_check, const Item& hash, opcodetype lock_op = OP_CHECKLOCKTIMEVERIFY) {
        CScript s;
        s << OP_IF;
        if (size_check) s << OP_SIZE << 32 << OP_EQUALVERIFY;
        s << OP_SHA256 << hash << OP_EQUALVERIFY << Key33(1) << OP_ELSE << 500000 << lock_op << OP_DROP << Key33(2) << OP_ENDIF << OP_CHECKSIG;
        return s;
    }};
    for (const Kind kind : {Kind::P2WSH, Kind::P2SH}) {
        const CScript s{size_htlc(true, Hash32(3))};
        Analysis a{Analyze(s, kind, {Der(), preimage, Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE)};
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.shape, "htlc-sha256-size-cltv");
        BOOST_CHECK(a.items_typed);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        a = Analyze(s, kind, {Der(), Item{}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK(a.known);
        BOOST_CHECK_EQUAL(a.data_bytes, 0U);
        // The budget is the one every known shape has: with no allowance the key that did not sign is 33 bytes on a
        // claim, and the hash with it on a refund.
        a = Analyze(s, kind, {Der(), preimage, Item{1}}, 0);
        BOOST_CHECK_EQUAL(a.data_bytes, 33U);
        a = Analyze(s, kind, {Der(), Item{}}, 0);
        BOOST_CHECK_EQUAL(a.data_bytes, 66U);
        // the layout without the size check is the template next to it
        a = Analyze(size_htlc(false, Hash32(3)), kind, {Der(), preimage, Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE);
        BOOST_CHECK_EQUAL(a.shape, "htlc-sha256-cltv");
        // a 20-byte hash and a CSV refund are not on the list
        BOOST_CHECK(!Analyze(size_htlc(true, Hash20(3)), kind, {Der(), preimage, Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE).known);
        BOOST_CHECK(!Analyze(size_htlc(true, Hash32(3), OP_CHECKSEQUENCEVERIFY), kind, {Der(), preimage, Item{1}}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE).known);
    }

    // Near misses stay unknown.
    const auto unknown{[&](const CScript& s, const std::string& what) {
        for (const Kind kind : {Kind::P2WSH, Kind::P2SH}) {
            const Analysis a{Analyze(s, kind, {Der(), preimage}, DEFAULT_UNPROVEN_FIELD_ALLOWANCE)};
            BOOST_CHECK_MESSAGE(!a.known, what << " is known as " << a.shape);
        }
    }};
    const auto boltz_like{[](opcodetype hash_op, const Item& hash, bool swapped, bool extra_push, opcodetype verify_op = OP_EQUALVERIFY) {
        CScript s;
        s << OP_SIZE << 32 << OP_EQUAL << OP_IF;
        if (swapped) {
            s << OP_DROP << 500000 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key33(2) << OP_ELSE << hash_op << hash << verify_op << Key33(1);
        } else {
            s << hash_op << hash << verify_op << Key33(1) << OP_ELSE << OP_DROP << 500000 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key33(2);
        }
        s << OP_ENDIF;
        if (extra_push) s << Hash20(9) << OP_DROP;
        s << OP_CHECKSIG;
        return s;
    }};
    // the template as built here is known; each change below is not
    BOOST_CHECK(Analyze(boltz_like(OP_SHA256, Hash32(3), false, false), Kind::P2WSH, {Der(), preimage}, 5).known);
    unknown(boltz_like(OP_SHA256, Hash32(3), true, false), "Boltz swap with its branches swapped");
    unknown(boltz_like(OP_SHA256, Hash32(3), false, true), "Boltz swap with an extra push");
    unknown(boltz_like(OP_SHA256, Hash20(3), false, false), "Boltz swap with a 20-byte SHA256 hash");
    unknown(boltz_like(OP_SHA256, Hash32(3), false, false, OP_EQUAL), "Boltz swap with EQUAL after the hash");
    unknown(boltz_like(OP_SHA256, Hash32(3), false, false, OP_VERIFY), "Boltz swap with VERIFY after the hash");
    unknown(boltz_like(OP_HASH256, Hash32(3), false, false), "Boltz swap with HASH256");
    {
        // the TUCK layout with one more field, a changed opcode, a missing opcode, a 21-byte hash
        const auto tuck_like{[](opcodetype first, const Item& hash_a, bool dup, bool extra_push) {
            CScript s;
            s << OP_TUCK << first << OP_HASH160;
            if (dup) s << OP_DUP;
            s << hash_a << OP_EQUAL << OP_IF << OP_DROP << 500000 << OP_CHECKLOCKTIMEVERIFY << OP_ELSE << Hash20(2) << OP_EQUALVERIFY
              << OP_HASH160 << Hash20(3) << OP_EQUAL << OP_ENDIF;
            if (extra_push) s << Key33(1) << OP_DROP;
            return s;
        }};
        BOOST_CHECK(Analyze(tuck_like(OP_CHECKSIGVERIFY, Hash20(1), true, false), Kind::P2WSH, {preimage, Der(), Key33(1)}, 5).known);
        unknown(tuck_like(OP_CHECKSIG, Hash20(1), true, false), "TUCK layout with CHECKSIG");
        unknown(tuck_like(OP_CHECKSIGVERIFY, Hash20(1), false, false), "TUCK layout without the DUP");
        unknown(tuck_like(OP_CHECKSIGVERIFY, Item(21, 1), true, false), "TUCK layout with a 21-byte hash");
        unknown(tuck_like(OP_CHECKSIGVERIFY, Hash20(1), true, true), "TUCK layout with an extra push");
    }
    {
        // the BIP 199 HTLC with an extra push, a 21-byte hash, no DUP, the branches swapped
        CScript extra{htlc(OP_HASH160, Hash20(3), OP_CHECKLOCKTIMEVERIFY)};
        extra << Hash20(9) << OP_DROP;
        unknown(extra, "HASH160 HTLC with a trailing push");
        unknown(htlc(OP_HASH160, Item(21, 3), OP_CHECKLOCKTIMEVERIFY), "HASH160 HTLC with a 21-byte hash");
        CScript no_dup;
        no_dup << OP_IF << OP_HASH160 << Hash20(3) << OP_EQUALVERIFY << OP_HASH160 << Hash20(1) << OP_ELSE << 10 << OP_CHECKLOCKTIMEVERIFY << OP_DROP
               << OP_DUP << OP_HASH160 << Hash20(2) << OP_ENDIF << OP_EQUALVERIFY << OP_CHECKSIG;
        unknown(no_dup, "HASH160 HTLC without a DUP");
        CScript swapped;
        swapped << OP_IF << 10 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << OP_DUP << OP_HASH160 << Hash20(2) << OP_ELSE << OP_HASH160 << Hash20(3)
                << OP_EQUALVERIFY << OP_DUP << OP_HASH160 << Hash20(1) << OP_ENDIF << OP_EQUALVERIFY << OP_CHECKSIG;
        unknown(swapped, "HASH160 HTLC with its branches swapped");
    }
}

BOOST_AUTO_TEST_CASE(ark_and_generic_rules)
{
    // Bark (connorslab/bark-xbt lib.rs): delayed_sign, timelock_sign, delay_timelock_sign, hash_and_sign(_v0), hash_delay_sign(_v0)
    CScript delayed_sign;
    delayed_sign << CScriptNum(700) << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key32(1) << OP_CHECKSIG;
    Analysis a{Analyze(delayed_sign, Kind::TAPSCRIPT, {Schnorr()}, 5)};
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    CScript timelock_sign;
    timelock_sign << CScriptNum(980000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key32(1) << OP_CHECKSIG;
    a = Analyze(timelock_sign, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");

    CScript both;
    both << CScriptNum(980000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << CScriptNum(700) << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key32(1) << OP_CHECKSIG;
    a = Analyze(both, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");

    // with the SIZE guard this is and_v(v:hash160(H), pk(K)), sane miniscript as written
    CScript hash_and_sign;
    hash_and_sign << OP_SIZE << Item{32} << OP_EQUALVERIFY << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << Key32(1) << OP_CHECKSIG;
    a = Analyze(hash_and_sign, Kind::TAPSCRIPT, {Schnorr(), Hash32(3)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    CScript hash_and_sign_v0;
    hash_and_sign_v0 << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << Key32(1) << OP_CHECKSIG;
    a = Analyze(hash_and_sign_v0, Kind::TAPSCRIPT, {Schnorr(), Hash32(3)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-hash");

    CScript hash_delay_sign;
    hash_delay_sign << CScriptNum(700) << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_SIZE << Item{32} << OP_EQUALVERIFY << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << Key32(1) << OP_CHECKSIG;
    a = Analyze(hash_delay_sign, Kind::TAPSCRIPT, {Schnorr(), Hash32(3)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock-hash");

    // Arkade (arkade-os/arkd closure.go): CSV-prefixed two-key multisig, and the CHECKSIGADD form
    CScript csv_multisig;
    csv_multisig << CScriptNum(144) << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key32(1) << OP_CHECKSIGVERIFY << Key32(2) << OP_CHECKSIG;
    a = Analyze(csv_multisig, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");

    CScript csa;
    csa << Key32(1) << OP_CHECKSIG << Key32(2) << OP_CHECKSIGADD << OP_2 << OP_NUMEQUAL;
    a = Analyze(csa, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript");

    // key then timelock, and a trailing hash check without the SIZE guard
    CScript key_then_csv;
    key_then_csv << Key32(1) << OP_CHECKSIG << CScriptNum(144) << OP_CHECKSEQUENCEVERIFY << OP_DROP;
    a = Analyze(key_then_csv, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");

    CScript key_then_hash;
    key_then_hash << Key32(1) << OP_CHECKSIGVERIFY << OP_HASH160 << Hash20(7) << OP_EQUAL;
    a = Analyze(key_then_hash, Kind::TAPSCRIPT, {Hash32(3), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-hash");

    // the tagged leaf: two keys and a 66-byte tag counted as data
    CScript tagged;
    tagged << Key32(1) << OP_CHECKSIGVERIFY << Key32(2) << OP_CHECKSIGVERIFY << Item(66, 'a');
    a = Analyze(tagged, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "tagged-2of2");
    BOOST_CHECK_EQUAL(a.data_bytes, 66U);

    // OP_TRUE anchor: known only with an empty witness
    CScript anchor;
    anchor << OP_1;
    a = Analyze(anchor, Kind::P2WSH, {}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "anchor-true");
    a = Analyze(anchor, Kind::P2WSH, {Item(80, 0x99)}, 5);
    BOOST_CHECK(!a.known);
    a = Analyze(anchor, Kind::TAPSCRIPT, {}, 5); // the test framework's MiniWallet spends such a leaf
    BOOST_CHECK(a.known);

    // legacy P2SH multisig with uncompressed keys, and the same shape refused in P2WSH
    CScript legacy;
    legacy << OP_2 << Key33(1) << Item(65, 0x04) << Key33(3) << OP_3 << OP_CHECKMULTISIG;
    a = Analyze(legacy, Kind::P2SH, {Item{}, Der(), Der()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "legacy-multisig");
    a = Analyze(legacy, Kind::P2WSH, {Item{}, Der(), Der()}, 5);
    BOOST_CHECK(!a.known);
}

BOOST_AUTO_TEST_CASE(branches_and_federations)
{
    // OP_IF A OP_ELSE B OP_ENDIF with two known branches: a P2SH HTLC with a timelock-first refund and a hash-first claim
    CScript htlc;
    htlc << OP_IF << CScriptNum(980000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key33(1) << OP_CHECKSIG
         << OP_ELSE << OP_SIZE << Item{32} << OP_EQUALVERIFY << OP_HASH160 << Hash20(7) << OP_EQUALVERIFY << Key33(2) << OP_CHECKSIG << OP_ENDIF;
    Analysis a{Analyze(htlc, Kind::P2SH, {Der(), Item{1}}, 5)};
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "branches(miniscript-timelock,miniscript)");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    // timelock-first 2-of-2, or a single key after a longer delay
    CScript two_paths;
    two_paths << OP_IF << OP_1 << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_2 << Key33(1) << Key33(2) << OP_2 << OP_CHECKMULTISIG
              << OP_ELSE << CScriptNum(300) << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key33(3) << OP_CHECKSIG << OP_ENDIF;
    a = Analyze(two_paths, Kind::P2WSH, {Item{}, Der(), Der(), Item{1}}, 5);
    BOOST_CHECK(a.known);

    // a branch that is a data push is not a known shape, so the whole script is not
    CScript padded;
    padded << OP_IF << Key33(1) << OP_CHECKSIG << OP_ELSE << Item(80, 0xaa) << OP_DROP << OP_1 << OP_ENDIF;
    a = Analyze(padded, Kind::P2WSH, {Der(), Item{1}}, 5);
    BOOST_CHECK(!a.known);

    // CHECKSIGADD thresholds written with GREATERTHANOREQUAL, behind a timelock and behind a CHECKSIGVERIFY
    CScript thresh_csv;
    thresh_csv << OP_1 << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key32(1) << OP_CHECKSIG;
    for (int i = 2; i <= 6; ++i) thresh_csv << Key32(i) << OP_CHECKSIGADD;
    thresh_csv << OP_3 << OP_GREATERTHANOREQUAL;
    a = Analyze(thresh_csv, Kind::TAPSCRIPT, {Item{}, Item{}, Schnorr(), Schnorr(), Schnorr(), Item{}}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    CScript thresh_csv_prefix;
    thresh_csv_prefix << Key32(9) << OP_CHECKSIGVERIFY << Key32(1) << OP_CHECKSIG << Key32(2) << OP_CHECKSIGADD << Key32(3) << OP_CHECKSIGADD << OP_2 << OP_GREATERTHANOREQUAL;
    a = Analyze(thresh_csv_prefix, Kind::TAPSCRIPT, {Item{}, Schnorr(), Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "checksigadd-threshold");

    // Rootstock PowPeg: 5-of-9 or 3-of-4 after a delay, spent by the federation; the unsigned keys are not a data slot
    CScript powpeg;
    powpeg << OP_NOTIF << OP_5;
    for (int i = 1; i <= 9; ++i) powpeg << Key33(i);
    powpeg << OP_9 << OP_CHECKMULTISIG << OP_ELSE << CScriptNum(3) << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_3;
    for (int i = 10; i <= 13; ++i) powpeg << Key33(i);
    powpeg << OP_4 << OP_CHECKMULTISIG << OP_ENDIF;
    Items fed{Item{}};
    for (int i = 0; i < 5; ++i) fed.push_back(Der());
    fed.emplace_back();
    a = Analyze(powpeg, Kind::P2WSH, fed, 5);
    BOOST_CHECK_EQUAL(a.shape, "powpeg");
    BOOST_CHECK_EQUAL(a.fields, 13U);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);
    // the Flyover form carries a 32-byte commitment that is dropped: counted
    CScript flyover;
    flyover << Hash32(5) << OP_DROP;
    flyover.insert(flyover.end(), powpeg.begin(), powpeg.end());
    a = Analyze(flyover, Kind::P2WSH, fed, 5);
    BOOST_CHECK_EQUAL(a.shape, "powpeg");
    BOOST_CHECK_EQUAL(a.data_bytes, 32U);

    // a copy of the Liquid layout with fake keys, spent on the emergency path with two signatures, pays for the 15 keys it
    // leaves unsigned; the real federation spends the main path with 11 signatures and pays nothing
    CScript liquid;
    liquid << OP_11;
    for (int i = 1; i <= 15; ++i) liquid << Key33(i);
    liquid << OP_15 << OP_CHECKMULTISIG << OP_IFDUP << OP_NOTIF << CScriptNum(4032) << OP_CHECKSEQUENCEVERIFY << OP_VERIFY << OP_2;
    for (int i = 16; i <= 18; ++i) liquid << Key33(i);
    liquid << OP_3 << OP_CHECKMULTISIG << OP_ENDIF;
    Items emergency(12, Item{}); // the dummy and 11 empty signatures fail the first multisig
    emergency.push_back(Der());
    emergency.push_back(Der());
    a = Analyze(liquid, Kind::P2WSH, emergency, 5);
    BOOST_CHECK_EQUAL(a.shape, "liquid-federation");
    BOOST_CHECK_EQUAL(a.fields, 18U);
    BOOST_CHECK_EQUAL(a.proven, 2U);
    BOOST_CHECK_EQUAL(a.data_bytes, (16U - 6U) * 33U);
    Items main{Item{}};
    for (int i = 0; i < 11; ++i) main.push_back(Der());
    a = Analyze(liquid, Kind::P2WSH, main, 5);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    // preimage chains: the preimages are chosen bytes, so witness bytes past two keys' worth count as data
    CScript chain;
    for (int i = 1; i <= 4; ++i) chain << OP_SHA256 << Hash32(i) << OP_EQUALVERIFY;
    chain << Key33(9) << OP_CHECKSIG;
    a = Analyze(chain, Kind::P2WSH, {Der(), Hash32(11), Hash32(12), Hash32(13), Hash32(14)}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.data_bytes, 4U * 32U - 66U);
    CScript pkh_chain;
    for (int i = 1; i <= 3; ++i) pkh_chain << OP_HASH160 << Hash20(i) << OP_EQUALVERIFY;
    pkh_chain << Key33(9) << OP_CHECKSIG;
    a = Analyze(pkh_chain, Kind::P2WSH, {Der(), Key33(1), Key33(2), Key33(3)}, 5);
    BOOST_CHECK_EQUAL(a.data_bytes, 3U * 33U - 66U);
    // one preimage, or two keys and a selector, stay free
    a = Analyze(chain, Kind::P2WSH, {Der(), Hash32(11), Item{1}}, 5);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    // the shared-CHECKSIG HTLC templates
    CScript htlc_cltv;
    htlc_cltv << OP_HASH160 << Hash20(1) << OP_EQUAL << OP_IF << Key33(1) << OP_ELSE << CScriptNum(980000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key33(2) << OP_ENDIF << OP_CHECKSIG;
    a = Analyze(htlc_cltv, Kind::P2WSH, {Der(), Hash32(3)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "htlc-hash160-cltv");
}

BOOST_AUTO_TEST_CASE(pre_fork_shapes)
{
    // shapes the year before the fork surfaced
    Item junk(33, 0x00); // a key push that is not a valid public key: an unproven field, not an unknown shape
    CScript fake23;
    fake23 << OP_2 << Key33(1) << junk << Key33(3) << OP_3 << OP_CHECKMULTISIG;
    Analysis a{Analyze(fake23, Kind::P2WSH, {Item{}, Der(), Der()}, 5)};
    BOOST_CHECK_EQUAL(a.shape, "miniscript");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    CScript cltv_hash_pkh;
    cltv_hash_pkh << CScriptNum(950000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << OP_SHA256 << Hash32(1) << OP_EQUALVERIFY << OP_DUP << OP_HASH160 << Hash20(2) << OP_EQUALVERIFY << OP_CHECKSIG;
    a = Analyze(cltv_hash_pkh, Kind::P2WSH, {Der(), Key33(2), Hash32(9)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-timelock-hash");

    CScript two_hashes;
    two_hashes << OP_SHA256 << Hash32(1) << OP_EQUALVERIFY << OP_SHA256 << Hash32(2) << OP_EQUALVERIFY << Key33(3) << OP_CHECKSIG;
    a = Analyze(two_hashes, Kind::P2WSH, {Der(), Hash32(8), Hash32(9)}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript-hash");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);

    CScript delayed_anyone;
    delayed_anyone << Item{2} << OP_CHECKSEQUENCEVERIFY << OP_DROP << OP_1;
    a = Analyze(delayed_anyone, Kind::P2WSH, {}, 5);
    BOOST_CHECK_EQUAL(a.shape, "anyone-after-checks");
    BOOST_CHECK(a.known);
    a = Analyze(delayed_anyone, Kind::P2WSH, {Item(80, 0x99)}, 5);
    BOOST_CHECK(!a.known);
    CScript hashlock_anyone;
    hashlock_anyone << OP_SHA256 << Hash32(1) << OP_EQUALVERIFY << OP_1;
    a = Analyze(hashlock_anyone, Kind::TAPSCRIPT, {Hash32(7)}, 5);
    BOOST_CHECK(a.known);

    CScript any_sig;
    any_sig << Key32(1) << OP_CHECKSIG << Key32(2) << OP_CHECKSIGADD;
    a = Analyze(any_sig, Kind::TAPSCRIPT, {Item{}, Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "checksigadd-threshold");
    CScript equal_thresh;
    equal_thresh << Key32(1) << OP_CHECKSIG << Key32(2) << OP_CHECKSIGADD << OP_2 << OP_EQUAL;
    a = Analyze(equal_thresh, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "checksigadd-threshold");

    CScript commitment;
    commitment << Key32(1) << OP_CHECKSIG << OP_IF << Hash32(5) << OP_ENDIF;
    a = Analyze(commitment, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "key-then-commitment");
    BOOST_CHECK_EQUAL(a.data_bytes, 32U);

    CScript tagged_branch;
    tagged_branch << OP_IF << Key33(1) << OP_CHECKSIGVERIFY << Hash32(5) << OP_ELSE << Item{2} << OP_CHECKSEQUENCEVERIFY << OP_DROP << Key33(2) << OP_CHECKSIG << OP_ENDIF;
    a = Analyze(tagged_branch, Kind::P2WSH, {Der(), Item{1}}, 5);
    BOOST_CHECK_EQUAL(a.shape, "branches(tagged-key,miniscript-timelock)");
    BOOST_CHECK_EQUAL(a.data_bytes, 32U);

    CScript verify_branches;
    verify_branches << OP_IF << Key33(1) << OP_CHECKSIGVERIFY << OP_HASH160 << Hash20(2) << OP_EQUALVERIFY
                    << OP_ELSE << CScriptNum(950000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Key33(3) << OP_CHECKSIGVERIFY << OP_ENDIF;
    a = Analyze(verify_branches, Kind::P2WSH, {Item{1}, Hash32(9), Der(), Item{1}}, 5);
    BOOST_CHECK(a.known);

    CScript dup_key;
    dup_key << Key32(1) << OP_CHECKSIGVERIFY << Key32(1) << OP_CHECKSIG;
    a = Analyze(dup_key, Kind::TAPSCRIPT, {Schnorr(), Schnorr()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "miniscript");

    CScript legacy_pk;
    legacy_pk << CScriptNum(950000) << OP_CHECKLOCKTIMEVERIFY << OP_DROP << Item(65, 0x04) << OP_CHECKSIG;
    a = Analyze(legacy_pk, Kind::P2SH, {Der()}, 5);
    BOOST_CHECK_EQUAL(a.shape, "legacy-pk-timelock");
    a = Analyze(legacy_pk, Kind::P2WSH, {Der()}, 5);
    BOOST_CHECK(!a.known);
}

BOOST_AUTO_TEST_CASE(items_typed_by_kind_and_signature_capacity)
{
    // A HASH160 chain satisfied with 64-byte preimages. In P2WSH a 64-byte item is no signature: it is a preimage,
    // counted as witness bytes past the free 66, so the chain pays for what it carries.
    CScript chain;
    for (int i = 0; i < 17; ++i) chain << OP_HASH160 << Hash20(i + 1) << OP_EQUALVERIFY;
    chain << Key33(1) << OP_CHECKSIG;
    Items pre64{Der()};
    for (int i = 0; i < 17; ++i) pre64.emplace_back(64, 0x33);
    Analysis a{Analyze(chain, Kind::P2WSH, pre64, 5)};
    BOOST_CHECK(a.known);
    BOOST_CHECK(a.items_typed);
    BOOST_CHECK_EQUAL(a.proven, 2U); // the signature, and the first preimage within the free bytes
    BOOST_CHECK(a.data_bytes >= 17 * 64 - MAX_FREE_WITNESS_BYTES);

    // The same chain in tapscript, where 64 bytes is a signature by size: the script can check one, the rest are
    // witness bytes.
    CScript tchain;
    for (int i = 0; i < 17; ++i) tchain << OP_HASH160 << Hash20(i + 1) << OP_EQUALVERIFY;
    tchain << Key32(1) << OP_CHECKSIG;
    Items pre64t{Schnorr()};
    for (int i = 0; i < 17; ++i) pre64t.emplace_back(64, 0x33);
    a = Analyze(tchain, Kind::TAPSCRIPT, pre64t, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK(a.items_typed);
    BOOST_CHECK_EQUAL(a.proven, 2U);
    BOOST_CHECK(a.data_bytes >= 17 * 64 - MAX_FREE_WITNESS_BYTES);

    // A second signature-shaped item beyond what the script checks buys nothing and is counted past the free bytes
    CScript pk;
    pk << Key33(1) << OP_CHECKSIG;
    a = Analyze(pk, Kind::P2WSH, {Der(), Der()}, 5);
    BOOST_CHECK_EQUAL(a.proven, 1U);
    BOOST_CHECK_EQUAL(a.data_bytes, 71U - MAX_FREE_WITNESS_BYTES);

    // 65-byte pushes are keys in P2SH only: the PowPeg layout with uncompressed slots is known there, with every slot
    // a field, and unknown in P2WSH, where such a slot can never sign.
    CScript powpeg;
    powpeg << OP_NOTIF << OP_1;
    for (int i = 0; i < 15; ++i) powpeg << Item(65, 0x04);
    powpeg << Key33(1) << OP_16 << OP_CHECKMULTISIG << OP_ELSE << CScriptNum(100) << OP_CHECKSEQUENCEVERIFY << OP_DROP
           << OP_1 << Key33(1) << OP_1 << OP_CHECKMULTISIG << OP_ENDIF;
    a = Analyze(powpeg, Kind::P2WSH, {Item{}, Der(), Item{}}, 5);
    BOOST_CHECK(!a.known);
    a = Analyze(powpeg, Kind::P2SH, {Item{}, Der(), Item{}}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "powpeg");
    BOOST_CHECK_EQUAL(a.fields, 17U);
    BOOST_CHECK(a.data_bytes > 0);

    // LND taproot channel leaves: the anchor is a bare timelock spent with nothing, the revocation leaf drops the
    // local key before the revocation key signs
    CScript anchor;
    anchor << OP_16 << OP_CHECKSEQUENCEVERIFY;
    a = Analyze(anchor, Kind::TAPSCRIPT, {}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "anyone-after-timelock");
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);
    a = Analyze(anchor, Kind::TAPSCRIPT, {Item(40, 0x11)}, 5);
    BOOST_CHECK(!a.known);
    CScript revoke;
    revoke << Key32(1) << OP_DROP << Key32(2) << OP_CHECKSIG;
    a = Analyze(revoke, Kind::TAPSCRIPT, {Schnorr()}, 5);
    BOOST_CHECK(a.known);
    BOOST_CHECK_EQUAL(a.shape, "ln-taproot-revoke");
    BOOST_CHECK_EQUAL(a.fields, 2U);
    BOOST_CHECK_EQUAL(a.data_bytes, 0U);
}

// -rejectunknowninputscripts=0, the default, turns the field budget off with the shape check.
BOOST_AUTO_TEST_CASE(off_switch_turns_the_budget_off)
{
    CScript s;
    s << OP_1;
    for (unsigned char i = 1; i <= 15; ++i) s << Key33(i);
    s << OP_15 << OP_CHECKMULTISIG;
    CTxIn txin;
    txin.scriptWitness.stack = {Item{}, Der(), Item(s.begin(), s.end())};
    const CScript spk{GetScriptForDestination(WitnessV0ScriptHash(s))};
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin), 9U * 33U);
    g_reject_unknown_scripts = false;
    BOOST_CHECK_EQUAL(FieldBudgetBytes(spk, txin), 0U);
    g_reject_unknown_scripts = true;
}

BOOST_AUTO_TEST_SUITE_END()
