// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// NOTE: This file is intended to be customised by the end user, and includes only local node policy logic

#include <policy/policy.h>

#include <logging.h>
#include <policy/scriptshape.h>

#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <kernel/mempool_options.h>
#include <policy/feerate.h>
#include <policy/settings.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>
#include <util/transaction_identifier.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

unsigned int g_script_size_policy_limit{DEFAULT_SCRIPT_SIZE_POLICY_LIMIT};
bool g_reject_dead_branches{DEFAULT_REJECT_DEAD_BRANCHES};
bool g_reject_unknown_scripts{DEFAULT_REJECT_UNKNOWN_SCRIPTS};
unsigned int g_unproven_field_allowance{scriptshape::DEFAULT_UNPROVEN_FIELD_ALLOWANCE};

CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{
    // "Dust" is defined in terms of dustRelayFee,
    // which has units satoshis-per-kilobyte.
    // If you'd pay more in fees than the value of the output
    // to spend something, then we consider it dust.
    // A typical spendable non-segwit txout is 34 bytes big, and will
    // need a CTxIn of at least 148 bytes to spend:
    // so dust is a spendable txout less than
    // 182*dustRelayFee/1000 (in satoshis).
    // 546 satoshis at the default rate of 3000 sat/kvB.
    // A typical spendable segwit P2WPKH txout is 31 bytes big, and will
    // need a CTxIn of at least 67 bytes to spend:
    // so dust is a spendable txout less than
    // 98*dustRelayFee/1000 (in satoshis).
    // 294 satoshis at the default rate of 3000 sat/kvB.
    if (txout.scriptPubKey.IsUnspendable())
        return 0;

    size_t nSize = GetSerializeSize(txout);
    int witnessversion = 0;
    std::vector<unsigned char> witnessprogram;

    // Note this computation is for spending a Segwit v0 P2WPKH output (a 33 bytes
    // public key + an ECDSA signature). For Segwit v1 Taproot outputs the minimum
    // satisfaction is lower (a single BIP340 signature) but this computation was
    // kept to not further reduce the dust level.
    // See discussion in https://github.com/bitcoin/bitcoin/pull/22779 for details.
    if (txout.scriptPubKey.IsWitnessProgram(witnessversion, witnessprogram)) {
        // sum the sizes of the parts of a transaction input
        // with 75% segwit discount applied to the script size.
        nSize += (32 + 4 + 1 + (107 / WITNESS_SCALE_FACTOR) + 4);
    } else {
        nSize += (32 + 4 + 1 + 107 + 4); // the 148 mentioned above
    }

    return dustRelayFeeIn.GetFee(nSize);
}

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFeeIn)
{
    return (txout.nValue < GetDustThreshold(txout, dustRelayFeeIn));
}

std::vector<uint32_t> GetDust(const CTransaction& tx, CFeeRate dust_relay_rate)
{
    std::vector<uint32_t> dust_outputs;
    for (uint32_t i{0}; i < tx.vout.size(); ++i) {
        if (IsDust(tx.vout[i], dust_relay_rate)) dust_outputs.push_back(i);
    }
    return dust_outputs;
}

/**
 * Note this must assign whichType even if returning false, in case
 * IsStandardTx ignores the "scriptpubkey" rejection.
 */
bool IsStandard(const CScript& scriptPubKey, const std::optional<unsigned>& max_datacarrier_bytes, TxoutType& whichType)
{
    std::vector<std::vector<unsigned char> > vSolutions;
    whichType = Solver(scriptPubKey, vSolutions);

    if (whichType == TxoutType::NONSTANDARD) {
        return false;
    } else if (whichType == TxoutType::MULTISIG) {
        unsigned char m = vSolutions.front()[0];
        unsigned char n = vSolutions.back()[0];
        // Support up to x-of-3 multisig txns as standard
        if (n < 1 || n > 3)
            return false;
        if (m < 1 || m > n)
            return false;
    } else if (whichType == TxoutType::NULL_DATA) {
        if (!max_datacarrier_bytes || scriptPubKey.size() > *max_datacarrier_bytes) {
            return false;
        }
    }

    return true;
}

/** The magic every Counterparty message begins with. */
static constexpr std::string_view CNTRPRTY{"CNTRPRTY"};

/**
 * The obfuscation keystream is keyed only by the txid, so it is the same for every output of a
 * transaction. Computing it once keeps the cost of the check per transaction rather than per
 * output, which matters because a transaction may carry thousands of OP_RETURN outputs.
 */
static std::array<unsigned char, CNTRPRTY.size()> CounterpartyKeystream(const Txid& txid)
{
    const uint256& id{txid.ToUint256()};
    unsigned char key[uint256::size()];
    std::reverse_copy(id.begin(), id.end(), key);

    unsigned char S[256];
    for (unsigned int i{0}; i < 256; ++i) S[i] = i;
    for (unsigned int i{0}, j{0}; i < 256; ++i) {
        j = (j + S[i] + key[i % sizeof(key)]) & 0xff;
        std::swap(S[i], S[j]);
    }

    std::array<unsigned char, CNTRPRTY.size()> keystream;
    for (unsigned int n{0}, i{0}, j{0}; n < keystream.size(); ++n) {
        i = (i + 1) & 0xff;
        j = (j + S[i]) & 0xff;
        std::swap(S[i], S[j]);
        keystream[n] = S[(S[i] + S[j]) & 0xff];
    }
    return keystream;
}

/**
 * Counterparty stores its message in an OP_RETURN payload obfuscated with RC4, keyed by the first
 * input's txid in RPC (reversed) byte order. It is an asset protocol, and its issuance is what
 * anchors the Stamps overlay protocols to the chain whenever they encode the file into
 * OP_RETURN-carrying outputs; the older bare multisig encoding carries no OP_RETURN and is
 * already non-standard by default.
 *
 * Counterparty only parses an output shaped as OP_RETURN followed by exactly one push, so taking
 * the payload positionally matches its own grammar. Prepending an opcode to dodge this check also
 * stops Counterparty from reading the message, so it buys nothing.
 */
static bool IsCounterpartyMessage(const CScript& scriptPubKey, const std::array<unsigned char, CNTRPRTY.size()>& keystream)
{
    opcodetype opcode;
    std::vector<unsigned char> data;
    CScript::const_iterator pc{scriptPubKey.begin()};
    // Skip the OP_RETURN, then take the payload push.
    if (!scriptPubKey.GetOp(pc, opcode, data)) return false;
    if (!scriptPubKey.GetOp(pc, opcode, data)) return false;
    if (data.size() < CNTRPRTY.size()) return false;

    for (size_t n{0}; n < CNTRPRTY.size(); ++n) {
        if ((data[n] ^ keystream[n]) != CNTRPRTY[n]) return false;
    }
    return true;
}

static inline bool MaybeReject_(std::string& out_reason, const std::string& reason, const std::string& reason_prefix, const ignore_rejects_type& ignore_rejects) {
    if (ignore_rejects.count(reason_prefix + reason)) {
        return false;
    }

    out_reason = reason_prefix + reason;
    return true;
}

#define MaybeReject(reason)  do {  \
    if (MaybeReject_(out_reason, reason, reason_prefix, ignore_rejects)) {  \
        return false;  \
    }  \
} while(0)

bool IsStandardTx(const CTransaction& tx, const kernel::MemPoolOptions& opts, std::string& out_reason, const ignore_rejects_type& ignore_rejects)
{
    const std::string reason_prefix;

    if (tx.version > TX_MAX_STANDARD_VERSION || tx.version < 1) {
        MaybeReject("version");
    }

    // Extremely large transactions with lots of inputs can cost the network
    // almost as much to process as they cost the sender in fees, because
    // computing signature hashes is O(ninputs*txsize). Limiting transactions
    // to MAX_STANDARD_TX_WEIGHT mitigates CPU exhaustion attacks.
    unsigned int sz = GetTransactionWeight(tx);
    if (sz > MAX_STANDARD_TX_WEIGHT) {
        MaybeReject("tx-size");
    }

    if (tx.nLockTime == 21 && opts.reject_parasites) {
        MaybeReject("parasite-cat21");
    }

    for (const CTxIn& txin : tx.vin)
    {
        // Biggest 'standard' txin involving only keys is a 15-of-15 P2SH
        // multisig with compressed keys (remember the MAX_SCRIPT_ELEMENT_SIZE byte limit on
        // redeemScript size). That works out to a (15*(33+1))+3=513 byte
        // redeemScript, 513+1+15*(73+1)+3=1627 bytes of scriptSig, which
        // we round off to 1650(MAX_STANDARD_SCRIPTSIG_SIZE) bytes for
        // some minor future-proofing. That's also enough to spend a
        // 20-of-20 CHECKMULTISIG scriptPubKey, though such a scriptPubKey
        // is not considered standard.
        if (txin.scriptSig.size() > std::min(MAX_STANDARD_SCRIPTSIG_SIZE, g_script_size_policy_limit)) {
            MaybeReject("scriptsig-size");
        }
        if (!txin.scriptSig.IsPushOnly()) {
            MaybeReject("scriptsig-not-pushonly");
        }
    }

    unsigned int nDataOut = 0;
    unsigned int n_dust{0};
    unsigned int n_monetary{0};
    TxoutType whichType;
    std::optional<std::array<unsigned char, CNTRPRTY.size()>> cntrprty_keystream;
    for (size_t i{tx.vout.size()}; i; ) {
        const CTxOut& txout = tx.vout[--i];

        if (txout.scriptPubKey.size() > g_script_size_policy_limit) {
            MaybeReject("scriptpubkey-size");
        }

        if (!::IsStandard(txout.scriptPubKey, opts.max_datacarrier_bytes, whichType)) {
            MaybeReject("scriptpubkey");
        }

        if (whichType == TxoutType::WITNESS_UNKNOWN && !opts.acceptunknownwitness) {
            MaybeReject("scriptpubkey-unknown-witnessversion");
        }

        if (whichType == TxoutType::ANCHOR && !opts.permitephemeral_anchor) {
            MaybeReject("anchor");
        }

        if (IsDust(txout, opts.dust_relay_feerate)) {
            if (whichType != TxoutType::ANCHOR && !opts.permitephemeral_send) {
                MaybeReject("dust-nonanchor");
            }
            if (txout.nValue && !opts.permitephemeral_dust) {
                MaybeReject("dust-nonzero");
            }
            ++n_dust;
        } else if (whichType != TxoutType::NULL_DATA) {
            ++n_monetary;
        }

        if (whichType == TxoutType::NULL_DATA) {
            if (opts.reject_tokens) {
                if (txout.scriptPubKey.size() > 2 && txout.scriptPubKey[1] == OP_13) {
                    MaybeReject("tokens-runes");
                }
                if (!tx.vin.empty()) {
                    if (!cntrprty_keystream) cntrprty_keystream = CounterpartyKeystream(tx.vin[0].prevout.hash);
                    if (IsCounterpartyMessage(txout.scriptPubKey, *cntrprty_keystream)) {
                        MaybeReject("tokens-counterparty");
                    }
                }
            }
            nDataOut++;
            continue;
        }
        else if ((whichType == TxoutType::PUBKEY) && (!opts.permit_bare_pubkey)) {
            MaybeReject("bare-pubkey");
        }
        else if ((whichType == TxoutType::MULTISIG) && (!opts.permit_bare_multisig)) {
            MaybeReject("bare-multisig");
        }
        else if (whichType == TxoutType::WITNESS_V0_SCRIPTHASH && opts.reject_tokens && txout.scriptPubKey.IsOLGA(tx.vout.size() - i))  {
            MaybeReject("tokens-olga");
        }
    }

    // Only MAX_DUST_OUTPUTS_PER_TX dust is permitted(on otherwise valid ephemeral dust)
    if (n_dust > MAX_DUST_OUTPUTS_PER_TX) {
        MaybeReject("dust");
    }

    // only one OP_RETURN txout is permitted
    if (nDataOut > 1) {
        MaybeReject("multi-op-return");
    }

    if (!n_monetary) {
        if (nDataOut && !opts.permitbaredatacarrier) {
            MaybeReject("bare-datacarrier");
        }
        if ((!nDataOut) && !opts.permitbareanchor) {
            MaybeReject("bare-anchor");
        }
    }

    return true;
}

/**
 * Check the total number of non-witness sigops across the whole transaction, as per BIP54.
 */
static bool CheckSigopsBIP54(const CTransaction& tx, const CCoinsViewCache& inputs, const kernel::MemPoolOptions& opts)
{
    Assert(!tx.IsCoinBase());

    unsigned int sigops{0};
    for (const auto& txin: tx.vin) {
        const auto& prev_txo{inputs.AccessCoin(txin.prevout).out};

        // Unlike the existing block wide sigop limit which counts sigops present in the block
        // itself (including the scriptPubKey which is not executed until spending later), BIP54
        // counts sigops in the block where they are potentially executed (only).
        // This means sigops in the spent scriptPubKey count toward the limit.
        // `fAccurate` means correctly accounting sigops for CHECKMULTISIGs(VERIFY) with 16 pubkeys
        // or fewer. This method of accounting was introduced by BIP16, and BIP54 reuses it.
        // The GetSigOpCount call on the previous scriptPubKey counts both bare and P2SH sigops.
        sigops += txin.scriptSig.GetSigOpCount(/*fAccurate=*/true);
        sigops += prev_txo.scriptPubKey.GetSigOpCount(txin.scriptSig);

        if (sigops > opts.maxtxlegacysigops) {
            return false;
        }
    }

    return true;
}

/**
 * Check transaction inputs to mitigate two
 * potential denial-of-service attacks:
 *
 * 1. scriptSigs with extra data stuffed into them,
 *    not consumed by scriptPubKey (or P2SH script)
 * 2. P2SH scripts with a crazy number of expensive
 *    CHECKSIG/CHECKMULTISIG operations
 *
 * Why bother? To avoid denial-of-service attacks; an attacker
 * can submit a standard HASH... OP_EQUAL transaction,
 * which will get accepted into blocks. The redemption
 * script can be anything; an attacker could use a very
 * expensive-to-check-upon-redemption script like:
 *   DUP CHECKSIG DROP ... repeated 100 times... OP_1
 *
 * Note that only the non-witness portion of the transaction is checked here.
 *
 * We also check the total number of non-witness sigops across the whole transaction, as per BIP54.
 */
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, const kernel::MemPoolOptions& opts, const std::string& reason_prefix, std::string& out_reason, const ignore_rejects_type& ignore_rejects)
{
    if (tx.IsCoinBase()) {
        return true; // Coinbases don't use vin normally
    }

    if (!CheckSigopsBIP54(tx, mapInputs, opts)) {
        MaybeReject("sigops-toomany-overall");
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxOut& prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        if (prev.scriptPubKey.size() > g_script_size_policy_limit) {
            MaybeReject("script-size");
        }

        std::vector<std::vector<unsigned char> > vSolutions;
        TxoutType whichType = Solver(prev.scriptPubKey, vSolutions);
        if (whichType == TxoutType::NONSTANDARD) {
            MaybeReject("script-unknown");
        } else if (whichType == TxoutType::WITNESS_UNKNOWN) {
            // WITNESS_UNKNOWN failures are typically also caught with a policy
            // flag in the script interpreter, but it can be helpful to catch
            // this type of NONSTANDARD transaction earlier in transaction
            // validation.
            MaybeReject("witness-unknown");
        } else if (whichType == TxoutType::SCRIPTHASH) {
            if (!tx.vin[i].scriptSig.IsPushOnly()) {
                // The only way we got this far, is if the user ignored scriptsig-not-pushonly.
                // However, this case is invalid, and will be caught later on.
                // But for now, we don't want to run the [possibly expensive] script here.
                continue;
            }
            std::vector<std::vector<unsigned char> > stack;
            // convert the scriptSig into a stack, so we can inspect the redeemScript
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SigVersion::BASE))
            {
                // This case is also invalid or a bug
                out_reason = reason_prefix + "scriptsig-failure";
                return false;
            }
            if (stack.empty())
            {
                // Also invalid
                out_reason = reason_prefix + "scriptcheck-missing";
                return false;
            }
            CScript subscript(stack.back().begin(), stack.back().end());
            if (subscript.size() > g_script_size_policy_limit) {
                MaybeReject("scriptcheck-size");
            }
            if (subscript.GetSigOpCount(true) > MAX_P2SH_SIGOPS) {
                MaybeReject("scriptcheck-sigops");
            }
            // Known-shape check for legacy P2SH; witness programs are checked in IsWitnessStandard
            int wver{0};
            std::vector<unsigned char> wprog;
            // Off, this check only logs: skip the analysis unless someone reads the log.
            const bool check_shape{g_reject_unknown_scripts || LogAcceptCategory(BCLog::MEMPOOL, BCLog::Level::Debug)};
            if (check_shape && !subscript.IsWitnessProgram(wver, wprog)) {
                const scriptshape::Analysis shape{scriptshape::Analyze(subscript, scriptshape::Kind::P2SH, {stack.begin(), stack.end() - 1}, g_unproven_field_allowance)};
                if (!shape.known) {
                    if (g_reject_unknown_scripts) {
                        MaybeReject(scriptshape::REJECT_UNKNOWN);
                    } else {
                        LogDebug(BCLog::MEMPOOL, "unknown P2SH redeem script shape in %s:%u: %s\n", tx.GetHash().ToString(), i, HexStr(subscript));
                    }
                } else if (!shape.items_typed && g_reject_unknown_scripts) {
                    MaybeReject(scriptshape::REJECT_ITEM_TYPE);
                }
            }
        }
    }

    return true;
}

/** The known-shape and witness-typing checks for one witness input; `kind` says which script the caller established. */
static bool CheckScriptShape(const CTransaction& tx, unsigned int i, const CScript& prev_spk, scriptshape::Kind kind, const std::string& reason_prefix, std::string& out_reason, const ignore_rejects_type& ignore_rejects)
{
    // Off, this check only logs: skip the analysis unless someone reads the log.
    if (!g_reject_unknown_scripts && !LogAcceptCategory(BCLog::MEMPOOL, BCLog::Level::Debug)) return true;
    const auto revealed{scriptshape::RevealedScript(prev_spk, tx.vin[i])};
    if (!revealed || revealed->kind != kind) return true;
    const scriptshape::Analysis shape{scriptshape::Analyze(revealed->script, revealed->kind, revealed->items, g_unproven_field_allowance)};
    if (!shape.known) {
        if (g_reject_unknown_scripts) {
            MaybeReject(scriptshape::REJECT_UNKNOWN);
        } else {
            LogDebug(BCLog::MEMPOOL, "unknown %s script shape in %s:%u: %s\n", kind == scriptshape::Kind::TAPSCRIPT ? "tapscript" : "P2WSH", tx.GetHash().ToString(), i, HexStr(revealed->script));
        }
    } else if (!shape.items_typed && g_reject_unknown_scripts) {
        MaybeReject(scriptshape::REJECT_ITEM_TYPE);
    }
    return true;
}

bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs, const std::string& reason_prefix, std::string& out_reason, const ignore_rejects_type& ignore_rejects)
{
    if (tx.IsCoinBase())
        return true; // Coinbases are skipped

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        // We don't care if witness for this input is empty, since it must not be bloated.
        // If the script is invalid without witness, it would be caught sooner or later during validation.
        if (tx.vin[i].scriptWitness.IsNull())
            continue;

        const CTxOut &prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        // get the scriptPubKey corresponding to this input:
        CScript prevScript = prev.scriptPubKey;

        // witness stuffing detected
        if (prevScript.IsPayToAnchor()) {
            MaybeReject("anchor-not-empty");
        }

        bool p2sh = false;
        if (prevScript.IsPayToScriptHash()) {
            std::vector <std::vector<unsigned char> > stack;
            // If the scriptPubKey is P2SH, we try to extract the redeemScript casually by converting the scriptSig
            // into a stack. We do not check IsPushOnly nor compare the hash as these will be done later anyway.
            // If the check fails at this stage, we know that this txid must be a bad one.
            if (!EvalScript(stack, tx.vin[i].scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SigVersion::BASE))
            {
                out_reason = reason_prefix + "scriptsig-failure";
                return false;
            }
            if (stack.empty())
            {
                out_reason = reason_prefix + "scriptcheck-missing";
                return false;
            }
            prevScript = CScript(stack.back().begin(), stack.back().end());
            p2sh = true;
        }

        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;

        // Non-witness program must not be associated with any witness
        if (!prevScript.IsWitnessProgram(witnessversion, witnessprogram))
        {
            out_reason = reason_prefix + "nonwitness-input";
            return false;
        }

        if (GetSerializeSize(tx.vin[i].scriptWitness.stack) > g_script_size_policy_limit) {
            MaybeReject("witness-size");
        }

        // Check P2WSH standard limits
        if (witnessversion == 0 && witnessprogram.size() == WITNESS_V0_SCRIPTHASH_SIZE) {
            if (tx.vin[i].scriptWitness.stack.back().size() > MAX_STANDARD_P2WSH_SCRIPT_SIZE)
                MaybeReject("script-size");
            size_t sizeWitnessStack = tx.vin[i].scriptWitness.stack.size() - 1;
            if (sizeWitnessStack > MAX_STANDARD_P2WSH_STACK_ITEMS)
                MaybeReject("stackitem-count");
            for (unsigned int j = 0; j < sizeWitnessStack; j++) {
                if (tx.vin[i].scriptWitness.stack[j].size() > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)
                    MaybeReject("stackitem-size");
            }
            if (!CheckScriptShape(tx, i, prev.scriptPubKey, scriptshape::Kind::P2WSH, reason_prefix, out_reason, ignore_rejects)) return false;
        }

        // Check policy limits for Taproot spends:
        // - MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE limit for stack item size
        // - No annexes
        if (witnessversion == 1 && witnessprogram.size() == WITNESS_V1_TAPROOT_SIZE && !p2sh) {
            // Taproot spend (non-P2SH-wrapped, version 1, witness program size 32; see BIP 341)
            Span stack{tx.vin[i].scriptWitness.stack};
            if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG) {
                // Annexes are nonstandard as long as no semantics are defined for them.
                MaybeReject("taproot-annex");
                // If reject reason is ignored, continue as if the annex wasn't there.
                SpanPopBack(stack);
            }
            if (stack.size() >= 2) {
                // Script path spend (2 or more stack elements after removing optional annex)
                const auto& control_block = SpanPopBack(stack);
                SpanPopBack(stack); // Ignore script
                if (control_block.empty()) {
                    // Empty control block is invalid
                    out_reason = reason_prefix + "taproot-control-missing";
                    return false;
                }
                if ((control_block[0] & TAPROOT_LEAF_MASK) == TAPROOT_LEAF_TAPSCRIPT) {
                    // Leaf version 0xc0 (aka Tapscript, see BIP 342)
                    if (!ignore_rejects.count(reason_prefix + "taproot-stackitem-size")) {
                    for (const auto& item : stack) {
                            if (item.size() > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE) {
                                out_reason = reason_prefix + "taproot-stackitem-size";
                                return false;
                            }
                        }
                    }
                    if (!CheckScriptShape(tx, i, prev.scriptPubKey, scriptshape::Kind::TAPSCRIPT, reason_prefix, out_reason, ignore_rejects)) return false;
                }
            } else if (stack.size() == 1) {
                // Key path spend (1 stack element after removing optional annex)
                // (no policy rules apply)
            } else {
                // 0 stack elements; this is already invalid by consensus rules
                out_reason = reason_prefix + "taproot-witness-missing";
                return false;
            }
        }
    }
    return true;
}

bool SpendsNonAnchorWitnessProg(const CTransaction& tx, const CCoinsViewCache& prevouts)
{
    if (tx.IsCoinBase()) {
        return false;
    }

    int version;
    std::vector<uint8_t> program;
    for (const auto& txin: tx.vin) {
        const auto& prev_spk{prevouts.AccessCoin(txin.prevout).out.scriptPubKey};

        // Note this includes not-yet-defined witness programs.
        if (prev_spk.IsWitnessProgram(version, program) && !prev_spk.IsPayToAnchor(version, program)) {
            return true;
        }

        // For P2SH extract the redeem script and check if it spends a non-Taproot witness program. Note
        // this is fine to call EvalScript (as done in AreInputsStandard/IsWitnessStandard) because this
        // function is only ever called after IsStandardTx, which checks the scriptsig is pushonly.
        if (prev_spk.IsPayToScriptHash()) {
            // If EvalScript fails or results in an empty stack, the transaction is invalid by consensus.
            std::vector <std::vector<uint8_t>> stack;
            if (!EvalScript(stack, txin.scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker{}, SigVersion::BASE)
                || stack.empty()) {
                continue;
            }
            const CScript redeem_script{stack.back().begin(), stack.back().end()};
            if (redeem_script.IsWitnessProgram(version, program)) {
                return true;
            }
        }
    }

    return false;
}

int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost, unsigned int bytes_per_sigop)
{
    return (std::max(nWeight, nSigOpCost * bytes_per_sigop) + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}

int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOpCost, unsigned int bytes_per_sigop)
{
    return GetVirtualTransactionSize(GetTransactionWeight(tx), nSigOpCost, bytes_per_sigop);
}

int64_t GetVirtualTransactionInputSize(const CTxIn& txin, int64_t nSigOpCost, unsigned int bytes_per_sigop)
{
    return GetVirtualTransactionSize(GetTransactionInputWeight(txin), nSigOpCost, bytes_per_sigop);
}

std::pair<CScript, unsigned int> GetScriptForTransactionInput(CScript prevScript, const CTxIn& txin)
{
    bool p2sh = false;
    if (prevScript.IsPayToScriptHash()) {
        std::vector <std::vector<unsigned char> > stack;
        if (!EvalScript(stack, txin.scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SigVersion::BASE)) {
            return std::make_pair(CScript(), 0);
        }
        if (stack.empty()) {
            return std::make_pair(CScript(), 0);
        }
        prevScript = CScript(stack.back().begin(), stack.back().end());
        p2sh = true;
    }

    int witnessversion = 0;
    std::vector<unsigned char> witnessprogram;

    if (!prevScript.IsWitnessProgram(witnessversion, witnessprogram)) {
        // For P2SH, scriptSig is always push-only, so the actual script is only the last stack item
        // For non-P2SH, prevScript is likely the real script, but not part of this transaction, and scriptSig could very well be executable, so return the latter instead
        return std::make_pair(p2sh ? prevScript : txin.scriptSig, WITNESS_SCALE_FACTOR);
    }

    Span stack{txin.scriptWitness.stack};

    if (witnessversion == 0 && witnessprogram.size() == WITNESS_V0_SCRIPTHASH_SIZE) {
        if (stack.empty()) return std::make_pair(CScript(), 0);  // invalid
        auto& script_data = stack.back();
        prevScript = CScript(script_data.begin(), script_data.end());
        return std::make_pair(prevScript, 1);
    }

    if (witnessversion == 1 && witnessprogram.size() == WITNESS_V1_TAPROOT_SIZE && !p2sh) {
        if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG) {
            SpanPopBack(stack);
        }
        if (stack.size() >= 2) {
            SpanPopBack(stack);  // Ignore control block
            prevScript = CScript(stack.back().begin(), stack.back().end());
            return std::make_pair(prevScript, 1);
        }
    }

    return std::make_pair(CScript(), 0);
}

/**
 * Whether to look for dead branches in this input. A witness over the script size
 * limit fails IsWitnessStandard right after, so following its constants would be
 * work spent on a transaction that is rejected anyway.
 */
static bool FollowDeadBranches(const CTxIn& txin)
{
    return ::g_reject_dead_branches && GetSerializeSize(txin.scriptWitness.stack) <= g_script_size_policy_limit;
}

std::pair<size_t, size_t> DatacarrierBytes(const CTransaction& tx, const CCoinsViewCache& view, const std::vector<VerifiedKeys>* verified_keys, std::vector<DatacarrierInputCache>* input_cache, size_t stop_above)
{
    std::pair<size_t, size_t> ret{0, 0};
    // A set per input or none at all. A partial one is not an observation.
    if (verified_keys && verified_keys->size() != tx.vin.size()) verified_keys = nullptr;

    // With no verified keys this is the static count: fill the cache, one entry per input. With verified
    // keys and a cache that matches the inputs, this is the recount: reuse each input's dead-branch count
    // and recompute only its unproven-pubkey part, so the dead-branch scan is not run a second time.
    const bool populate{input_cache && !verified_keys};
    const bool consume{input_cache && verified_keys && input_cache->size() == tx.vin.size()};
    if (populate) {
        input_cache->clear();
        input_cache->reserve(tx.vin.size());
    }

    for (size_t i{0}; i < tx.vin.size(); ++i) {
        const CTxIn& txin = tx.vin[i];
        const CTxOut &utxo = view.AccessCoin(txin.prevout).out;
        auto[script, consensus_weight_per_byte] = GetScriptForTransactionInput(utxo.scriptPubKey, txin);
        // Recount from the verified keys only for an input whose counted script came from the witness:
        // native P2WSH, a tapscript leaf, and P2SH-wrapped P2WSH, which GetScriptForTransactionInput
        // returns with a per-byte weight of 1. The witness-based bypass lives there. A script taken from
        // the scriptSig (legacy P2SH, bare multisig, P2PKH) comes back at WITNESS_SCALE_FACTOR, and keeps
        // the static count unchanged, byte for byte.
        const VerifiedKeys* input_keys{(verified_keys && consensus_weight_per_byte == 1) ? &(*verified_keys)[i] : nullptr};
        std::pair<size_t, size_t> dcb;
        if (populate) {
            bool normal{false};
            dcb = script.DatacarrierBytes(0, &txin.scriptWitness, FollowDeadBranches(txin), /*verified_keys=*/nullptr, &normal);
            input_cache->push_back({dcb.first, dcb.second, normal});
        } else if (consume) {
            const DatacarrierInputCache& c{(*input_cache)[i]};
            if (input_keys && c.normal) {
                // Only the unproven-pubkey part can change with the keys; the dead-branch count cannot,
                // so reuse it and recompute only the unproven part, skipping the dead-branch scan. A
                // per-input empty set is not the same as no observation here (an empty set charges every
                // counted key, nullptr charges none), so an eligible input is always recomputed, never
                // read back from c.first.
                dcb = script.DatacarrierBytesReusing(0, &txin.scriptWitness, input_keys, c.second);
            } else {
                // input_keys is set only for a witness-derived script, so this is either an input with no
                // such script (counted the same with keys or without, i.e. nullptr both times) or one that
                // took an early return the keys cannot change: the static result stands.
                dcb = {c.first, c.second};
            }
        } else {
            dcb = script.DatacarrierBytes(0, &txin.scriptWitness, FollowDeadBranches(txin), input_keys);
        }
        // The script-level count and the field budget both price what no signature proves: charge an input the
        // stricter of the two, never the sum.
        ret.first += std::max(dcb.first, scriptshape::FieldBudgetBytes(utxo.scriptPubKey, txin, input_keys));
        ret.second += dcb.second;
        // The rest can only add, and each input can cost a full script analysis.
        if (ret.first + ret.second > stop_above) return ret;
    }
    if (::g_reject_bpub) ret.second += BPUBBytes(tx);
    for (size_t i{tx.vout.size()}; i; ) {
        const CTxOut& txout = tx.vout[--i];
        const auto dcb = txout.scriptPubKey.DatacarrierBytes(tx.vout.size() - i);
        ret.first += dcb.first;
        ret.second += dcb.second;
    }

    return ret;
}

int32_t CalculateExtraTxWeight(const CTransaction& tx, const CCoinsViewCache& view, const unsigned int weight_per_data_byte)
{
    int64_t mod_weight{0};

    // Add in any extra weight for data bytes
    if (weight_per_data_byte > 1) {
        for (const CTxIn& txin : tx.vin) {
            const CTxOut &utxo = view.AccessCoin(txin.prevout).out;
            auto[script, consensus_weight_per_byte] = GetScriptForTransactionInput(utxo.scriptPubKey, txin);
            if (weight_per_data_byte > consensus_weight_per_byte) {
                const auto dcb = script.DatacarrierBytes(0, &txin.scriptWitness, FollowDeadBranches(txin));
                // Priced as DatacarrierBytes counts it: the stricter of the script-level count and the field budget.
                mod_weight += int64_t(std::max(dcb.first, scriptshape::FieldBudgetBytes(utxo.scriptPubKey, txin)) + dcb.second) * (weight_per_data_byte - consensus_weight_per_byte);
            }
        }
        if (::g_reject_bpub) mod_weight += int64_t(BPUBBytes(tx)) * (weight_per_data_byte - 1);
        if (weight_per_data_byte > WITNESS_SCALE_FACTOR) {
            for (size_t i{tx.vout.size()}; i; ) {
                const CTxOut& txout = tx.vout[--i];
                const auto dcb = txout.scriptPubKey.DatacarrierBytes(tx.vout.size() - i);
                mod_weight += int64_t(dcb.first + dcb.second) * (weight_per_data_byte - WITNESS_SCALE_FACTOR);
            }
        }
    }

    return int32_t(std::min(mod_weight, int64_t{std::numeric_limits<int32_t>::max()}));
}

bool g_reject_bpub{DEFAULT_REJECT_BPUB};

static bool IsBPUBHeader(const std::vector<unsigned char>& head)
{
    if (head.size() < 10) return false;
    if (std::equal(head.begin(), head.begin() + 4, "BPUB")) return head[4] == 1;
    if (head[4] != 4 && head[4] != 5) return false;
    // The body opens with a 44 byte header and fits in a block, and DEFLATE inflates at most
    // 1032 times, so the high half of its 64 bit uncompressed size is always zero.
    const uint32_t body_len{ReadBE32(head.data())};
    return body_len >= 44 && body_len <= MAX_BLOCK_SERIALIZED_SIZE && ReadBE32(head.data() + 6) == 0;
}

size_t BPUBBytes(const CTransaction& tx)
{
    // Spam can be pushed as the keys of a 1-of-N multisig, since nothing checks the other keys
    // once the last one signs. Inputs whose witness ends in such a script with the same last key
    // are joined in input order, taking each key but the last less its first and last bytes, and
    // counted when the result opens with a known spam header. Keys are taken both as pushes of
    // any size but OP_0, with N as any opcode valued 0x50 + N, and as compressed keys with OP_N
    // only, skipping any other input.
    struct Input {
        std::vector<unsigned char> control, head;
        bool compressed_keys;
        size_t bytes;
    };
    std::vector<Input> inputs;
    std::vector<unsigned char> push_data;
    for (const CTxIn& txin : tx.vin) {
        const auto& stack{txin.scriptWitness.stack};
        if (stack.size() < 2) continue;
        const CScript script(stack.back().begin(), stack.back().end());
        CScript::const_iterator it{script.begin()};
        opcodetype opcode;
        if (!script.GetOp(it, opcode) || opcode != OP_1) continue;
        Input input{{}, {}, true, script.size()};
        size_t keys{0};
        bool parsed;
        while ((parsed = script.GetOp(it, opcode, push_data)) && opcode > OP_0 && opcode <= OP_PUSHDATA4) {
            if (keys++ && input.head.size() < 10 && input.control.size() > 2) {
                input.head.insert(input.head.end(), input.control.begin() + 1, input.control.begin() + 1 + std::min(10 - input.head.size(), input.control.size() - 2));
            }
            input.compressed_keys &= push_data.size() == CPubKey::COMPRESSED_SIZE;
            input.control.swap(push_data);
        }
        if (!parsed || keys < 2 || static_cast<size_t>(opcode) != 0x50 + keys) continue;
        input.compressed_keys &= keys <= 16;
        if (!script.GetOp(it, opcode) || opcode != OP_CHECKMULTISIG || it != script.end()) continue;
        inputs.push_back(std::move(input));
    }

    std::stable_sort(inputs.begin(), inputs.end(), [](const Input& a, const Input& b) { return a.control < b.control; });
    size_t bytes{0};
    for (auto stream{inputs.begin()}; stream != inputs.end();) {
        const auto end{std::find_if(stream, inputs.end(), [&](const Input& input) { return input.control != stream->control; })};
        std::vector<unsigned char> head, compressed_head;
        size_t stream_bytes{0};
        for (auto input{stream}; input != end; ++input) {
            if (head.size() < 10) head.insert(head.end(), input->head.begin(), input->head.end());
            if (input->compressed_keys && compressed_head.size() < 10) {
                compressed_head.insert(compressed_head.end(), input->head.begin(), input->head.end());
            }
            stream_bytes += input->bytes;
        }
        if (IsBPUBHeader(head) || IsBPUBHeader(compressed_head)) bytes += stream_bytes;
        stream = end;
    }
    return bytes;
}
