#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the known-shape policy for revealed input scripts (-rejectunknowninputscripts) and the unproven field budget.

Nodes 0 and 2 turn the policy on (it is off by default). Node 1 leaves it off and logs what it would have refused, so
its verdicts are those of the existing rules. Node 2 has the
field allowance raised past #422's 10. There the bpub reveal passes the budget, but #422's unproven-key count still
refuses it: an input is charged the stricter of the two.
"""
from hashlib import sha256

from test_framework.key import ECKey, compute_xonly_pubkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_0,
    OP_1,
    OP_2,
    OP_3,
    OP_CHECKMULTISIG,
    OP_CHECKSEQUENCEVERIFY,
    OP_ADD,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_FROMALTSTACK,
    OP_HASH160,
    OP_IF,
    OP_IFDUP,
    OP_NOTIF,
    OP_NUMEQUAL,
    OP_RIPEMD160,
    OP_SHA256,
    OP_SIZE,
    OP_SWAP,
    OP_TOALTSTACK,
    SIGHASH_ALL,
    SIGHASH_DEFAULT,
    LegacySignatureHash,
    SegwitV0SignatureHash,
    TaprootSignatureHash,
    hash160,
    ripemd160,
    taproot_construct,
)
from test_framework.script_util import script_to_p2sh_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

FUND = 100_000
FEE = 20_000
UNKNOWN = "bad-witness-script-unknown"
EXCEEDED = "txn-datacarrier-exceeded"
LOWFEE = "min relay fee not met"


def fake_key(i):
    """A key-shaped 33-byte push that no signature will ever prove."""
    return bytes([0x02 + (i & 1)]) + bytes([i & 0xff]) * 32


def new_key(compressed=True):
    k = ECKey()
    k.generate(compressed=compressed)
    return k


class ScriptWhitelistTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        # The shape policy is off by default, and the framework's -corepolicy soft-sets the datacarrier count off;
        # set both explicitly. Node 1 leaves the shape policy off, so its verdicts are those of the existing rules.
        knots = ["-datacarrierfullcount=1", "-acceptnonstddatacarrier=0", "-datacarriersize=83", "-datacarriercost=1"]
        self.extra_args = [
            knots + ["-rejectunknowninputscripts=1"],
            knots + ["-rejectunknowninputscripts=0", "-debug=mempool"],
            knots + ["-rejectunknowninputscripts=1", "-unprovenfieldallowance=14"],
        ]

    def fund(self, spk, n=1, mature=1):
        outs = [self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=spk, amount=FUND) for _ in range(n)]
        self.generate(self.wallet, mature)
        return outs

    def spend(self, outs, spk_out, sequence=0, fee=FEE):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(o["txid"], 16), o["sent_vout"]), nSequence=sequence) for o in outs]
        tx.vout = [CTxOut(FUND * len(outs) - fee * len(outs), spk_out)]
        tx.wit.vtxinwit = [CTxInWitness() for _ in outs]
        return tx

    def check(self, label, tx, expect):
        """expect: one entry per node, None for accepted or the reject reason."""
        tx_hex = tx.serialize().hex()
        for node, exp in zip(self.nodes, expect):
            res = node.testmempoolaccept([tx_hex])[0]
            if exp is None:
                assert res["allowed"], (label, node.index, res)
            else:
                assert not res["allowed"], (label, node.index, res)
                assert_equal(res["reject-reason"], exp)
        self.log.info(f"{label}: {['accept' if e is None else e for e in expect]}")

    def p2wsh_tx(self, script, witness_items, n=1, sequence=0, mature=1, fee=FEE):
        """Spend n P2WSH outputs of `script`; witness_items(sighash) returns the items below the script."""
        spk = script_to_p2wsh_script(script)
        outs = self.fund(spk, n, mature)
        tx = self.spend(outs, spk, sequence, fee)
        for i in range(n):
            sighash = SegwitV0SignatureHash(script, tx, i, SIGHASH_ALL, FUND)
            tx.wit.vtxinwit[i].scriptWitness.stack = witness_items(sighash) + [bytes(script)]
        return tx

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 120)
        k1, k2, k3 = new_key(), new_key(), new_key()
        pk1, pk2, pk3 = (k.get_pubkey().get_bytes() for k in (k1, k2, k3))

        def ecdsa(key, sighash):
            return key.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])

        self.log.info("Sane miniscript: a 2-of-3 P2WSH relays everywhere")
        multisig23 = CScript([OP_2, pk1, pk2, pk3, OP_3, OP_CHECKMULTISIG])
        self.check("2-of-3", self.p2wsh_tx(multisig23, lambda h: [b"", ecdsa(k1, h), ecdsa(k2, h)]), [None, None, None])

        self.log.info("BOLT-3 to_local, revocation path")
        to_local = CScript([OP_IF, pk1, OP_ELSE, 144, OP_CHECKSEQUENCEVERIFY, OP_DROP, pk2, OP_ENDIF, OP_CHECKSIG])
        self.check("to_local", self.p2wsh_tx(to_local, lambda h: [ecdsa(k1, h), b"\x01"]), [None, None, None])

        self.log.info("BOLT-3 anchor swept by anyone after 16 blocks: not sane miniscript, a template")
        anchor = CScript([pk1, OP_CHECKSIG, OP_IFDUP, OP_NOTIF, 16, OP_CHECKSEQUENCEVERIFY, OP_ENDIF])
        self.check("anchor sweep", self.p2wsh_tx(anchor, lambda h: [b""], sequence=16, mature=16), [None, None, None])

        self.log.info("Ark (Bark) unilateral exit leaf: timelock first, then the key")
        internal = new_key()
        leafkey = new_key()
        leaf_x = compute_xonly_pubkey(leafkey.get_bytes())[0]
        exit_script = CScript([2, OP_CHECKSEQUENCEVERIFY, OP_DROP, leaf_x, OP_CHECKSIG])
        tap = taproot_construct(compute_xonly_pubkey(internal.get_bytes())[0], [("exit", exit_script)])
        outs = self.fund(tap.scriptPubKey, mature=2)
        tx = self.spend(outs, tap.scriptPubKey, sequence=2)
        sighash = TaprootSignatureHash(tx, [CTxOut(FUND, tap.scriptPubKey)], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=exit_script)
        control = bytes([LEAF_VERSION_TAPSCRIPT + tap.negflag]) + tap.internal_pubkey + tap.leaves["exit"].merklebranch
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(leafkey.get_bytes(), sighash), bytes(exit_script), control]
        self.check("ark exit leaf", tx, [None, None, None])

        self.log.info("LND taproot channel leaves: anchor (a bare timelock), to_local delay, HTLC success")
        def tapleaf_tx(script, items, sequence=0, mature=1):
            tapi = taproot_construct(compute_xonly_pubkey(internal.get_bytes())[0], [("leaf", script)])
            outs = self.fund(tapi.scriptPubKey, mature=mature)
            tx = self.spend(outs, tapi.scriptPubKey, sequence=sequence)
            sighash = TaprootSignatureHash(tx, [CTxOut(FUND, tapi.scriptPubKey)], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=script)
            ctrl = bytes([LEAF_VERSION_TAPSCRIPT + tapi.negflag]) + tapi.internal_pubkey + tapi.leaves["leaf"].merklebranch
            tx.wit.vtxinwit[0].scriptWitness.stack = items(sighash) + [bytes(script), ctrl]
            return tx
        ln_anchor = CScript([16, OP_CHECKSEQUENCEVERIFY])
        self.check("LND taproot anchor sweep", tapleaf_tx(ln_anchor, lambda h: [], sequence=16, mature=16), [None, None, None])
        ln_delay = CScript([leaf_x, OP_CHECKSIGVERIFY, 2, OP_CHECKSEQUENCEVERIFY])
        self.check("LND taproot to_local delay", tapleaf_tx(ln_delay, lambda h: [sign_schnorr(leafkey.get_bytes(), h)], sequence=2, mature=2), [None, None, None])
        preimage = b"\x42" * 32
        ln_success = CScript([OP_SIZE, 32, OP_EQUALVERIFY, OP_HASH160, hash160(preimage), OP_EQUALVERIFY, leaf_x, OP_CHECKSIGVERIFY, 1, OP_CHECKSEQUENCEVERIFY])
        self.check("LND taproot HTLC success", tapleaf_tx(ln_success, lambda h: [sign_schnorr(leafkey.get_bytes(), h), preimage], sequence=1), [None, None, None])

        self.log.info("Legacy P2SH 2-of-3 with an uncompressed key")
        ku = new_key(compressed=False)
        redeem = CScript([OP_2, pk1, ku.get_pubkey().get_bytes(), pk3, OP_3, OP_CHECKMULTISIG])
        p2sh = script_to_p2sh_script(redeem)
        outs = self.fund(p2sh)
        tx = self.spend(outs, p2sh)
        sighash, _ = LegacySignatureHash(redeem, tx, 0, SIGHASH_ALL)
        tx.vin[0].scriptSig = CScript([OP_0, ecdsa(k1, sighash), ecdsa(ku, sighash), bytes(redeem)])
        self.check("legacy 2-of-3 uncompressed", tx, [None, None, None])

        self.log.info("The bpub reveal: 1-of-15 is sane miniscript, refused on every node by the budget or #422's count of 14 unproven keys")
        one_of_15 = CScript([OP_1] + [fake_key(i) for i in range(14)] + [pk1, 15, OP_CHECKMULTISIG])
        # node 2's budget charges nothing at allowance 14, but #422 charges (15 - 1 - 10) * 33 = 132 bytes
        self.check("1-of-15", self.p2wsh_tx(one_of_15, lambda h: [b"", ecdsa(k1, h)]), [EXCEEDED, EXCEEDED, EXCEEDED])
        one_of_6 = CScript([OP_1] + [fake_key(i) for i in range(5)] + [pk1, 6, OP_CHECKMULTISIG])
        self.check("1-of-6 (at the allowance)", self.p2wsh_tx(one_of_6, lambda h: [b"", ecdsa(k1, h)]), [None, None, None])
        one_of_7 = CScript([OP_1] + [fake_key(i) for i in range(6)] + [pk1, 7, OP_CHECKMULTISIG])
        self.check("1-of-7, one input (33 bytes)", self.p2wsh_tx(one_of_7, lambda h: [b"", ecdsa(k1, h)]), [None, None, None])
        self.check("1-of-7, three inputs (99 bytes)", self.p2wsh_tx(one_of_7, lambda h: [b"", ecdsa(k1, h)], n=3), [EXCEEDED, None, None])

        self.log.info("bpub's dummy-push fallback: dropped items and a dead branch are not a known shape")
        fallback = CScript([OP_DROP] * 13 + [OP_1] + [fake_key(i) for i in range(14)] + [pk1, 15, OP_CHECKMULTISIG, OP_IF, OP_1, OP_ELSE] + [OP_CHECKSIG] * 13 + [OP_ENDIF])
        dummies = [bytes([0x30]) + bytes(64) for _ in range(13)]
        # with the shape check off (node 1), #422/#470's unproven-key count still refuses it: only one of its 15 keys signs
        self.check("dummy-push fallback", self.p2wsh_tx(fallback, lambda h: [b"", ecdsa(k1, h)] + dummies), [UNKNOWN, EXCEEDED, UNKNOWN])

        self.log.info("An unknown shape relays where the policy is off (node 1)")
        # BIP 199 HTLC with RIPEMD160, not on the list
        secret = b"\x24" * 32
        htlc = CScript([OP_IF, OP_RIPEMD160, ripemd160(secret), OP_EQUALVERIFY, OP_DUP, OP_HASH160, hash160(pk1), OP_ELSE, 10,
                        OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_DUP, OP_HASH160, hash160(pk2), OP_ENDIF, OP_EQUALVERIFY, OP_CHECKSIG])
        self.check("BIP 199 RIPEMD160 HTLC claim", self.p2wsh_tx(htlc, lambda h: [ecdsa(k1, h), pk1, secret, b"\x01"]), [UNKNOWN, None, UNKNOWN])
        # ten fake keys behind a dropped item: #422 lets ten unproven keys through, so with the policy off it relays
        ten_fakes = CScript([OP_DROP, OP_1] + [fake_key(i) for i in range(10)] + [pk1, 11, OP_CHECKMULTISIG])
        self.check("unknown 1-of-11 carrier", self.p2wsh_tx(ten_fakes, lambda h: [b"", ecdsa(k1, h), b"\x01"]), [UNKNOWN, None, UNKNOWN])

        self.log.info("A fee under the min relay fee is refused before the input scripts are analyzed")
        free = self.p2wsh_tx(ten_fakes, lambda h: [b"", ecdsa(k1, h), b"\x01"], fee=0)
        self.check("unknown 1-of-11 carrier, no fee", free, [LOWFEE, LOWFEE, LOWFEE])
        # a fee delta lifts the early check as it does the later one, and the scripts are then analyzed
        free.rehash()
        for node in self.nodes:
            node.prioritisetransaction(free.hash, 0, FEE)
        self.check("unknown 1-of-11 carrier, no fee, prioritised", free, [UNKNOWN, None, UNKNOWN])
        # a stored delta can be as large as an amount gets: added to a fee it must saturate, not wrap around.
        # Nodes 0 and 2 get the delta and still reach the shape check; they refuse there, so the fee goes no further.
        paid = self.p2wsh_tx(ten_fakes, lambda h: [b"", ecdsa(k1, h), b"\x01"])
        paid.rehash()
        for node in (self.nodes[0], self.nodes[2]):
            node.prioritisetransaction(paid.hash, 0, 2**63 - 1 - FEE // 2)
        self.check("unknown 1-of-11 carrier, largest fee delta", paid, [UNKNOWN, None, UNKNOWN])

        self.log.info("A dead branch holding data: refused as unknown; node 1 relays it and logs the shape")
        dead = CScript([OP_1, OP_NOTIF, b"\xaa" * 80, OP_ENDIF, OP_1])
        tx = self.p2wsh_tx(dead, lambda h: [])
        with self.nodes[1].assert_debug_log(expected_msgs=["unknown P2WSH script shape"]):
            self.check("dead-branch data", tx, [UNKNOWN, None, UNKNOWN])

        self.log.info("64-byte items are not signatures in P2WSH: a hash chain satisfied with them pays for its bytes")
        pre = [bytes([i + 1]) * 64 for i in range(17)]
        chain = CScript(sum([[OP_HASH160, hash160(pre[16 - i]), OP_EQUALVERIFY] for i in range(17)], []) + [pk1, OP_CHECKSIG])
        self.check("HASH160 chain, 64-byte preimages", self.p2wsh_tx(chain, lambda h: [ecdsa(k1, h)] + pre), [EXCEEDED, None, EXCEEDED])

        self.log.info("65-byte pushes are not keys in P2WSH: a PowPeg layout with uncompressed slots is unknown there")
        junk65 = [b"\x04" + bytes([i + 1]) * 64 for i in range(15)]
        powpeg = CScript([OP_NOTIF, OP_1] + junk65 + [pk1, 16, OP_CHECKMULTISIG, OP_ELSE, 100, OP_CHECKSEQUENCEVERIFY, OP_DROP, OP_1, pk1, OP_1, OP_CHECKMULTISIG, OP_ENDIF])
        # rc1's unproven-key count refuses it first, on every node: in a witness script a 65-byte multisig slot is an odd push,
        # counted as data in full, and the datacarrier count runs before the shape check
        self.check("PowPeg layout in P2WSH, 65-byte slots", self.p2wsh_tx(powpeg, lambda h: [b"", ecdsa(k1, h), b""]), [EXCEEDED, EXCEEDED, EXCEEDED])

        self.log.info("Only an item that verified is a signature: eight preimages hashed before a 1-of-9 of one key")
        # The hash checks consume 64-byte preimages, which are signature-shaped in tapscript, and the script can check nine
        # signatures. Crediting every item of that shape, because the key that signed is named nine times, would prove
        # every preimage as a signature and count none of it: with nine different keys, the same spend counts 716
        # bytes. The spend is real: one valid signature.
        pres = [bytes([i + 1]) * 64 for i in range(8)]
        hash_checks = sum([[OP_HASH160, hash160(p), OP_EQUALVERIFY] for p in pres], [])

        def multi_a(keys):
            return sum([[k, OP_CHECKSIG if i == 0 else OP_CHECKSIGADD] for i, k in enumerate(keys)], []) + [1, OP_NUMEQUAL]
        # the stack, top first: the preimages for the hash checks, then the signature of the first key, then eight empty slots
        def tap_items(h):
            return [b""] * 8 + [sign_schnorr(leafkey.get_bytes(), h)] + pres[::-1]
        repeated = CScript(hash_checks + multi_a([leaf_x] * 9))
        self.check("1-of-9 multi_a of one key behind eight hash checks", tapleaf_tx(repeated, tap_items), [EXCEEDED, None, EXCEEDED])
        distinct = CScript(hash_checks + multi_a([leaf_x] + [compute_xonly_pubkey(new_key().get_bytes())[0] for _ in range(8)]))
        self.check("the same with nine different keys", tapleaf_tx(distinct, tap_items), [EXCEEDED, None, EXCEEDED])
        # the P2WSH form: a thresh of one key, with DER-shaped preimages
        pres_der = [bytes([0x30, 68, 0x02]) + bytes([i + 1]) * 68 for i in range(8)]
        thresh = CScript(sum([[OP_HASH160, hash160(p), OP_EQUALVERIFY] for p in pres_der], []) + [pk1, OP_CHECKSIG]
                         + sum([[OP_SWAP, pk1, OP_CHECKSIG, OP_ADD] for _ in range(8)], []) + [1, OP_EQUAL])
        self.check("thresh(1) of one key behind eight hash checks, P2WSH",
                   self.p2wsh_tx(thresh, lambda h: [b""] * 8 + [ecdsa(k1, h)] + pres_der[::-1]), [EXCEEDED, None, EXCEEDED])
        # the key the witness supplies to be hashed, nine times over: pkh checks of one key
        pkh = hash160(pk1)
        pkh9 = CScript(sum([[OP_HASH160, hash160(p), OP_EQUALVERIFY] for p in pres_der], [])
                       + sum([([OP_TOALTSTACK] if i else []) + [OP_DUP, OP_HASH160, pkh, OP_EQUALVERIFY, OP_CHECKSIG] + ([OP_FROMALTSTACK, OP_ADD] if i else []) for i in range(9)], [])
                       + [1, OP_EQUAL])
        self.check("nine pkh checks of one key behind eight hash checks, P2WSH",
                   self.p2wsh_tx(pkh9, lambda h: sum([[b"", pk1] for _ in range(8)], []) + [ecdsa(k1, h), pk1] + pres_der[::-1]), [EXCEEDED, None, EXCEEDED])
        # honest spends that name one key several times are unaffected: the same signature checked again and again, and
        # the same key signing with two different sighash types
        twice = CScript([leaf_x, OP_CHECKSIGVERIFY, leaf_x, OP_CHECKSIG])
        self.check("a key named twice, one signature twice", tapleaf_tx(twice, lambda h: [sign_schnorr(leafkey.get_bytes(), h)] * 2), [None, None, None])
        self.check("a key named twice, two signature items", tapleaf_tx(twice, lambda h: [sign_schnorr(leafkey.get_bytes(), h), sign_schnorr(leafkey.get_bytes(), h)]), [None, None, None])

        self.log.info("IF <hash check> 1 ELSE <key> CHECKSIG: the key branch is spent with a signature, the hash branch holds at most a 32-byte preimage")
        secret32 = b"S" * 32
        key_or_hash = CScript([OP_IF, OP_SHA256, sha256(secret32).digest(), OP_EQUALVERIFY, OP_1, OP_ELSE, pk1, OP_CHECKSIG, OP_ENDIF])
        self.check("key branch", self.p2wsh_tx(key_or_hash, lambda h: [ecdsa(k1, h), b""]), [None, None, None])
        self.check("key branch, two inputs", self.p2wsh_tx(key_or_hash, lambda h: [ecdsa(k1, h), b""], n=2), [None, None, None])
        self.check("hash branch, 32-byte preimage", self.p2wsh_tx(key_or_hash, lambda h: [secret32, b""]), [None, None, None])
        secret40 = b"T" * 40
        key_or_hash40 = CScript([OP_IF, OP_SHA256, sha256(secret40).digest(), OP_EQUALVERIFY, OP_1, OP_ELSE, pk1, OP_CHECKSIG, OP_ENDIF])
        self.check("hash branch, 40-byte preimage", self.p2wsh_tx(key_or_hash40, lambda h: [secret40, b""]), [UNKNOWN, None, UNKNOWN])
        self.check("the same script, key branch", self.p2wsh_tx(key_or_hash40, lambda h: [ecdsa(k1, h), b""]), [None, None, None])

        self.log.info("Tagged 2-of-2 leaf: the 66-byte tag is counted as datacarrier bytes")
        ka, kb = new_key(), new_key()
        xa, xb = (compute_xonly_pubkey(k.get_bytes())[0] for k in (ka, kb))
        tagged = CScript([xa, OP_CHECKSIGVERIFY, xb, OP_CHECKSIGVERIFY, b"a" * 64 + b":0"])
        tap2 = taproot_construct(compute_xonly_pubkey(internal.get_bytes())[0], [("tag", tagged)])
        control2 = bytes([LEAF_VERSION_TAPSCRIPT + tap2.negflag]) + tap2.internal_pubkey + tap2.leaves["tag"].merklebranch
        for n, expect in ((1, [None, None, None]), (2, [EXCEEDED, None, EXCEEDED])):
            outs = self.fund(tap2.scriptPubKey, n)
            tx = self.spend(outs, tap2.scriptPubKey)
            spent = [CTxOut(FUND, tap2.scriptPubKey)] * n
            for i in range(n):
                sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, i, scriptpath=True, leaf_script=tagged)
                tx.wit.vtxinwit[i].scriptWitness.stack = [sign_schnorr(kb.get_bytes(), sighash), sign_schnorr(ka.get_bytes(), sighash), bytes(tagged), control2]
            self.check(f"tagged 2-of-2, {n} input(s)", tx, expect)

        self.log.info("The allowance is a regular option and is checked at startup")
        self.stop_node(0)
        self.nodes[0].assert_start_raises_init_error(["-unprovenfieldallowance=-1"], "Error: unprovenfieldallowance cannot be negative")


if __name__ == "__main__":
    ScriptWhitelistTest(__file__).main()
