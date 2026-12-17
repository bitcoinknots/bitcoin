#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that the swap and HTLC layouts in use on the network relay with the shape policy on, on both spend paths.

Node 0 runs the Knots defaults past the fork with RDTS in force (-corepolicy=0 undoes the framework's -corepolicy), with
the shape policy on (-rejectunknowninputscripts=1; it is off by default).
Node 1 allows no keys or hashes that nothing proves, node 2 has the shape policy off.
Every spend is valid: real signatures, timelocks met, preimages that hash to the script's hashes. The layouts are

- the Boltz-form swap with a SHA256 preimage: SIZE 32 EQUAL IF SHA256 <h> EQUALVERIFY <key> ELSE DROP <n> CLTV DROP <key>
  ENDIF CHECKSIG (mainnet 0a15095b35b9, 976a14b5739e, 3283ec393b83), P2WSH and P2SH;
- the TUCK layout: TUCK CHECKSIGVERIFY HASH160 DUP <h> EQUAL IF DROP <n> CLTV ELSE <h> EQUALVERIFY HASH160 <h> EQUAL ENDIF
  (mainnet 111bc4efd991, P2SH), also as P2WSH;
- the BIP 199 HTLC with a SHA256 or HASH160 preimage and a CLTV or CSV refund, P2WSH and P2SH;
- the HTLC with one CHECKSIG for both paths and a size-checked SHA256 preimage: IF SIZE 32 EQUALVERIFY SHA256 <h>
  EQUALVERIFY <key> ELSE <n> CLTV DROP <key> ENDIF CHECKSIG (mainnet blocks 984642 to 984864), P2WSH and P2SH.

The field budget still applies to them as to every known shape: node 1 has no allowance for keys and hashes that nothing
proves, which three swaps in one transaction exceed, and a long preimage is charged past the free witness bytes. A layout
that is not on the list stays refused with the policy on.
"""
from random import randbytes

from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    LegacySignatureHash,
    OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_EQUALVERIFY,
    OP_HASH160,
    OP_IF,
    OP_NOP,
    OP_SHA256,
    OP_SIZE,
    OP_TRUE,
    OP_TUCK,
    SIGHASH_ALL,
    SegwitV0SignatureHash,
    hash160,
    sha256,
)
from test_framework.script_util import script_to_p2sh_script, script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

FUND = 100_000
FEE = 5_000
FORK_HEIGHT = 100
LOCKTIME = 200   # an absolute height the chain is long past
SEQUENCE_LOCK = 2
EXCEEDED = "txn-datacarrier-exceeded"
UNKNOWN = "bad-witness-script-unknown"
NODE_ARGS = ["-corepolicy=0", "-rejectunknowninputscripts=1", f"-testactivationheight=blake2b@{FORK_HEIGHT}", "-rdtsexpiry=2000000000", "-acceptnonstdtxn=0"]


def new_key():
    k = ECKey()
    k.generate()
    return k


def pub(k):
    return k.get_pubkey().get_bytes()


class Layout:
    """One layout: its script, and for each spend path the items it takes (signing keys by name) and the timelock."""

    def __init__(self, name, script, paths):
        self.name = name
        self.script = script
        self.paths = paths  # {"claim": (items, locktime, sequence), "refund": (...)}; an item is bytes, int, or a signing key


class SwapHtlcTemplatesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.extra_args = [NODE_ARGS, NODE_ARGS + ["-unprovenfieldallowance=0"], NODE_ARGS + ["-rejectunknowninputscripts=0"]]

    def layouts(self):
        out = []
        pre = randbytes(32)
        # Boltz-form swap, SHA256 preimage
        claim_key, refund_key = new_key(), new_key()
        swap = CScript([OP_SIZE, 32, OP_EQUAL, OP_IF, OP_SHA256, sha256(pre), OP_EQUALVERIFY, pub(claim_key), OP_ELSE, OP_DROP, LOCKTIME,
                        OP_CHECKLOCKTIMEVERIFY, OP_DROP, pub(refund_key), OP_ENDIF, OP_CHECKSIG])
        out.append(Layout("Boltz-form swap, SHA256", swap, {
            "claim": ([claim_key, pre], 0, 0xffffffff),
            "refund": ([refund_key, 0], LOCKTIME, 0xfffffffe),
        }))
        # TUCK layout
        c, d = new_key(), new_key()
        pre2 = randbytes(32)
        tuck = CScript([OP_TUCK, OP_CHECKSIGVERIFY, OP_HASH160, OP_DUP, hash160(pub(c)), OP_EQUAL, OP_IF, OP_DROP, LOCKTIME, OP_CHECKLOCKTIMEVERIFY,
                        OP_ELSE, hash160(pub(d)), OP_EQUALVERIFY, OP_HASH160, hash160(pre2), OP_EQUAL, OP_ENDIF])
        out.append(Layout("TUCK swap", tuck, {
            "claim": ([pre2, d, ("key", d)], 0, 0xffffffff),
            "refund": ([c, ("key", c)], LOCKTIME, 0xfffffffe),
        }))
        # BIP 199 HTLCs
        a, b = new_key(), new_key()
        pre3 = randbytes(32)
        for hname, hop, digest in (("SHA256", OP_SHA256, sha256(pre3)), ("HASH160", OP_HASH160, hash160(pre3))):
            for lname, lop, n, refund_sequence, refund_locktime in (("CLTV", OP_CHECKLOCKTIMEVERIFY, LOCKTIME, 0xfffffffe, LOCKTIME),
                                                                    ("CSV", OP_CHECKSEQUENCEVERIFY, SEQUENCE_LOCK, SEQUENCE_LOCK, 0)):
                s = CScript([OP_IF, hop, digest, OP_EQUALVERIFY, OP_DUP, OP_HASH160, hash160(pub(a)), OP_ELSE, n, lop, OP_DROP, OP_DUP, OP_HASH160,
                             hash160(pub(b)), OP_ENDIF, OP_EQUALVERIFY, OP_CHECKSIG])
                out.append(Layout(f"BIP 199 HTLC, {hname}, {lname}", s, {
                    "claim": ([a, ("key", a), pre3, 1], 0, 0xffffffff),
                    "refund": ([b, ("key", b), 0], refund_locktime, refund_sequence),
                }))
        # HTLC with a shared CHECKSIG and a size-checked SHA256 preimage
        e, f = new_key(), new_key()
        pre4 = randbytes(32)
        size_htlc = CScript([OP_IF, OP_SIZE, 32, OP_EQUALVERIFY, OP_SHA256, sha256(pre4), OP_EQUALVERIFY, pub(e), OP_ELSE, LOCKTIME,
                             OP_CHECKLOCKTIMEVERIFY, OP_DROP, pub(f), OP_ENDIF, OP_CHECKSIG])
        out.append(Layout("shared-CHECKSIG HTLC, SIZE 32, SHA256, CLTV", size_htlc, {
            "claim": ([e, pre4, 1], 0, 0xffffffff),
            "refund": ([f, 0], LOCKTIME, 0xfffffffe),
        }))
        return out

    def spend_tx(self, outs, locktime, sequence):
        tx = CTransaction()
        tx.version = 2
        tx.nLockTime = locktime
        tx.vin = [CTxIn(COutPoint(int(o["txid"], 16), o["sent_vout"]), nSequence=sequence) for o in outs]
        tx.vout = [CTxOut(FUND * len(outs) - FEE * len(outs), script_to_p2wsh_script(CScript([OP_TRUE])))]
        tx.wit.vtxinwit = [CTxInWitness() for _ in outs]
        return tx

    def sign(self, tx, idx, script, kind, items):
        """Fill input idx: the first signing key in `items` signs, ("key", k) is k's public key."""
        stack = []
        signer = None
        for it in items:
            if isinstance(it, ECKey):
                signer = it
                stack.append(None)  # the signature, once the script is final
            elif isinstance(it, tuple):
                stack.append(pub(it[1]))
            else:
                stack.append(it)
        if kind == "p2wsh":
            sighash = SegwitV0SignatureHash(script, tx, idx, SIGHASH_ALL, FUND)
        else:
            sighash = LegacySignatureHash(script, tx, idx, SIGHASH_ALL)[0]
        sig = signer.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])
        stack = [sig if x is None else x for x in stack]
        if kind == "p2wsh":
            # a selector is the number in the scriptSig and the item of that value in a witness
            stack = [(bytes([x]) if x else b"") if isinstance(x, int) else x for x in stack]
            tx.wit.vtxinwit[idx].scriptWitness.stack = stack + [bytes(script)]
        else:
            tx.vin[idx].scriptSig = CScript(stack + [bytes(script)])

    def fund(self, spk, n):
        outs = [self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=spk, amount=FUND) for _ in range(n)]
        return outs

    def verdict(self, node, tx):
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        return "accepted" if res["allowed"] else res["reject-reason"]

    def run_test(self):
        self.wallet = MiniWallet(self.nodes[0])
        self.generate(self.wallet, 310)
        layouts = self.layouts()

        # fund one output per layout, kind and path, and a batch of three of the Boltz-form swap and the TUCK layout
        todo = []
        for lay in layouts:
            for kind in ("p2wsh", "p2sh"):
                spk = script_to_p2wsh_script(lay.script) if kind == "p2wsh" else script_to_p2sh_script(lay.script)
                for path in ("claim", "refund"):
                    todo.append((lay, kind, path, spk, self.fund(spk, 1)))
        batches = []
        for lay in (layouts[0], layouts[1]):
            spk = script_to_p2wsh_script(lay.script)
            batches.append((lay, spk, self.fund(spk, 3)))
        self.generate(self.wallet, SEQUENCE_LOCK + 1)

        self.log.info("Every layout, on both spend paths, P2WSH and P2SH, relays with the shape policy on")
        for lay, kind, path, spk, outs in todo:
            items, locktime, sequence = lay.paths[path]
            tx = self.spend_tx(outs, locktime, sequence)
            self.sign(tx, 0, lay.script, kind, items)
            assert_equal(self.verdict(self.nodes[0], tx), "accepted")
            self.log.info(f"{lay.name}, {kind}, {path}: accepted")

        self.log.info("The field budget applies as to any known shape: unsigned keys count against the allowance")
        # three swaps claimed in one transaction leave one key each unproven: free up to the allowance of 5, 33 bytes
        # each with none, past the 83 bytes a transaction may carry
        for lay, spk, outs in batches[:1]:
            items, locktime, sequence = lay.paths["claim"]
            tx = self.spend_tx(outs, locktime, sequence)
            for i in range(3):
                self.sign(tx, i, lay.script, "p2wsh", items)
            assert_equal(self.verdict(self.nodes[0], tx), "accepted")
            assert_equal(self.verdict(self.nodes[1], tx), EXCEEDED)
            self.log.info(f"{lay.name}: three claims in one transaction relay on node 0 and exceed the datacarrier limit with no allowance")

        self.log.info("A near miss of a listed layout is refused with the shape policy on, and relayed with it off")
        # the Boltz-form swap with a NOP before the CHECKSIG: not a template, so an unknown shape
        pre = randbytes(32)
        ck, rk = new_key(), new_key()
        near_miss = CScript([OP_SIZE, 32, OP_EQUAL, OP_IF, OP_SHA256, sha256(pre), OP_EQUALVERIFY, pub(ck), OP_ELSE, OP_DROP, LOCKTIME,
                             OP_CHECKLOCKTIMEVERIFY, OP_DROP, pub(rk), OP_ENDIF, OP_NOP, OP_CHECKSIG])
        outs = self.fund(script_to_p2wsh_script(near_miss), 1)
        self.generate(self.wallet, 1)
        tx = self.spend_tx(outs, 0, 0xffffffff)
        self.sign(tx, 0, near_miss, "p2wsh", [ck, pre])
        assert_equal(self.verdict(self.nodes[0], tx), UNKNOWN)
        assert_equal(self.verdict(self.nodes[2], tx), "accepted")
        self.log.info("near miss: refused as an unknown shape on node 0, accepted on node 2")

        self.log.info("A long preimage is charged: the HASH160 compare in the TUCK layout does not check its size")
        # Three claims in one transaction. A preimage of 33 bytes and the key fit the free 66 witness bytes of each input;
        # one of 65 bytes, the longest a typed witness item may be, leaves 32 bytes each past them, 96 in all.
        for length, expect in ((33, "accepted"), (65, EXCEEDED)):
            d = new_key()
            secret = randbytes(length)
            script = CScript([OP_TUCK, OP_CHECKSIGVERIFY, OP_HASH160, OP_DUP, hash160(pub(new_key())), OP_EQUAL, OP_IF, OP_DROP, LOCKTIME,
                              OP_CHECKLOCKTIMEVERIFY, OP_ELSE, hash160(pub(d)), OP_EQUALVERIFY, OP_HASH160, hash160(secret), OP_EQUAL, OP_ENDIF])
            outs = self.fund(script_to_p2sh_script(script), 3)
            self.generate(self.wallet, 1)
            tx = self.spend_tx(outs, 0, 0xffffffff)
            for i in range(3):
                self.sign(tx, i, script, "p2sh", [secret, d, ("key", d)])
            verdict = self.verdict(self.nodes[0], tx)
            assert_equal(verdict, expect)
            self.log.info(f"three TUCK swap claims with a {length}-byte preimage: {verdict}")


if __name__ == "__main__":
    SwapHtlcTemplatesTest(__file__).main()
