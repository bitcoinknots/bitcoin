#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test OP_CHECKSIGPQVERIFY (REGTEST PROTOTYPE, OP_NOP10 redefined).

Runs on a regtest chain past the BLAKE2b fork with RDTS active, so every
witness item is limited to 256 bytes; PQ signatures and keys are passed as
256-byte chunks. Both nodes use the default (standard) policy. Covers:

- deployment reporting (pqchecksig buried, reduced_data active);
- before activation: PQ spends are non-standard; in a block the plain
  template is anyone-can-spend, while the hybrid template (secp256k1
  OP_CHECKSIGVERIFY first) still requires the secp256k1 signature;
- after activation, Falcon-512, SLH-DSA-SHA2-128s and hybrid spends are
  standard, relay and confirm; wrong signatures, keys or transactions, a
  257-byte item (RDTS), non-canonical chunking and the pre-activation
  garbage witness are rejected by the mempool and in blocks;
- the standardness exemption is limited to the exact templates;
- SLH-DSA keys are reusable: a second spend and an RBF re-signature;
- SIGHASH_ALL|SIGHASH_UNIFIED signatures (BLAKE2b fork hash);
- unknown algorithm ids: non-standard, but valid in a block (upgradable);
- sigop accounting as reported by getblocktemplate;
- sizes (witness bytes, weight, vsize) are logged for the report.
"""

import os

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import ECKey
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.pq import (
    PQ_ALG_FALCON512,
    PQ_ALG_SLHDSA_SHA2_128S,
    PQSigner,
    TEMPLATE_CHUNKS,
    chunk,
    pq_template,
    pq_witness_script,
)
from test_framework.script import (
    CScript,
    OP_NOP,
    SIGHASH_ALL,
    SIGHASH_UNIFIED,
    SegwitV0SignatureHash,
    UnifiedSignatureHash,
)
from test_framework.script_util import script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

BLAKE2B_HEIGHT = 100
PQ_HEIGHT = 300
FUND_AMOUNT = 1_000_000
FEE = 40_000


class PQChecksigTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [[
            f'-testactivationheight=blake2b@{BLAKE2B_HEIGHT}',
            '-rdtsexpiry=2000000000',
            f'-testactivationheight=pqchecksig@{PQ_HEIGHT}',
            '-acceptnonstdtxn=0',
        ]] * 2

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    # ---- helpers ---------------------------------------------------------

    def fund(self, witness_script):
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=script_to_p2wsh_script(witness_script), amount=FUND_AMOUNT)
        return COutPoint(int(res['txid'], 16), res['sent_vout'])

    def unsigned_spend(self, outpoint, fee=FEE):
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint, nSequence=0xfffffffd)]
        tx.vout = [CTxOut(FUND_AMOUNT - fee, self.wallet.get_output_script())]
        return tx

    def sighash(self, tx, ws, hashtype=SIGHASH_ALL):
        if hashtype & SIGHASH_UNIFIED:
            return UnifiedSignatureHash(ws, tx, 0, hashtype, [CTxOut(FUND_AMOUNT, script_to_p2wsh_script(ws))], True)
        return SegwitV0SignatureHash(ws, tx, 0, hashtype, FUND_AMOUNT)

    def set_witness(self, tx, sig_chunks, pk_chunks, ws, ec_sig=None):
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = list(sig_chunks) + list(pk_chunks) + ([ec_sig] if ec_sig is not None else []) + [bytes(ws)]
        tx.rehash()
        return tx

    def pq_sign(self, alg, key, msg):
        if alg == PQ_ALG_FALCON512:
            return self.signer.falcon_sign(os.urandom(16), key['sk'], msg)
        return self.signer.slhdsa_sign(key['sk'], msg)

    def spend(self, outpoint, ws, alg, key, *, hashtype=SIGHASH_ALL, ec_key=None, tweak=None, fee=FEE):
        """Signed spend of a template output; tweak(tx) runs after signing."""
        tx = self.unsigned_spend(outpoint, fee)
        msg = self.sighash(tx, ws, hashtype)
        sig = self.pq_sign(alg, key, msg) + bytes([hashtype])
        ec_sig = ec_key.sign_ecdsa(msg) + bytes([SIGHASH_ALL]) if ec_key else None
        if tweak:
            tweak(tx)
        return self.set_witness(tx, chunk(sig), chunk(key['pk']), ws, ec_sig)

    def mine_block(self, txs):
        """Mine txs directly into a block (no mempool). Returns submitblock's result."""
        node = self.nodes[0]
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(int(tip, 16), create_coinbase(height), node.getblockheader(tip)['time'] + 1,
                             height=height, header_v2=True)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        res = node.submitblock(block.serialize().hex())
        if res is None:
            self.sync_blocks()
        return res

    def assert_reject(self, tx, reason):
        for node in self.nodes:
            res = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(res['allowed'], False)
            assert reason in res['reject-reason'], f"expected '{reason}', got '{res['reject-reason']}'"

    def assert_accept(self, tx):
        for node in self.nodes:
            res = node.testmempoolaccept([tx.serialize().hex()])[0]
            assert res['allowed'], res

    def report_size(self, name, tx):
        dec = self.nodes[0].decoderawtransaction(tx.serialize().hex())
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        witness_bytes = len(tx.wit.vtxinwit[0].serialize())
        self.log.info(f"  SIZE {name}: witness items={len(stack)}, witness={witness_bytes} B "
                      f"(script {len(stack[-1])} B), tx weight={dec['weight']}, vsize={dec['vsize']}")
        self.sizes[name] = (len(stack), witness_bytes, dec['weight'], dec['vsize'])

    def gbt_sigops(self, txid):
        tmpl = self.nodes[0].getblocktemplate({'rules': ['segwit', 'blake2b']})
        for t in tmpl['transactions']:
            if t['txid'] == txid:
                return t['sigops']
        raise AssertionError('tx not in template')

    def relay_and_mine(self, tx, expected_sigops):
        txid = self.nodes[1].sendrawtransaction(tx.serialize().hex())
        self.sync_mempools()
        assert_equal(self.gbt_sigops(txid), expected_sigops)
        blockhash = self.generate(self.nodes[0], 1)[0]
        assert txid in self.nodes[1].getblock(blockhash)['tx']

    # ---- test ------------------------------------------------------------

    def run_test(self):
        node0, node1 = self.nodes
        self.sizes = {}
        self.signer = PQSigner(os.path.join(self.config['environment']['BUILDDIR'], 'bin', 'bitcoin-pqsign'))
        self.wallet = MiniWallet(node0)
        self.generate(self.wallet, 150)

        info = node0.getdeploymentinfo()['deployments']
        assert_equal(info['reduced_data']['active'], True)
        assert_equal(info['pqchecksig'], {'type': 'buried', 'active': False, 'height': PQ_HEIGHT})

        fpk, fsk = self.signer.falcon_keygen(b'falcon test key 1')
        falcon = {'pk': fpk, 'sk': fsk}
        falcon2_pk, _ = self.signer.falcon_keygen(b'falcon test key 2')
        spk, ssk = self.signer.slhdsa_keygen(os.urandom(48))
        slh = {'pk': spk, 'sk': ssk}
        ec = ECKey()
        ec.generate()
        ec_other = ECKey()
        ec_other.generate()

        f_ws = pq_template(PQ_ALG_FALCON512, falcon['pk'])
        s_ws = pq_template(PQ_ALG_SLHDSA_SHA2_128S, slh['pk'])
        h_ws = pq_template(PQ_ALG_FALCON512, falcon['pk'], ec.get_pubkey().get_bytes())
        assert_equal(TEMPLATE_CHUNKS, {PQ_ALG_FALCON512: (3, 4), PQ_ALG_SLHDSA_SHA2_128S: (31, 1)})
        junk_sig = [b'\x00' * 256, b'\x00' * 256, b'\x01']

        self.log.info("Before activation: OP_CHECKSIGPQVERIFY is OP_NOP10")
        pre_f = [self.fund(f_ws) for _ in range(2)]
        pre_h = [self.fund(h_ws) for _ in range(3)]
        self.generate(node0, 1)
        # Not standard yet: the template exemption only applies once active.
        self.assert_reject(self.spend(pre_f[0], f_ws, PQ_ALG_FALCON512, falcon), 'bad-witness-stackitem-size')
        # Plain template, garbage PQ signature: mined (anyone-can-spend).
        junk = self.set_witness(self.unsigned_spend(pre_f[1]), junk_sig, chunk(falcon['pk']), f_ws)
        assert_equal(self.mine_block([junk]), None)
        self.log.info("  plain template: garbage-signature spend mined before activation (anyone-can-spend)")
        # Hybrid template, garbage PQ signature and a wrong secp256k1 one: refused.
        h_junk = self.unsigned_spend(pre_h[0])
        msg = self.sighash(h_junk, h_ws)
        bad_ec = ec_other.sign_ecdsa(msg) + bytes([SIGHASH_ALL])
        h_junk = self.set_witness(h_junk, junk_sig, chunk(falcon['pk']), h_ws, bad_ec)
        assert_equal(self.mine_block([h_junk]), 'mandatory-script-verify-flag-failed (Script failed an OP_CHECKSIGVERIFY operation)')
        # ...with the right secp256k1 signature it is spendable, as an EC output is.
        good_ec = ec.sign_ecdsa(msg) + bytes([SIGHASH_ALL])
        h_ec_only = self.set_witness(self.unsigned_spend(pre_h[0]), junk_sig, chunk(falcon['pk']), h_ws, good_ec)
        assert_equal(self.mine_block([h_ec_only]), None)
        self.log.info("  hybrid template: still protected by its secp256k1 key before activation")

        self.generate(node0, PQ_HEIGHT - 1 - node0.getblockcount())
        assert_equal(node0.getdeploymentinfo()['deployments']['pqchecksig']['active'], True)

        self.log.info("After activation: Falcon-512")
        f_outs = [self.fund(f_ws) for _ in range(7)]
        self.generate(node0, 1)

        good = self.spend(f_outs[0], f_ws, PQ_ALG_FALCON512, falcon)
        self.report_size('falcon512', good)
        self.assert_accept(good)
        self.relay_and_mine(good, 2)

        uni = self.spend(f_outs[1], f_ws, PQ_ALG_FALCON512, falcon, hashtype=SIGHASH_ALL | SIGHASH_UNIFIED)
        self.relay_and_mine(uni, 2)

        def flip_sig(tx):
            stack = tx.wit.vtxinwit[0].scriptWitness.stack
            stack[1] = bytes([stack[1][0] ^ 1]) + stack[1][1:]
            tx.rehash()
            return tx

        def change_output(tx):
            tx.vout[0].nValue -= 1

        bad_sig = flip_sig(self.spend(f_outs[2], f_ws, PQ_ALG_FALCON512, falcon))
        self.assert_reject(bad_sig, 'script-verify-flag-failed (Invalid post-quantum signature)')
        assert_equal(self.mine_block([bad_sig]), 'mandatory-script-verify-flag-failed (Invalid post-quantum signature)')

        wrong_pk = self.spend(f_outs[2], f_ws, PQ_ALG_FALCON512, falcon)
        stack = wrong_pk.wit.vtxinwit[0].scriptWitness.stack
        wrong_pk = self.set_witness(wrong_pk, stack[:3], chunk(falcon2_pk), f_ws)
        self.assert_reject(wrong_pk, 'public key does not match its committed hash')

        wrong_msg = self.spend(f_outs[2], f_ws, PQ_ALG_FALCON512, falcon, tweak=change_output)
        self.assert_reject(wrong_msg, 'Invalid post-quantum signature')
        assert_equal(self.mine_block([wrong_msg]), 'mandatory-script-verify-flag-failed (Invalid post-quantum signature)')

        # 257-byte item: outside the template exemption, and RDTS-invalid.
        big = self.spend(f_outs[2], f_ws, PQ_ALG_FALCON512, falcon)
        stack = big.wit.vtxinwit[0].scriptWitness.stack
        big = self.set_witness(big, [stack[0] + stack[1][:1], stack[1][1:], stack[2]], stack[3:7], f_ws)
        self.assert_reject(big, 'bad-witness-stackitem-size')
        assert_equal(self.mine_block([big]), 'mandatory-script-verify-flag-failed (Push value size limit exceeded)')

        # Same bytes, other chunking: standard shape, consensus-invalid.
        split = self.spend(f_outs[2], f_ws, PQ_ALG_FALCON512, falcon)
        stack = split.wit.vtxinwit[0].scriptWitness.stack
        split = self.set_witness(split, [stack[0], stack[1][:-1], stack[1][-1:] + stack[2]], stack[3:7], f_ws)
        self.assert_reject(split, 'chunk count or chunk encoding')

        # The witness that sufficed before activation no longer does.
        junk = self.set_witness(self.unsigned_spend(f_outs[3]), junk_sig, chunk(falcon['pk']), f_ws)
        self.assert_reject(junk, 'Invalid post-quantum signature')
        assert_equal(self.mine_block([junk]), 'mandatory-script-verify-flag-failed (Invalid post-quantum signature)')

        self.log.info("Standardness exemption is limited to the exact templates")
        # Consensus-valid spend of a script that is the template plus a trailing OP_NOP.
        odd_ws = CScript(list(f_ws) + [OP_NOP])
        odd_out = self.fund(odd_ws)
        self.generate(node0, 1)
        odd = self.spend(odd_out, odd_ws, PQ_ALG_FALCON512, falcon)
        self.assert_reject(odd, 'bad-witness-stackitem-size')
        assert_equal(self.mine_block([odd]), None)
        # Template script with an extra witness item.
        extra = self.spend(f_outs[4], f_ws, PQ_ALG_FALCON512, falcon)
        stack = extra.wit.vtxinwit[0].scriptWitness.stack
        extra = self.set_witness(extra, [b'\x00'] + stack[:3], stack[3:7], f_ws)
        self.assert_reject(extra, 'bad-witness-stackitem-size')
        # A correct spend of the same output is accepted by both and mined by hand.
        assert_equal(self.mine_block([self.spend(f_outs[4], f_ws, PQ_ALG_FALCON512, falcon)]), None)

        self.log.info("After activation: SLH-DSA-SHA2-128s (reusable key)")
        s_outs = [self.fund(s_ws) for _ in range(3)]
        self.generate(node0, 1)
        good = self.spend(s_outs[0], s_ws, PQ_ALG_SLHDSA_SHA2_128S, slh)
        self.report_size('slhdsa_sha2_128s', good)
        self.relay_and_mine(good, 16)

        # Same key again, and an RBF replacement re-signed with a higher fee.
        first = self.spend(s_outs[1], s_ws, PQ_ALG_SLHDSA_SHA2_128S, slh)
        node0.sendrawtransaction(first.serialize().hex())
        self.sync_mempools()
        bumped = self.spend(s_outs[1], s_ws, PQ_ALG_SLHDSA_SHA2_128S, slh, fee=2 * FEE)
        node0.sendrawtransaction(bumped.serialize().hex())
        self.sync_mempools()
        assert bumped.rehash() in node1.getrawmempool() and first.rehash() not in node1.getrawmempool()
        self.generate(node0, 1)

        wrong_msg = self.spend(s_outs[2], s_ws, PQ_ALG_SLHDSA_SHA2_128S, slh, tweak=change_output)
        self.assert_reject(wrong_msg, 'Invalid post-quantum signature')
        assert_equal(self.mine_block([wrong_msg]), 'mandatory-script-verify-flag-failed (Invalid post-quantum signature)')
        self.assert_reject(flip_sig(self.spend(s_outs[2], s_ws, PQ_ALG_SLHDSA_SHA2_128S, slh)), 'Invalid post-quantum signature')

        self.log.info("After activation: hybrid secp256k1 + Falcon-512")
        good = self.spend(pre_h[1], h_ws, PQ_ALG_FALCON512, falcon, ec_key=ec)
        self.report_size('hybrid_falcon512', good)
        self.relay_and_mine(good, 1 + 2)
        # The secp256k1 signature alone is no longer enough.
        h_ec_only = self.set_witness(self.unsigned_spend(pre_h[2]), junk_sig, chunk(falcon['pk']),
                                     h_ws, ec.sign_ecdsa(self.sighash(self.unsigned_spend(pre_h[2]), h_ws)) + bytes([SIGHASH_ALL]))
        self.assert_reject(h_ec_only, 'Invalid post-quantum signature')
        # Nor the PQ signature alone.
        no_ec = self.spend(pre_h[2], h_ws, PQ_ALG_FALCON512, falcon, ec_key=ec_other)
        self.assert_reject(no_ec, 'Signature must be zero for failed CHECK(MULTI)SIG operation')  # NULLFAIL policy
        assert_equal(self.mine_block([no_ec]), 'mandatory-script-verify-flag-failed (Script failed an OP_CHECKSIGVERIFY operation)')

        self.log.info("Unknown algorithm id: non-standard, valid in blocks (soft-fork upgradable)")
        u_ws = pq_witness_script(5, 1, 1, b'\xaa' * 32)
        u_out = self.fund(u_ws)
        self.generate(node0, 1)
        u_tx = self.set_witness(self.unsigned_spend(u_out), [b'\x01\x01'], [b'\xaa' * 32], u_ws)
        self.assert_reject(u_tx, 'reserved for soft-fork upgrades')
        assert_equal(self.mine_block([u_tx]), None)

        assert_equal(node1.getbestblockhash(), node0.getbestblockhash())
        for name, (items, wit, weight, vsize) in self.sizes.items():
            self.log.info(f"SUMMARY {name}: {items} witness items, witness {wit} B, weight {weight} WU, vsize {vsize} vB (1-in-1-out)")


if __name__ == '__main__':
    PQChecksigTest(__file__).main()
