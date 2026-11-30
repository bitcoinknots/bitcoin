#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the default -minrelaytxfee, -incrementalrelayfee and -blockmintxfee (0.1 sat/vB)

Every node runs Knots policy defaults: -corepolicy=0 undoes the -corepolicy the
test framework adds, which would lower -blockmintxfee and accept non-standard
datacarriers.
"""
from decimal import Decimal

from test_framework.blocktools import NORMAL_GBT_REQUEST_PARAMS
from test_framework.mempool_util import (
    DEFAULT_INCREMENTAL_RELAY_FEE,
    DEFAULT_MIN_RELAY_TX_FEE,
)
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    OP_0,
    OP_1,
    OP_ENDIF,
    OP_IF,
)
from test_framework.script_util import script_to_p2wsh_script
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
    ceildiv,
)
from test_framework.wallet import MiniWallet

# The floor this default replaces, in sat/kvB
OLD_FLOOR = 1000


class MinRelayTxFeeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 3
        self.noban_tx_relay = True  # relay immediately
        self.extra_args = [
            ["-corepolicy=0"],
            # A miner who keeps the previous template floor
            ["-corepolicy=0", f"-blockmintxfee={OLD_FLOOR / COIN:.8f}"],
            # A node whose operator keeps the previous floor
            ["-corepolicy=0", f"-minrelaytxfee={OLD_FLOOR / COIN:.8f}", f"-incrementalrelayfee={OLD_FLOOR / COIN:.8f}"],
        ]

    def consolidation(self, utxos, fee):
        """Spend utxos to a single output, paying exactly fee satoshis"""
        value = sum(int(utxo["value"] * COIN) for utxo in utxos)
        return self.wallet.create_self_transfer_multi(utxos_to_spend=utxos, amount_per_output=value - fee)

    def spend_p2wsh(self, funding, witness_script, sat_per_kvb):
        """Spend a P2WSH output whose witness script needs no other witness items, paying sat_per_kvb"""
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(int(funding["txid"], 16), funding["sent_vout"]))]
        tx.vout = [CTxOut(100000, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(witness_script)]
        tx.vout[0].nValue -= ceildiv(tx.get_vsize() * sat_per_kvb, 1000)
        return tx

    def run_test(self):
        default, peer, old_floor = self.nodes
        self.wallet = MiniWallet(default)

        self.log.info("The default floor is 0.1 sat/vB for relay and for replacement")
        for node in (default, peer):
            info = node.getmempoolinfo()
            assert_equal(info["minrelaytxfee"], Decimal(DEFAULT_MIN_RELAY_TX_FEE) / COIN)
            assert_equal(info["incrementalrelayfee"], Decimal(DEFAULT_INCREMENTAL_RELAY_FEE) / COIN)
            assert_equal(info["mempoolminfee"], Decimal(DEFAULT_MIN_RELAY_TX_FEE) / COIN)
        assert_equal(old_floor.getmempoolinfo()["minrelaytxfee"], Decimal(OLD_FLOOR) / COIN)
        assert_equal(old_floor.getmempoolinfo()["incrementalrelayfee"], Decimal(OLD_FLOOR) / COIN)

        self.log.info("A ten-input consolidation paying 0.1 sat/vB is accepted, one satoshi less is not")
        utxos = [self.wallet.get_utxo(confirmed_only=True) for _ in range(10)]
        vsize = self.consolidation(utxos, 0)["tx"].get_vsize()
        floor_fee = ceildiv(vsize * DEFAULT_MIN_RELAY_TX_FEE, 1000)
        too_low = self.consolidation(utxos, floor_fee - 1)
        result = default.testmempoolaccept([too_low["hex"]])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "min relay fee not met")
        at_floor = self.consolidation(utxos, floor_fee)
        default.sendrawtransaction(at_floor["hex"])

        self.log.info("It relays to a peer with the same default, which asked for nothing higher")
        self.wait_until(lambda: default.getpeerinfo()[0]["minfeefilter"] == Decimal(DEFAULT_MIN_RELAY_TX_FEE) / COIN)
        self.sync_mempools([default, peer])
        assert at_floor["txid"] in peer.getrawmempool()

        self.log.info("A node configured for 1 sat/vB does not accept it, and asks its peers for 1 sat/vB")
        assert_raises_rpc_error(-26, "min relay fee not met", old_floor.sendrawtransaction, at_floor["hex"])
        # old_floor connected to peer, so it is peer's only inbound connection
        self.wait_until(lambda: [p["minfeefilter"] for p in peer.getpeerinfo() if p["inbound"]] == [Decimal(OLD_FLOOR) / COIN])

        self.log.info("A replacement must pay 0.1 sat/vB of its own size on top")
        bump = ceildiv(vsize * DEFAULT_INCREMENTAL_RELAY_FEE, 1000)
        short = self.consolidation(utxos, floor_fee + bump - 1)
        assert_raises_rpc_error(-26, "not enough additional fees to relay", default.sendrawtransaction, short["hex"])
        replacement = self.consolidation(utxos, floor_fee + bump)
        default.sendrawtransaction(replacement["hex"])
        self.sync_mempools([default, peer])
        assert_equal(peer.getrawmempool(), [replacement["txid"]])

        self.log.info("The same replacement at 1 sat/vB is accepted by all three nodes")
        old_floor_fee = ceildiv(vsize * OLD_FLOOR, 1000)
        assert_greater_than(old_floor_fee, floor_fee + bump + bump)
        paying_old_floor = self.consolidation(utxos, old_floor_fee)
        default.sendrawtransaction(paying_old_floor["hex"])
        self.sync_mempools()
        assert_equal(old_floor.getrawmempool(), [paying_old_floor["txid"]])
        self.generate(default, 1)

        self.log.info("Block templates use the same floor, unless -blockmintxfee is set higher")
        low = self.wallet.send_self_transfer(from_node=default, fee_rate=Decimal(DEFAULT_MIN_RELAY_TX_FEE) / COIN, confirmed_only=True)
        mined = self.wallet.send_self_transfer(from_node=default, fee_rate=Decimal(OLD_FLOOR) / COIN, confirmed_only=True)
        self.sync_mempools([default, peer])
        # old_floor never has the 0.1 sat/vB transaction, so only blocks are synced from here on
        block = peer.getblock(self.generate(peer, 1, sync_fun=self.sync_blocks)[0])
        assert mined["txid"] in block["tx"]
        assert low["txid"] not in block["tx"]
        # One satoshi under the floor keeps it out of a default template too
        default.prioritisetransaction(txid=low["txid"], fee_delta=-1)
        assert low["txid"] not in [tx["txid"] for tx in default.getblocktemplate(NORMAL_GBT_REQUEST_PARAMS)["transactions"]]
        default.prioritisetransaction(txid=low["txid"], fee_delta=1)
        block = default.getblock(self.generate(default, 1, sync_fun=self.sync_blocks)[0])
        assert low["txid"] in block["tx"]

        self.log.info("What a transaction pays does not change what it is: an inscription is rejected at any feerate")
        envelope = CScript([OP_0, OP_IF, b"ord", OP_1, b"text/plain", OP_0, b"\xab" * 10, OP_ENDIF, OP_1])
        plain = CScript([OP_1])
        funding = {script: self.wallet.send_to(from_node=default, scriptPubKey=script_to_p2wsh_script(script), amount=100000) for script in (envelope, plain)}
        self.generate(default, 1, sync_fun=self.sync_blocks)
        for script, sat_per_kvb, reason in (
            (plain, DEFAULT_MIN_RELAY_TX_FEE, None),
            (envelope, DEFAULT_MIN_RELAY_TX_FEE, "txn-datacarrier-nonstandard"),
            (envelope, 100 * OLD_FLOOR, "txn-datacarrier-nonstandard"),
        ):
            tx = self.spend_p2wsh(funding[script], script, sat_per_kvb)
            result = default.testmempoolaccept([tx.serialize().hex()])[0]
            assert_equal(result["allowed"], reason is None)
            assert_equal(result.get("reject-reason"), reason)


if __name__ == '__main__':
    MinRelayTxFeeTest(__file__).main()
