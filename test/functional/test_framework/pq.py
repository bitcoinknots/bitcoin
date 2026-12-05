#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Knots developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Helpers for OP_CHECKSIGPQVERIFY (regtest prototype).

Signing goes through the bitcoin-pqsign helper built next to bitcoind
(PQClean Falcon-512, slhdsa-c SLH-DSA). Keys are TEST KEYS ONLY.
"""

import hashlib
import subprocess

from .script import (
    CScript,
    OP_1,
    OP_2DROP,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_NOP10,
)

OP_CHECKSIGPQVERIFY = OP_NOP10

PQ_ALG_FALCON512 = 1
PQ_ALG_SLHDSA_SHA2_128S = 2
PQ_CHUNK_SIZE = 256
PQ_MAX_CHUNKS = 32
PQ_SLHDSA_CONTEXT = b'OP_CHECKSIGPQVERIFY'

FALCON512_PUBKEY_SIZE = 897
FALCON512_MAX_SIG_SIZE = 752
SLHDSA_SHA2_128S_PUBKEY_SIZE = 32
SLHDSA_SHA2_128S_SIG_SIZE = 7856


def sha256(b):
    return hashlib.sha256(b).digest()


def chunk_count(size):
    return (size + PQ_CHUNK_SIZE - 1) // PQ_CHUNK_SIZE


# Chunk counts of the standard templates: maximum signature plus the hash
# type byte, and the exact public key.
TEMPLATE_CHUNKS = {
    PQ_ALG_FALCON512: (chunk_count(FALCON512_MAX_SIG_SIZE + 1), chunk_count(FALCON512_PUBKEY_SIZE)),
    PQ_ALG_SLHDSA_SHA2_128S: (chunk_count(SLHDSA_SHA2_128S_SIG_SIZE + 1), chunk_count(SLHDSA_SHA2_128S_PUBKEY_SIZE)),
}


class PQSigner:
    """Wraps the bitcoin-pqsign binary."""

    def __init__(self, path):
        self.path = path

    def _run(self, *args):
        return subprocess.run([self.path, *args], check=True, capture_output=True, text=True).stdout.split()

    def falcon_keygen(self, seed):
        pk, sk = self._run('falcon-keygen', seed.hex())
        return bytes.fromhex(pk), bytes.fromhex(sk)

    def falcon_sign(self, seed, sk, msg):
        return bytes.fromhex(self._run('falcon-sign', seed.hex(), sk.hex(), msg.hex())[0])

    def slhdsa_keygen(self, seed48):
        pk, sk = self._run('slhdsa-keygen', seed48.hex())
        return bytes.fromhex(pk), bytes.fromhex(sk)

    def slhdsa_sign(self, sk, msg, ctx=PQ_SLHDSA_CONTEXT):
        return bytes.fromhex(self._run('slhdsa-sign', sk.hex(), msg.hex(), ctx.hex())[0])


def chunk(data, size=PQ_CHUNK_SIZE):
    """Canonical split: full chunks, then a non-empty remainder."""
    return [data[i:i + size] for i in range(0, len(data), size)]


def pq_witness_script(alg, n_sig, n_pk, pubkey, ec_pubkey=None):
    """[<ec_pubkey> OP_CHECKSIGVERIFY] <alg> <n_sig> <n_pk> <SHA256(pk)>
    OP_CHECKSIGPQVERIFY, then drop the 4 arguments and the n_sig + n_pk
    chunks, and leave OP_1."""
    drops = 4 + n_sig + n_pk
    ops = [ec_pubkey, OP_CHECKSIGVERIFY] if ec_pubkey is not None else []
    ops += [alg, n_sig, n_pk, sha256(pubkey), OP_CHECKSIGPQVERIFY]
    ops += [OP_2DROP] * (drops // 2) + [OP_DROP] * (drops % 2)
    ops += [OP_1]
    return CScript(ops)


def pq_template(alg, pubkey, ec_pubkey=None):
    n_sig, n_pk = TEMPLATE_CHUNKS[alg]
    return pq_witness_script(alg, n_sig, n_pk, pubkey, ec_pubkey)
