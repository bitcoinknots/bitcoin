# ZBtc Consensus and AuxPoW — Research Specification

**Status:** Draft; no consensus changes implemented.

## 1. Design objective

ZBtc is exploring a Bitcoin-derived proof-of-work chain that can optionally use Bitcoin merged mining through an auxiliary proof-of-work construction. Bitcoin itself should not need a consensus change for a properly designed auxiliary chain.

AuxPoW is a proposal, not an existing capability of this fork.

## 2. AuxPoW validation requirements

Before implementation, the protocol must specify and test all of the following:

- The exact auxiliary block commitment format and byte order.
- The chain identifier and rules preventing cross-chain proof replay.
- Merkle inclusion rules for the auxiliary chain commitment.
- Parent block and parent proof-of-work validation.
- The relationship between the parent target, auxiliary target, and accepted work.
- Duplicate-chain and malformed-commitment rejection.
- Limits on proof size, parsing cost, and resource consumption.
- Behavior during reorganizations of the parent Bitcoin chain.
- Pool and miner job formats, share validation, payout accounting, and stale-work handling.

The ZBtc node must independently validate every required part of an AuxPoW proof. Trusting a pool's claim that work is valid is not acceptable.

## 3. One-second target: risks and constraints

A one-second target interval is an experimental objective only. It does not guarantee one block every second.

A short target interval increases the importance of:

- Network propagation latency and geographic decentralization.
- Competing blocks, stale work, and reorganization frequency.
- Difficulty adjustment stability and timestamp manipulation resistance.
- Bandwidth, storage growth, validation throughput, and denial-of-service limits.
- Parent-chain block availability and AuxPoW submission latency.

A one-second target does not provide instant finality. A proof-of-work chain remains probabilistic and can reorganize. The project must not advertise instant or deterministic finality.

Before selecting a target interval, run simulations and public testnet measurements under realistic latency, packet loss, node diversity, and miner concentration.

## 4. Difficulty and time rules

The difficulty algorithm is **TBD**. It must be specified together with timestamp validation, retarget boundaries, minimum-difficulty behavior (if any), and reorganization handling. The implementation must not rely on a miner-supplied wall clock as the sole ordering authority.

## 5. Mining modes

Whether ZBtc supports AuxPoW-only mining, native ZBtc proof-of-work, or both remains **TBD**. The choice affects security assumptions, miner software, pool infrastructure, and chain launch readiness.

## 6. Required test plan

At minimum:

- Valid and invalid AuxPoW vectors.
- Wrong chain identifier and replay attempts.
- Invalid parent proof, invalid Merkle branch, and malformed commitment.
- Boundary target and difficulty cases.
- Parent-chain reorganization scenarios.
- Duplicate and stale submissions.
- Resource-exhaustion and fuzz testing of proof parsers.
- Multi-node testnet tests across realistic network delays.

No AuxPoW feature should be enabled on a public network before independent review and a documented activation procedure.
