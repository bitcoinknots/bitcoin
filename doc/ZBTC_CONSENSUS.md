# ZBtc Consensus and AuxPoW — Research Specification

**Status:** Draft; no consensus changes implemented.

## 1. Design objective

ZBtc is exploring a Bitcoin-derived proof-of-work chain that can optionally use Bitcoin merged mining through an auxiliary proof-of-work construction. Bitcoin itself should not need a consensus change for a properly designed auxiliary chain.

AuxPoW is a proposal, not an existing capability of this fork.

## 2. Selected proof-of-work hash

The project owner has selected **SHA-256d (double SHA-256)** as ZBtc's proof-of-work hash family, matching Bitcoin's block proof-of-work hash construction. This is intended to make Bitcoin merged-mining participation practical without requiring Bitcoin miners to switch to a different hashing algorithm.

This selection does not implement merged mining. ZBtc still requires a fully specified AuxPoW commitment and proof format, chain identifier, parent/auxiliary target relationship, validation code, miner and pool support, and adversarial tests. ZBtc nodes must validate the auxiliary proof and ZBtc's own target independently; a Bitcoin proof alone must not cause a ZBtc block to be accepted.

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



## 3.1 Approved AuxPoW design direction

The project owner has approved Bitcoin merged mining using SHA-256d and a Namecoin-style AuxPoW construction as the compatibility reference. This is a protocol direction, not an implemented feature or a finalized wire specification.

The candidate merged-mining coinbase commitment layout is:
- Four-byte marker: fa be 6d 6d.
- 32-byte auxiliary-chain Merkle root.
- 32-bit little-endian Merkle tree size.
- 32-bit little-endian Merkle nonce.

The candidate proof carries the parent coinbase transaction, its Merkle branch and index into the parent block, the auxiliary-chain Merkle branch and assigned index, and the parent block header. Exact serialization, integer widths, byte order, maximum proof size, branch-depth limits, and version signaling must be pinned down before coding.

ZBtc will follow **Namecoin-compatible chain-ID encoding** rather than inventing a private format. The chain ID is carried in the upper 16 bits of the block-version field; the AuxPoW version flag uses bit 0x100. The auxiliary Merkle slot/index derivation will follow the reviewed Namecoin-style deterministic algorithm, with exact integer widths, overflow behavior, and test vectors pinned down in the implementation specification. This compatibility choice does not mean copying every Namecoin consensus rule without review.

**Provisional ZBtc chain ID candidate: 0x5A42 (decimal 23,106).** This remains subject to collision review and is not yet a finalized consensus constant. ZBtc must not reuse Namecoin's chain ID. Public-source checks found examples including Namecoin (1), Syscoin (16), Huntercoin (6), and Unobtanium (117), but no authoritative global registry exists, so absence from this sample does not prove global uniqueness. Before freezing the value, search additional deployed and historical AuxPoW implementations. The final rules must include strict parent-chain ID checks, cross-chain replay/duplicate rejection, and canonical coinbase commitment parsing.

### Parent proof and Bitcoin-chain trust

A parent Bitcoin header must provide SHA-256d work meeting the current ZBtc target. This alone does not prove that the header is a valid Bitcoin block or belongs to Bitcoin's canonical chain. A standalone ZBtc node cannot establish Bitcoin canonical-chain membership from one parent header. The protocol must explicitly choose and document a parent-header verification and reorganization policy; it must not imply Bitcoin confirmation or finality is inherited automatically.

ZBtc nodes must independently verify all AuxPoW data and the ZBtc target. A pool's validity claim is never sufficient. The parent proof target, ZBtc target, parent coinbase inclusion, auxiliary Merkle inclusion, chain ID, and canonical serialization all require deterministic validation.

The safe design default is strict canonical encoding: reject malformed, ambiguous, duplicate, or oversized commitments/proofs, and do not accept legacy marker-less encodings unless a reviewed compatibility requirement explicitly justifies them.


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

The project owner has selected **ASERT (Absolutely Scheduled Exponentially Rising Targets)** as ZBtc's difficulty-adjustment algorithm. This is a design decision; no ASERT code or consensus parameters have been implemented yet.

**Candidate half-life for evaluation: 2,400 seconds (40 minutes)**, equivalent to 2,400 target block intervals at the proposed one-second spacing. This is a provisional simulation candidate only, not a finalized consensus constant.

Before implementation, the specification must pin down the ASERT reference/anchor block and its target, the target spacing, the adjustment half-life, the proof-of-work limit, the fixed-point arithmetic and rounding rules, timestamp validity bounds, and behavior across reorganizations. The 2,400-second candidate must be compared under simulations covering abrupt hash-rate changes, timestamp attacks, network latency, and AuxPoW parent-chain timing before it can be approved. These constants and rules must be identical across all nodes and covered by independent test vectors. The implementation must use deterministic integer arithmetic and must not rely on a miner-supplied wall clock as the sole ordering authority.

ASERT adjusts the target based on observed timing relative to a schedule; it does not guarantee one block per second, eliminate stale blocks, or provide finality. Its interaction with AuxPoW—including which timestamp and parent-chain work are authoritative—must be explicitly specified and adversarially tested.

### 4.1 Proof-of-work limit and initial target

The proof-of-work limit and the initial target are separate consensus parameters and must not be conflated.

- **`powLimit`** is the maximum permitted numeric target for a ZBtc block. A candidate block target decoded from `nBits` must be positive, canonically encoded, and no greater than `powLimit`. Targets above the limit, negative targets, zero targets, overflow encodings, and non-canonical compact encodings must be rejected.
- **`nBits`** is the compact representation of the target assigned to an individual block. The genesis target and the target of the first mined block are initial-difficulty choices; they do not define the network's `powLimit`.
- **ASERT** computes later targets from the fixed consensus anchor, target spacing, half-life, and elapsed-time deviation, then clamps the result to the permitted range. Its integer arithmetic, compact-target conversion, and rounding behavior must be identical on every node.

For a 256-bit SHA-256d proof hash interpreted as an unsigned integer, a block satisfies its ZBtc proof-of-work target only when:

`hash256(block_header) <= target`

The expected number of independent hash attempts for a target is approximately `2^256 / (target + 1)`. This relationship will be used to compare candidate initial targets against measured or explicitly assumed network hash rates. It is an expectation, not a guarantee of how quickly a block will be found.

Native mining and AuxPoW must both satisfy the same independently validated ZBtc target unless a later specification proves and specifies a safe normalization model. A parent-chain proof must not bypass the ZBtc target. The chainwork credited to either proof type must be derived deterministically from the accepted ZBtc target; no pool-reported work value is trusted.

#### Parameter selection procedure

No numeric `powLimit`, genesis `nBits`, or initial difficulty is frozen by this document. Select them only after:

1. Defining separate Testnet and Mainnet parameter sets.
2. Measuring or explicitly bounding plausible initial native and merged-mining hash rates.
3. Calculating expected block-finding times for candidate initial targets.
4. Testing ASERT behavior at both target boundaries, including compact encoding and integer-rounding edge cases.
5. Simulating abrupt hash-rate growth and collapse, including transitions between native and AuxPoW work.
6. Confirming that the chosen Testnet settings enable practical testing without accidentally becoming Mainnet consensus constants.

The final specification must publish the exact 256-bit `powLimit`, canonical compact encoding, genesis target, initial block target, and test vectors for each network. These values must be fixed before the corresponding network launches and must never be inferred dynamically from a miner's reported hash rate.

## 5. Mining modes

The project owner has approved a **dual-mode mining design direction**:

- **Bitcoin merged mining (AuxPoW):** ZBtc may accept independently validated auxiliary proofs based on Bitcoin SHA-256d work.
- **Native ZBtc mining:** ZBtc may also accept direct SHA-256d proof-of-work that does not depend on a Bitcoin parent block.

This is an approved design direction, not an implemented feature or a finalized consensus rule. The protocol must define one deterministic difficulty and work-accounting model across both proof types. It must prevent either proof type from receiving disproportionate credit, enforce ZBtc's target independently, and specify how difficulty responds when the mix of native and auxiliary work changes.

Before implementation, the specification must define:
- Whether native and AuxPoW blocks share one target or use separately normalized targets.
- The exact chainwork calculation and how work from each proof type is compared.
- How ASERT measures elapsed time and accumulated work across mixed proof types.
- Parent-header and parent-chain reorganization requirements for AuxPoW.
- Rules for preventing a miner from switching proof modes to exploit target transitions.
- Miner, pool, block-template, and stale-work behavior for both modes.

No public network should activate dual-mode mining until these rules are deterministic, simulated under adversarial hash-rate and mode-switching scenarios, and covered by independent test vectors and multi-node tests.

## 7. Network launch and activation policy

The project owner has approved a **testnet-first launch strategy**. The initial public testnet is intended to exercise both native SHA-256d mining and Bitcoin AuxPoW merged mining. This approval is a launch-planning decision, not authorization to activate unfinished consensus code on mainnet.

Mainnet activation is deferred until, at minimum:
- Native and AuxPoW work accounting and difficulty behavior are fully specified.
- Independent implementations or independent review confirm deterministic consensus behavior.
- Consensus test vectors, fuzzing, adversarial mode-switching simulations, and multi-node interoperability tests pass.
- Parent-chain reorganization behavior and AuxPoW trust assumptions are documented and tested.
- Genesis parameters, network identifiers, address formats, ports, and upgrade/activation procedures are finalized.
- A public testnet has operated long enough to expose practical propagation, stability, mining, and operational issues.

Testnet parameters must be clearly separated from mainnet consensus parameters. Testnet coins have no promised monetary value. No mainnet launch date or readiness claim should be made solely because a testnet starts producing blocks.

## 6. Required test plan

At minimum:

- Valid and invalid AuxPoW vectors.
- Wrong chain identifier and replay attempts.
- Invalid parent proof, invalid Merkle branch, and malformed commitment.
- ASERT anchor, half-life, fixed-point rounding, and boundary target cases.
- Parent-chain reorganization scenarios.
- Duplicate and stale submissions.
- Resource-exhaustion and fuzz testing of proof parsers.
- Multi-node testnet tests across realistic network delays.

No AuxPoW feature should be enabled on a public network before independent review and a documented activation procedure.
