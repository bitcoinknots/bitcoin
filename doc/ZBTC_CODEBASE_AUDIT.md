# ZBtc Codebase Audit — Bitcoin Knots Integration Points

**Status:** Source audit; no consensus code changed.  
**Audited branch:** `zb-dev`  
**Base implementation:** Bitcoin Knots `29.x-knots`

## 1. Findings

The current source tree is still the upstream Bitcoin Knots implementation. Its active network definitions are Bitcoin mainnet, testnet3, testnet4, signet, and regtest. There is no ZBtc network identity or ZBtc consensus implementation yet. The project owner has selected SHA-256d (double SHA-256) as the intended ZBtc proof-of-work hash family; this is a design decision only and is not implemented as a ZBtc consensus rule.

The main integration points identified are:

| Area | Current source | ZBtc work required |
|---|---|---|
| Network identity | `src/util/chaintype.h`, `src/util/chaintype.cpp` | Add an explicit ZBtc network type and string mapping; update all exhaustive switches and tests. |
| Network parameters | `src/kernel/chainparams.cpp`, `src/kernel/chainparams.h` | Define independent ZBtc main/test parameters, genesis, magic bytes, ports, address prefixes, HRP, seeds, checkpoints, and snapshot policy. |
| RPC/data directories | `src/chainparamsbase.cpp`, `src/chainparamsbase.h` | Assign independent RPC ports and data-directory names. |
| Consensus parameters | `src/consensus/params.h` | Add only parameters required by an approved ZBtc consensus design. |
| Difficulty / PoW | `src/pow.cpp`, `src/pow.h` | Implement and test the selected difficulty algorithm and later AuxPoW validation. Existing Bitcoin retarget logic is not an AuxPoW implementation. |
| Block validation | `src/validation.cpp` and related block-validation files | Integrate AuxPoW proof parsing and validation at the correct consensus boundary after its wire format is specified. |
| Mining interfaces | mining RPC, block assembler, and external pool/miner interfaces | Add ZBtc job and AuxPoW submission support; audit all work-template assumptions. |

## 2. Critical existing Bitcoin defaults

The current Bitcoin mainnet parameters include:

- Target spacing: 600 seconds.
- Target timespan: 14 days.
- P2P port: 8333.
- RPC port: 8332.
- Bitcoin message-start bytes and address encodings.
- Bitcoin genesis block and genesis hash.
- Bitcoin DNS/fixed seeds and historical checkpoints.

These values must not be reused accidentally for a public ZBtc network. The ZBtc network must have its own genesis and network identifiers.

## 3. Why the first source patch is not yet safe

A network-identity patch would touch several exhaustive switches and test expectations. More importantly, a usable ZBtc chain-parameter object requires a coherent set of consensus-critical values. The 21,000,000 ZBtc maximum supply, 8-decimal precision (100,000,000 base units per ZBtc), 1,100,000 ZBtc unlocked developer allocation within the cap, and 60-year target issuance period are confirmed design decisions. The emission function, genesis allocation representation, ASERT consensus parameters (including evaluation of a provisional 2,400-second half-life candidate), proof-of-work limit, and AuxPoW activation rules are not yet finalized.

Inventing these values merely to make the code compile would create misleading consensus behavior and could permanently contaminate test data or future chain history.

## 4. Recommended implementation sequence

1. Finalize the ZBtc network matrix: mainnet, public testnet, and regtest behavior.
2. Approve monetary precision, maximum supply, issuance function, and genesis allocation representation.
3. Specify the block header and AuxPoW proof format, chain identifier, target/work accounting, and activation mechanism.
4. Add a dedicated ZBtc test network with unique magic, ports, address encodings, and deterministic test genesis.
5. Add unit and functional tests for network selection, genesis consistency, address encodings, and chain isolation.
6. Implement AuxPoW validation behind explicit test-network activation.
7. Implement ASERT with fully specified anchor/half-life/fixed-point rules and test it under simulated network delays and adversarial timestamps.
8. Only after testnet evidence and independent review, prepare mainnet parameters.

## 5. Explicit non-claims

This audit does not claim that ZBtc currently has:

- A custom ZBtc genesis block.
- A one-second block target in executable consensus.
- AuxPoW or Bitcoin merged mining (SHA-256d has been selected as the intended hash family, but no AuxPoW implementation exists).
- Orchard or Halo 2 support.
- An executable consensus rule enforcing the confirmed 21,000,000 ZBtc design cap or a finalized emission schedule.

The repository remains experimental and must not be used to store real funds.
