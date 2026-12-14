# ZBtc Genesis and Launch Parameters

**Status:** Draft checklist; no ZBtc genesis block has been created.

## 1. Genesis principles

The genesis block and all network parameters must be reproducible and independently verifiable. No production network should launch with placeholder values or undocumented consensus assumptions.

## 2. Developer allocation

The confirmed design includes **1,100,000 ZBtc** for the developer, intended to be available at launch with no lockup. This allocation is part of—not additional to—the **21,000,000 ZBtc** maximum supply.

The destination address, public key/script representation, and exact genesis accounting are **TBD**. Do not invent an address. Do not commit private keys, seed phrases, or wallet backups to Git.

The allocation must be clearly disclosed as a premine/founder allocation in public launch materials.

## 3. Confirmed monetary parameters

- Maximum supply: **21,000,000 ZBtc**.
- Precision: **8 decimal places** (100,000,000 base units per ZBtc).
- Maximum base-unit supply: **2,100,000,000,000,000**.
- Developer allocation: **1,100,000 ZBtc**, included in the cap and unlocked at launch.
- Mining subsidy budget: **19,900,000 ZBtc** maximum, comprising the remaining supply.
- Target issuance period: **60 years**.
- Subsidy reduction direction: **halve the mining subsidy every four years** (15 nominal eras); initial subsidy, exact boundaries, rounding, and consensus implementation remain TBD.

## 4. Required genesis parameters

The following values must be selected, generated, and reviewed:

- **Selected testnet genesis message:** `ZBtc Testnet - Independent blockchain experiment`. This is the human-readable message to place in the genesis coinbase transaction; it is not itself a complete genesis transaction or a mined genesis block.
- Genesis timestamp, canonical genesis transaction structure, output script, header fields, proof-of-work target, nonce, and resulting hash must still be generated and independently verified.
- Genesis block header and resulting hash.
- Initial chain parameters and proof-of-work limit.
- Exact representation and destination of the developer allocation.

### Provisional public testnet identity (for review; not mainnet parameters)

The following isolated testnet values are proposed for implementation and collision checks. They are not finalized consensus parameters and must not be reused for mainnet.

| Setting | Provisional value |
|---|---|
| Network name | `zb-testnet` |
| P2P default port | `19445` |
| RPC default port | `19446` (loopback/local access by default) |
| P2P message-start bytes | `5a 42 54 54` (ASCII `ZBTT`) |
| Base58 P2PKH version | `65` |
| Base58 P2SH version | `66` |
| Bech32/Bech32m human-readable part | `tzb` |
| Data-directory suffix | `testnet-zb` |

These values require checks against deployed networks and local service conventions, then unit/functional tests for address encoding, message framing, RPC isolation, and data-directory separation. The testnet must use its own genesis and must not inherit Bitcoin testnet genesis, seeds, checkpoints, or chain history. Mainnet identifiers, ports, address prefixes, and HRP remain TBD.

- Mainnet network magic, ports, address encodings, and network identity (TBD).
- Seed nodes, checkpoints (if used), and DNS seed policy.
- AuxPoW chain identifier, activation policy, and validation rules.
- Block target and ASERT parameters (anchor block, validated half-life; 2,400 seconds is only a simulation candidate; proof-of-work limit, fixed-point arithmetic, and timestamp rules).
- Transparent and shielded transaction activation rules.
- Wallet derivation and backup compatibility requirements.
- Complete 60-year issuance schedule, including the selected four-year halving interval, mining allocation, initial subsidy, epoch boundaries, rounding, and terminal behavior.

## 5. Launch gates

Mainnet launch must be blocked until:

1. Consensus and monetary rules are fully specified.
2. Genesis parameters can be independently reproduced.
3. Node and wallet tests pass on supported platforms.
4. AuxPoW and shielded transaction features have complete test vectors, if enabled.
5. Fuzzing, adversarial testing, and independent security review are complete.
6. Release binaries are reproducible and signed through a documented release process.
7. Network operators and users receive accurate documentation of the premine, issuance, privacy limitations, and reorganization risk.

## 6. Current status

This file records a design checklist only. It does not create a genesis block, reserve an address, generate a wallet, or activate any consensus feature.
