# ZBtc Genesis and Launch Parameters

**Status:** Draft checklist; no ZBtc genesis block has been created.

## 1. Genesis principles

The genesis block and all network parameters must be reproducible and independently verifiable. No production network should launch with placeholder values or undocumented consensus assumptions.

## 2. Proposed developer allocation

The current proposal includes 1,100,000 ZBtc for the developer, intended to be available at launch with no lockup. This allocation is proposed to be part of—not additional to—the proposed 21,000,000 ZBtc maximum supply.

The destination address, public key/script representation, and exact genesis accounting are **TBD**. Do not invent an address. Do not commit private keys, seed phrases, or wallet backups to Git.

The allocation must be clearly disclosed as a premine/founder allocation in public launch materials.

## 3. Required genesis parameters

The following values must be selected, generated, and reviewed:

- Genesis timestamp and canonical genesis transaction.
- Genesis block header and resulting hash.
- Initial chain parameters and proof-of-work limit.
- Confirmed maximum supply: 21,000,000 ZBtc; base-unit precision and issuance schedule remain TBD.
- Developer allocation representation and destination.
- Network magic, default P2P/RPC ports, and address encodings.
- Seed nodes, checkpoints (if used), and DNS seed policy.
- AuxPoW chain identifier, activation policy, and validation rules.
- Block target and difficulty algorithm.
- Transparent and shielded transaction activation rules.
- Wallet derivation and backup compatibility requirements.

## 4. Launch gates

Mainnet launch must be blocked until:

1. Consensus and monetary rules are fully specified.
2. Genesis parameters can be independently reproduced.
3. Node and wallet tests pass on supported platforms.
4. AuxPoW and shielded transaction features have complete test vectors, if enabled.
5. Fuzzing, adversarial testing, and independent security review are complete.
6. Release binaries are reproducible and signed through a documented release process.
7. Network operators and users receive accurate documentation of premine, issuance, privacy limitations, and reorganization risk.

## 5. Current status

This file records a design checklist only. It does not create a genesis block, reserve an address, generate a wallet, or activate any consensus feature.
