# ZBtc Privacy Architecture — Orchard and Halo 2

**Status:** Research and integration plan; not implemented.

## 1. Objective

ZBtc is evaluating shielded transactions based on the Zcash Orchard protocol and its Halo 2 proving system. Orchard defines a shielded transaction protocol and associated state/accounting rules; Halo 2 is a proving system used by the protocol. They are related but are not interchangeable names for the same component.

This document does not claim that the current Bitcoin Knots-derived code can create or verify Orchard transactions.

## 2. Integration scope

A complete integration is substantially more than adding a proof-verification library. It requires a coherent protocol and wallet design covering:

- Shielded transaction serialization and consensus validation.
- Note commitments and the commitment tree.
- Nullifier derivation and duplicate-spend prevention.
- Value balance and conservation of value across transparent and shielded pools.
- Proof generation and verification, including parameter and circuit compatibility.
- Note encryption, viewing keys, spending keys, and address formats.
- Wallet scanning, synchronization, recovery, backup, and rescan behavior.
- Fee rules, transaction weight/resource limits, mempool policy, and relay behavior.
- Activation rules, versioning, test vectors, and upgrade compatibility.

All monetary accounting must be consensus-enforced and tested against independent reference vectors.

## 3. Language and process boundary

Bitcoin Knots is primarily C++. Orchard and Halo 2 implementations are associated with the Rust ecosystem. The project must evaluate a narrow, audited integration boundary rather than casually embedding foreign-language code.

Possible approaches include a carefully versioned FFI boundary or a separately maintained Rust component with a strict, deterministic interface. The choice is **TBD** and must account for reproducible builds, memory safety, error handling, platform support, and supply-chain review.

## 4. Compatibility policy

The project must select and pin an exact Orchard protocol/specification and implementation version. Compatibility must be demonstrated through published test vectors. Any divergence from the reference protocol must be explicit, justified, and independently reviewed.

## 5. Phased implementation

1. **Research:** map Orchard consensus requirements to the Bitcoin-derived transaction and UTXO model.
2. **Prototype:** build isolated proof and serialization experiments without enabling them in mainnet consensus.
3. **Accounting review:** formally specify value conservation, fees, nullifiers, and shielded-pool invariants.
4. **Wallet prototype:** implement key handling, note encryption, scanning, recovery, and user-visible transaction states.
5. **Testnet:** run interoperability, fuzzing, performance, and adversarial tests.
6. **Independent audit:** review cryptography, circuits, implementation, wallet security, and consensus integration.
7. **Activation:** publish an explicit activation height or deployment mechanism only after review.

## 6. Security and privacy caveats

Shielded transaction privacy depends on correct protocol integration, wallet behavior, anonymity-set usage, network-layer behavior, and operational practices. The project must not promise perfect anonymity or quantum resistance without specific evidence.

The current repository does not yet implement Orchard or Halo 2 support.
