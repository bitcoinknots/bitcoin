# ZBTC Core Architecture

**Status:** Initial architecture baseline. This document does not claim that the listed subsystems are implemented.

## 1. Objective

Build a lightweight, standalone ZBTC full node in C17 while preserving the security principles that motivated the Bitcoin Knots-derived reference implementation: independent validation, predictable consensus behavior, peer-to-peer operation, and user control.

The C implementation is developed alongside the existing reference code. The reference implementation is not deleted or rewritten until the new core passes defined behavioral and security gates.

## 2. Language and dependency policy

- Core implementation language: ISO C17.
- Build system: CMake.
- Keep the default node headless; no GUI toolkit is part of the node.
- Prefer a small number of well-maintained dependencies with clear licenses.
- Use established, reviewed cryptographic implementations for cryptographic operations.
- Do not implement custom cryptographic primitives.
- Optional user interfaces and explorers must remain outside consensus-critical code.

## 3. Subsystem boundaries

1. **Base:** byte encodings, bounded buffers, error handling, logging, and platform abstractions.
2. **Crypto adapters:** reviewed hash, signature, and key-management libraries behind narrow interfaces.
3. **Consensus:** transaction and block rules, proof-of-work validation, ASERT, and AuxPoW rules.
4. **Ledger:** UTXO state, script validation, state persistence, and recovery.
5. **Chain:** headers, block storage, chain selection, and reorganization handling.
6. **P2P:** peer discovery, message framing, synchronization, and DoS controls.
7. **Wallet:** key generation, signing, backup, restore, and transaction construction.
8. **RPC and CLI:** local node control and application interfaces.
9. **Privacy:** separately specified shielded transaction and proof subsystem.
10. **ZBTC-Q:** cryptographic agility and a carefully reviewed post-quantum migration path.

Consensus must not depend on wallet, RPC, UI, privacy presentation, or AI services.

## 4. Consensus safety requirements

- Consensus functions must be deterministic and independent of local time, locale, filesystem ordering, and network arrival order except where the protocol explicitly defines those inputs.
- All untrusted lengths, counts, and arithmetic must be checked before allocation or use.
- Integer widths, byte order, overflow behavior, and serialization must be explicit.
- Every consensus rule must have positive, negative, boundary, and malformed-input test vectors.
- No new consensus rule is activated on an existing network without a versioned specification and an activation plan.
- ASERT and AuxPoW remain inactive until their complete ZBTC parameters and validation rules are specified and tested.

## 5. Migration and reference strategy

The existing Knots-derived tree remains the behavioral reference during development. The C core must be tested against published Bitcoin vectors where rules are shared and dedicated ZBTC vectors where rules differ.

A subsystem is considered migrated only when:
- its behavior is specified;
- deterministic tests cover valid and invalid cases;
- differential tests against the reference are understood;
- fuzzing and sanitizer checks have been run where applicable;
- code review and dependency review are complete.

## 6. Initial milestones

- **M0 — Bootstrap:** C17 build, warning policy, test runner, and repository boundaries.
- **M1 — Base and serialization:** checked byte readers/writers, hashes through reviewed libraries, and canonical encodings.
- **M2 — Transaction primitives:** transaction data structures, identifiers, serialization, and validation scaffolding.
- **M3 — Script and UTXO:** script execution, spend validation, ledger persistence, and recovery.
- **M4 — Block and chain validation:** headers, proof of work, chain state, and reorganization behavior.
- **M5 — Network:** P2P framing, peer management, synchronization, and DoS protections.
- **M6 — ZBTC consensus:** finalized network parameters, issuance, ASERT, and AuxPoW.
- **M7 — Wallet and RPC:** spendable wallet, backup/restore, and local APIs.
- **M8 — Privacy and ZBTC-Q:** independent specifications, cryptographic review, implementation, and staged activation.
- **M9 — Testnet readiness:** reproducible builds, interoperability, security review, and operational testing.

## 7. Explicit non-goals for the bootstrap

The current bootstrap does not implement a blockchain, mining, networking, wallet, privacy, or quantum-resistant cryptography. It is only the buildable starting point for the new C implementation.
