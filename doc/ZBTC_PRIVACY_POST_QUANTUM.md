# ZBTC Privacy and Post-Quantum Security (ZBTC-Q)

**Status:** Research and design proposal; no privacy or post-quantum consensus implementation is claimed.

## 1. Goals

ZBTC intends to combine two distinct security capabilities:

1. Optional shielded transactions inspired by Zcash Orchard and its Halo 2 proving system.
2. A protocol-wide post-quantum cryptography track, named **ZBTC-Q**, for transaction authorization and other cryptographic components that require quantum-resistant migration.

These tracks must be designed together, but they must not be conflated. Adding a post-quantum signature to a transaction does not make the Orchard-inspired shielded protocol post-quantum secure.

## 2. Zcash-inspired shielded transaction direction

The privacy research direction includes:

- Shielded payment notes and encrypted note plaintexts.
- Zero-knowledge proofs for transaction validity.
- Commitment and nullifier mechanisms to prevent double spending while protecting transaction graph privacy.
- Wallet note scanning and viewing-key functionality.
- A shielded value pool with explicit accounting and transparent/shielded value-flow rules.
- Halo 2 as the current proving-system research direction, following the Zcash Orchard design as a reference.

ZBTC must specify its own consensus integration, domain separation, network parameters, transaction formats, wallet behavior, and activation rules. Compatibility with Orchard must not be claimed until exact compatibility is demonstrated; adaptation may be required.

## 3. Post-quantum signatures

The current candidates are:

- **ML-DSA (FIPS 204):** primary post-quantum transaction-signature candidate. ML-DSA-65 is a candidate parameter set for evaluation, not a frozen consensus choice.
- **SLH-DSA (FIPS 205):** hash-based alternative using a different mathematical approach; evaluate signature size, verification cost, wallet usability, and implementation maturity.

The final parameter set, encoding, domain separation, public-key/address representation, signature-size limits, fee accounting, and activation policy must be specified before consensus implementation.

## 4. Hybrid migration and crypto agility

The protocol should support versioned key and address formats and a staged migration. A hybrid authorization mode may require both a classical signature and a post-quantum signature during a transition period, but the exact acceptance rules and failure behavior must be formally specified.

Crypto agility must allow future algorithm replacement through explicit, versioned protocol upgrades. It must not permit nodes to interpret the same transaction differently.

## 5. Other cryptographic components

A separate cryptographic inventory and migration plan is required for:

- Shielded proof-system assumptions and elliptic-curve commitments.
- Note encryption and key agreement.
- Incoming, outgoing, and full viewing keys.
- Wallet seeds, derivation paths, backup, and recovery.
- Peer-to-peer secure channels, if used.
- Software release signing and other administrative signing keys.

ML-KEM (FIPS 203) is a key-encapsulation mechanism for establishing shared secrets; it is not a digital-signature algorithm and cannot directly replace transaction signatures.

## 6. Security and performance requirements

Before activation, ZBTC-Q and the shielded subsystem require:

- Independent cryptographic review and threat modeling.
- Test vectors and cross-implementation interoperability tests.
- Fuzzing and malformed-input testing.
- Measurements of signature/proof sizes, verification time, block weight, bandwidth, storage, and wallet performance.
- Explicit fee and denial-of-service protections for larger signatures and proofs.
- A documented migration, key rotation, recovery, and emergency response plan.

## 7. Current status and non-claims

No Orchard/Halo 2 subsystem or post-quantum signature system is represented as implemented by this document. ZBTC does not currently claim to be quantum-resistant. The shielded and post-quantum designs remain research proposals until specified, implemented, independently reviewed, tested, and activated.
