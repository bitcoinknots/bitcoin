# ZBTC

<p align="center">
  <img src="assets/zbtc-symbol.svg" alt="Official ZBTC logo" width="280">
</p>

ZBTC is an independent Bitcoin-derived proof-of-work blockchain designed to combine native SHA-256d mining, Bitcoin merged-mining compatibility, a fixed maximum supply of 21,000,000 ZBTC, Zcash-inspired shielded transactions, and a post-quantum cryptography roadmap.

ZBTC aims to provide an independent network with transparent and shielded payment capabilities. Its privacy research is based on the Zcash Orchard design and the Halo 2 proving system, while its post-quantum security work is a separate protocol track intended to protect transaction authorization and key-management mechanisms using standardized post-quantum cryptography.

Native mining and Bitcoin merged mining are intended to be complementary ways to contribute proof of work to ZBTC. The project also intends to support privacy-preserving transactions without making shielded functionality mandatory for every user.

> **Project status:** ZBTC is experimental and under development. SHA-256d, merged mining, shielded transactions, Orchard/Halo 2 integration, and post-quantum cryptography are design goals unless explicitly identified as implemented, reviewed, and tested. The project does not currently claim quantum resistance or production-ready privacy.

## Core design goals

- **Independent blockchain:** A standalone proof-of-work network, not an ERC-20 or BEP-20 token.
- **Proof of work:** Native SHA-256d mining.
- **Bitcoin merged mining:** Research and implementation of Bitcoin-compatible AuxPoW merged mining alongside native mining.
- **Monetary policy:** Maximum supply of 21,000,000 ZBTC, with the detailed issuance rules specified in the design documents.
- **Shielded privacy:** Research and adaptation of Zcash Orchard-inspired shielded transactions, zero-knowledge proofs, encrypted payment notes, and wallet scanning.
- **Zero-knowledge proving:** Halo 2 is the current proving-system research direction for shielded transaction validity.
- **Post-quantum security (ZBTC-Q):** A protocol-wide migration plan for quantum-resistant signatures, key formats, wallet support, and relevant secure key-establishment mechanisms. ML-DSA (FIPS 204) is the primary signature candidate and SLH-DSA (FIPS 205) is the hash-based alternative under evaluation.
- **Crypto agility and hybrid transition:** Design for algorithm agility and a staged hybrid transition, subject to explicit protocol specifications, security review, and consensus activation.

## Privacy and post-quantum security

ZBTC's privacy roadmap and post-quantum roadmap are related but distinct security efforts. Orchard/Halo 2-inspired shielded transactions do not automatically become post-quantum secure by using a post-quantum transaction signature. The shielded proof system, curve assumptions, note encryption, key agreement, viewing keys, and wallet recovery design each require separate cryptographic analysis and a migration plan.

The project will not claim end-to-end post-quantum protection until every relevant cryptographic component has been reviewed and the complete design has been implemented and independently assessed.

## Technical foundation

ZBTC's initial codebase is derived from Bitcoin Knots. The project is developing its own network identity, protocol specifications, consensus parameters, privacy subsystem, and post-quantum security architecture. Required upstream license and copyright notices are retained.

## Official identity

- **Project name:** ZBTC
- **Ticker:** ZBTC
- **Official logo:** [assets/zbtc-symbol.svg](assets/zbtc-symbol.svg)
- **Brand guidelines:** [doc/ZBTC_BRANDING.md](doc/ZBTC_BRANDING.md)

The official symbol is the integrated black Z and white Bitcoin-inspired B on a solid orange circular field. The symbol contains no ticker lettering or gold rim.

## Mainnet readiness

A source audit of the inherited Bitcoin network parameters and remaining ZBTC launch blockers is available in [doc/ZBTC_MAINNET_READINESS_AUDIT.md](doc/ZBTC_MAINNET_READINESS_AUDIT.md). The current inherited Bitcoin genesis and network settings are not ZBTC Mainnet parameters.

## Developer allocation

The 1,100,000 ZBTC developer allocation is intended for a dedicated wallet controlled by the developer, with no protocol lock or vesting. Its spendable initialization mechanism and wallet requirements are documented in [doc/ZBTC_DEVELOPER_ALLOCATION.md](doc/ZBTC_DEVELOPER_ALLOCATION.md). This is a design requirement, not a claim that the wallet or on-chain allocation has already been created.

## Development

Protocol changes require:
- A written specification.
- Careful implementation and security review.
- Deterministic unit and integration tests.
- Independent validation before any production release.

Features described in design documents are proposals until their implementation and tests are complete.

## Repository structure

- `src/` — protocol and application source code.
- `doc/` — technical specifications and project documentation.
- `test/` — automated and functional tests.
- `assets/` — official project visual assets.

## License

See [COPYING](COPYING) for the license and required notices applicable to this repository.
