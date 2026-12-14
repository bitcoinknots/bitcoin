# ZBtc — Preliminary Architecture Specification

**Status:** Draft / research specification  
**Base:** Bitcoin Knots, branch `29.x-knots`  
**Development branch:** `zb-dev`

## 1. Project intent

ZBtc is intended to become an independent Bitcoin-derived blockchain. It is not a Bitcoin token and is not intended to require changes to Bitcoin consensus.

The current design goals are:

- Preserve the security-oriented UTXO model and operational discipline of the Bitcoin codebase.
- Use **SHA-256d (double SHA-256)** as the selected proof-of-work hash and pursue Bitcoin merged mining through a Namecoin-style AuxPoW compatibility design. The ZBtc chain ID, canonical proof serialization, and Bitcoin parent-chain trust/reorganization policy remain unassigned or unresolved.
- Research a one-second target block interval without treating it as a guaranteed block cadence or instant finality.
- Use ASERT as the selected difficulty-adjustment algorithm, subject to complete parameter specification, implementation, and testing. A 2,400-second (40-minute) half-life is the current evaluation candidate only; it is not yet a consensus constant.
- Explore shielded transactions inspired by the Zcash Orchard protocol and Halo 2 proving system.
- Design a separate post-quantum security track (ZBTC-Q), evaluating NIST-standardized ML-DSA (FIPS 204) signatures and SLH-DSA (FIPS 205) as an alternative, with algorithm agility and a staged hybrid transition.
- Treat post-quantum protection of shielded proofs, note encryption, key agreement, viewing keys, and wallet recovery as separate research requirements; Orchard/Halo 2 compatibility does not itself provide post-quantum security.
- Maintain a transparent monetary policy with a hard maximum supply of **21,000,000 ZBtc**, **8 decimal places**, and a **60-year target issuance period**.

These are design goals and confirmed monetary design choices. They are **not implemented features** merely because they appear in this document or in the repository description.

## 2. Confirmed monetary design

- Maximum supply: 21,000,000 ZBtc.
- Precision: 8 decimal places (100,000,000 base units per ZBtc).
- Maximum base-unit supply: 2,100,000,000,000,000.
- Developer allocation: 1,100,000 ZBtc, included within the maximum supply and intended to be unlocked at launch with no lockup.
- Mining subsidy budget: 19,900,000 ZBtc maximum, comprising the remaining supply.
- Target issuance period: 60 years.

The selected issuance direction is a 60-year target period with the mining subsidy halving every four years (15 nominal eras). The mining subsidy budget is capped at 19,900,000 ZBtc. The precise emission function, initial subsidy, epoch boundaries, rounding behavior, and terminal issuance rules remain to be specified and implemented. The developer allocation is a premine/founder allocation and must be disclosed as such. No production developer address or private key is defined in this document.

## 3. Architectural boundaries

The implementation should be divided into independently reviewable areas:

1. **Base chain:** Bitcoin Knots-derived node, UTXO validation, P2P networking, storage, and RPC.
2. **Consensus and mining:** ZBtc chain parameters, block validation, difficulty adjustment, and any AuxPoW validation.
3. **Privacy subsystem:** Zcash Orchard-inspired shielded transaction protocol, Halo 2 proof verification, note encryption, wallet scanning, and accounting.
4. **Post-quantum security (ZBTC-Q):** post-quantum signature schemes, address/key formats, transaction authorization, validator or software-signing use where applicable, hybrid migration, algorithm agility, and a separate assessment of shielded-system cryptographic assumptions.
5. **Wallet and tooling:** key management, transparent and shielded addresses, transaction construction, backup and recovery.
6. **Infrastructure:** mining pool support, explorers, bootstrap nodes, release engineering, monitoring, and reproducible builds.

No subsystem should be represented as production-ready until it has implementation, tests, security review, and documented activation rules.

## 4. Compatibility and upstream discipline

- Record the exact upstream Bitcoin Knots tag and commit used for every integration milestone.
- Preserve required upstream copyright notices and licenses.
- Keep ZBtc-specific consensus changes isolated and documented.
- Regularly review upstream security fixes and define a controlled backport process.
- Never silently change consensus behavior in a maintenance release.

## 5. Security principles

- Consensus-critical parsing and validation must be deterministic.
- Invalid or ambiguous proofs must be rejected.
- Monetary accounting must be independently testable.
- Private keys, seed phrases, and production signing secrets must never be committed to Git.
- Consensus changes require test vectors, adversarial tests, peer review, and an activation plan.
- Experimental features must be disabled by default until their activation criteria are met.

## 6. Current implementation status

The `zb-dev` branch begins as a documentation-only design branch. The inherited Bitcoin Knots code has not thereby gained AuxPoW, a one-second block target, Orchard, or Halo 2 support.

## 7. Open decisions

The following must be resolved before a production genesis block or consensus release:

- Exact 60-year issuance curve, mining allocation, initial subsidy, four-year halving epoch boundaries, rounding, and terminal behavior.
- Exact block interval, ASERT anchor, validated half-life (2,400 seconds is only an evaluation candidate), proof-of-work limit, fixed-point rounding, and timestamp rules.
- Exact AuxPoW commitment/proof format, chain identifier, parent/auxiliary target relationship, and miner/pool integration details for SHA-256d merged mining.
- Whether non-merged ZBtc mining is supported.
- AuxPoW format, chain identifier, commitment rules, and activation height.
- Shielded transaction activation and exact Orchard compatibility/adaptation target.
- ZBTC-Q signature parameter set, transaction encoding, address/key versioning, hybrid verification rules, migration and activation policy.
- Post-quantum assessment and replacement strategy for shielded proof-system assumptions, note encryption, key agreement, and wallet viewing/recovery keys.
- Network magic, ports, address encodings, genesis parameters, and bootstrap strategy.
- Wallet scope and supported platforms.
