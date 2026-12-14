# ZBTC Mainnet Readiness Audit

**Status:** Source inspection; no ZBTC network parameters or consensus changes are implemented by this audit.

## 1. Verified inherited behavior in `src/kernel/chainparams.cpp`

The current `zb-dev` source still contains Bitcoin-derived network identity and consensus settings:

- Mainnet uses the Bitcoin proof-of-work limit `00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff`.
- Mainnet target spacing remains 600 seconds and the retarget timespan remains 14 days.
- Mainnet subsidy halving interval remains 210,000 blocks.
- Mainnet P2P message start remains `f9beb4d9` and default P2P port remains 8333.
- Mainnet address encodings remain Bitcoin mainnet values: Base58 public-key prefix 0, script prefix 5, secret-key prefix 128, extended public/private key prefixes xpub/xprv, and Bech32 HRP `bc`.
- Mainnet genesis is still Bitcoin's genesis block: timestamp 1231006505, nonce 2083236893, compact target `0x1d00ffff`, 50 BTC coinbase reward, and Bitcoin genesis hash `000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f`.
- Testnet and regtest parameter classes are also inherited Bitcoin-derived configurations, not finalized ZBTC network definitions.

These values must not be presented as ZBTC Mainnet settings. They must be replaced or explicitly re-evaluated in a dedicated network-parameter implementation before any public ZBTC network launch.

## 2. Developer allocation consequence

The genesis helper's source comment explicitly notes that the genesis coinbase output cannot be spent because it did not originally exist in the database. Therefore, putting the 1,100,000 ZBTC developer allocation only into the genesis coinbase output would not satisfy the requirement for a spendable, developer-controlled allocation.

The selected initialization mechanism must create a consensus-recognized spendable state entry for the developer's verified wallet script. It must be covered by supply-conservation, wallet discovery, restore, and spend tests. The developer must generate and retain the private keys; no private key or address is to be invented or committed by automation.

## 3. Mainnet blockers confirmed by source inspection

1. ZBTC-specific Mainnet, Testnet, and Regtest chain identities and genesis blocks.
2. ZBTC monetary issuance implementation and exact 21,000,000 ZBTC supply accounting, including the 1,100,000 developer allocation.
3. ASERT implementation, anchor, target spacing, half-life, fixed-point arithmetic, compact-target rules, and adversarial tests.
4. AuxPoW proof parsing and validation, chain-ID collision review, parent-chain trust/reorganization policy, and miner/pool integration.
5. Wallet network encodings and secure key generation, backup, restore, and spend validation.
6. Privacy subsystem and ZBTC-Q cryptography remain research proposals and require separate implementations, reviews, and activation plans.
7. Testnet launch and operational validation before any Mainnet release.

## 4. Release discipline

Do not reuse Bitcoin Mainnet magic bytes, ports, address prefixes, seed nodes, checkpoints, genesis hash, or consensus activation heights as ZBTC values. Do not select arbitrary replacements merely to make the software start. Each value must be specified, tested for collision and compatibility, and frozen in a reproducible network specification.

A successful inherited upstream build would only establish that the inherited codebase builds. It would not establish that ZBTC consensus, issuance, AuxPoW, privacy, post-quantum security, or Mainnet readiness is complete.
