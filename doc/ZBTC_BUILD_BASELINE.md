# ZBTC Build Baseline

## Purpose

This document records the first automated build baseline for the ZBTC fork. It does not declare the ZBTC consensus rules complete or Mainnet-ready.

## Current source status

- The repository is derived from Bitcoin Knots 29.x and retains upstream build and test infrastructure.
- `src/pow.cpp` currently implements the inherited periodic difficulty adjustment path, including the fork-specific Blake2b target-shift logic.
- ASERT is not implemented in the active proof-of-work path.
- `src/kernel/chainparams.cpp` still defines the inherited Bitcoin network parameter sets. ZBTC-specific Mainnet and Testnet identities, genesis blocks, ports, address prefixes, and consensus parameters are not finalized.
- The proof-of-work target validation path checks compact-target negativity, zero, overflow, and the configured `powLimit`.

## Baseline validation

The first CI run is intended to establish whether the current fork compiles and whether its inherited unit and functional test infrastructure runs successfully.

A passing upstream-derived CI run is only a build baseline. It does not prove that ZBTC consensus changes, ASERT, merged mining, shielded transactions, or post-quantum cryptography are implemented or validated.

## Required implementation sequence

1. Establish a green build baseline on the `zb-dev` branch.
2. Define and review the exact ASERT consensus specification, including anchor block, target spacing, half-life, integer arithmetic, rounding, and target clamping.
3. Implement ASERT and dedicated consensus tests.
4. Define ZBTC Testnet and Mainnet chain parameters and independently mined genesis blocks.
5. Add regression, functional, and cross-platform validation before any network launch.

## Status

Initial automated build baseline requested on 2026-12-14. Results must be recorded from the actual GitHub Actions run; no successful build or test result is claimed here.
