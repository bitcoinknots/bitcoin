# ZBTC Build Bootstrap

## Purpose

This document records the first automated build baseline for the `zb-dev` branch after GitHub Actions was enabled.

## Current status

- The repository is derived from Bitcoin Knots 29.x.
- The existing CI workflow is inherited from the upstream project.
- The current proof-of-work implementation in `src/pow.cpp` still contains the inherited periodic retargeting algorithm.
- ZBTC ASERT consensus code has not yet been implemented.
- ZBTC-specific mainnet and testnet consensus parameters are not yet finalized.
- No successful ZBTC build or test result is claimed by this document.

## Bootstrap procedure

1. Push this commit to `zb-dev` to trigger the configured GitHub Actions workflow.
2. Review the CI jobs and preserve their complete logs.
3. Fix only reproducible build or test failures in this baseline stage.
4. Implement ASERT only after its anchor, target spacing, half-life, integer arithmetic, rounding, and boundary behavior are specified and covered by tests.
5. Treat upstream baseline CI success as a build baseline, not as proof that ZBTC consensus rules are complete or safe.

## Required consensus work before a ZBTC network launch

- Implement and test the selected ASERT algorithm.
- Finalize and independently test ZBTC genesis and chain parameters.
- Verify compact-target decoding, canonical encoding, overflow, zero, negative, and `powLimit` boundaries.
- Add native PoW and AuxPoW validation tests before enabling merged mining.
- Run unit, functional, and regression tests on the final consensus rules.
