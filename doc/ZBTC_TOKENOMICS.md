# ZBtc Monetary Policy — Provisional

**Status:** Draft; values marked proposed are not yet consensus rules.

## 1. Maximum supply

The maximum supply is **confirmed at 21,000,000 ZBtc** by the project owner. This is a design decision to carry into the consensus specification. It must still be implemented with checked integer arithmetic and tested before it becomes an active network rule.

The monetary unit precision is **TBD**. The implementation must define integer base units and must never use floating-point arithmetic for consensus accounting.

## 2. Developer allocation proposal

A developer allocation of **1,100,000 ZBtc** has been requested as part of the proposed maximum supply.

Proposed properties:

- It is an allocation from the proposed 21,000,000 ZBtc maximum, not additional supply on top of that maximum.
- It is intended to be available from launch.
- No lockup or vesting schedule is intended.
- It must be assigned to a separately identified developer-controlled address.
- The address and allocation transaction/genesis representation remain **TBD** until the public address and exact genesis design are approved.
- Private keys must remain under the owner's control and must never be stored in this repository.

If the 21,000,000 cap is confirmed, 1,100,000 represents approximately 5.2381% of that cap.

This is a founder/developer premine allocation. It is not equivalent to coins earned gradually through mining, and public documentation must describe it transparently.

## 3. Mining issuance

The mining reward, emission curve, halving or reduction schedule, initial subsidy, and treatment of transaction fees are all **TBD**.

A one-second target interval makes it unsafe to copy Bitcoin's per-block subsidy without recalculating the resulting issuance rate. The schedule must be designed in terms of total issuance over time and validated against the maximum-supply invariant.

## 4. Required invariants

The consensus implementation must enforce:

- No transaction or block may create value outside the defined issuance rules.
- Total issued value must never exceed the confirmed maximum supply.
- All calculations use integer base units with checked arithmetic.
- Subsidy calculations are deterministic at every height.
- Developer allocation accounting is explicit and cannot be silently increased.
- Transparent and shielded pool accounting conserve value.

## 5. Decisions required before mainnet

- Confirm or change the 21,000,000 maximum supply.
- Select base-unit precision.
- Define the complete emission schedule and block subsidy function.
- Decide how the developer allocation is represented in genesis.
- Publish the developer allocation address and verify its ownership without publishing private key material.
- Define fee policy and shielded-pool accounting.
