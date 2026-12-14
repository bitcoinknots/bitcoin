# ZBtc Monetary Policy — Provisional

**Status:** Draft; values marked proposed are not yet consensus rules.

## 1. Maximum supply and precision

The maximum supply is **confirmed at 21,000,000 ZBtc** by the project owner. The monetary unit precision is **8 decimal places**, with **100,000,000 base units per ZBtc**.

The maximum supply therefore equals 2,100,000,000,000,000 base units. Consensus accounting must use integer base units only, never floating-point arithmetic. The cap must be enforced with checked arithmetic and tested before it becomes an active network rule.

## 2. Developer allocation

A developer allocation of **1,100,000 ZBtc** is confirmed as part of the 21,000,000 ZBtc maximum supply.

- It is included within—not additional to—the maximum supply.
- It is intended to be available from launch.
- There is no lockup or vesting schedule.
- It must be assigned to a separately identified developer-controlled address.
- The address and exact genesis representation remain **TBD** until approved.
- Private keys must remain under the owner's control and must never be stored in this repository.

The allocation equals approximately 5.2381% of the maximum supply. It is a founder/developer premine allocation, not coins earned gradually through mining. Public documentation must describe it transparently.

## 3. Mining allocation

The project owner has approved the remaining **19,900,000 ZBtc** as the maximum budget for mining subsidies. Together, the 1,100,000 ZBtc developer allocation and 19,900,000 ZBtc mining allocation account for the full 21,000,000 ZBtc cap. No additional block subsidy or other issuance may be created outside these allocations.

The mining allocation is a ceiling, not a promise that every base unit will be emitted. The exact subsidy function must never exceed this budget. Transaction fees are transfers of existing value and are not newly issued subsidy.

## 4. Mining issuance period

The project owner has selected a **60-year target issuance period** and a **four-year subsidy-halving interval** as the monetary-policy design direction. This implies 15 nominal four-year issuance eras. These are design decisions, not yet executable consensus rules, and do not promise that every unit will necessarily be mined.

The initial subsidy, exact era boundaries, fee treatment, and terminal behavior remain **TBD**. A preliminary calculation for 15 four-year eras, each containing 126,230,400 expected one-second block intervals, gives an initial subsidy near 0.07882655 ZBtc per block. This is illustrative only: actual subsidy constants must be derived and verified in integer base units, with rounding remainder and terminal behavior explicitly tested before consensus implementation. The schedule must be calculated against elapsed consensus time or carefully specified epochs—not copied from Bitcoin's per-block subsidy—because the proposed one-second target would otherwise create a radically different issuance rate.

The final schedule must account for the developer allocation within the 21,000,000 ZBtc cap and ensure that mining issuance plus all other issuance can never exceed the remaining supply. Any rounding remainder and post-schedule behavior must be explicitly specified.

## 5. Required invariants

The consensus implementation must enforce:

- No transaction or block may create value outside the defined issuance rules.
- Total issued value must never exceed 2,100,000,000,000,000 base units.
- All calculations use integer base units with checked arithmetic.
- Subsidy calculations are deterministic for every block and epoch.
- Developer allocation accounting is explicit and cannot be silently increased.
- Transparent and shielded pool accounting conserve value.

## 6. Decisions required before mainnet

- Define the complete 60-year emission curve and subsidy function, using the selected four-year halving interval.
- Finalize the initial subsidy, exact epoch boundaries, and rounding rules for the approved 19,900,000 ZBtc mining budget.
- Decide how the developer allocation is represented in genesis.
- Approve and publish the developer allocation address, verifying ownership without publishing private key material.
- Define fee policy and shielded-pool accounting.
- Specify how consensus time and epoch boundaries resist timestamp manipulation.
