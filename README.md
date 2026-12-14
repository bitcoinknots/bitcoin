# ZBTC

<p align="center">
  <img src="assets/zbtc-symbol.svg" alt="Official ZBTC logo" width="280">
</p>

ZBTC is an independent Bitcoin-derived proof-of-work blockchain designed to combine native SHA-256d mining, Bitcoin merged-mining compatibility, a fixed maximum supply of 21,000,000 ZBTC, and optional privacy features.

The project aims to provide its own independent blockchain network while building on Bitcoin's proven proof-of-work foundations. Native mining and merged mining are intended to be supported as complementary ways to contribute work to the ZBTC network.

> **Project status:** ZBTC is experimental and under development. The features and parameters described here are design goals unless explicitly identified as implemented, reviewed, and tested. Do not treat the network or its proposed features as production-ready.

## Core design goals

- **Independent blockchain:** ZBTC is a standalone network, not an ERC-20 or BEP-20 token.
- **Proof of work:** SHA-256d mining.
- **Merged mining:** Compatibility with Bitcoin merged mining is a design goal, alongside native ZBTC mining.
- **Monetary policy:** Maximum supply of 21,000,000 ZBTC.
- **Privacy:** Optional privacy features are part of the research and development roadmap.

## Technical foundation

ZBTC's initial codebase is derived from Bitcoin Knots. The project is developing its own network identity, protocol specifications, consensus parameters, and roadmap. Required upstream license and copyright notices are retained.

## Official identity

- **Project name:** ZBTC
- **Ticker:** ZBTC
- **Official logo:** [assets/zbtc-symbol.svg](assets/zbtc-symbol.svg)
- **Brand guidelines:** [doc/ZBTC_BRANDING.md](doc/ZBTC_BRANDING.md)

The official symbol is the integrated black Z and white Bitcoin-inspired B on a solid orange circular field. The symbol contains no ticker lettering or gold rim.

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
