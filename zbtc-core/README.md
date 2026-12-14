# ZBTC Core

ZBTC Core is the planned lightweight, standalone C implementation of the ZBTC blockchain node.

This directory is an independent implementation track. The existing Bitcoin Knots-derived codebase remains intact as a reference and differential-testing baseline until the C implementation demonstrates equivalent, tested behavior for every required consensus rule.

## Current status

This is an initial build-system and test bootstrap only. It is **not** a functioning blockchain node. Consensus, block validation, transaction processing, P2P networking, wallet operations, mining integration, privacy, and post-quantum cryptography are not implemented here.

## Requirements

- C17 compiler
- CMake 3.16 or newer
- CTest (included with CMake)

## Build and test

From this directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Design rules

- Keep consensus-critical code small, deterministic, and independently testable.
- Do not introduce C++ into the core.
- Avoid unnecessary runtime dependencies.
- Use reviewed cryptographic libraries; do not invent cryptographic primitives.
- Keep networking, wallet, RPC, privacy, and UI boundaries separate from consensus.
- Never activate a consensus rule without specification, vectors, tests, and review.
- Preserve upstream copyright and license notices in the reference codebase.

See [Architecture](docs/ARCHITECTURE.md) for the staged design.
