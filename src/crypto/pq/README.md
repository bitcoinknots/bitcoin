Post-quantum signature code (regtest prototype)
===============================================

Used by OP_CHECKSIGPQVERIFY, see `doc/pq-checksig-regtest.md`. REGTEST
PROTOTYPE: not for use with real funds.

Vendored, unmodified
--------------------

- `falcon512/`: PQClean `crypto_sign/falcon-512/clean` at commit
  `0586a824fc0d49df0b6b6e9179d8d15d06d0974f` (Falcon round-3 specification,
  "20211101 with PQClean patches"). MIT, Falcon Project / Thomas Pornin; see
  `falcon512/LICENSE`, which also carries the upstream note on patent
  US7308097B2 and its holder's licensing pledge (an open item for reviewers).
- `slhdsa/`: slhdsa-c (PQ Code Package, https://github.com/pq-code-package/slhdsa-c)
  at commit `dbfe42e6b0268ba31d568166550ee5bffa3be67d`, the FIPS 205 files needed
  for the SHA2 parameter sets. Apache-2.0 OR ISC OR MIT (used here under MIT);
  see `slhdsa/LICENSE`. Upstream passes the NIST ACVP vectors and still
  describes itself as work in progress.

Not vendored: PQClean's `common/fips202.c` (heap-allocated state, `exit()` on
allocation failure) and `common/randombytes.c`.

Bitcoin glue
------------

- `prefix.h`: force-included into every vendored C file; renames slhdsa-c's
  external symbols to `bitcoin_pq_*`. PQClean's Falcon symbols already carry
  the `PQCLEAN_FALCON512_CLEAN_` prefix.
- `fips202.h`, `shake256.cpp`: the incremental SHAKE256 interface Falcon
  needs, with the state on the caller's stack and Bitcoin's KeccakF.
- `randombytes.h`: randomness hook for the Falcon signer only.
- `falcon512.h`, `falcon512_verify.c`: strict Falcon-512 verify (rejects the
  zero-padded encoding that PQClean's verify also accepts).
- `slhdsa.h`, `slhdsa_verify.c`: SLH-DSA-SHA2-128s pure verify (FIPS 205
  Algorithm 24).
- `falcon512_sign.c`, `slhdsa_sign.c`: key generation and signing, built into
  `bitcoin_pq_sign` for tests, bench and `bitcoin-pqsign` only.

Libraries: `bitcoin_pq_verify` (linked into consensus code; no heap
allocation, no `exit()`) and `bitcoin_pq_sign`. The slhdsa-c signing
functions live in the same translation unit as its verifier, so they are
present in `bitcoin_pq_verify` but unused by consensus code.

Known-answer tests: `src/test/pq_checksig_tests.cpp` reproduces PQClean's
Falcon-512 NIST KAT (`nistkat-sha256` in PQClean's `META.yml`) through this
build, and checks SLH-DSA-SHA2-128s against NIST ACVP vectors
(`src/test/data/slh_dsa_sha2_128s_acvp.json`, from usnistgov/ACVP-Server
v1.1.0.40).
