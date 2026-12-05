OP_CHECKSIGPQVERIFY (regtest prototype)
=======================================

Status: REGTEST ONLY. The deployment is unscheduled on every network and can
only be set on regtest with `-testactivationheight=pqchecksig@<height>`. Keys
produced by the test helpers are not secure. Nothing here is a proposal yet.

Goal
----

An opt-in post-quantum signature check that fits the rules already in force
on the BLAKE2b chain, in particular RDTS (BIP110): every push and witness
stack element is at most 256 bytes (a P2WSH witness script is exempt, like a
P2SH redeemScript), and unknown witness versions, unknown taproot
leaf versions and OP_SUCCESSx are invalid. A new witness version (P2TSH /
BIP360) or an OP_SUCCESS-based opcode would therefore be a hard fork relative
to RDTS. Redefining an upgradable NOP, as CLTV and CSV did, is a soft fork.

The container is P2WSH: the output commits only to a hash of the script.
Taproot outputs expose a curve point (the output key), which a quantum
attacker could use for a key-path spend, so a PQ check inside tapscript would
not protect the coins.

Opcode
------

`OP_CHECKSIGPQVERIFY` = `OP_NOP10` (0xb9).

Why NOP10: NOP2/NOP3 are CLTV/CSV, NOP4 is claimed by BIP119
(OP_CHECKTEMPLATEVERIFY), and NOP1 and NOP5-NOP9 are the ones other
proposals tend to reach for first. NOP10 is the last and least likely to
collide. The choice has no technical weight.

Script flag `SCRIPT_VERIFY_PQ_CHECKSIG` (bit 26). Without it the opcode is a
NOP (and `SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS` makes it non-standard, as
for every upgradable NOP). With it:

- outside witness v0 scripts (legacy, P2SH, tapscript) it fails
  (`SCRIPT_ERR_PQ_SIGVERSION`);
- inside witness v0 scripts it runs the check below and, like CLTV/CSV, does
  not pop anything.

Stack layout (top of stack last):

    <sig_1> ... <sig_m> <pk_1> ... <pk_k> <alg> <m> <k> <H>

`<alg> <m> <k> <H>` must be written in the script: the four opcodes right
before `OP_CHECKSIGPQVERIFY` must be push opcodes (data pushes, `OP_0`,
`OP_1NEGATE` or `OP_1`..`OP_16`), or the script fails
(`SCRIPT_ERR_PQ_OPERANDS`). Being consecutive pushes right before an
executed opcode, they were executed too and are exactly the top four stack
items. Only the chunks come from the witness. This ties the algorithm that
runs to the one the sigop count charges, makes every verification pay for
its own operands in script bytes, and puts `alg` and `H` under the
signature hash.

- `alg`: algorithm number (minimal script number). 1 = Falcon-512,
  2 = SLH-DSA-SHA2-128s. Any other value succeeds without further checks (so
  new algorithms can be added by soft fork) and is refused by policy
  (`SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PQ_ALG`).
- `m`, `k`: number of signature and public-key chunks, 1..32 each.
- `H`: 32 bytes, `SHA256(pk)`.
- `sig = sig_1 || ... || sig_m`; its last byte is the hash type.
- `pk = pk_1 || ... || pk_k`.
- Every chunk except the last of its group is exactly 256 bytes; the last is
  1..256 bytes. This makes the split canonical (third parties cannot re-chunk
  a witness) and is defined independently of the RDTS constant so it stays
  canonical if RDTS expires.

Checks, in order: witness v0; operands written in the script; stack depth;
`alg` known (otherwise succeed, see above); `m`, `k` in range; `H` is 32
bytes; chunking canonical; `pk` has the algorithm's public key size (897
bytes for Falcon-512, 32 for SLH-DSA-SHA2-128s, `SCRIPT_ERR_PQ_PUBKEY_SIZE`);
`SHA256(pk) == H`; hash type; signature valid. Any failure fails the script.
The public key size is checked before the signature cache is consulted, so
validity never depends on the cache.

Hash type: only `SIGHASH_ALL` (0x01), or `SIGHASH_ALL|SIGHASH_UNIFIED`
(0x21) where `SCRIPT_VERIFY_UNIFIED_SIGHASH` applies. The message is the
32-byte signature hash an ECDSA signature in the same script would sign: the
BIP143 hash for 0x01, the BLAKE2b fork's unified hash for 0x21. scriptCode is
the witness script from the last OP_CODESEPARATOR, as for OP_CHECKSIG, so
the message also commits to `alg` and `H`, which are always in the script.

Templates
---------

Plain:

    <alg> <m> <k> <SHA256(pk)> OP_CHECKSIGPQVERIFY
    OP_2DROP x ((4+m+k)/2) [OP_DROP] OP_1

    witness: sig_1 .. sig_m  pk_1 .. pk_k  witnessScript

Hybrid (recommended, see below):

    <33-byte secp256k1 key> OP_CHECKSIGVERIFY
    <alg> <m> <k> <SHA256(pk)> OP_CHECKSIGPQVERIFY
    OP_2DROP x ((4+m+k)/2) [OP_DROP] OP_1

    witness: sig_1 .. sig_m  pk_1 .. pk_k  <ecdsa sig>  witnessScript

Standard templates fix `m` and `k` per algorithm: the chunk counts of the
maximum signature plus hash type byte and of the exact public key. Falcon-512:
m = 3, k = 4. SLH-DSA-SHA2-128s: m = 31, k = 1. A Falcon-512 signature always
fills three chunks: its compressed encoding takes at least 9 bits per
coefficient (576 bytes for 512 coefficients), plus a 1-byte header and a
40-byte nonce, so with the hash type byte it is at least 618 bytes; the
encoding allows at most 752 + 1. Both are within 513..768.

The public key is not in the script: pushes inside a script are limited to
256 bytes under RDTS too, so a Falcon key (897 bytes) would take four pushes
and four drops in every script that uses it. Committing to `SHA256(pk)`
keeps the script short and the output a commitment to a hash of the key
until it is spent.

Before activation (safety)
--------------------------

As with every NOP redefinition, a plain-template output is anyone-can-spend
until activation: the script is pushes and drops. The functional test mines
such a spend with a garbage witness before activation. This cannot be
removed, only mitigated:

- Policy refuses spends of the template before activation (the opcode is a
  discouraged upgradable NOP and the template exemption below is off). Miners
  are not bound by policy.
- Policy cannot refuse creating such outputs: a P2WSH output is a hash, so
  the template is not visible until it is spent.
- The hybrid template stays protected by its secp256k1 key before activation
  (the test shows a block with a wrong secp256k1 signature is rejected, and
  one with the right secp256k1 signature and a garbage PQ signature is
  accepted, exactly like an ordinary single-key output), and by both keys
  after activation. Until activation is buried, wallets should only create
  hybrid outputs, and plain ones only after.

The hybrid output is as quantum-safe as the plain one once active: its
secp256k1 key is only revealed in the spending witness, by which time the PQ
signature is also required.

Algorithms
----------

Falcon-512, round-3 specification: PQClean `crypto_sign/falcon-512/clean`,
vendored unmodified under `src/crypto/pq/falcon512/`. Only `codec.c`,
`common.c` and `vrfy.c` are linked into consensus code, through
`bitcoin_falcon512_verify()`, which differs from PQClean's verify in one
respect: it rejects the zero-padded "falcon-padded-512" encoding PQClean also
accepts, so a signature has a single valid encoding. Public key 897 bytes;
detached signature (0x39 header, 40-byte nonce, compressed s2) at most 752
bytes, about 655 on average. The message is the 32-byte signature hash, with
no context string. Key generation and signing (floating point) are built
only into tests, bench and `bitcoin-pqsign`.

FIPS 206 (FN-DSA) status: not published. On 2026-12-05 NIST's PQC project
page still lists it as "in development", and csrc.nist.gov has neither an
initial public draft nor a final FIPS 206. So the prototype keeps round-3
Falcon. Expected deltas, to be confirmed against the draft when it appears
(FIPS 204 and 205 changed their submissions the same way): a pure mode
signing `M' = 0x00 || len(ctx) || ctx || M` and a pre-hash mode, as in FIPS
204/205; possibly a fixed-length (padded) signature encoding; and a
normative specification of the floating-point key generation and signing.
Verification arithmetic (NTT, norm bound) is not expected to change. When
FIPS 206 is published, Falcon-512 here should become FN-DSA-512 pure with the
same context string as SLH-DSA, under a new algorithm number (or replace 1
before any deployment), with the official vectors.

Patent: PQClean's Falcon LICENSE notes that patent US7308097B2 may apply to
parts of Falcon, and that its holder pledged (in the IP statements submitted
to NIST) a worldwide non-exclusive license, without compensation, if Falcon
is standardized. This is an open item for reviewers; it is not a question
this prototype can settle.

SLH-DSA-SHA2-128s (FIPS 205, final since August 2024): slhdsa-c (PQ Code
Package), vendored unmodified under `src/crypto/pq/slhdsa/` (FIPS 205 files
for the SHA2 parameter sets). Upstream passes all NIST ACVP vectors; the unit
tests here check the SHA2-128s keyGen, deterministic sigGen and sigVer
vectors (pure external interface) from usnistgov/ACVP-Server v1.1.0.40.
Upstream still calls slhdsa-c work in progress. The opcode uses pure
SLH-DSA (Algorithm 24) with context string `OP_CHECKSIGPQVERIFY`, so a key's
signatures from other uses cannot be replayed here. Public key 32 bytes,
signature 7856 bytes. Stateless and multi-use: reusing a key, including
re-signing for RBF, is safe (shown by the tests). Round-3 SPHINCS+ (what
PQClean ships) differs from FIPS 205 in the message wrapping (context
string, pure/pre-hash modes) and in using SHA-512 for some functions at
security levels 3 and 5, so it was not used.

The earlier WOTS+ (one-time, home-made) algorithm was dropped.

Deployment and RDTS
-------------------

`DEPLOYMENT_PQCHECKSIG` is a buried deployment whose height defaults to
"never" on all chains; only regtest can set it. A height-based deployment
was used for determinism in tests; a real deployment would need its own
activation mechanism. The flag joins the block script flags from that height.
The mempool adds it when it applies to the next block (it is a plain
restriction, unlike the unified sighash switch, so it follows the height).

The functional test runs on a regtest chain with
`-testactivationheight=blake2b@100 -rdtsexpiry=2000000000`, so RDTS is active
for every block it builds, and checks that a 257-byte chunk is refused by
RDTS before the opcode runs.

Policy
------

Default P2WSH standardness (80-byte items, 100 items, 3600-byte script) and
the witness size limit (`-maxscriptsize`, 1650 bytes by default) refuse these
spends. Once the opcode applies to the next block, a P2WSH input is exempt
from those limits if and only if its witness script is exactly a standard
template (plain or hybrid, known algorithm, the template's chunk counts) and
its witness has exactly that template's items, each at most 256 bytes (the
secp256k1 signature at most 80). Everything else keeps the default limits.
The functional test runs both nodes with the default policy.

Sigops, validation cost and caching
-----------------------------------

Under the flag, each `OP_CHECKSIGPQVERIFY` in a P2WSH witness script adds to
the witness sigop count (block limit 80000, standard limit 16000): Falcon-512
2, SLH-DSA-SHA2-128s 16, and 16 (the maximum, so assigning an algorithm
later can only lower it) for any other algorithm number, an algorithm not
written as `OP_1`..`OP_16`, or an opcode not preceded by four pushes (which
cannot execute). The algorithm is read from the push four opcodes before
the opcode. Since the interpreter takes its operands from those same pushes,
the charge is never lower than the algorithm that runs.

Measured on the reference machine (Ryzen 9 9900X, `bench_bitcoin
-filter=PQVerify.*`), one secp256k1 ECDSA verification = 20.5 us:

| check                         | time     | x ECDSA | sigops |
|-------------------------------|---------:|--------:|-------:|
| Falcon-512 verify             |  25.5 us |   1.24  |    2   |
| SLH-DSA-SHA2-128s verify      | 232.3 us |  11.3   |   16   |

slhdsa-c uses its own portable SHA-256 (no SHA-NI), so the ratio should
carry over to other machines. Only the lowest hypertree layer's WOTS+
message depends on the signer's choice (through the randomizer R), so
grinding can raise verification time by roughly 15% at most; 16 covers that
with margin. Using Bitcoin's accelerated SHA-256 inside slhdsa-c would make
SLH-DSA verification several times faster; it was not done to keep the
vendored code unmodified.

For the standard templates, weight bounds these spends more than sigops do:
per input they carry 1.6-8 kB of witness, so they cost less validation time
per weight unit than a P2WPKH spend (1-in-1-out transactions: P2WPKH
~47 ns/WU, Falcon ~13 ns/WU, SLH-DSA ~28 ns/WU). With RDTS's 800000 WU block
limit at most ~95 SLH-DSA template spends fit in a block (~22 ms to verify).

That is not the worst case. The opcode leaves the stack unchanged, so a
witness script can check the same signature again: each extra check costs
its operands and the opcode (37 bytes for Falcon, 38 for SLH-DSA, whose
`m` = 31 is a two-byte push) plus `OP_2DROP OP_2DROP`, and is charged its
sigops again. The witness script is exempt from RDTS's 256-byte element
limit (only `MAX_SCRIPT_SIZE`, 10000 bytes, and the 201 non-push opcode
limit apply; three of those per extra check), so a single input can hold
about 60 checks of one SLH-DSA signature. What bounds a block is therefore
the sigop limit, as for ECDSA: 80000 sigops allow at most 5000 SLH-DSA
checks (~1.2 s on the reference machine) or 40000 Falcon checks (~1.0 s),
against ~1.6 s for 80000 ECDSA checks. Only miners can build such blocks:
policy accepts just the templates. Before the operands had to be in the
script, the algorithm was read from the stack, so a script could be charged
as Falcon (2) and run SLH-DSA (16); that broke this bound.

Valid PQ signatures go into the signature cache like ECDSA and Schnorr ones
(entry `SHA256(nonce || 'P' padding || alg || sighash || len(pk) || pk ||
sig)`, with the public key's length so the boundary between key and
signature is part of the entry), so a
transaction verified on mempool acceptance is not verified again in the
block even when the script execution cache misses.

Sizes (1 input, 1 P2WSH output, from the functional test)
---------------------------------------------------------

| spend                   | witness items | witness bytes | weight | vsize |
|-------------------------|--------------:|--------------:|-------:|------:|
| Falcon-512              |  3+4+1 = 8    |  ~1616        | ~1994  | ~499  |
| hybrid secp256k1+Falcon |  3+4+1+1 = 9  |  ~1723        | ~2101  | ~526  |
| SLH-DSA-SHA2-128s       | 31+1+1 = 33   |   8040        |  8418  | 2105  |
| P2WPKH (reference)      |       2       |   ~108        |  ~437  | ~110  |

Falcon sizes vary by a few bytes with the signature length.

Code hygiene
------------

- Vendored code is unmodified; slhdsa-c's external symbols are renamed to
  `bitcoin_pq_*` by a force-included header, PQClean's are already prefixed.
- Nothing linked into consensus code allocates or calls `exit()`: PQClean's
  `fips202.c` (heap state, `exit()` on allocation failure) is replaced by a
  stack-only SHAKE256 over Bitcoin's KeccakF, checked against known digests
  and by rerunning PQClean's Falcon NIST KAT through it.
- The vendored directories are excluded from the lint checks like other
  external code.
- slhdsa-c's signing code shares a translation unit with its verifier, so it
  is linked into `bitcoin_pq_verify` but not called by consensus code.

Open items
----------

- FIPS 206 alignment (above) and the Falcon patent note.
- A real activation mechanism.
- Only SIGHASH_ALL; no ANYONECANPAY/SINGLE/NONE.
- slhdsa-c is "work in progress" upstream.
- Sigop costs were measured on one x86-64 machine only.
