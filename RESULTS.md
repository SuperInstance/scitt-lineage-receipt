# RESULTS — scitt-lineage-receipt 0.1.0

**Date:** 2027-01-01T05:13:07Z
**Pre-registration:** `PRE-REGISTRATION.md` sha256 `2fa1cf227d16f9938057fea74a26b4079f4aa1c5fa27c7c534db95bf32bbf847`, frozen 2027-01-01T05:07:22Z **before** the first `cargo test`. Hash re-checked after the runs: unchanged.
**Kills:** not re-tuned. Seed `0x5C1771EA6E000001`, 32 trials, xorshift64.

## Verdict

The frozen kills hold on the gated candidate. `[measured]`

The first candidate that compiled accepted a receipt whose tree size had been changed from 4 to 3. That run is recorded below. The kill was not rewritten. The verifier was then required to rebuild the offline fixture tree from the envelope bytes and to refuse a receipt that does not name that tree. The gated run refused the same planted forgery.

## Differentiation `[verified-by-fetch]`

crates.io, fetched 2027-01-01 with a User-Agent:

| crate | crates.io max | what it checks | what it does not check |
|---|---|---|---|
| `scitt-cose-receipt` | 0.3.0 | receipt signature and RFC 9162 inclusion; README says it never reads a Signed Statement | weight-journal replay, MAV2 tree digest, lineage verdict |
| `scitt` | 0.3.0 | statements, receipts, checkpoints, RFC 9162 trees | weight-journal replay, MAV2 tree digest, lineage verdict re-derived from a journal |
| `scitt-lineage-receipt` | unpublished, name HTTP 404 | inclusion proof re-derived against the fixture tree, then journal replay and MAV2 re-fold | live transparency-service registration |

A receipt signature check alone is not a pass in this crate.

## Pins `[verified-by-fetch]`

| organ | crates.io max at pin | pinned |
|---|---|---|
| weight-journal | 0.2.0 | `=0.2.0` |
| determinism-cert | 0.2.0, feature `sig` | `=0.2.0` |
| manifest-audit-verifier | 0.1.1 | `=0.1.1` |
| receipt-ledger | **0.2.2** | `=0.2.2` |

The freeze text named receipt-ledger 0.2.0. crates.io max at pin time was 0.2.2, published 2027-01-01T05:06:01Z. The task required the current published version, so the pin is 0.2.2. The freeze file was not edited. receipt-ledger 0.2.2 still depends on honest-core `=0.1.2` and weight-journal `=0.1.2`, so the lock contains both weight-journal 0.1.2 and weight-journal 0.2.0.

`cargo tree --locked` normal edges: determinism-cert 0.2.0, dyadic-exact 0.1.0, manifest-audit-verifier 0.1.1, receipt-ledger 0.2.2, honest-core 0.1.2, weight-journal 0.1.2, weight-journal 0.2.0. No other crates.

MSRV is 1.75, inherited from determinism-cert 0.2.0. dyadic-exact 0.1.0 declares 1.74. Lockfile version 3. Lock sha256 `4673689b3c0e43072fe4a91d4de011ac6671af8f396144680716a8552cf23a3b`.

## Goldens, pinned from the first honest run `[measured]`

| digest | hex |
|---|---|
| fixture Merkle root | `5cb467893be191b6711ed95e8bb12758bf570c56c683d4cdcac83a4eab3c8504` |
| journal encoding digest | `72bf60904993a64bdbac2399c37ccdcb14917fdc00ba8cd17ee45cfdd7157985` |
| MAV2 tree digest | `113ff7ea5b8cc2a7d3f46ab3cc6d05f0944e433590c0a1633d2d8252a3aea8aa` |

Honest fixture accepted: **1/1**.

## K1 — forged or inconsistent inclusion proof `[measured]`

First compiled candidate, before the fixture-tree check:

| plant | refused |
|---|---|
| leaf index changed to 0 | 1/1 |
| tree size changed to 3 | **0/1** |
| one inclusion-path hash replaced by zeros | not reached; the test stopped at tree size 3 |
| seeded path-bit flips | not reached |

The tree-size plant folded to the same root and the receipt signature still verified. `tree_size` and `leaf_index` are outside the signed bytes.

Gated candidate, same frozen plants:

| plant | refused |
|---|---|
| leaf index changed to 0 | 1/1 |
| tree size changed to 3 | 1/1 |
| one inclusion-path hash replaced by 32 zero bytes | 1/1 |
| named forgeries | **3/3** |
| seeded campaign, seed `0x5C1771EA6E000001`, 32 trials | **32/32** |

## K2 — replayed lineage disagrees with the claim `[measured]`

| plant | refusal |
|---|---|
| one journal byte flipped, statement and DSSE signature unchanged | `LineageMismatch` 1/1 |
| file list changed, statement unchanged | `LineageMismatch` 1/1 |
| claimed head hash rewritten, statement re-sealed and re-signed, journal unchanged | `LineageMismatch` 1/1 |
| planted disagreements | **3/3** |
| honest fixture | accepted **1/1** |

The rewritten claim was given a fresh inclusion receipt over the new envelope bytes, so the refusal is the lineage disagreement.

## K3 — tampered journal under a valid signature `[measured]`

| check | result |
|---|---|
| DSSE signature verified under the fixture public key | **1/1** |
| tampered journal refused | **1/1** `LineageMismatch` |

## Companions `[measured]`

| check | result |
|---|---|
| receipt without journal bytes | `MissingEvidence` 1/1 |
| receipt-ledger verify with no anchor | `OK-UNANCHORED` 1/1, records 1 |

## Gates `[measured]`

| gate | result |
|---|---|
| `cargo test --locked` stable rustc 1.99.1 | **7/7** (6 kill tests + 1 README doctest) |
| `cargo +1.75.0 test --locked` | **7/7** |
| `cargo +1.101.0 clippy --all-targets --locked -- -D warnings` | clean |
| `cargo fmt --check` | clean |
| `#![forbid(unsafe_code)]` | present |

## Package `[measured]`

`cargo package --locked --allow-dirty --no-verify`: **15** files, 75.8 KiB (21.5 KiB compressed), crate file 22034 bytes. The archive contains no `target/` paths. The crate is unpublished.

## Blast radius

New crate. crates.io `scitt-lineage-receipt` returned HTTP 404. Reverse dependencies: **0**.

## What this does not establish

- Live SCRAPI registration against a transparency service was not run. `[design]`
- The logged bytes are the DSSE envelope, not a COSE Signed Statement. Interoperability with a SCITT log of Signed Statements is not claimed. `[design]`
- Key revocation is out of scope. `[design]`
- The offline fixture log has tree size 4. This is not a production log. `[design]`
- `determinism_cert::envelope::validate_statement` is not called, because it requires the determinism-cert predicate type. `[design]`
- A receipt-ledger append logs a successful re-derivation. It is not a guard and not a registration. `[design]`
