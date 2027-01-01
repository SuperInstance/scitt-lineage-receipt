# PRE-REGISTRATION — scitt-lineage-receipt 0.1.0

**Frozen:** 2027-01-01T05:07:22Z, before any implementation compiled and before the first `cargo test` of this candidate.
**Status:** the kills, fixtures, constructors, seed, and denominators below are structural. They are not fitted to a measurement. They will not be re-tuned after a run.
**Scope:** `.research-cache/rnd/scitt-lineage-receipt/` candidate 0.1.0. Root gates and publishes. This lane publishes nothing.
**Name:** crates.io `scitt-lineage-receipt` returned HTTP 404 before this freeze.

## Differentiation, verified before freeze

- `scitt-cose-receipt` 0.3.0 verifies a SCITT COSE receipt signature and rebuilds an RFC 9162 SHA-256 inclusion proof. Its README says it never reads a Signed Statement. It does not replay a weight-journal and does not re-fold a MAV2 tree digest.
- `scitt` current crates.io max is **0.3.0**, published after the frontier note that named 0.2.0. 0.3.0 reads signed statements, receipts, checkpoints, and RFC 9162 trees. Its README does not mention weight-journal replay, MAV2 tree digests, or a lineage verdict re-derived from a journal.
- This crate's claim is the semantic re-derivation. A receipt signature check alone is not a pass.

## Claim

A weight-journal lineage and a MAV2 tree digest are written into an in-toto Statement v1 and sealed in a determinism-cert DSSE envelope. The optional `sig` feature signs that envelope with determinism-cert's Ed25519 organ.

The logged bytes are the DSSE envelope. They are not a COSE Signed Statement. This crate does not claim interoperability with a SCITT Transparency Service that logs COSE Signed Statements. The receipt attached to the envelope is an RFC 9942 COSE_Sign1 inclusion receipt over an RFC 9162 SHA-256 tree.

The verifier re-derives two things:

1. the RFC 9942 inclusion proof, by folding the path from the leaf hash `SHA-256(0x00 || envelope bytes)` to a Merkle root, then checking the receipt signature over that root when `sig` is enabled;
2. the lineage verdict, by replaying the supplied journal bytes with `weight_journal::GrowableJournal::from_bytes` and `verify_chain`, and by re-folding the MAV2 tree digest from the supplied file list.

A stored verdict is checked and never trusted. Verification requires the journal bytes and the file list. A receipt presented without those inputs is refused. A valid signature does not rescue a replay that disagrees with the claim.

Live SCRAPI registration against a transparency service is [design]. This build uses an offline fixture log. No network service is run.

`determinism_cert::envelope::validate_statement` is not called. That function requires the determinism-cert predicate type. This crate seals and opens the DSSE envelope with `seal`, `sign_envelope`, `pae`, and `authenticate_with_key`, and checks its own predicate type.

A successful re-derivation may be appended to a receipt-ledger chain. That append is a log of the verdict. It is not a guard and it is not a registration.

## Frozen fixture

| item | frozen value |
|---|---|
| journal | 3 records, `GrowableJournal`, actors 1, kinds `Write` |
| MAV2 files | `weights/a.bin` digest of `alpha`, `weights/b.bin` digest of `beta` |
| claimed verdict | `CONTINUOUS` only when the chain verifies and the replayed digests match the statement |
| log | offline fixture, tree size 4, statement envelope at leaf index 1 |
| other leaves | fixed byte strings `leaf-0`, `leaf-2`, `leaf-3` |
| receipt | RFC 9942 COSE_Sign1, alg EdDSA `-8`, vds `1`, inclusion proof label `-1`, detached payload |
| DSSE predicateType | `https://github.com/SuperInstance/scitt-lineage-receipt/predicate/v1` |
| MSRV | 1.75, the maximum of determinism-cert 0.2.0 (`1.75`) and dyadic-exact 0.1.0 (`1.74`) |
| pins | weight-journal 0.2.0, determinism-cert 0.2.0, manifest-audit-verifier 0.1.1, receipt-ledger 0.2.0 |

## Pre-registered kills (FROZEN — never re-tuned)

### K1 — a forged or inconsistent inclusion proof is refused

Honest fixture verifies. Then each planted forgery is refused:

- leaf index changed to 0 while the path stays the path for leaf 1
- tree size changed to 3
- one inclusion-path hash replaced by 32 zero bytes

Seeded campaign, frozen:

- seed `0x5C1771EA6E000001`
- 32 trials
- PRNG xorshift64: `x ^= x << 13; x ^= x >> 7; x ^= x << 17`
- each trial flips one bit in one inclusion-path hash of a fresh copy of the honest receipt
- verification must refuse

Required two-number: **refused / 32**. Frozen prediction **32/32**. A different measured ratio is reported as measured. The seed and trial count are not rewritten.

The three named forgeries are each **1/1**, beside the 32.

### K2 — a replayed lineage that disagrees with the claim is refused

The honest statement claims `CONTINUOUS`, the journal encoding digest, the head hash, the record count, and the MAV2 tree digest.

Planted disagreements, each refused `LineageMismatch`:

- one journal record byte flipped, statement and DSSE signature unchanged
- file list changed so the re-folded MAV2 digest differs, statement unchanged
- statement claim rewritten to a different head hash, then re-sealed and re-signed, journal unchanged

Required: **3/3** refused. The honest fixture remains accepted: **1/1**.

### K3 — a tampered journal payload under a valid signature is refused

The DSSE envelope signature verifies under the fixture public key. The journal bytes supplied to the verifier have one payload byte flipped. The signature still verifies. The verifier refuses. A signature pass is not a lineage pass.

Required: signature verified **1/1**, and the tampered journal refused **1/1**.

This kill runs with the `sig` feature, which is on by default.

## Companion requirements (frozen)

- Honest fixture: inclusion proof re-derives, receipt signature verifies, journal replay matches, MAV2 digest matches, verdict `CONTINUOUS`.
- Receipt without journal bytes is refused.
- Without an anchor, a receipt-ledger verify of the appended certification receipt is reported `OK-UNANCHORED`.
- Key revocation is out of scope.
- Goldens are pinned from the first honest run, not written by hand.

## Blast radius

New crate. crates.io reverse dependencies: none, because the name is unpublished. Disclose 0 consumers.

## Gates

`cargo test --locked` (stable) + `cargo +1.75.0 test --locked` + `cargo +1.101.0 clippy --all-targets -- -D warnings` + `cargo fmt --check`. Lockfile version 3. Version 0.1.0.

## Model consult before this freeze

Claude haiku-4-5 and Gemini 3.5-flash reviewed the design before this file was written. Both said the differentiation is real and narrow. Changes taken: the logged artifact is labeled a DSSE envelope, not a COSE Signed Statement; verification requires journal bytes and the file list; receipt-ledger append is a log, not a guard; `validate_statement` is documented as unused. Changes not taken: renaming the crate, because the task named `scitt-lineage-receipt`; treating the composed organs as third-party, because their published manifests declare no third-party dependencies.
