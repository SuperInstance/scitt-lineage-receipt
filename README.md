# scitt-lineage-receipt

A receipt signature can be valid while the lineage claim is false.

This crate writes a weight-journal replay and a MAV2 tree digest into an
in-toto statement, seals that statement in a DSSE envelope, and attaches an
RFC 9942 inclusion receipt from an offline fixture log. The verifier does
not stop at the signature. It folds the inclusion proof again, replays the
journal, and re-folds the tree digest. If the replay disagrees with the
claim, the statement is refused.

The logged bytes are the DSSE envelope. They are not a COSE Signed
Statement. This crate does not register anything with a transparency
service, and it does not claim that a SCITT log of Signed Statements will
accept these envelopes.

`scitt-cose-receipt` checks a receipt signature and rebuilds an inclusion
proof. `scitt` reads statements, receipts, and logs. Neither one replays a
weight-journal or re-folds a MAV2 tree digest. That re-derivation is the
check this crate adds.

## Example

```rust
use manifest_audit_verifier::sha256::sha256;
use scitt_lineage_receipt::{issue, verify, LineageVerdict, VerifyRequest};
use weight_journal::{GrowableJournal, Hlc, Kind, QuantFormat, Region};

let mut journal = GrowableJournal::new();
let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
journal
    .append(
        11,
        &[Region::new(0, 16).unwrap()],
        [1; 32],
        [2; 32],
        QuantFormat::F32,
        1,
        ts,
        Kind::Write,
    )
    .unwrap();
let journal_bytes = journal.to_vec();
let files = vec![
    ("weights/a.bin".to_string(), sha256(b"alpha")),
    ("weights/b.bin".to_string(), sha256(b"beta")),
];

// Fixture keys, not production secrets.
let issuer_secret = [7u8; 32];
let log_secret = [9u8; 32];
let issued = issue(&journal_bytes, &files, &issuer_secret, &log_secret).unwrap();
let issuer_pk = determinism_cert::ed25519::public_key(&issuer_secret);
let log_pk = determinism_cert::ed25519::public_key(&log_secret);

let accepted = verify(&VerifyRequest {
    envelope: &issued.envelope,
    receipt: &issued.receipt,
    journal: &journal_bytes,
    files: &files,
    issuer_pk: &issuer_pk,
    log_pk: &log_pk,
})
.unwrap();
assert_eq!(accepted.verdict, LineageVerdict::Continuous);

// A flipped journal byte is refused even though the envelope signature
// still verifies.
let mut tampered = journal_bytes.clone();
let last = tampered.len() - 1;
tampered[last] ^= 0x01;
assert!(verify(&VerifyRequest {
    envelope: &issued.envelope,
    receipt: &issued.receipt,
    journal: &tampered,
    files: &files,
    issuer_pk: &issuer_pk,
    log_pk: &log_pk,
})
.is_err());
```

## What a pass means

A pass means the inclusion proof rebuilt against the offline fixture tree,
the receipt signature verified, the journal chain replayed, and the claimed
digests matched that replay. The receipt's tree size and leaf index are
checked against that fixture, because those two numbers are not covered by
the receipt signature. A pass does not mean a live transparency service
registered the statement.

## License

MIT OR Apache-2.0.
