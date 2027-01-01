//! Pre-registered kills. The seed and the denominators are frozen in
//! PRE-REGISTRATION.md. Nothing here is re-tuned after a run.

use manifest_audit_verifier::sha256::sha256;
use scitt_lineage_receipt::receipt::{
    decode_receipt, encode_receipt, protected_header, sign_root, InclusionReceipt,
};
use scitt_lineage_receipt::{fixture_leaves, issue, verify, Refusal, VerifyRequest};
use weight_journal::{GrowableJournal, Hlc, Kind, QuantFormat, Region};

const SEED: u64 = 0x5C17_71EA_6E00_0001;
const TRIALS: u64 = 32;

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn fixture_journal() -> Vec<u8> {
    let mut journal = GrowableJournal::new();
    let ts = Hlc::new(1_700_000_000_000, 0).unwrap().0;
    for step in 0..3u64 {
        journal
            .append(
                11,
                &[Region::new(0, 16).unwrap()],
                [step as u8; 32],
                [step as u8 + 1; 32],
                QuantFormat::F32,
                1,
                ts + step,
                Kind::Write,
            )
            .unwrap();
    }
    journal.to_vec()
}

fn fixture_files() -> Vec<(String, [u8; 32])> {
    vec![
        ("weights/a.bin".to_string(), sha256(b"alpha")),
        ("weights/b.bin".to_string(), sha256(b"beta")),
    ]
}

struct Keys {
    issuer_secret: [u8; 32],
    log_secret: [u8; 32],
    issuer_pk: [u8; 32],
    log_pk: [u8; 32],
}

fn keys() -> Keys {
    let issuer_secret = [7u8; 32];
    let log_secret = [9u8; 32];
    Keys {
        issuer_pk: determinism_cert::ed25519::public_key(&issuer_secret),
        log_pk: determinism_cert::ed25519::public_key(&log_secret),
        issuer_secret,
        log_secret,
    }
}

fn request<'a>(
    issued: &'a scitt_lineage_receipt::Issued,
    journal: &'a [u8],
    files: &'a [(String, [u8; 32])],
    keys: &'a Keys,
    receipt: &'a [u8],
) -> VerifyRequest<'a> {
    VerifyRequest {
        envelope: &issued.envelope,
        receipt,
        journal,
        files,
        issuer_pk: &keys.issuer_pk,
        log_pk: &keys.log_pk,
    }
}

#[test]
fn honest_fixture_rederives_inclusion_and_lineage() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();
    let accepted = verify(&request(&issued, &journal, &files, &keys, &issued.receipt)).unwrap();
    assert_eq!(accepted.verdict.code(), "CONTINUOUS");
    assert_eq!(accepted.root, issued.root);
    // Pinned from the first honest run. Not written by hand before that run.
    assert_eq!(
        scitt_lineage_receipt::sha::hex32(&accepted.root),
        "5cb467893be191b6711ed95e8bb12758bf570c56c683d4cdcac83a4eab3c8504"
    );
    assert_eq!(
        scitt_lineage_receipt::sha::hex32(&accepted.journal_digest),
        "72bf60904993a64bdbac2399c37ccdcb14917fdc00ba8cd17ee45cfdd7157985"
    );
    assert_eq!(
        scitt_lineage_receipt::sha::hex32(&accepted.tree_digest),
        "113ff7ea5b8cc2a7d3f46ab3cc6d05f0944e433590c0a1633d2d8252a3aea8aa"
    );
}

#[test]
fn k1_forged_inclusion_proof_is_refused() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();
    verify(&request(&issued, &journal, &files, &keys, &issued.receipt)).unwrap();

    let mut wrong_leaf = decode_receipt(&issued.receipt).unwrap();
    wrong_leaf.leaf_index = 0;
    let wrong_leaf_bytes = encode_receipt(&wrong_leaf);
    assert!(verify(&request(
        &issued,
        &journal,
        &files,
        &keys,
        &wrong_leaf_bytes
    ))
    .is_err());

    let mut wrong_size = decode_receipt(&issued.receipt).unwrap();
    wrong_size.tree_size = 3;
    let wrong_size_bytes = encode_receipt(&wrong_size);
    assert!(verify(&request(
        &issued,
        &journal,
        &files,
        &keys,
        &wrong_size_bytes
    ))
    .is_err());

    let mut zero_path = decode_receipt(&issued.receipt).unwrap();
    zero_path.path[0] = [0u8; 32];
    let zero_path_bytes = encode_receipt(&zero_path);
    assert!(verify(&request(&issued, &journal, &files, &keys, &zero_path_bytes)).is_err());
    println!("[kill] named inclusion forgeries refused: 3/3");

    let honest = decode_receipt(&issued.receipt).unwrap();
    let mut state = SEED;
    let mut refused = 0u64;
    for trial in 0..TRIALS {
        let mut forged = honest.clone();
        let path_index = (xorshift64(&mut state) as usize) % forged.path.len();
        let byte_index = (xorshift64(&mut state) as usize) % 32;
        let bit = (xorshift64(&mut state) % 8) as u8;
        forged.path[path_index][byte_index] ^= 1 << bit;
        let bytes = encode_receipt(&forged);
        match verify(&request(&issued, &journal, &files, &keys, &bytes)) {
            Err(_) => refused += 1,
            Ok(_) => panic!("KILL: seeded inclusion flip {trial} verified"),
        }
    }
    assert_eq!(refused, TRIALS);
    println!("[kill] seeded inclusion forgeries refused: {refused}/{TRIALS}");
}

#[test]
fn k2_replayed_lineage_that_disagrees_with_the_claim_is_refused() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();

    let mut tampered_journal = journal.clone();
    let last = tampered_journal.len() - 1;
    tampered_journal[last] ^= 0x01;
    assert_eq!(
        verify(&request(
            &issued,
            &tampered_journal,
            &files,
            &keys,
            &issued.receipt
        )),
        Err(Refusal::LineageMismatch)
    );

    let mut other_files = files.clone();
    other_files[0].1 = sha256(b"alpha-changed");
    assert_eq!(
        verify(&request(
            &issued,
            &journal,
            &other_files,
            &keys,
            &issued.receipt
        )),
        Err(Refusal::LineageMismatch)
    );

    let replayed = scitt_lineage_receipt::replay_lineage(&journal, &files).unwrap();
    let fake_head = "00".repeat(32);
    let real_head = scitt_lineage_receipt::sha::hex32(&replayed.head);
    assert_ne!(fake_head, real_head);
    let rewritten = rewrite_claimed_head(&issued.envelope, &fake_head);
    let (unsigned, _) = determinism_cert::envelope::seal(&rewritten);
    let resigned =
        determinism_cert::envelope::sign_envelope(&unsigned, &keys.issuer_secret).unwrap();
    assert_eq!(
        determinism_cert::envelope::authenticate_with_key(&resigned, &keys.issuer_pk),
        "verified"
    );
    // The rewritten envelope is a new log entry. A fresh inclusion receipt is
    // issued over those bytes so the refusal is the lineage disagreement, not
    // a receipt left over from the original envelope.
    let receipt = receipt_for_entry(&resigned.canonical().into_bytes(), &keys.log_secret);
    assert_eq!(
        verify(&VerifyRequest {
            envelope: &resigned,
            receipt: &receipt,
            journal: &journal,
            files: &files,
            issuer_pk: &keys.issuer_pk,
            log_pk: &keys.log_pk,
        }),
        Err(Refusal::LineageMismatch)
    );
    println!("[kill] lineage disagreements refused: 3/3");
}

fn rewrite_claimed_head(
    envelope: &determinism_cert::json::Json,
    fake_head: &str,
) -> determinism_cert::json::Json {
    let payload = envelope.get("payload").and_then(|v| v.as_str()).unwrap();
    let body = determinism_cert::base64::decode(payload).unwrap();
    let text = String::from_utf8(body).unwrap();
    let mut statement = determinism_cert::json::parse_json(&text).unwrap();
    let determinism_cert::json::Json::Obj(fields) = &mut statement else {
        panic!("statement is an object");
    };
    let mut replaced = false;
    for (key, value) in fields {
        if key != "predicate" {
            continue;
        }
        let determinism_cert::json::Json::Obj(predicate) = value else {
            panic!("predicate is an object");
        };
        for (pred_key, pred_value) in predicate {
            if pred_key == "journal_head" {
                *pred_value = determinism_cert::json::Json::Str(fake_head.to_string());
                replaced = true;
            }
        }
    }
    assert!(replaced);
    statement
}

fn receipt_for_entry(entry: &[u8], log_secret: &[u8; 32]) -> Vec<u8> {
    let leaves = fixture_leaves(entry);
    let root = scitt_lineage_receipt::merkle::root(&leaves);
    let path = scitt_lineage_receipt::merkle::inclusion_path(&leaves, 1);
    let protected = protected_header();
    let signature = sign_root(&protected, &root, log_secret);
    encode_receipt(&InclusionReceipt {
        protected,
        tree_size: 4,
        leaf_index: 1,
        path,
        signature,
    })
}

#[test]
fn k3_tampered_journal_under_a_valid_signature_is_refused() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();
    assert_eq!(
        determinism_cert::envelope::authenticate_with_key(&issued.envelope, &keys.issuer_pk),
        "verified"
    );
    println!("[kill] DSSE signature verified: 1/1");

    let mut tampered = journal.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert_eq!(
        determinism_cert::envelope::authenticate_with_key(&issued.envelope, &keys.issuer_pk),
        "verified"
    );
    assert_eq!(
        verify(&request(&issued, &tampered, &files, &keys, &issued.receipt)),
        Err(Refusal::LineageMismatch)
    );
    println!("[kill] tampered journal under valid signature refused: 1/1");
}

#[test]
fn a_receipt_without_journal_bytes_is_refused() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();
    assert_eq!(
        verify(&VerifyRequest {
            envelope: &issued.envelope,
            receipt: &issued.receipt,
            journal: &[],
            files: &files,
            issuer_pk: &keys.issuer_pk,
            log_pk: &keys.log_pk,
        }),
        Err(Refusal::MissingEvidence)
    );
}

#[test]
fn a_successful_rederivation_can_be_logged() {
    let journal = fixture_journal();
    let files = fixture_files();
    let keys = keys();
    let issued = issue(&journal, &files, &keys.issuer_secret, &keys.log_secret).unwrap();
    let accepted = verify(&request(&issued, &journal, &files, &keys, &issued.receipt)).unwrap();
    let mut ledger = receipt_ledger::Ledger::new();
    scitt_lineage_receipt::record_acceptance(&mut ledger, &accepted, 1_700_000_000_000);
    match ledger.verify(None) {
        Ok(receipt_ledger::Outcome::Unanchored { records: 1 }) => {
            println!("[ledger] unanchored certification receipt: OK-UNANCHORED 1/1");
        }
        other => panic!("expected OK-UNANCHORED, got {other:?}"),
    }
}
