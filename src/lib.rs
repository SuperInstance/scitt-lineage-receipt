//! Re-derive a lineage verdict and an RFC 9942 inclusion receipt.
//!
//! A signature check answers "did this key sign these bytes?" This crate
//! asks a second question: "does the journal replay agree with the lineage
//! the statement claims?" A valid signature over a false lineage claim is
//! refused.
//!
//! The logged artifact is a DSSE envelope around an in-toto Statement v1.
//! It is not a COSE Signed Statement. The receipt is an RFC 9942 inclusion
//! receipt over an offline RFC 9162 fixture log. Live transparency-service
//! registration is not shipped.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cbor;
pub mod merkle;
pub mod receipt;
pub mod sha;

use determinism_cert::envelope::{authenticate_with_key, pae, seal, sign_envelope, PAYLOAD_TYPE};
use determinism_cert::json::{parse_json, Json};
use manifest_audit_verifier::{tree_digest, TreeFile};
use receipt_ledger::{payload_sha256, Ledger, Receipt, Verdict};
use weight_journal::{encoding_digest, GrowableJournal};

use crate::merkle::{inclusion_path, root};
use crate::receipt::{
    decode_receipt, encode_receipt, protected_header, rebuild_root, InclusionReceipt, ReceiptError,
};
use crate::sha::hex32;

/// Predicate type written by this crate.
pub const PREDICATE_TYPE: &str =
    "https://github.com/SuperInstance/scitt-lineage-receipt/predicate/v1";

/// Statement type required by the in-toto envelope.
pub const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";

/// The lineage verdict this crate re-derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineageVerdict {
    /// The journal chain verified and every claimed digest matched the replay.
    Continuous,
}

impl LineageVerdict {
    /// Stable wire code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Continuous => "CONTINUOUS",
        }
    }
}

/// Why verification refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Journal bytes or the file list were not supplied.
    MissingEvidence,
    /// The DSSE envelope or statement was not the shape this crate issues.
    BadStatement,
    /// The DSSE signature did not verify.
    BadStatementSignature,
    /// The receipt bytes were refused.
    Receipt(ReceiptError),
    /// The journal did not decode or the chain did not verify.
    Journal {
        /// First bad record, when the journal named one.
        index: Option<usize>,
    },
    /// The replayed lineage disagrees with the claim.
    LineageMismatch,
}

/// Inputs the verifier requires. A receipt alone is not enough.
pub struct VerifyRequest<'a> {
    /// DSSE envelope JSON.
    pub envelope: &'a Json,
    /// RFC 9942 receipt bytes.
    pub receipt: &'a [u8],
    /// Canonical weight-journal bytes.
    pub journal: &'a [u8],
    /// Files whose MAV2 tree digest the statement claims.
    pub files: &'a [TreeFile],
    /// Issuer Ed25519 public key.
    pub issuer_pk: &'a [u8; 32],
    /// Fixture-log Ed25519 public key.
    pub log_pk: &'a [u8; 32],
}

/// A statement whose inclusion proof and lineage replay both re-derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    /// Re-derived lineage verdict.
    pub verdict: LineageVerdict,
    /// Re-derived Merkle root.
    pub root: [u8; 32],
    /// Journal encoding digest.
    pub journal_digest: [u8; 32],
    /// MAV2 tree digest.
    pub tree_digest: [u8; 32],
}

/// An issued fixture statement and its receipt.
#[derive(Clone, Debug)]
pub struct Issued {
    /// Signed DSSE envelope.
    pub envelope: Json,
    /// Canonical envelope bytes used as the log entry.
    pub entry: Vec<u8>,
    /// Encoded inclusion receipt.
    pub receipt: Vec<u8>,
    /// Fixture log root.
    pub root: [u8; 32],
}

/// Replay a journal and a file list into the digests a statement must claim.
pub fn replay_lineage(journal_bytes: &[u8], files: &[TreeFile]) -> Result<Replayed, Refusal> {
    let journal =
        GrowableJournal::from_bytes(journal_bytes).map_err(|_| Refusal::Journal { index: None })?;
    journal.verify_chain().map_err(|err| Refusal::Journal {
        index: verify_index(err),
    })?;
    Ok(Replayed {
        journal_digest: encoding_digest(journal_bytes),
        head: journal.head_hash(),
        count: journal.len() as u64,
        tree_digest: tree_digest(files),
    })
}

fn verify_index(err: weight_journal::VerifyError) -> Option<usize> {
    match err {
        weight_journal::VerifyError::DigestMismatch { index }
        | weight_journal::VerifyError::ChainBreak { index }
        | weight_journal::VerifyError::SeqBreak { index } => Some(index),
        weight_journal::VerifyError::HeadMismatch => None,
    }
}

/// Digests recovered by replaying the journal and re-folding the file list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Replayed {
    /// `weight_journal::encoding_digest` of the journal bytes.
    pub journal_digest: [u8; 32],
    /// Journal head hash.
    pub head: [u8; 32],
    /// Record count.
    pub count: u64,
    /// MAV2 tree digest.
    pub tree_digest: [u8; 32],
}

/// Issue a signed fixture statement and an inclusion receipt.
///
/// The other three fixture leaves are the frozen strings `leaf-0`, `leaf-2`,
/// and `leaf-3`. The statement sits at leaf index 1. This is an offline
/// fixture log, not a transparency-service registration.
#[cfg(feature = "sig")]
pub fn issue(
    journal: &[u8],
    files: &[TreeFile],
    issuer_secret: &[u8; 32],
    log_secret: &[u8; 32],
) -> Result<Issued, Refusal> {
    let replayed = replay_lineage(journal, files)?;
    let statement = statement_json(&replayed);
    let (unsigned, _) = seal(&statement);
    let envelope = sign_envelope(&unsigned, issuer_secret).map_err(|_| Refusal::BadStatement)?;
    let entry = envelope.canonical().into_bytes();
    let leaves = fixture_leaves(&entry);
    let root = root(&leaves);
    let path = inclusion_path(&leaves, 1);
    let protected = protected_header();
    let signature = crate::receipt::sign_root(&protected, &root, log_secret);
    let receipt = encode_receipt(&InclusionReceipt {
        protected,
        tree_size: 4,
        leaf_index: 1,
        path,
        signature,
    });
    Ok(Issued {
        envelope,
        entry,
        receipt,
        root,
    })
}

/// The frozen fixture leaves around one statement entry.
pub fn fixture_leaves(entry: &[u8]) -> Vec<Vec<u8>> {
    vec![
        b"leaf-0".to_vec(),
        entry.to_vec(),
        b"leaf-2".to_vec(),
        b"leaf-3".to_vec(),
    ]
}

fn statement_json(replayed: &Replayed) -> Json {
    let predicate = Json::Obj(vec![
        (
            "lineage_verdict".into(),
            Json::Str(LineageVerdict::Continuous.code().into()),
        ),
        (
            "journal_encoding_digest".into(),
            Json::Str(hex32(&replayed.journal_digest)),
        ),
        ("journal_head".into(), Json::Str(hex32(&replayed.head))),
        ("journal_count".into(), Json::Int(replayed.count as i128)),
        (
            "mav2_tree_digest".into(),
            Json::Str(hex32(&replayed.tree_digest)),
        ),
    ]);
    Json::Obj(vec![
        ("_type".into(), Json::Str(STATEMENT_TYPE.into())),
        (
            "subject".into(),
            Json::Arr(vec![Json::Obj(vec![
                ("name".into(), Json::Str("weight-journal".into())),
                (
                    "digest".into(),
                    Json::Obj(vec![(
                        "sha256".into(),
                        Json::Str(hex32(&replayed.journal_digest)),
                    )]),
                ),
            ])]),
        ),
        ("predicateType".into(), Json::Str(PREDICATE_TYPE.into())),
        ("predicate".into(), predicate),
    ])
}

/// Re-derive the inclusion proof and the lineage verdict.
///
/// The DSSE signature is checked. A valid signature is not a lineage pass:
/// the journal is replayed and the MAV2 digest is re-folded, and a
/// disagreement with the claim is refused. The receipt must also name the
/// offline fixture tree rebuilt from the envelope bytes: tree size 4, leaf
/// index 1, and the inclusion path of that tree.
#[cfg(feature = "sig")]
pub fn verify(request: &VerifyRequest<'_>) -> Result<Accepted, Refusal> {
    if request.journal.is_empty() || request.files.is_empty() {
        return Err(Refusal::MissingEvidence);
    }
    if authenticate_with_key(request.envelope, request.issuer_pk) != "verified" {
        return Err(Refusal::BadStatementSignature);
    }
    let entry = request.envelope.canonical().into_bytes();
    let claimed = read_claim(request.envelope)?;
    let receipt = decode_receipt(request.receipt).map_err(Refusal::Receipt)?;
    // tree_size and leaf_index sit outside the receipt signature. A path that
    // folds to the signed root can still name another size (RFC 9942 erratum
    // 9316). Re-derive the fixture tree from the envelope bytes and require
    // the receipt to name that tree.
    let leaves = fixture_leaves(&entry);
    let expected_root = root(&leaves);
    let expected_path = inclusion_path(&leaves, 1);
    if receipt.tree_size != leaves.len() as u64
        || receipt.leaf_index != 1
        || receipt.path != expected_path
    {
        return Err(Refusal::Receipt(ReceiptError::FixtureMismatch));
    }
    let rebuilt = rebuild_root(&entry, &receipt).map_err(Refusal::Receipt)?;
    if rebuilt != expected_root {
        return Err(Refusal::Receipt(ReceiptError::Proof(
            crate::merkle::ProofError::RootMismatch,
        )));
    }
    crate::receipt::verify_receipt_signature(&receipt, &rebuilt, request.log_pk)
        .map_err(Refusal::Receipt)?;

    let replayed = match replay_lineage(request.journal, request.files) {
        Ok(replayed) => replayed,
        Err(Refusal::Journal { index }) => {
            if claimed.verdict == "CONTINUOUS" {
                return Err(Refusal::LineageMismatch);
            }
            return Err(Refusal::Journal { index });
        }
        Err(other) => return Err(other),
    };
    if claimed.verdict != LineageVerdict::Continuous.code()
        || claimed.journal_digest != hex32(&replayed.journal_digest)
        || claimed.head != hex32(&replayed.head)
        || claimed.count != replayed.count
        || claimed.tree_digest != hex32(&replayed.tree_digest)
    {
        return Err(Refusal::LineageMismatch);
    }
    Ok(Accepted {
        verdict: LineageVerdict::Continuous,
        root: rebuilt,
        journal_digest: replayed.journal_digest,
        tree_digest: replayed.tree_digest,
    })
}

struct Claim {
    verdict: String,
    journal_digest: String,
    head: String,
    count: u64,
    tree_digest: String,
}

fn read_claim(envelope: &Json) -> Result<Claim, Refusal> {
    if envelope.get("payloadType").and_then(|v| v.as_str()) != Some(PAYLOAD_TYPE) {
        return Err(Refusal::BadStatement);
    }
    let payload = envelope
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or(Refusal::BadStatement)?;
    let body = determinism_cert::base64::decode(payload).map_err(|_| Refusal::BadStatement)?;
    let text = std::str::from_utf8(&body).map_err(|_| Refusal::BadStatement)?;
    let statement = parse_json(text).map_err(|_| Refusal::BadStatement)?;
    if statement.get("_type").and_then(|v| v.as_str()) != Some(STATEMENT_TYPE) {
        return Err(Refusal::BadStatement);
    }
    if statement.get("predicateType").and_then(|v| v.as_str()) != Some(PREDICATE_TYPE) {
        return Err(Refusal::BadStatement);
    }
    let predicate = statement.get("predicate").ok_or(Refusal::BadStatement)?;
    let verdict = predicate
        .get("lineage_verdict")
        .and_then(|v| v.as_str())
        .ok_or(Refusal::BadStatement)?
        .to_string();
    let journal_digest = hex_field(predicate, "journal_encoding_digest")?;
    let head = hex_field(predicate, "journal_head")?;
    let count = predicate
        .get("journal_count")
        .and_then(|v| v.as_i128())
        .and_then(|n| u64::try_from(n).ok())
        .ok_or(Refusal::BadStatement)?;
    let tree = hex_field(predicate, "mav2_tree_digest")?;
    Ok(Claim {
        verdict,
        journal_digest,
        head,
        count,
        tree_digest: tree,
    })
}

fn hex_field(predicate: &Json, key: &str) -> Result<String, Refusal> {
    let value = predicate
        .get(key)
        .and_then(|v| v.as_str())
        .ok_or(Refusal::BadStatement)?;
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refusal::BadStatement);
    }
    Ok(value.to_string())
}

/// Append a receipt for a successful re-derivation.
///
/// The append logs the verdict. It does not register the statement with a
/// transparency service, and it does not guard a later verification.
pub fn record_acceptance(ledger: &mut Ledger, accepted: &Accepted, timestamp_logical: u64) -> u64 {
    let mut payload = Vec::new();
    payload.extend_from_slice(&accepted.root);
    payload.extend_from_slice(&accepted.journal_digest);
    payload.extend_from_slice(&accepted.tree_digest);
    ledger
        .push(Receipt::new(
            "scitt-lineage-receipt",
            "lineage-rederived",
            payload_sha256(&payload),
            Verdict::Accept,
            timestamp_logical,
            None,
        ))
        .expect("fixture labels are non-empty");
    ledger.len() as u64 - 1
}

/// DSSE PAE, re-exported so a caller can see the signed bytes.
pub fn statement_pae(body: &[u8]) -> Vec<u8> {
    pae(PAYLOAD_TYPE, body)
}

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
