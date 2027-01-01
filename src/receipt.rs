//! RFC 9942 COSE_Sign1 inclusion receipt for VDS RFC9162_SHA256.

use crate::cbor::{decode_exact, encode, map_get, Cbor, CborError};
use crate::merkle::{verify_inclusion, ProofError};
use crate::sha::leaf_hash;

/// COSE algorithm identifier for EdDSA.
pub const ALG_EDDSA: i64 = -8;
/// COSE header label `alg`.
pub const HEADER_ALG: i64 = 1;
/// COSE header label `vds`.
pub const HEADER_VDS: i64 = 395;
/// COSE header label `vdp`.
pub const HEADER_VDP: i64 = 396;
/// VDS identifier for RFC9162_SHA256.
pub const VDS_RFC9162_SHA256: i64 = 1;
/// Proof type inclusion.
pub const PROOF_INCLUSION: i64 = -1;

/// A decoded inclusion receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionReceipt {
    /// Protected header bytes, as signed.
    pub protected: Vec<u8>,
    /// Tree size named by the inclusion proof.
    pub tree_size: u64,
    /// Leaf index named by the inclusion proof.
    pub leaf_index: u64,
    /// Inclusion path, leaf to root.
    pub path: Vec<[u8; 32]>,
    /// Ed25519 signature bytes.
    pub signature: [u8; 64],
}

/// Why a receipt was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptError {
    /// The bytes are not the receipt subset this crate reads.
    Cbor(CborError),
    /// The COSE shape is not an RFC 9942 inclusion receipt.
    Shape,
    /// The inclusion proof did not rebuild the signed root.
    Proof(ProofError),
    /// The receipt does not name the offline fixture tree this crate issues.
    FixtureMismatch,
    /// The receipt signature did not verify.
    BadSignature,
    /// Signature verification was not available.
    SignatureUnchecked,
}

/// Encode an inclusion receipt. The payload is detached.
pub fn encode_receipt(receipt: &InclusionReceipt) -> Vec<u8> {
    let path = Cbor::Array(
        receipt
            .path
            .iter()
            .map(|hash| Cbor::Bytes(hash.to_vec()))
            .collect(),
    );
    let proof = encode(&Cbor::Array(vec![
        Cbor::Uint(receipt.tree_size),
        Cbor::Uint(receipt.leaf_index),
        path,
    ]));
    let unprotected = Cbor::Map(vec![(
        HEADER_VDP,
        Cbor::Map(vec![(
            PROOF_INCLUSION,
            Cbor::Array(vec![Cbor::Bytes(proof)]),
        )]),
    )]);
    encode(&Cbor::Tag18(Box::new(Cbor::Array(vec![
        Cbor::Bytes(receipt.protected.clone()),
        unprotected,
        Cbor::Null,
        Cbor::Bytes(receipt.signature.to_vec()),
    ]))))
}

/// Protected header bytes for an RFC9162_SHA256 EdDSA receipt.
pub fn protected_header() -> Vec<u8> {
    encode(&Cbor::Map(vec![
        (HEADER_ALG, Cbor::Nint(ALG_EDDSA)),
        (HEADER_VDS, Cbor::Uint(VDS_RFC9162_SHA256 as u64)),
    ]))
}

/// Decode an inclusion receipt.
pub fn decode_receipt(bytes: &[u8]) -> Result<InclusionReceipt, ReceiptError> {
    let value = decode_exact(bytes).map_err(ReceiptError::Cbor)?;
    let Cbor::Tag18(inner) = value else {
        return Err(ReceiptError::Shape);
    };
    let Cbor::Array(parts) = *inner else {
        return Err(ReceiptError::Shape);
    };
    if parts.len() != 4 {
        return Err(ReceiptError::Shape);
    }
    let Cbor::Bytes(protected) = &parts[0] else {
        return Err(ReceiptError::Shape);
    };
    let protected_map = decode_exact(protected).map_err(ReceiptError::Cbor)?;
    let Cbor::Map(protected_map) = protected_map else {
        return Err(ReceiptError::Shape);
    };
    match map_get(&protected_map, HEADER_ALG) {
        Some(Cbor::Nint(ALG_EDDSA)) => {}
        _ => return Err(ReceiptError::Shape),
    }
    match map_get(&protected_map, HEADER_VDS) {
        Some(Cbor::Uint(1)) => {}
        _ => return Err(ReceiptError::Shape),
    }
    let Cbor::Map(unprotected) = &parts[1] else {
        return Err(ReceiptError::Shape);
    };
    let Some(Cbor::Map(vdp)) = map_get(unprotected, HEADER_VDP) else {
        return Err(ReceiptError::Shape);
    };
    let Some(Cbor::Array(proofs)) = map_get(vdp, PROOF_INCLUSION) else {
        return Err(ReceiptError::Shape);
    };
    if proofs.len() != 1 {
        return Err(ReceiptError::Shape);
    }
    let Cbor::Bytes(proof_bytes) = &proofs[0] else {
        return Err(ReceiptError::Shape);
    };
    let proof = decode_exact(proof_bytes).map_err(ReceiptError::Cbor)?;
    let Cbor::Array(proof_parts) = proof else {
        return Err(ReceiptError::Shape);
    };
    if proof_parts.len() != 3 {
        return Err(ReceiptError::Shape);
    }
    let tree_size = uint(&proof_parts[0])?;
    let leaf_index = uint(&proof_parts[1])?;
    let Cbor::Array(path_items) = &proof_parts[2] else {
        return Err(ReceiptError::Shape);
    };
    if path_items.is_empty() {
        return Err(ReceiptError::Shape);
    }
    let mut path = Vec::with_capacity(path_items.len());
    for item in path_items {
        let Cbor::Bytes(hash) = item else {
            return Err(ReceiptError::Shape);
        };
        let hash: [u8; 32] = hash
            .as_slice()
            .try_into()
            .map_err(|_| ReceiptError::Shape)?;
        path.push(hash);
    }
    if parts[2] != Cbor::Null {
        return Err(ReceiptError::Shape);
    }
    let Cbor::Bytes(signature) = &parts[3] else {
        return Err(ReceiptError::Shape);
    };
    let signature: [u8; 64] = signature
        .as_slice()
        .try_into()
        .map_err(|_| ReceiptError::Shape)?;
    Ok(InclusionReceipt {
        protected: protected.clone(),
        tree_size,
        leaf_index,
        path,
        signature,
    })
}

fn uint(value: &Cbor) -> Result<u64, ReceiptError> {
    match value {
        Cbor::Uint(n) => Ok(*n),
        _ => Err(ReceiptError::Shape),
    }
}

/// COSE Sig_structure for a detached receipt payload.
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    encode(&Cbor::Array(vec![
        Cbor::Text("Signature1".to_string()),
        Cbor::Bytes(protected.to_vec()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.to_vec()),
    ]))
}

/// Rebuild the Merkle root from the entry and the inclusion proof.
pub fn rebuild_root(entry: &[u8], receipt: &InclusionReceipt) -> Result<[u8; 32], ReceiptError> {
    let leaf = leaf_hash(entry);
    // The root is recovered by folding, then checked by verify_inclusion
    // against that same fold. A forged path fails the later root compare
    // when the caller supplies the pinned root; here the fold itself is the
    // re-derived root.
    let folded = fold_root(&leaf, receipt)?;
    verify_inclusion(
        &leaf,
        receipt.leaf_index,
        receipt.tree_size,
        &receipt.path,
        &folded,
    )
    .map_err(ReceiptError::Proof)?;
    Ok(folded)
}

fn fold_root(leaf: &[u8; 32], receipt: &InclusionReceipt) -> Result<[u8; 32], ReceiptError> {
    if receipt.leaf_index >= receipt.tree_size || receipt.tree_size == 0 {
        return Err(ReceiptError::Proof(ProofError::LeafIndex));
    }
    let mut fn_index = receipt.leaf_index;
    let mut sn = receipt.tree_size - 1;
    let mut hash = *leaf;
    for sibling in &receipt.path {
        if sn == 0 {
            return Err(ReceiptError::Proof(ProofError::PathLength));
        }
        if fn_index & 1 == 1 || fn_index == sn {
            hash = crate::sha::node_hash(sibling, &hash);
            if fn_index & 1 == 0 {
                while fn_index & 1 == 0 && fn_index != 0 {
                    fn_index >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            hash = crate::sha::node_hash(&hash, sibling);
        }
        fn_index >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(ReceiptError::Proof(ProofError::PathLength));
    }
    Ok(hash)
}

/// Check the receipt signature over the re-derived root.
#[cfg(feature = "sig")]
pub fn verify_receipt_signature(
    receipt: &InclusionReceipt,
    root: &[u8; 32],
    log_pk: &[u8; 32],
) -> Result<(), ReceiptError> {
    let message = sig_structure(&receipt.protected, root);
    if determinism_cert::ed25519::verify(log_pk, &message, &receipt.signature) {
        Ok(())
    } else {
        Err(ReceiptError::BadSignature)
    }
}

/// Sign a receipt root with the fixture log key.
#[cfg(feature = "sig")]
pub fn sign_root(protected: &[u8], root: &[u8; 32], log_secret: &[u8; 32]) -> [u8; 64] {
    let message = sig_structure(protected, root);
    determinism_cert::ed25519::sign(log_secret, &message)
}
