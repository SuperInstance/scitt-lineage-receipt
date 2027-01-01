//! RFC 9162 SHA-256 Merkle tree: roots, inclusion paths, and proof checks.

use crate::sha::{leaf_hash, node_hash};

/// Why an inclusion proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// `leaf_index` is not inside `tree_size`.
    LeafIndex,
    /// The path ended before the root, or continued past it.
    PathLength,
    /// The folded root is not the expected root.
    RootMismatch,
}

/// Merkle tree hash of a list of log entries.
pub fn root(entries: &[Vec<u8>]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = entries.iter().map(|entry| leaf_hash(entry)).collect();
    mth(&leaves)
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => crate::sha::sha256(&[]),
        1 => leaves[0],
        n => {
            let split = split_point(n);
            node_hash(&mth(&leaves[..split]), &mth(&leaves[split..]))
        }
    }
}

fn split_point(n: usize) -> usize {
    let mut split = 1;
    while split * 2 < n {
        split *= 2;
    }
    split
}

/// Inclusion path for `leaf_index` in `entries`, leaf-to-root order.
pub fn inclusion_path(entries: &[Vec<u8>], leaf_index: usize) -> Vec<[u8; 32]> {
    let leaves: Vec<[u8; 32]> = entries.iter().map(|entry| leaf_hash(entry)).collect();
    path_for(&leaves, leaf_index)
}

fn path_for(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let split = split_point(leaves.len());
    if index < split {
        let mut path = path_for(&leaves[..split], index);
        path.push(mth(&leaves[split..]));
        path
    } else {
        let mut path = path_for(&leaves[split..], index - split);
        path.push(mth(&leaves[..split]));
        path
    }
}

/// Fold an inclusion path and require the RFC 9162 root.
///
/// `leaf` is the leaf hash, already `SHA-256(0x00 || entry)`.
pub fn verify_inclusion(
    leaf: &[u8; 32],
    leaf_index: u64,
    tree_size: u64,
    path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> Result<(), ProofError> {
    if leaf_index >= tree_size || tree_size == 0 {
        return Err(ProofError::LeafIndex);
    }
    let mut fn_index = leaf_index;
    let mut sn = tree_size - 1;
    let mut hash = *leaf;
    for sibling in path {
        if sn == 0 {
            return Err(ProofError::PathLength);
        }
        if fn_index & 1 == 1 || fn_index == sn {
            hash = node_hash(sibling, &hash);
            if fn_index & 1 == 0 {
                while fn_index & 1 == 0 && fn_index != 0 {
                    fn_index >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            hash = node_hash(&hash, sibling);
        }
        fn_index >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err(ProofError::PathLength);
    }
    if &hash != expected_root {
        return Err(ProofError::RootMismatch);
    }
    Ok(())
}
