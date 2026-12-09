//! Domain-separated, exact-depth Merkle trees for RFC-003 keysets and commitments.
//!
//! Enforces RFC 6962-style leaf/node/pad domain separation (`0x00` / `0x01` / `0x02`),
//! binds `(k, n, leaf_index)` into every multisig leaf, uses deterministic sentinel
//! padding instead of duplicating the last leaf, and verifies exact tree depth.

use std::collections::BTreeSet;

use crate::sha256::{ct_eq32, sha256_domain, Digest};

/// 32-byte FIPS 205 `SLH-DSA-SHA2-128s` public key (`PK.seed || PK.root`).
pub type PubKey = [u8; 32];

/// Maximum number of public keys permitted in an `HTLC_OR_MULTISIG` keyset.
pub const MAX_MULTISIG_N: u8 = 15;

pub const DOMAIN_MSIG_LEAF: &[u8] = b"PQR_MSIG_LEAF_V1\x00";
pub const DOMAIN_MSIG_NODE: &[u8] = b"PQR_MSIG_NODE_V1\x01";
pub const DOMAIN_MSIG_PAD: &[u8] = b"PQR_MSIG_PAD_V1\x02";

pub const DOMAIN_GEN_LEAF: &[u8] = b"PQR_MERKLE_LEAF_V1\x00";
pub const DOMAIN_GEN_NODE: &[u8] = b"PQR_MERKLE_NODE_V1\x01";
pub const DOMAIN_GEN_PAD: &[u8] = b"PQR_MERKLE_PAD_V1\x02";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MerkleError {
    InvalidThreshold { k: u8, n: u8 },
    DuplicatePubKey,
    IndexOutOfBounds { index: u8, n: u8 },
    EmptyTree,
}

/// Exact Merkle tree depth `ceil(log2(n))` for `1 <= n <= MAX_MULTISIG_N`.
pub const fn expected_keyset_depth(n: u8) -> Option<usize> {
    if n == 0 || n > MAX_MULTISIG_N {
        return None;
    }
    Some(n.next_power_of_two().trailing_zeros() as usize)
}

/// Domain-separated multisig leaf digest binding `(k, n, leaf_index, pk)`.
pub fn keyset_leaf_hash(k: u8, n: u8, leaf_index: u8, pk: &PubKey) -> Digest {
    sha256_domain(DOMAIN_MSIG_LEAF, &[&[k], &[n], &[leaf_index], pk])
}

/// Canonical sentinel pad digest for unused power-of-two slots `n <= pad_index < 2^depth`.
pub fn keyset_pad_hash(k: u8, n: u8, pad_index: u8) -> Digest {
    sha256_domain(DOMAIN_MSIG_PAD, &[&[k], &[n], &[pad_index]])
}

/// Domain-separated internal node digest for the keyset Merkle tree.
pub fn keyset_node_hash(left: &Digest, right: &Digest) -> Digest {
    sha256_domain(DOMAIN_MSIG_NODE, &[left, right])
}

fn validate_keyset_params(k: u8, pks: &[PubKey]) -> Result<u8, MerkleError> {
    if pks.is_empty() || pks.len() > MAX_MULTISIG_N as usize {
        return Err(MerkleError::InvalidThreshold {
            k,
            n: pks.len().min(u8::MAX as usize) as u8,
        });
    }
    let n = pks.len() as u8;
    if k == 0 || k > n {
        return Err(MerkleError::InvalidThreshold { k, n });
    }
    let mut seen = BTreeSet::new();
    for pk in pks {
        if !seen.insert(*pk) {
            return Err(MerkleError::DuplicatePubKey);
        }
    }
    Ok(n)
}

fn build_keyset_levels(k: u8, pks: &[PubKey]) -> Result<Vec<Vec<Digest>>, MerkleError> {
    let n = validate_keyset_params(k, pks)?;
    let depth = expected_keyset_depth(n).ok_or(MerkleError::InvalidThreshold { k, n })?;
    let width = 1usize << depth;

    let mut level = Vec::with_capacity(width);
    for (idx, pk) in pks.iter().enumerate() {
        level.push(keyset_leaf_hash(k, n, idx as u8, pk));
    }
    for pad_idx in (n as usize)..width {
        level.push(keyset_pad_hash(k, n, pad_idx as u8));
    }

    let mut levels = Vec::with_capacity(depth + 1);
    levels.push(level);
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(keyset_node_hash(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    Ok(levels)
}

/// Computes the canonical RFC-003 keyset Merkle root for `k`-of-`pks.len()`.
pub fn build_keyset_root(k: u8, pks: &[PubKey]) -> Result<Digest, MerkleError> {
    let levels = build_keyset_levels(k, pks)?;
    Ok(levels.last().unwrap()[0])
}

/// Builds the exact-depth sibling proof for `pks[leaf_index]`.
/// Sibling orientation at level `d` is uniquely determined by `(leaf_index >> d) & 1`.
pub fn prove_keyset_member(
    k: u8,
    pks: &[PubKey],
    leaf_index: u8,
) -> Result<Vec<Digest>, MerkleError> {
    let levels = build_keyset_levels(k, pks)?;
    let n = pks.len() as u8;
    if leaf_index >= n {
        return Err(MerkleError::IndexOutOfBounds {
            index: leaf_index,
            n,
        });
    }
    let mut idx = leaf_index as usize;
    let mut proof = Vec::with_capacity(levels.len() - 1);
    for lvl in &levels[..levels.len() - 1] {
        proof.push(lvl[idx ^ 1]);
        idx >>= 1;
    }
    Ok(proof)
}

/// Verifies a keyset Merkle inclusion proof with strict bounds, leaf/node domain separation,
/// and exact proof depth `ceil(log2(n))`.
pub fn verify_keyset_proof(
    k: u8,
    n: u8,
    leaf_index: u8,
    pk: &PubKey,
    proof: &[Digest],
    expected_root: &Digest,
) -> bool {
    if k == 0 || k > n || n > MAX_MULTISIG_N || leaf_index >= n {
        return false;
    }
    let Some(depth) = expected_keyset_depth(n) else {
        return false;
    };
    if proof.len() != depth {
        return false;
    }

    let mut cur = keyset_leaf_hash(k, n, leaf_index, pk);
    let mut idx = leaf_index as usize;
    for sib in proof {
        cur = if (idx & 1) == 0 {
            keyset_node_hash(&cur, sib)
        } else {
            keyset_node_hash(sib, &cur)
        };
        idx >>= 1;
    }
    ct_eq32(&cur, expected_root)
}

/// General domain-separated, exact-depth Merkle tree helpers demonstrating immunity
/// against internal-node second-preimage and empty-proof root forgeries.
pub fn general_leaf_hash(leaf_index: u64, payload: &[u8]) -> Digest {
    sha256_domain(DOMAIN_GEN_LEAF, &[&leaf_index.to_le_bytes(), payload])
}

pub fn general_pad_hash(pad_index: u64) -> Digest {
    sha256_domain(DOMAIN_GEN_PAD, &[&pad_index.to_le_bytes()])
}

pub fn general_node_hash(left: &Digest, right: &Digest) -> Digest {
    sha256_domain(DOMAIN_GEN_NODE, &[left, right])
}

pub fn expected_general_depth(leaf_count: u64) -> Option<usize> {
    if leaf_count == 0 {
        return None;
    }
    let pow2 = leaf_count.checked_next_power_of_two()?;
    Some(pow2.trailing_zeros() as usize)
}

/// Builds a domain-separated general Merkle tree over `leaves`, returning `(root, all_levels)`.
pub fn build_general_tree(leaves: &[&[u8]]) -> Result<(Digest, Vec<Vec<Digest>>), MerkleError> {
    if leaves.is_empty() {
        return Err(MerkleError::EmptyTree);
    }
    let depth = expected_general_depth(leaves.len() as u64).ok_or(MerkleError::EmptyTree)?;
    let width = 1usize << depth;
    let mut level = Vec::with_capacity(width);
    for (idx, payload) in leaves.iter().enumerate() {
        level.push(general_leaf_hash(idx as u64, payload));
    }
    for pad_idx in leaves.len()..width {
        level.push(general_pad_hash(pad_idx as u64));
    }
    let mut levels = Vec::with_capacity(depth + 1);
    levels.push(level);
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len() / 2);
        for pair in cur.chunks_exact(2) {
            next.push(general_node_hash(&pair[0], &pair[1]));
        }
        levels.push(next);
    }
    let root = levels.last().unwrap()[0];
    Ok((root, levels))
}

/// Extracts a proof for `leaf_index` from levels returned by `build_general_tree`.
pub fn prove_general_leaf(levels: &[Vec<Digest>], mut leaf_index: usize) -> Option<Vec<Digest>> {
    if levels.is_empty() || leaf_index >= levels[0].len() {
        return None;
    }
    let mut proof = Vec::with_capacity(levels.len() - 1);
    for lvl in &levels[..levels.len() - 1] {
        proof.push(lvl[leaf_index ^ 1]);
        leaf_index >>= 1;
    }
    Some(proof)
}

/// Verifies a general Merkle inclusion proof enforcing leaf/node domain separation,
/// `leaf_index < leaf_count`, and exact depth `ceil(log2(leaf_count))`.
pub fn verify_general_proof(
    leaf_payload: &[u8],
    leaf_index: u64,
    leaf_count: u64,
    proof: &[Digest],
    expected_root: &Digest,
) -> bool {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return false;
    }
    let Some(depth) = expected_general_depth(leaf_count) else {
        return false;
    };
    if proof.len() != depth {
        return false;
    }
    let mut cur = general_leaf_hash(leaf_index, leaf_payload);
    let mut idx = leaf_index;
    for sib in proof {
        cur = if (idx & 1) == 0 {
            general_node_hash(&cur, sib)
        } else {
            general_node_hash(sib, &cur)
        };
        idx >>= 1;
    }
    ct_eq32(&cur, expected_root)
}
