//! Overflow-safe, panic-free parameter and wire-length guards for FIPS 205
//! `SLH-DSA-SHA2-128s` and hash-based signature helpers.
//!
//! Eliminates the verifier overflow, shift overflow, invalid `w` underflow/DoS loop,
//! and 12-bit hypertree birthday-collision classes identified in red-team PR #45.

use crate::sha256::sha256_domain;

/// NIST FIPS 205 `SLH-DSA-SHA2-128s` normative parameters (Table 2).
pub const FIPS205_N: usize = 16;
pub const FIPS205_H: usize = 63;
pub const FIPS205_D: usize = 7;
pub const FIPS205_H_PRIME: usize = 9;
pub const FIPS205_FORS_K: usize = 14;
pub const FIPS205_FORS_A: usize = 12;
pub const FIPS205_W: usize = 16;
pub const FIPS205_WOTS_LEN: usize = 35; // len1 = 32, len2 = 3 for n=16, w=16
pub const FIPS205_SLH_DSA_SHA2_128S_PK_LEN: usize = 2 * FIPS205_N; // 32 bytes
pub const FIPS205_SLH_DSA_SHA2_128S_SIG_LEN: usize = FIPS205_N
    + FIPS205_FORS_K * (1 + FIPS205_FORS_A) * FIPS205_N
    + FIPS205_D * (FIPS205_WOTS_LEN + FIPS205_H_PRIME) * FIPS205_N; // 7,856 bytes

/// Maximum supported height for parameterized XMSS helpers so `1u64 << height`
/// and `leaf_idx: u32` can never overflow or wrap in debug or release builds.
pub const MAX_XMSS_HEIGHT: usize = 31;
const XMSS_HASH_LEN: usize = 32;
const XMSS_WOTS_CHAINS: usize = 67;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamError {
    InvalidWinternitzWidth(usize),
    InvalidTreeHeight(usize),
    LengthOverflow,
    InvalidSignatureLength { expected: usize, actual: usize },
    LeafIndexOutOfRange { leaf_idx: u32, max_exclusive: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WotsParams {
    pub w: usize,
    pub chains: usize,
    pub max_steps: usize,
}

/// Validates a Winternitz parameter `w` without panicking or underflowing `w - 1`.
/// Rejects `w = 0` (which would wrap `0usize - 1` to `usize::MAX` in release builds),
/// `w = 4`, `w = 8`, and any unsupported width.
pub const fn validate_wots_param(w: usize) -> Result<WotsParams, ParamError> {
    match w {
        16 => Ok(WotsParams {
            w: 16,
            chains: 67,
            max_steps: 15,
        }),
        256 => Ok(WotsParams {
            w: 256,
            chains: 34,
            max_steps: 255,
        }),
        other => Err(ParamError::InvalidWinternitzWidth(other)),
    }
}

/// Checked XMSS signature byte length (`4 + 32 + 67*32 + height*32`) using checked arithmetic
/// and strict `1 <= height <= MAX_XMSS_HEIGHT` bounds. Never panics or wraps modulo `2^64`.
pub fn checked_xmss_sig_len(height: usize) -> Result<usize, ParamError> {
    if height == 0 || height > MAX_XMSS_HEIGHT {
        return Err(ParamError::InvalidTreeHeight(height));
    }
    let wots_bytes = XMSS_WOTS_CHAINS
        .checked_mul(XMSS_HASH_LEN)
        .ok_or(ParamError::LengthOverflow)?;
    let auth_bytes = height
        .checked_mul(XMSS_HASH_LEN)
        .ok_or(ParamError::LengthOverflow)?;
    4usize
        .checked_add(XMSS_HASH_LEN)
        .and_then(|v| v.checked_add(wots_bytes))
        .and_then(|v| v.checked_add(auth_bytes))
        .ok_or(ParamError::LengthOverflow)
}

/// Validates an XMSS signature header `(height, sig.len(), leaf_idx)` with zero panics
/// and zero shift/length overflows in both debug and release builds.
pub fn validate_xmss_header(sig: &[u8], height: usize) -> Result<u32, ParamError> {
    let expected = checked_xmss_sig_len(height)?;
    if sig.len() != expected {
        return Err(ParamError::InvalidSignatureLength {
            expected,
            actual: sig.len(),
        });
    }
    let max_leaves = 1u64
        .checked_shl(height as u32)
        .ok_or(ParamError::InvalidTreeHeight(height))?;
    let leaf_bytes = sig.get(0..4).ok_or(ParamError::InvalidSignatureLength {
        expected,
        actual: sig.len(),
    })?;
    let leaf_idx = u32::from_be_bytes([leaf_bytes[0], leaf_bytes[1], leaf_bytes[2], leaf_bytes[3]]);
    if (leaf_idx as u64) >= max_leaves {
        return Err(ParamError::LeafIndexOutOfRange {
            leaf_idx,
            max_exclusive: max_leaves,
        });
    }
    Ok(leaf_idx)
}

/// Full 63-bit FIPS 205 `SLH-DSA-SHA2-128s` message digest split:
/// - 14 FORS indices (`12` bits each, range `0..4096`),
/// - `tree_idx` (`54` bits = `h - h'`, range `0..2^54`),
/// - `leaf_idx` (`9` bits = `h'`, range `0..512`).
///
/// Total hypertree address space is `2^63` FORS instances, avoiding the 12-bit (`2^12`)
/// toy-hypertree birthday collision reproduced in PR #45.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fips205DigestIndices {
    pub fors_indices: [u16; FIPS205_FORS_K],
    pub tree_idx: u64,
    pub leaf_idx: u16,
}

pub fn derive_fips205_128s_indices(
    r: &[u8; FIPS205_N],
    pk_seed: &[u8; FIPS205_N],
    pk_root: &[u8; FIPS205_N],
    msg: &[u8],
) -> Fips205DigestIndices {
    // 32-byte domain-separated digest satisfies m = 21 + 7 + 2 = 30 bytes for SLH-DSA-SHA2-128s.
    let digest = sha256_domain(b"PQR_FIPS205_128S_HMSG_V1", &[r, pk_seed, pk_root, msg]);

    // Extract 14 x 12-bit FORS indices from bytes [0..21] (168 bits).
    let mut fors_indices = [0u16; FIPS205_FORS_K];
    for pair in 0..(FIPS205_FORS_K / 2) {
        let b0 = digest[pair * 3] as u16;
        let b1 = digest[pair * 3 + 1] as u16;
        let b2 = digest[pair * 3 + 2] as u16;
        fors_indices[pair * 2] = (b0 << 4) | (b1 >> 4);
        fors_indices[pair * 2 + 1] = ((b1 & 0x0f) << 8) | b2;
    }

    // Extract 54-bit tree_idx from bytes [21..28] (56 bits masked to 54 bits).
    let mut tree_raw = 0u64;
    for &b in &digest[21..28] {
        tree_raw = (tree_raw << 8) | (b as u64);
    }
    let tree_idx = tree_raw & ((1u64 << (FIPS205_H - FIPS205_H_PRIME)) - 1);

    // Extract 9-bit leaf_idx from bytes [28..30] (16 bits masked to 9 bits).
    let leaf_raw = u16::from_be_bytes([digest[28], digest[29]]);
    let leaf_idx = leaf_raw & ((1u16 << FIPS205_H_PRIME) - 1);

    Fips205DigestIndices {
        fors_indices,
        tree_idx,
        leaf_idx,
    }
}
