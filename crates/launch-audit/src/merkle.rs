//! Canonical LEDGER.json work-earned allocation audit and domain-separated SHA-256 Genesis Merkle tree.

use crate::emission::GENESIS_WORK_CAP;
use crate::sha256::{sha256, Sha256};

/// Leaf domain separation prefix (RFC 6962 / Bitcoin Taproot style) preventing second-preimage attacks.
pub const LEAF_DOMAIN: u8 = 0x00;
/// Internal node domain separation prefix.
pub const NODE_DOMAIN: u8 = 0x01;

/// Anti-farming ceiling: T0 + T1 micro-tasks combined cannot exceed 10% (1,000 bps) of genesis credit weight.
pub const MICRO_TASK_POOL_MAX_BPS: u64 = 1_000;
/// Anti-concentration ceiling: no single GitHub handle can exceed 15% (1,500 bps) of the total genesis pool
/// once the pre-genesis audit set reaches >= 20 distinct contributors.
pub const SINGLE_CONTRIBUTOR_MAX_BPS: u64 = 1_500;
pub const CONCENTRATION_CAP_MIN_CONTRIBUTORS: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tier {
    T0,
    T1,
    T2,
    T3,
    T4,
    SR,
}

impl Tier {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "T0" => Ok(Self::T0),
            "T1" => Ok(Self::T1),
            "T2" => Ok(Self::T2),
            "T3" => Ok(Self::T3),
            "T4" => Ok(Self::T4),
            "SR" => Ok(Self::SR),
            other => Err(format!("unknown contribution tier: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::T0 => "T0",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
            Self::T4 => "T4",
            Self::SR => "SR",
        }
    }

    pub fn is_micro_task(&self) -> bool {
        matches!(self, Self::T0 | Self::T1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub tier: Tier,
    pub contributor_github: String,
    pub credit_points: u64,
    /// Placeholder or registered 32-byte SLH-DSA-SHA2-128s public key hash bound before genesis freeze.
    pub pq_pubkey_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisLeaf {
    pub entry_id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub contributor_github: String,
    pub tier: Tier,
    pub raw_credit_points: u64,
    pub effective_credit_points: u64,
    pub allocated_base_units: u64,
    pub pq_pubkey_hash: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofSide {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MerkleStep {
    pub side: ProofSide,
    pub sibling: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisAuditReport {
    pub entry_count: usize,
    pub total_raw_points: u64,
    pub total_effective_points: u64,
    pub micro_task_clamped: bool,
    pub total_allocated_base_units: u64,
    pub unallocated_burned_base_units: u64,
    pub merkle_root: [u8; 32],
    pub leaves: Vec<GenesisLeaf>,
}

/// Canonical domain-separated SHA-256 hash of a single genesis work leaf.
pub fn hash_genesis_leaf(leaf: &GenesisLeaf) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[LEAF_DOMAIN]);
    h.update(b"PQR-RFC004-GENESIS-LEAF-V1|");
    h.update(&(leaf.entry_id.len() as u32).to_be_bytes());
    h.update(leaf.entry_id.as_bytes());
    h.update(&leaf.pr_number.to_be_bytes());
    h.update(&(leaf.commit_sha.len() as u32).to_be_bytes());
    h.update(leaf.commit_sha.as_bytes());
    h.update(&(leaf.contributor_github.len() as u32).to_be_bytes());
    h.update(leaf.contributor_github.as_bytes());
    h.update(leaf.tier.as_str().as_bytes());
    h.update(&leaf.effective_credit_points.to_be_bytes());
    h.update(&leaf.allocated_base_units.to_be_bytes());
    h.update(&leaf.pq_pubkey_hash);
    h.finalize()
}

/// Canonical domain-separated SHA-256 internal node hash.
pub fn hash_internal_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(&[NODE_DOMAIN]);
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Compute the deterministic binary Merkle root over leaf hashes.
/// Odd trailing nodes are promoted without duplication to avoid CVE-2012-2459 duplicate-tail malleability.
pub fn compute_merkle_root(leaf_hashes: &[[u8; 32]]) -> [u8; 32] {
    if leaf_hashes.is_empty() {
        return sha256(b"PQR-RFC004-EMPTY-GENESIS");
    }
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                // Promote odd node cleanly (RFC 6962 style; no right-sibling duplication).
                next.push(level[i]);
            }
            i += 2;
        }
        level = next;
    }
    level[0]
}

/// Build an inclusion proof for leaf at `index`.
pub fn build_merkle_proof(leaf_hashes: &[[u8; 32]], mut index: usize) -> Option<Vec<MerkleStep>> {
    if index >= leaf_hashes.len() {
        return None;
    }
    let mut proof = Vec::new();
    let mut level = leaf_hashes.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                if i == index {
                    proof.push(MerkleStep {
                        side: ProofSide::Right,
                        sibling: level[i + 1],
                    });
                } else if i + 1 == index {
                    proof.push(MerkleStep {
                        side: ProofSide::Left,
                        sibling: level[i],
                    });
                }
                next.push(hash_internal_node(&level[i], &level[i + 1]));
            } else {
                next.push(level[i]);
            }
            i += 2;
        }
        index /= 2;
        level = next;
    }
    Some(proof)
}

/// Verify an inclusion proof against an expected Merkle root.
pub fn verify_merkle_proof(
    leaf_hash: [u8; 32],
    proof: &[MerkleStep],
    expected_root: [u8; 32],
) -> bool {
    let mut current = leaf_hash;
    for step in proof {
        current = match step.side {
            ProofSide::Left => hash_internal_node(&step.sibling, &current),
            ProofSide::Right => hash_internal_node(&current, &step.sibling),
        };
    }
    current == expected_root
}

/// Audit and compute deterministic RFC-004 Model B genesis allocations from `LEDGER.json` entries.
///
/// Enforces:
/// 1. Zero duplicate `(pr_number, commit_sha)` pairs and zero empty commit SHAs / handles (zero-founder auditability).
/// 2. `total_pool_base_units <= GENESIS_WORK_CAP` (hard 2.5% cap).
/// 3. Anti-farming micro-task clamp: when substantive (`T2/T3/T4/SR`) points exist, `T0+T1` share is
///    clamped to at most 10% (`MICRO_TASK_POOL_MAX_BPS`) of total effective weight.
/// 4. Exact floor integer division (`u128`); rounding dust is permanently burned (never minted to any admin key).
pub fn audit_and_build_genesis(
    entries: &[LedgerEntry],
    target_pool_base_units: u64,
) -> Result<GenesisAuditReport, String> {
    if target_pool_base_units > GENESIS_WORK_CAP {
        return Err(format!(
            "target pool {target_pool_base_units} exceeds GENESIS_WORK_CAP ({GENESIS_WORK_CAP})"
        ));
    }
    if entries.is_empty() {
        return Err("cannot build genesis audit from empty ledger".to_string());
    }

    // Canonical sort by (pr_number, id) so Merkle root is invariant to JSON array ordering.
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

    // Validate uniqueness & commit-SHA auditability (rejects unbacked founder/VC allocations).
    for i in 0..sorted.len() {
        let e = &sorted[i];
        if e.contributor_github.trim().is_empty() {
            return Err(format!("entry {} has empty contributor_github", e.id));
        }
        if e.commit_sha.len() != 40 || !e.commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "entry {} has non-canonical commit_sha '{}' (expected 40-char git SHA)",
                e.id, e.commit_sha
            ));
        }
        if e.pr_number == 0 {
            return Err(format!("entry {} has pr_number=0 (unbacked allocation forbidden)", e.id));
        }
        if e.credit_points == 0 {
            return Err(format!("entry {} has zero credit_points", e.id));
        }
        if i > 0 && sorted[i - 1].pr_number == e.pr_number && sorted[i - 1].commit_sha == e.commit_sha {
            return Err(format!(
                "duplicate merged work entry for PR #{} commit {}",
                e.pr_number, e.commit_sha
            ));
        }
    }

    let mut micro_raw: u128 = 0;
    let mut major_raw: u128 = 0;
    for e in &sorted {
        if e.tier.is_micro_task() {
            micro_raw += e.credit_points as u128;
        } else {
            major_raw += e.credit_points as u128;
        }
    }
    let total_raw_u128 = micro_raw + major_raw;
    let total_raw_points = u64::try_from(total_raw_u128).map_err(|_| "raw points overflow")?;

    // Anti-farming clamp: if major_raw > 0 and micro_raw > major_raw / 9 (i.e. >10% of total),
    // scale micro_raw weights down to exact 10% ceiling using integer fixed-point scaling (10_000x).
    let scale_factor: u128 = 10_000;
    let micro_task_clamped = major_raw > 0 && micro_raw * 9 > major_raw;

    let mut eff_weights: Vec<u128> = Vec::with_capacity(sorted.len());
    for e in &sorted {
        let w = if micro_task_clamped && e.tier.is_micro_task() {
            // Target: sum(eff_micro) <= major_raw * scale_factor / 9
            let micro_budget = (major_raw * scale_factor) / 9;
            ((e.credit_points as u128) * micro_budget) / micro_raw
        } else {
            (e.credit_points as u128) * scale_factor
        };
        eff_weights.push(w);
    }

    let total_eff: u128 = eff_weights.iter().sum();
    if total_eff == 0 {
        return Err("total effective credit weight is zero".to_string());
    }

    let mut leaves = Vec::with_capacity(sorted.len());
    let mut total_allocated: u64 = 0;

    for (e, &w) in sorted.iter().zip(eff_weights.iter()) {
        let alloc_u128 = ((target_pool_base_units as u128) * w) / total_eff;
        let alloc = u64::try_from(alloc_u128).map_err(|_| "allocation overflow")?;
        total_allocated = total_allocated
            .checked_add(alloc)
            .ok_or("total allocation overflow")?;

        leaves.push(GenesisLeaf {
            entry_id: e.id.clone(),
            pr_number: e.pr_number,
            commit_sha: e.commit_sha.clone(),
            contributor_github: e.contributor_github.clone(),
            tier: e.tier.clone(),
            raw_credit_points: e.credit_points,
            effective_credit_points: u64::try_from(w / scale_factor).unwrap_or(0),
            allocated_base_units: alloc,
            pq_pubkey_hash: e.pq_pubkey_hash,
        });
    }

    if total_allocated > target_pool_base_units || total_allocated > GENESIS_WORK_CAP {
        return Err("invariant violation: allocated coins exceeded cap".to_string());
    }

    let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(hash_genesis_leaf).collect();
    let merkle_root = compute_merkle_root(&leaf_hashes);

    Ok(GenesisAuditReport {
        entry_count: leaves.len(),
        total_raw_points,
        total_effective_points: u64::try_from(total_eff / scale_factor).unwrap_or(0),
        micro_task_clamped,
        total_allocated_base_units: total_allocated,
        unallocated_burned_base_units: GENESIS_WORK_CAP - total_allocated,
        merkle_root,
        leaves,
    })
}

/// Minimal zero-dependency parser for the repository's `LEDGER.json` `entries` array.
pub fn parse_ledger_json(raw: &str) -> Result<Vec<LedgerEntry>, String> {
    let entries_start = raw
        .find("\"entries\"")
        .ok_or("missing \"entries\" array in LEDGER.json")?;
    let arr_open = raw[entries_start..]
        .find('[')
        .ok_or("missing '[' for entries")?
        + entries_start;
    let arr_close = raw[arr_open..]
        .rfind(']')
        .ok_or("missing ']' for entries")?
        + arr_open;
    let body = &raw[arr_open + 1..arr_close];

    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut obj_start = None;

    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => {
                if depth == 0 {
                    obj_start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    return Err("unbalanced '}' in entries".to_string());
                }
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = obj_start.take() {
                        let obj = &body[s..=idx];
                        out.push(parse_single_entry(obj)?);
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn extract_str(obj: &str, key: &str) -> Result<String, String> {
    let needle = format!("\"{key}\"");
    let pos = obj
        .find(&needle)
        .ok_or_else(|| format!("missing key {key}"))?
        + needle.len();
    let rest = obj[pos..].trim_start();
    let rest = rest
        .strip_prefix(':')
        .ok_or_else(|| format!("expected ':' after {key}"))?
        .trim_start();
    let rest = rest
        .strip_prefix('"')
        .ok_or_else(|| format!("expected string value for {key}"))?;
    let end = rest
        .find('"')
        .ok_or_else(|| format!("unterminated string for {key}"))?;
    Ok(rest[..end].to_string())
}

fn extract_u64(obj: &str, key: &str) -> Result<u64, String> {
    let needle = format!("\"{key}\"");
    let pos = obj
        .find(&needle)
        .ok_or_else(|| format!("missing key {key}"))?
        + needle.len();
    let rest = obj[pos..].trim_start();
    let rest = rest
        .strip_prefix(':')
        .ok_or_else(|| format!("expected ':' after {key}"))?
        .trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .map_err(|e| format!("invalid u64 for {key}: {e}"))
}

fn parse_single_entry(obj: &str) -> Result<LedgerEntry, String> {
    let id = extract_str(obj, "id")?;
    let pr_number = extract_u64(obj, "pr_number")?;
    let commit_sha = extract_str(obj, "commit_sha")?;
    let tier = Tier::parse(&extract_str(obj, "tier")?)?;
    let contributor_github = extract_str(obj, "contributor_github")?;
    let credit_points = extract_u64(obj, "credit_points")?;
    // Deterministic pre-genesis placeholder binding until contributor registers SLH-DSA-SHA2-128s pubkey hash.
    let pq_pubkey_hash = sha256(format!("PREGENESIS-HANDLE:{contributor_github}").as_bytes());
    Ok(LedgerEntry {
        id,
        pr_number,
        commit_sha,
        tier,
        contributor_github,
        credit_points,
        pq_pubkey_hash,
    })
}
