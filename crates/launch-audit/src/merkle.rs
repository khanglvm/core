//! Canonical LEDGER.json work-earned allocation audit and domain-separated SHA-256 Genesis Merkle tree.

use std::collections::{BTreeMap, BTreeSet};

use crate::emission::GENESIS_WORK_CAP;
use crate::sha256::{sha256, Sha256};

/// Leaf domain separation prefix (RFC 6962 / Bitcoin Taproot style) preventing second-preimage attacks.
pub const LEAF_DOMAIN: u8 = 0x00;
/// Internal node domain separation prefix.
pub const NODE_DOMAIN: u8 = 0x01;

/// Anti-farming ceiling: T0 + T1 micro-tasks combined cannot exceed 10% (1,000 bps) of genesis credit weight.
pub const MICRO_TASK_POOL_MAX_BPS: u64 = 1_000;
/// Anti-concentration ceiling: no single GitHub handle can exceed 15% (1,500 bps) of the target genesis pool
/// once the pre-genesis audit set reaches >= 20 distinct contributors.
pub const SINGLE_CONTRIBUTOR_MAX_BPS: u64 = 1_500;
pub const CONCENTRATION_CAP_MIN_CONTRIBUTORS: usize = 20;
const BPS_DENOM: u128 = 10_000;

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
    pub unique_contributors: usize,
    pub total_raw_points: u64,
    pub total_effective_points: u64,
    pub micro_task_clamped: bool,
    pub concentration_capped: bool,
    pub total_allocated_base_units: u64,
    pub unallocated_burned_base_units: u64,
    pub merkle_root: [u8; 32],
    pub leaves: Vec<GenesisLeaf>,
}

/// Exact overflow-free `floor((a * b) / denom)` using full 256-bit intermediate product.
/// Panics only if `denom == 0` or the final quotient exceeds `u128::MAX`.
pub fn mul_div_u128(a: u128, b: u128, denom: u128) -> u128 {
    assert!(denom != 0, "mul_div_u128: division by zero");
    if a == 0 || b == 0 {
        return 0;
    }
    // Fast path when a * b fits in u128.
    if let Some(prod) = a.checked_mul(b) {
        return prod / denom;
    }

    // 128 x 128 -> 256-bit schoolbook multiplication into (hi: u128, lo: u128).
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;

    let p0 = a_lo * b_lo;
    let p1 = a_lo * b_hi;
    let p2 = a_hi * b_lo;
    let p3 = a_hi * b_hi;

    let mid = (p0 >> 64) + (p1 as u64 as u128) + (p2 as u64 as u128);
    let lo = (p0 & 0xffff_ffff_ffff_ffff) | (mid << 64);
    let hi = p3 + (p1 >> 64) + (p2 >> 64) + (mid >> 64);

    assert!(hi < denom, "mul_div_u128: quotient overflows u128");

    // Exact restoring binary long division of 256-bit (hi, lo) by 128-bit denom.
    let mut rem_hi: u128 = 0;
    let mut rem_lo: u128 = hi;
    let mut quot: u128 = 0;

    for bit in (0..128).rev() {
        // Shift 256-bit remainder left by 1 and bring down next bit of `lo`.
        rem_hi = (rem_hi << 1) | (rem_lo >> 127);
        rem_lo = (rem_lo << 1) | ((lo >> bit) & 1);
        if rem_hi > 0 || rem_lo >= denom {
            let (new_lo, borrow) = rem_lo.overflowing_sub(denom);
            rem_lo = new_lo;
            if borrow {
                rem_hi -= 1;
            }
            quot |= 1u128 << bit;
        }
    }
    quot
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

/// Compute the exact expected sequence of `ProofSide` steps for `(leaf_index, leaf_count)`
/// in the odd-promotion binary Merkle tree.
fn expected_proof_sides(mut index: usize, mut level_len: usize) -> Vec<ProofSide> {
    let mut sides = Vec::new();
    while level_len > 1 {
        if index % 2 == 0 {
            if index + 1 < level_len {
                sides.push(ProofSide::Right);
            }
            // Else trailing odd node is promoted without a sibling step.
        } else {
            sides.push(ProofSide::Left);
        }
        index /= 2;
        level_len = level_len.div_ceil(2);
    }
    sides
}

/// Verify an inclusion proof for a typed `GenesisLeaf` at `(leaf_index, leaf_count)` against `expected_root`.
///
/// Enforces:
/// 1. Domain separation: hashes the typed `GenesisLeaf` with `LEAF_DOMAIN (0x00)`, preventing internal `0x01`
///    node hashes from being substituted as leaves.
/// 2. Tree cardinality and path geometry: rejects `leaf_count == 0`, out-of-range `leaf_index`, truncated proofs
///    (including `(root, &[], root)` for `leaf_count > 1`), and mismatched `ProofSide` directions.
pub fn verify_merkle_proof(
    leaf: &GenesisLeaf,
    leaf_index: usize,
    leaf_count: usize,
    proof: &[MerkleStep],
    expected_root: [u8; 32],
) -> bool {
    if leaf_count == 0 || leaf_index >= leaf_count {
        return false;
    }
    let expected_sides = expected_proof_sides(leaf_index, leaf_count);
    if proof.len() != expected_sides.len() {
        return false;
    }

    let mut current = hash_genesis_leaf(leaf);
    for (step, expected_side) in proof.iter().zip(expected_sides.iter()) {
        if step.side != *expected_side {
            return false;
        }
        current = match step.side {
            ProofSide::Left => hash_internal_node(&step.sibling, &current),
            ProofSide::Right => hash_internal_node(&current, &step.sibling),
        };
    }
    current == expected_root
}

fn is_canonical_lowercase_sha(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Audit and compute deterministic RFC-004 Model B genesis allocations from `LEDGER.json` entries.
///
/// Enforces:
/// 1. Global uniqueness of `(pr_number, commit_sha)` and `id`, canonical lowercase 40-hex commit SHAs,
///    and non-empty handles (zero-founder auditability).
/// 2. `target_pool_base_units <= GENESIS_WORK_CAP` (hard 2.5% cap).
/// 3. Anti-farming micro-task clamp: when substantive (`T2/T3/T4/SR`) points exist, `T0+T1` share is
///    clamped to at most 10% (`MICRO_TASK_POOL_MAX_BPS`) using overflow-free 256-bit `mul_div_u128`.
/// 4. Anti-concentration ceiling: when distinct contributors `>= CONCENTRATION_CAP_MIN_CONTRIBUTORS` (20),
///    no single normalized GitHub handle exceeds `SINGLE_CONTRIBUTOR_MAX_BPS` (15%) of `target_pool_base_units`,
///    with deterministic iterative water-filling redistribution across uncapped contributors.
/// 5. Exact floor integer division; rounding dust is permanently burned (never minted to any admin key).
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

    // Canonical sort by (pr_number, commit_sha, id) so Merkle root is invariant to JSON array ordering.
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| {
        a.pr_number
            .cmp(&b.pr_number)
            .then_with(|| a.commit_sha.cmp(&b.commit_sha))
            .then_with(|| a.id.cmp(&b.id))
    });

    // Global set-based deduplication + strict lowercase 40-char SHA validation.
    let mut seen_pr_commit: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut contributor_handles: BTreeSet<String> = BTreeSet::new();

    for e in &sorted {
        let handle_norm = e.contributor_github.trim().to_ascii_lowercase();
        if handle_norm.is_empty() {
            return Err(format!("entry {} has empty contributor_github", e.id));
        }
        if !is_canonical_lowercase_sha(&e.commit_sha) {
            return Err(format!(
                "entry {} has non-canonical commit_sha '{}' (expected 40-char lowercase git SHA)",
                e.id, e.commit_sha
            ));
        }
        if e.pr_number == 0 {
            return Err(format!(
                "entry {} has pr_number=0 (unbacked allocation forbidden)",
                e.id
            ));
        }
        if e.credit_points == 0 {
            return Err(format!("entry {} has zero credit_points", e.id));
        }
        if !seen_ids.insert(e.id.clone()) {
            return Err(format!("duplicate ledger entry id '{}'", e.id));
        }
        if !seen_pr_commit.insert((e.pr_number, e.commit_sha.clone())) {
            return Err(format!(
                "duplicate merged work entry for PR #{} commit {}",
                e.pr_number, e.commit_sha
            ));
        }
        contributor_handles.insert(handle_norm);
    }

    let unique_contributors = contributor_handles.len();

    let mut micro_raw: u128 = 0;
    let mut major_raw: u128 = 0;
    for e in &sorted {
        if e.tier.is_micro_task() {
            micro_raw = micro_raw
                .checked_add(e.credit_points as u128)
                .ok_or("micro_raw overflow")?;
        } else {
            major_raw = major_raw
                .checked_add(e.credit_points as u128)
                .ok_or("major_raw overflow")?;
        }
    }
    let total_raw_u128 = micro_raw
        .checked_add(major_raw)
        .ok_or("total_raw overflow")?;
    let total_raw_points = u64::try_from(total_raw_u128).map_err(|_| "raw points overflow")?;

    // Anti-farming clamp: exact overflow-free check for 9 * micro_raw > major_raw <=> micro_raw > major_raw / 9.
    let scale_factor: u128 = 10_000;
    let micro_task_clamped = major_raw > 0 && micro_raw > major_raw / 9;

    // Since total_raw_points fits in u64, major_raw * 10_000 fits comfortably in u128 (<= 1.85e23 << 3.4e38).
    let micro_budget: u128 = if micro_task_clamped {
        (major_raw * scale_factor) / 9
    } else {
        0
    };

    let mut eff_weights: Vec<u128> = Vec::with_capacity(sorted.len());
    for e in &sorted {
        let w = if micro_task_clamped && e.tier.is_micro_task() {
            // Exact 256-bit mul_div prevents debug panic & release wraparound for all valid u64 point totals.
            mul_div_u128(e.credit_points as u128, micro_budget, micro_raw)
        } else {
            (e.credit_points as u128) * scale_factor
        };
        eff_weights.push(w);
    }

    let total_eff: u128 = eff_weights
        .iter()
        .try_fold(0u128, |acc, &w| acc.checked_add(w))
        .ok_or("total effective weight overflow")?;
    if total_eff == 0 {
        return Err("total effective credit weight is zero".to_string());
    }

    // Aggregate effective weight per normalized contributor handle for deterministic 15% concentration capping.
    let mut handle_weights: BTreeMap<String, u128> = BTreeMap::new();
    for (e, &w) in sorted.iter().zip(eff_weights.iter()) {
        let h = e.contributor_github.trim().to_ascii_lowercase();
        let cur = handle_weights.entry(h).or_insert(0);
        *cur = cur.checked_add(w).ok_or("handle weight overflow")?;
    }

    let max_per_handle: u64 = u64::try_from(mul_div_u128(
        target_pool_base_units as u128,
        SINGLE_CONTRIBUTOR_MAX_BPS as u128,
        BPS_DENOM,
    ))
    .map_err(|_| "max_per_handle overflow")?;

    let mut handle_budgets: BTreeMap<String, u64> = BTreeMap::new();
    let mut concentration_capped = false;

    if unique_contributors >= CONCENTRATION_CAP_MIN_CONTRIBUTORS {
        // Iterative deterministic water-filling: cap any handle above 15% and redistribute remainder pro-rata.
        let mut uncapped: BTreeMap<String, u128> = handle_weights.clone();
        let mut remaining_pool: u64 = target_pool_base_units;

        loop {
            let uncapped_weight: u128 = uncapped.values().copied().sum();
            if uncapped.is_empty() || uncapped_weight == 0 || remaining_pool == 0 {
                break;
            }
            let mut newly_capped = Vec::new();
            for (h, &hw) in &uncapped {
                let share = mul_div_u128(remaining_pool as u128, hw, uncapped_weight);
                if share > max_per_handle as u128 {
                    newly_capped.push(h.clone());
                }
            }
            if newly_capped.is_empty() {
                for (h, &hw) in &uncapped {
                    let share =
                        u64::try_from(mul_div_u128(remaining_pool as u128, hw, uncapped_weight))
                            .map_err(|_| "handle allocation overflow")?;
                    handle_budgets.insert(h.clone(), share);
                }
                break;
            }
            concentration_capped = true;
            for h in newly_capped {
                uncapped.remove(&h);
                handle_budgets.insert(h, max_per_handle);
                remaining_pool = remaining_pool
                    .checked_sub(max_per_handle)
                    .ok_or("remaining pool underflow under concentration cap")?;
            }
        }
    }

    let mut leaves = Vec::with_capacity(sorted.len());
    let mut total_allocated: u64 = 0;

    for (e, &w) in sorted.iter().zip(eff_weights.iter()) {
        let alloc_u128 = if unique_contributors >= CONCENTRATION_CAP_MIN_CONTRIBUTORS {
            let h = e.contributor_github.trim().to_ascii_lowercase();
            let h_budget = *handle_budgets.get(&h).unwrap_or(&0) as u128;
            let h_weight = *handle_weights.get(&h).unwrap_or(&0);
            if h_weight == 0 {
                0
            } else {
                mul_div_u128(h_budget, w, h_weight)
            }
        } else {
            mul_div_u128(target_pool_base_units as u128, w, total_eff)
        };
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

    // Post-condition check: if >= 20 unique contributors, verify no handle exceeded 15% cap.
    if unique_contributors >= CONCENTRATION_CAP_MIN_CONTRIBUTORS {
        let mut check_per_handle: BTreeMap<String, u64> = BTreeMap::new();
        for l in &leaves {
            let h = l.contributor_github.trim().to_ascii_lowercase();
            let cur = check_per_handle.entry(h).or_insert(0);
            *cur = cur
                .checked_add(l.allocated_base_units)
                .ok_or("handle post-check overflow")?;
            if *cur > max_per_handle {
                return Err(format!(
                    "invariant violation: handle '{}' exceeded 15% cap ({} > {})",
                    l.contributor_github, *cur, max_per_handle
                ));
            }
        }
    }

    let leaf_hashes: Vec<[u8; 32]> = leaves.iter().map(hash_genesis_leaf).collect();
    let merkle_root = compute_merkle_root(&leaf_hashes);

    Ok(GenesisAuditReport {
        entry_count: leaves.len(),
        unique_contributors,
        total_raw_points,
        total_effective_points: u64::try_from(total_eff / scale_factor).unwrap_or(0),
        micro_task_clamped,
        concentration_capped,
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
