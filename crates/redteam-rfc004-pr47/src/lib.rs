//! Tier T4 Executable Red-Team Audit against RFC-004 PR #47 (`361b1bd3177c4879bd74d4f35a1b464f25c4201d`).
//!
//! Zero external dependencies (Gate G0 clean) and `#![forbid(unsafe_code)]`.
//!
//! Modules:
//! - `pr47_vulnerable`: faithful reproduction of PR #47's `crates/genesis-fair-launch`
//!   (`identity.rs`, `allocation.rs`, `lib.rs`) pinned to commit `361b1bd`.
//! - `fixed_reference`: hardened reference implementation closing all five breaks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const BASE_UNITS_PER_COIN: u64 = 100_000_000;
pub const GENESIS_WORK_CAP: u64 = 52_500_000_000_000;
pub const ENTITY_CAP_BPS: u64 = 1_500;
pub const ENTITY_CAP_BASE_UNITS: u64 = (GENESIS_WORK_CAP / 10_000) * ENTITY_CAP_BPS;
pub const MICRO_POOL_MAX_BPS: u64 = 1_000;
pub const MICRO_POOL_ABS_CAP_BASE_UNITS: u64 = (GENESIS_WORK_CAP / 10_000) * MICRO_POOL_MAX_BPS;
pub const GENESIS_VEST_CLIFF_HEIGHT: u64 = 131_250;
pub const GENESIS_VEST_END_HEIGHT: u64 = 1_050_000;

// Clean-room FIPS 180-4 SHA-256 (mirrors PR #47 `src/sha256.rs`).
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let mut padded = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    T0,
    T1,
    T2,
    T3,
    T4,
    SR,
}

impl Tier {
    pub const fn is_micro(self) -> bool {
        matches!(self, Tier::T0 | Tier::T1)
    }

    pub const fn is_substantive(self) -> bool {
        !self.is_micro()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBindingMode {
    Phase0Preview,
    MainnetStrict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerEntry {
    pub id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub tier: Tier,
    pub contributor_github: String,
    pub payout_address_base: Option<[u8; 20]>,
    pub pq_pubkey_hash: Option<[u8; 32]>,
    pub credit_points: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EconomicEntity {
    pub entity_id: String,
    pub github_handles: Vec<String>,
    pub payout_addresses: Vec<[u8; 20]>,
    pub pq_pubkey_hashes: Vec<[u8; 32]>,
    pub entry_indices: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntityAllocation {
    pub entity_id: String,
    pub substantive_points: u128,
    pub micro_points: u128,
    pub substantive_base_units: u64,
    pub micro_base_units: u64,
    pub total_base_units: u64,
    pub capped_at_entity_limit: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationOutcome {
    pub entry_allocations: Vec<u64>,
    pub entity_allocations: Vec<EntityAllocation>,
    pub total_substantive_points: u128,
    pub total_micro_points: u128,
    pub total_substantive_base_units: u64,
    pub total_micro_base_units: u64,
    pub total_minted_base_units: u64,
    pub total_burned_base_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenesisLeaf {
    pub leaf_index: u64,
    pub entry_id: String,
    pub pr_number: u64,
    pub commit_sha: String,
    pub canonical_entity_id: String,
    pub canonical_github: String,
    pub tier: Tier,
    pub credit_points: u64,
    pub pq_pubkey_hash: [u8; 32],
    pub allocation_base_units: u64,
}

#[derive(Debug, Clone)]
pub struct GenesisAuditReport {
    pub entities: Vec<EconomicEntity>,
    pub entity_allocations: Vec<EntityAllocation>,
    pub leaves: Vec<GenesisLeaf>,
    pub outcome: AllocationOutcome,
}

pub fn canonicalize_github_handle(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_start_matches('@');
    if trimmed.is_empty() || trimmed.len() > 39 {
        return Err(format!("invalid GitHub handle '{raw}'"));
    }
    let lowered = trimmed.to_ascii_lowercase();
    let bytes = lowered.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return Err(format!("invalid GitHub handle '{raw}'"));
    }
    let mut prev_hyphen = false;
    for &b in bytes {
        if b == b'-' {
            if prev_hyphen {
                return Err(format!("invalid GitHub handle '{raw}'"));
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return Err(format!("invalid GitHub handle '{raw}'"));
        }
    }
    Ok(lowered)
}

pub fn canonicalize_commit_sha(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.len() != 40 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid commit_sha '{raw}'"));
    }
    Ok(s.to_ascii_lowercase())
}

pub fn phase0_unbound_pubkey_placeholder(canonical_github: &str) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(32 + canonical_github.len());
    preimage.extend_from_slice(b"PQR-RFC004-UNBOUND-KEY-V1|");
    preimage.extend_from_slice(canonical_github.as_bytes());
    sha256(&preimage)
}

struct UnionFind {
    parent: Vec<usize>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            rank: vec![0; n],
        }
    }

    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let root = self.find(self.parent[x]);
            self.parent[x] = root;
        }
        self.parent[x]
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        if self.rank[ra] < self.rank[rb] {
            self.parent[ra] = rb;
        } else if self.rank[ra] > self.rank[rb] {
            self.parent[rb] = ra;
        } else {
            self.parent[rb] = ra;
            self.rank[ra] = self.rank[ra].saturating_add(1);
        }
    }
}

struct WaterFillItem {
    idx: usize,
    weight: u128,
    cap: u64,
    tie_key: String,
}

fn water_fill_exact(budget: u64, items: &[WaterFillItem]) -> Result<(Vec<u64>, u64, bool), String> {
    let mut allocs = vec![0u64; items.len()];
    if budget == 0 || items.is_empty() {
        return Ok((allocs, budget, false));
    }
    let mut active: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, it)| it.weight > 0 && it.cap > 0)
        .map(|(pos, _)| pos)
        .collect();
    let mut remaining = budget;
    let mut any_capped = false;

    while !active.is_empty() && remaining > 0 {
        let mut active_weight: u128 = 0;
        for &pos in &active {
            active_weight = active_weight
                .checked_add(items[pos].weight)
                .ok_or_else(|| "overflow summing active water-fill weights".to_string())?;
        }
        if active_weight == 0 {
            break;
        }
        let mut capped_now = Vec::new();
        for &pos in &active {
            let lhs = (remaining as u128)
                .checked_mul(items[pos].weight)
                .ok_or_else(|| "overflow computing water-fill numerator".to_string())?;
            let rhs = (items[pos].cap as u128)
                .checked_mul(active_weight)
                .ok_or_else(|| "overflow computing water-fill cap product".to_string())?;
            if lhs >= rhs {
                capped_now.push(pos);
            }
        }
        if !capped_now.is_empty() {
            any_capped = true;
            let mut capped_sum: u64 = 0;
            for &pos in &capped_now {
                allocs[pos] = items[pos].cap;
                capped_sum = capped_sum
                    .checked_add(items[pos].cap)
                    .ok_or_else(|| "overflow summing capped allocations".to_string())?;
            }
            remaining = remaining
                .checked_sub(capped_sum)
                .ok_or_else(|| "internal water-fill underflow".to_string())?;
            active.retain(|pos| !capped_now.contains(pos));
            continue;
        }
        let mut base_sum: u64 = 0;
        let mut remainders: Vec<(usize, u128)> = Vec::with_capacity(active.len());
        for &pos in &active {
            let num = (remaining as u128)
                .checked_mul(items[pos].weight)
                .ok_or_else(|| "overflow in Hamilton allocation".to_string())?;
            let base = (num / active_weight) as u64;
            let rem = num % active_weight;
            allocs[pos] = base;
            base_sum = base_sum
                .checked_add(base)
                .ok_or_else(|| "overflow summing Hamilton floors".to_string())?;
            remainders.push((pos, rem));
        }
        let dust = remaining
            .checked_sub(base_sum)
            .ok_or_else(|| "Hamilton floor sum exceeded remaining budget".to_string())?;
        remainders.sort_by(|&(pa, ra), &(pb, rb)| {
            rb.cmp(&ra)
                .then_with(|| items[pb].weight.cmp(&items[pa].weight))
                .then_with(|| items[pa].tie_key.cmp(&items[pb].tie_key))
                .then_with(|| items[pa].idx.cmp(&items[pb].idx))
        });
        for &(pos, _) in remainders.iter().take(dust as usize) {
            allocs[pos] = allocs[pos]
                .checked_add(1)
                .ok_or_else(|| "overflow distributing Hamilton dust".to_string())?;
        }
        remaining = 0;
        break;
    }
    Ok((allocs, remaining, any_capped))
}

fn split_across_entries(
    entity_budget: u64,
    entry_weights: &[(usize, u64)],
) -> Result<Vec<(usize, u64)>, String> {
    if entry_weights.is_empty() {
        return Ok(Vec::new());
    }
    if entity_budget == 0 {
        return Ok(entry_weights.iter().map(|&(idx, _)| (idx, 0)).collect());
    }
    let mut total_w: u128 = 0;
    for &(_, w) in entry_weights {
        total_w = total_w
            .checked_add(w as u128)
            .ok_or_else(|| "overflow summing entity entry weights".to_string())?;
    }
    if total_w == 0 {
        return Ok(entry_weights.iter().map(|&(idx, _)| (idx, 0)).collect());
    }
    let mut out = Vec::with_capacity(entry_weights.len());
    let mut rems = Vec::with_capacity(entry_weights.len());
    let mut sum_base: u64 = 0;
    for (local_i, &(entry_idx, w)) in entry_weights.iter().enumerate() {
        let num = (entity_budget as u128)
            .checked_mul(w as u128)
            .ok_or_else(|| "overflow splitting entity allocation".to_string())?;
        let base = (num / total_w) as u64;
        let rem = num % total_w;
        sum_base = sum_base
            .checked_add(base)
            .ok_or_else(|| "overflow summing split floors".to_string())?;
        out.push((entry_idx, base));
        rems.push((local_i, rem, w, entry_idx));
    }
    let dust = entity_budget
        .checked_sub(sum_base)
        .ok_or_else(|| "entry split floor exceeded entity budget".to_string())?;
    rems.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    for &(local_i, _, _, _) in rems.iter().take(dust as usize) {
        out[local_i].1 = out[local_i]
            .1
            .checked_add(1)
            .ok_or_else(|| "overflow distributing entry split dust".to_string())?;
    }
    Ok(out)
}

/// Faithful reproduction of PR #47 (`361b1bd3177c4879bd74d4f35a1b464f25c4201d`).
pub mod pr47_vulnerable {
    use super::*;

    struct IdentityAnchor {
        canonical_github: String,
        payout_address_base: Option<[u8; 20]>,
        pq_pubkey_hash: Option<[u8; 32]>,
    }

    struct AllocationEntryInput {
        entity_idx: usize,
        tier: Tier,
        credit_points: u64,
    }

    /// Mirrors `crates/genesis-fair-launch/src/identity.rs:163-236`.
    fn cluster_economic_entities(anchors: &[IdentityAnchor]) -> (Vec<EconomicEntity>, Vec<usize>) {
        let n = anchors.len();
        let mut uf = UnionFind::new(n);
        let mut by_github: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_payout: BTreeMap<[u8; 20], usize> = BTreeMap::new();
        let mut by_pq_key: BTreeMap<[u8; 32], usize> = BTreeMap::new();

        for (idx, a) in anchors.iter().enumerate() {
            if let Some(&first) = by_github.get(a.canonical_github.as_str()) {
                uf.union(first, idx);
            } else {
                by_github.insert(a.canonical_github.as_str(), idx);
            }
            // BUG 2: Unauthenticated public `payout_address_base` transitively merges arbitrary
            // contributors even in `MainnetStrict` mode.
            if let Some(addr) = a.payout_address_base {
                if let Some(&first) = by_payout.get(&addr) {
                    uf.union(first, idx);
                } else {
                    by_payout.insert(addr, idx);
                }
            }
            if let Some(pk) = a.pq_pubkey_hash {
                if let Some(&first) = by_pq_key.get(&pk) {
                    uf.union(first, idx);
                } else {
                    by_pq_key.insert(pk, idx);
                }
            }
        }

        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for idx in 0..n {
            let root = uf.find(idx);
            groups.entry(root).or_default().push(idx);
        }

        let mut entities: Vec<EconomicEntity> = groups
            .into_values()
            .map(|entry_indices| {
                let mut handles = BTreeSet::new();
                let mut addrs = BTreeSet::new();
                let mut pks = BTreeSet::new();
                for &i in &entry_indices {
                    handles.insert(anchors[i].canonical_github.clone());
                    if let Some(addr) = anchors[i].payout_address_base {
                        addrs.insert(addr);
                    }
                    if let Some(pk) = anchors[i].pq_pubkey_hash {
                        pks.insert(pk);
                    }
                }
                let github_handles: Vec<String> = handles.into_iter().collect();
                let entity_id = github_handles[0].clone();
                EconomicEntity {
                    entity_id,
                    github_handles,
                    payout_addresses: addrs.into_iter().collect(),
                    pq_pubkey_hashes: pks.into_iter().collect(),
                    entry_indices,
                }
            })
            .collect();

        entities.sort_by(|a, b| a.entity_id.cmp(&b.entity_id));
        let mut entry_to_entity = vec![0usize; n];
        for (entity_idx, ent) in entities.iter().enumerate() {
            for &entry_idx in &ent.entry_indices {
                entry_to_entity[entry_idx] = entity_idx;
            }
        }
        (entities, entry_to_entity)
    }

    /// Mirrors `crates/genesis-fair-launch/src/allocation.rs:515-629`.
    fn verify_allocation_invariants(
        entities: &[EconomicEntity],
        entries: &[AllocationEntryInput],
        outcome: &AllocationOutcome,
        genesis_cap: u64,
    ) -> Result<(), String> {
        let entity_cap = ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64;
        let micro_abs_cap = ((genesis_cap as u128 * MICRO_POOL_MAX_BPS as u128) / 10_000) as u64;

        if outcome.entry_allocations.len() != entries.len() {
            return Err("entry_allocations length mismatch".to_string());
        }
        if outcome.total_minted_base_units + outcome.total_burned_base_units != genesis_cap {
            return Err("minted + burned != genesis_cap".to_string());
        }
        if outcome.total_minted_base_units > genesis_cap {
            return Err("total_minted > genesis_cap".to_string());
        }
        if outcome.total_substantive_base_units + outcome.total_micro_base_units
            != outcome.total_minted_base_units
        {
            return Err("substantive + micro != minted".to_string());
        }
        if outcome.total_micro_base_units > micro_abs_cap {
            return Err("micro_alloc exceeds absolute 10% cap".to_string());
        }
        if 9u128 * (outcome.total_micro_base_units as u128)
            > outcome.total_substantive_base_units as u128
        {
            return Err("micro_alloc exceeds 10% of minted supply".to_string());
        }
        // BUG 3: Checks global P_M (including dead zero-headroom micro points), missing 6,667x
        // per-point premium paid to active uncapped micro accounts.
        if outcome.total_substantive_points > 0 && outcome.total_micro_points > 0 {
            let lhs = (outcome.total_micro_base_units as u128)
                .checked_mul(outcome.total_substantive_points);
            let rhs = (outcome.total_substantive_base_units as u128)
                .checked_mul(outcome.total_micro_points);
            if let (Some(l), Some(r)) = (lhs, rhs) {
                if l > r {
                    return Err("micro per-point payout exceeded substantive payout".to_string());
                }
            }
        }

        let mut sum_sub: u64 = 0;
        let mut sum_mic: u64 = 0;
        let mut per_entity = vec![0u64; entities.len()];
        for (entry, &amt) in entries.iter().zip(outcome.entry_allocations.iter()) {
            if entry.tier.is_substantive() {
                sum_sub += amt;
            } else {
                sum_mic += amt;
            }
            per_entity[entry.entity_idx] += amt;
        }
        if sum_sub != outcome.total_substantive_base_units
            || sum_mic != outcome.total_micro_base_units
        {
            return Err("entry leaf sums diverge from pool totals".to_string());
        }

        let mut per_github: BTreeMap<&str, u64> = BTreeMap::new();
        let mut per_addr: BTreeMap<[u8; 20], u64> = BTreeMap::new();
        let mut per_pq: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for (i, ent) in entities.iter().enumerate() {
            if per_entity[i] > entity_cap {
                return Err("entity exceeds cap".to_string());
            }
            for h in &ent.github_handles {
                let v = per_github.entry(h.as_str()).or_insert(0);
                *v += per_entity[i];
                if *v > entity_cap {
                    return Err("handle exceeds cap".to_string());
                }
            }
            for &a in &ent.payout_addresses {
                let v = per_addr.entry(a).or_insert(0);
                *v += per_entity[i];
                if *v > entity_cap {
                    return Err("payout address exceeds cap".to_string());
                }
            }
            for &pk in &ent.pq_pubkey_hashes {
                let v = per_pq.entry(pk).or_insert(0);
                *v += per_entity[i];
                if *v > entity_cap {
                    return Err("pq spend key exceeds cap".to_string());
                }
            }
        }
        Ok(())
    }

    /// Mirrors `crates/genesis-fair-launch/src/allocation.rs:322-512`.
    fn compute_joint_two_pool_allocation(
        entities: &[EconomicEntity],
        entries: &[AllocationEntryInput],
        genesis_cap: u64,
    ) -> Result<AllocationOutcome, String> {
        let entity_cap = ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64;
        let micro_abs_cap = ((genesis_cap as u128 * MICRO_POOL_MAX_BPS as u128) / 10_000) as u64;

        let mut sub_pts_per_entity = vec![0u128; entities.len()];
        let mut mic_pts_per_entity = vec![0u128; entities.len()];
        let mut sub_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];
        let mut mic_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];
        let mut total_sub_pts: u128 = 0;
        let mut total_mic_pts: u128 = 0;

        for (entry_idx, e) in entries.iter().enumerate() {
            if e.tier.is_substantive() {
                sub_pts_per_entity[e.entity_idx] += e.credit_points as u128;
                total_sub_pts += e.credit_points as u128;
                sub_entries_by_entity[e.entity_idx].push((entry_idx, e.credit_points));
            } else {
                mic_pts_per_entity[e.entity_idx] += e.credit_points as u128;
                total_mic_pts += e.credit_points as u128;
                mic_entries_by_entity[e.entity_idx].push((entry_idx, e.credit_points));
            }
        }

        if total_sub_pts == 0 {
            let entity_allocations: Vec<EntityAllocation> = entities
                .iter()
                .enumerate()
                .map(|(i, ent)| EntityAllocation {
                    entity_id: ent.entity_id.clone(),
                    substantive_points: 0,
                    micro_points: mic_pts_per_entity[i],
                    substantive_base_units: 0,
                    micro_base_units: 0,
                    total_base_units: 0,
                    capped_at_entity_limit: false,
                })
                .collect();
            return Ok(AllocationOutcome {
                entry_allocations: vec![0u64; entries.len()],
                entity_allocations,
                total_substantive_points: 0,
                total_micro_points: total_mic_pts,
                total_substantive_base_units: 0,
                total_micro_base_units: 0,
                total_minted_base_units: 0,
                total_burned_base_units: genesis_cap,
            });
        }

        let total_all_pts = total_sub_pts + total_mic_pts;
        let raw_prop_micro: u64 = if total_mic_pts == 0 {
            0
        } else {
            (((genesis_cap as u128) * total_mic_pts) / total_all_pts) as u64
        };
        let b_m_raw = raw_prop_micro.min(micro_abs_cap);
        // BUG 4: Deducts `b_m_raw` from substantive target before checking Phase-2 headroom.
        let b_s_target = genesis_cap - b_m_raw;

        let sub_items: Vec<WaterFillItem> = entities
            .iter()
            .enumerate()
            .map(|(i, ent)| WaterFillItem {
                idx: i,
                weight: sub_pts_per_entity[i],
                cap: entity_cap,
                tie_key: ent.entity_id.clone(),
            })
            .collect();
        let (sub_allocs, _sub_unabsorbed_burn, _sub_any_capped) =
            water_fill_exact(b_s_target, &sub_items)?;
        let a_s: u64 = sub_allocs.iter().copied().sum();

        // BUG 3: Uses global `total_mic_pts` (including zero-headroom entities) to size `b_m_final`.
        let b_m_final: u64 = if total_mic_pts == 0 {
            0
        } else {
            let rel_10pct_cap = a_s / 9;
            let zero_premium_cap = match (a_s as u128).checked_mul(total_mic_pts) {
                Some(prod) => (prod / total_sub_pts).min(u64::MAX as u128) as u64,
                None => u64::MAX,
            };
            b_m_raw
                .min(micro_abs_cap)
                .min(rel_10pct_cap)
                .min(zero_premium_cap)
        };

        let mic_items: Vec<WaterFillItem> = entities
            .iter()
            .enumerate()
            .map(|(i, ent)| WaterFillItem {
                idx: i,
                weight: mic_pts_per_entity[i],
                cap: entity_cap.saturating_sub(sub_allocs[i]),
                tie_key: ent.entity_id.clone(),
            })
            .collect();
        // BUG 4: `_mic_unabsorbed_burn` is silently discarded even when substantive entities
        // remain below the 15% cap.
        let (mic_allocs, _mic_unabsorbed_burn, _mic_any_capped) =
            water_fill_exact(b_m_final, &mic_items)?;
        let a_m: u64 = mic_allocs.iter().copied().sum();

        let total_minted = a_s + a_m;
        let total_burned = genesis_cap - total_minted;

        let mut entry_allocations = vec![0u64; entries.len()];
        let mut entity_allocations = Vec::with_capacity(entities.len());
        for (i, ent) in entities.iter().enumerate() {
            for (entry_idx, amt) in split_across_entries(sub_allocs[i], &sub_entries_by_entity[i])?
            {
                entry_allocations[entry_idx] = amt;
            }
            for (entry_idx, amt) in split_across_entries(mic_allocs[i], &mic_entries_by_entity[i])?
            {
                entry_allocations[entry_idx] = amt;
            }
            let ent_total = sub_allocs[i] + mic_allocs[i];
            entity_allocations.push(EntityAllocation {
                entity_id: ent.entity_id.clone(),
                substantive_points: sub_pts_per_entity[i],
                micro_points: mic_pts_per_entity[i],
                substantive_base_units: sub_allocs[i],
                micro_base_units: mic_allocs[i],
                total_base_units: ent_total,
                capped_at_entity_limit: ent_total >= entity_cap,
            });
        }

        let outcome = AllocationOutcome {
            entry_allocations,
            entity_allocations,
            total_substantive_points: total_sub_pts,
            total_micro_points: total_mic_pts,
            total_substantive_base_units: a_s,
            total_micro_base_units: a_m,
            total_minted_base_units: total_minted,
            total_burned_base_units: total_burned,
        };
        verify_allocation_invariants(entities, entries, &outcome, genesis_cap)?;
        Ok(outcome)
    }

    /// Mirrors `crates/genesis-fair-launch/src/lib.rs:210-327`.
    pub fn audit_and_build_genesis(
        raw_entries: &[LedgerEntry],
        genesis_cap: u64,
        mode: KeyBindingMode,
    ) -> Result<GenesisAuditReport, String> {
        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut seen_ids = BTreeSet::new();

        for e in raw_entries {
            let id = e.id.trim().to_string();
            if id.is_empty() {
                return Err("entry 'id' must not be empty".to_string());
            }
            if !seen_ids.insert(id.clone()) {
                return Err(format!("duplicate entry id '{id}'"));
            }
            if e.pr_number == 0 {
                return Err(format!("entry '{id}': pr_number must be >= 1"));
            }
            if e.credit_points == 0 {
                return Err(format!("entry '{id}': credit_points must be >= 1"));
            }
            let canonical_github = canonicalize_github_handle(&e.contributor_github)?;
            // BUG 1: No deduplication of `commit_sha` or `(pr_number, commit_sha)`.
            let commit_sha = canonicalize_commit_sha(&e.commit_sha)?;
            if let Some(addr) = e.payout_address_base {
                if addr == [0u8; 20] {
                    return Err(format!("entry '{id}': zero payout address is forbidden"));
                }
            }
            if let Some(pk) = e.pq_pubkey_hash {
                if pk == [0u8; 32] {
                    return Err(format!("entry '{id}': all-zero pq_pubkey_hash is forbidden"));
                }
            } else if mode == KeyBindingMode::MainnetStrict {
                return Err(format!(
                    "entry '{id}' (@{canonical_github}): missing pq_pubkey_hash in MainnetStrict mode"
                ));
            }
            let mut clean = e.clone();
            clean.id = id;
            clean.contributor_github = canonical_github;
            clean.commit_sha = commit_sha;
            entries.push(clean);
        }

        entries.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

        let anchors: Vec<IdentityAnchor> = entries
            .iter()
            .map(|e| IdentityAnchor {
                canonical_github: e.contributor_github.clone(),
                payout_address_base: e.payout_address_base,
                pq_pubkey_hash: e.pq_pubkey_hash,
            })
            .collect();
        let (entities, entry_to_entity) = cluster_economic_entities(&anchors);

        let alloc_inputs: Vec<AllocationEntryInput> = entries
            .iter()
            .enumerate()
            .map(|(idx, e)| AllocationEntryInput {
                entity_idx: entry_to_entity[idx],
                tier: e.tier,
                credit_points: e.credit_points,
            })
            .collect();
        let outcome = compute_joint_two_pool_allocation(&entities, &alloc_inputs, genesis_cap)?;

        let mut leaves = Vec::with_capacity(entries.len());
        for (idx, e) in entries.iter().enumerate() {
            let entity_id = entities[entry_to_entity[idx]].entity_id.clone();
            // BUG 5: Placeholder substitution runs AFTER Union-Find and invariant checks.
            let pq_pubkey_hash = e
                .pq_pubkey_hash
                .unwrap_or_else(|| phase0_unbound_pubkey_placeholder(&e.contributor_github));
            leaves.push(GenesisLeaf {
                leaf_index: idx as u64,
                entry_id: e.id.clone(),
                pr_number: e.pr_number,
                commit_sha: e.commit_sha.clone(),
                canonical_entity_id: entity_id,
                canonical_github: e.contributor_github.clone(),
                tier: e.tier,
                credit_points: e.credit_points,
                pq_pubkey_hash,
                allocation_base_units: outcome.entry_allocations[idx],
            });
        }

        Ok(GenesisAuditReport {
            entities,
            entity_allocations: outcome.entity_allocations.clone(),
            leaves,
            outcome,
        })
    }
}

/// Hardened reference implementation closing all five breaks.
pub mod fixed_reference {
    use super::*;

    struct AuthenticatedAnchor {
        canonical_github: String,
        pq_pubkey_hash: Option<[u8; 32]>,
    }

    /// Clusters strictly on authenticated anchors (`canonical_github` and bound `pq_pubkey_hash`),
    /// never allowing unauthenticated public `payout_address_base` strings to weaponize
    /// transitive entity collapse against unrelated contributors.
    fn cluster_authenticated_entities(
        anchors: &[AuthenticatedAnchor],
    ) -> (Vec<EconomicEntity>, Vec<usize>) {
        let n = anchors.len();
        let mut uf = UnionFind::new(n);
        let mut by_github: BTreeMap<&str, usize> = BTreeMap::new();
        let mut by_pq_key: BTreeMap<[u8; 32], usize> = BTreeMap::new();

        for (idx, a) in anchors.iter().enumerate() {
            if let Some(&first) = by_github.get(a.canonical_github.as_str()) {
                uf.union(first, idx);
            } else {
                by_github.insert(a.canonical_github.as_str(), idx);
            }
            if let Some(pk) = a.pq_pubkey_hash {
                if let Some(&first) = by_pq_key.get(&pk) {
                    uf.union(first, idx);
                } else {
                    by_pq_key.insert(pk, idx);
                }
            }
        }

        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for idx in 0..n {
            let root = uf.find(idx);
            groups.entry(root).or_default().push(idx);
        }

        let mut entities: Vec<EconomicEntity> = groups
            .into_values()
            .map(|entry_indices| {
                let mut handles = BTreeSet::new();
                let mut pks = BTreeSet::new();
                for &i in &entry_indices {
                    handles.insert(anchors[i].canonical_github.clone());
                    if let Some(pk) = anchors[i].pq_pubkey_hash {
                        pks.insert(pk);
                    }
                }
                let github_handles: Vec<String> = handles.into_iter().collect();
                let entity_id = github_handles[0].clone();
                EconomicEntity {
                    entity_id,
                    github_handles,
                    payout_addresses: Vec::new(),
                    pq_pubkey_hashes: pks.into_iter().collect(),
                    entry_indices,
                }
            })
            .collect();

        entities.sort_by(|a, b| a.entity_id.cmp(&b.entity_id));
        let mut entry_to_entity = vec![0usize; n];
        for (entity_idx, ent) in entities.iter().enumerate() {
            for &entry_idx in &ent.entry_indices {
                entry_to_entity[entry_idx] = entity_idx;
            }
        }
        (entities, entry_to_entity)
    }

    pub fn audit_and_build_genesis(
        raw_entries: &[LedgerEntry],
        genesis_cap: u64,
        mode: KeyBindingMode,
    ) -> Result<GenesisAuditReport, String> {
        let mut entries = Vec::with_capacity(raw_entries.len());
        let mut seen_ids = BTreeSet::new();
        let mut seen_commits = BTreeSet::new();
        let mut placeholder_keys = BTreeSet::new();

        for e in raw_entries {
            let id = e.id.trim().to_string();
            if id.is_empty() {
                return Err("entry 'id' must not be empty".to_string());
            }
            if !seen_ids.insert(id.clone()) {
                return Err(format!("duplicate entry id '{id}'"));
            }
            if e.pr_number == 0 {
                return Err(format!("entry '{id}': pr_number must be >= 1"));
            }
            if e.credit_points == 0 {
                return Err(format!("entry '{id}': credit_points must be >= 1"));
            }
            let canonical_github = canonicalize_github_handle(&e.contributor_github)?;
            let commit_sha = canonicalize_commit_sha(&e.commit_sha)?;
            // FIX 1: Enforce canonical commit_sha uniqueness across the ledger.
            if !seen_commits.insert(commit_sha.clone()) {
                return Err(format!(
                    "duplicate commit_sha '{commit_sha}' (entry '{id}', PR #{})",
                    e.pr_number
                ));
            }
            if let Some(addr) = e.payout_address_base {
                if addr == [0u8; 20] {
                    return Err(format!("entry '{id}': zero payout address is forbidden"));
                }
            }
            if let Some(pk) = e.pq_pubkey_hash {
                if pk == [0u8; 32] {
                    return Err(format!("entry '{id}': all-zero pq_pubkey_hash is forbidden"));
                }
            } else if mode == KeyBindingMode::MainnetStrict {
                return Err(format!(
                    "entry '{id}' (@{canonical_github}): missing pq_pubkey_hash in MainnetStrict mode"
                ));
            } else {
                placeholder_keys.insert(phase0_unbound_pubkey_placeholder(&canonical_github));
            }

            let mut clean = e.clone();
            clean.id = id;
            clean.contributor_github = canonical_github;
            clean.commit_sha = commit_sha;
            entries.push(clean);
        }

        // FIX 5: Reject explicit `pq_pubkey_hash` colliding with any Phase-0 unbound placeholder.
        for e in &entries {
            if let Some(pk) = e.pq_pubkey_hash {
                if placeholder_keys.contains(&pk) {
                    return Err(format!(
                        "entry '{}': pq_pubkey_hash collides with Phase-0 unbound preview placeholder",
                        e.id
                    ));
                }
            }
        }

        entries.sort_by(|a, b| a.pr_number.cmp(&b.pr_number).then_with(|| a.id.cmp(&b.id)));

        // FIX 2: Cluster only on authenticated anchors (`canonical_github`, `pq_pubkey_hash`).
        let anchors: Vec<AuthenticatedAnchor> = entries
            .iter()
            .map(|e| AuthenticatedAnchor {
                canonical_github: e.contributor_github.clone(),
                pq_pubkey_hash: e.pq_pubkey_hash,
            })
            .collect();
        let (entities, entry_to_entity) = cluster_authenticated_entities(&anchors);

        let entity_cap = ((genesis_cap as u128 * ENTITY_CAP_BPS as u128) / 10_000) as u64;
        let micro_abs_cap = ((genesis_cap as u128 * MICRO_POOL_MAX_BPS as u128) / 10_000) as u64;

        let mut sub_pts_per_entity = vec![0u128; entities.len()];
        let mut mic_pts_per_entity = vec![0u128; entities.len()];
        let mut sub_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];
        let mut mic_entries_by_entity: Vec<Vec<(usize, u64)>> = vec![Vec::new(); entities.len()];
        let mut total_sub_pts: u128 = 0;
        let mut total_mic_pts: u128 = 0;

        for (entry_idx, e) in entries.iter().enumerate() {
            let ent_idx = entry_to_entity[entry_idx];
            if e.tier.is_substantive() {
                sub_pts_per_entity[ent_idx] += e.credit_points as u128;
                total_sub_pts += e.credit_points as u128;
                sub_entries_by_entity[ent_idx].push((entry_idx, e.credit_points));
            } else {
                mic_pts_per_entity[ent_idx] += e.credit_points as u128;
                total_mic_pts += e.credit_points as u128;
                mic_entries_by_entity[ent_idx].push((entry_idx, e.credit_points));
            }
        }

        if total_sub_pts == 0 {
            let entity_allocations: Vec<EntityAllocation> = entities
                .iter()
                .enumerate()
                .map(|(i, ent)| EntityAllocation {
                    entity_id: ent.entity_id.clone(),
                    substantive_points: 0,
                    micro_points: mic_pts_per_entity[i],
                    substantive_base_units: 0,
                    micro_base_units: 0,
                    total_base_units: 0,
                    capped_at_entity_limit: false,
                })
                .collect();
            let outcome = AllocationOutcome {
                entry_allocations: vec![0u64; entries.len()],
                entity_allocations: entity_allocations.clone(),
                total_substantive_points: 0,
                total_micro_points: total_mic_pts,
                total_substantive_base_units: 0,
                total_micro_base_units: 0,
                total_minted_base_units: 0,
                total_burned_base_units: genesis_cap,
            };
            let leaves = build_leaves(&entries, &entities, &entry_to_entity, &outcome);
            return Ok(GenesisAuditReport {
                entities,
                entity_allocations,
                leaves,
                outcome,
            });
        }

        // Phase 1: Preliminary substantive water-fill over full `genesis_cap` to identify
        // entities with remaining headroom, then iteratively reserve only absorbable micro budget.
        let sub_items: Vec<WaterFillItem> = entities
            .iter()
            .enumerate()
            .map(|(i, ent)| WaterFillItem {
                idx: i,
                weight: sub_pts_per_entity[i],
                cap: entity_cap,
                tie_key: ent.entity_id.clone(),
            })
            .collect();

        let total_all_pts = total_sub_pts + total_mic_pts;
        let raw_prop_micro: u64 = if total_mic_pts == 0 {
            0
        } else {
            (((genesis_cap as u128) * total_mic_pts) / total_all_pts) as u64
        };
        let b_m_raw = raw_prop_micro.min(micro_abs_cap);

        // Pass 1: Run substantive water-fill with `genesis_cap - b_m_raw`.
        let (mut sub_allocs, _, _) = water_fill_exact(genesis_cap - b_m_raw, &sub_items)?;
        let mut a_s: u64 = sub_allocs.iter().copied().sum();

        // FIX 3: Cap every individual micro entity simultaneously by:
        //   (a) its remaining entity headroom `entity_cap - sub_allocs[i]`, AND
        //   (b) strict per-entity zero-premium parity `floor(a_s * mic_pts[i] / total_sub_pts)`.
        // No micro point can ever earn more than the substantive per-point rate `a_s / total_sub_pts`.
        let compute_micro = |sub_a: &[u64], cur_a_s: u64| -> Result<(Vec<u64>, u64), String> {
            if total_mic_pts == 0 || cur_a_s == 0 {
                return Ok((vec![0u64; entities.len()], 0));
            }
            let rel_10pct_cap = cur_a_s / 9;
            let b_m_cap = b_m_raw.min(micro_abs_cap).min(rel_10pct_cap);
            let mic_items: Vec<WaterFillItem> = entities
                .iter()
                .enumerate()
                .map(|(i, ent)| {
                    let headroom = entity_cap.saturating_sub(sub_a[i]);
                    let per_ent_zero_prem = match (cur_a_s as u128).checked_mul(mic_pts_per_entity[i])
                    {
                        Some(p) => (p / total_sub_pts).min(u64::MAX as u128) as u64,
                        None => u64::MAX,
                    };
                    WaterFillItem {
                        idx: i,
                        weight: mic_pts_per_entity[i],
                        cap: headroom.min(per_ent_zero_prem),
                        tie_key: ent.entity_id.clone(),
                    }
                })
                .collect();
            let (m_allocs, _, _) = water_fill_exact(b_m_cap, &mic_items)?;
            let a_m: u64 = m_allocs.iter().copied().sum();
            Ok((m_allocs, a_m))
        };

        let (mut mic_allocs, mut a_m) = compute_micro(&sub_allocs, a_s)?;

        // FIX 4: If Pool M absorbed strictly less than `b_m_raw` (e.g., all micro points belonged
        // to already-capped entities), return the unabsorbed micro reservation to uncapped
        // substantive builders so only genuinely unabsorbable substantive cap surplus burns.
        if a_m < b_m_raw {
            let new_b_s = genesis_cap - a_m;
            let (new_sub_allocs, _, _) = water_fill_exact(new_b_s, &sub_items)?;
            let new_a_s: u64 = new_sub_allocs.iter().copied().sum();
            let (new_mic_allocs, new_a_m) = compute_micro(&new_sub_allocs, new_a_s)?;
            // Re-run once more with exact `new_a_m` if raising `sub_allocs` reduced any entity's micro headroom.
            if new_a_m < a_m {
                let (final_sub_allocs, _, _) = water_fill_exact(genesis_cap - new_a_m, &sub_items)?;
                let final_a_s: u64 = final_sub_allocs.iter().copied().sum();
                let (final_mic_allocs, final_a_m) = compute_micro(&final_sub_allocs, final_a_s)?;
                sub_allocs = final_sub_allocs;
                a_s = final_a_s;
                mic_allocs = final_mic_allocs;
                a_m = final_a_m;
            } else {
                sub_allocs = new_sub_allocs;
                a_s = new_a_s;
                mic_allocs = new_mic_allocs;
                a_m = new_a_m;
            }
        }

        let total_minted = a_s + a_m;
        let total_burned = genesis_cap - total_minted;

        // Post-condition: enforce strict per-entity zero-premium invariant on EVERY micro entity!
        for i in 0..entities.len() {
            if mic_pts_per_entity[i] > 0 {
                let lhs = (mic_allocs[i] as u128) * total_sub_pts;
                let rhs = (a_s as u128) * mic_pts_per_entity[i];
                if lhs > rhs {
                    return Err("per-entity micro premium invariant violated".to_string());
                }
            }
            if sub_allocs[i] + mic_allocs[i] > entity_cap {
                return Err("entity cap exceeded".to_string());
            }
        }

        let mut entry_allocations = vec![0u64; entries.len()];
        let mut entity_allocations = Vec::with_capacity(entities.len());
        for (i, ent) in entities.iter().enumerate() {
            for (entry_idx, amt) in split_across_entries(sub_allocs[i], &sub_entries_by_entity[i])?
            {
                entry_allocations[entry_idx] = amt;
            }
            for (entry_idx, amt) in split_across_entries(mic_allocs[i], &mic_entries_by_entity[i])?
            {
                entry_allocations[entry_idx] = amt;
            }
            let ent_total = sub_allocs[i] + mic_allocs[i];
            entity_allocations.push(EntityAllocation {
                entity_id: ent.entity_id.clone(),
                substantive_points: sub_pts_per_entity[i],
                micro_points: mic_pts_per_entity[i],
                substantive_base_units: sub_allocs[i],
                micro_base_units: mic_allocs[i],
                total_base_units: ent_total,
                capped_at_entity_limit: ent_total >= entity_cap,
            });
        }

        let outcome = AllocationOutcome {
            entry_allocations,
            entity_allocations: entity_allocations.clone(),
            total_substantive_points: total_sub_pts,
            total_micro_points: total_mic_pts,
            total_substantive_base_units: a_s,
            total_micro_base_units: a_m,
            total_minted_base_units: total_minted,
            total_burned_base_units: total_burned,
        };
        let leaves = build_leaves(&entries, &entities, &entry_to_entity, &outcome);

        // Verify per-PQ-key ceiling across the FINAL committed leaves (not pre-placeholder anchors).
        let mut per_leaf_pq: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        for leaf in &leaves {
            let v = per_leaf_pq.entry(leaf.pq_pubkey_hash).or_insert(0);
            *v = v
                .checked_add(leaf.allocation_base_units)
                .ok_or_else(|| "leaf pq_pubkey_hash sum overflow".to_string())?;
            if *v > entity_cap {
                return Err("final leaf pq_pubkey_hash exceeds 15% entity cap".to_string());
            }
        }

        Ok(GenesisAuditReport {
            entities,
            entity_allocations,
            leaves,
            outcome,
        })
    }

    fn build_leaves(
        entries: &[LedgerEntry],
        entities: &[EconomicEntity],
        entry_to_entity: &[usize],
        outcome: &AllocationOutcome,
    ) -> Vec<GenesisLeaf> {
        entries
            .iter()
            .enumerate()
            .map(|(idx, e)| GenesisLeaf {
                leaf_index: idx as u64,
                entry_id: e.id.clone(),
                pr_number: e.pr_number,
                commit_sha: e.commit_sha.clone(),
                canonical_entity_id: entities[entry_to_entity[idx]].entity_id.clone(),
                canonical_github: e.contributor_github.clone(),
                tier: e.tier,
                credit_points: e.credit_points,
                pq_pubkey_hash: e
                    .pq_pubkey_hash
                    .unwrap_or_else(|| phase0_unbound_pubkey_placeholder(&e.contributor_github)),
                allocation_base_units: outcome.entry_allocations[idx],
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(
        id: &str,
        pr: u64,
        sha: &str,
        github: &str,
        tier: Tier,
        pts: u64,
        payout: Option<[u8; 20]>,
        pq_key: Option<[u8; 32]>,
    ) -> LedgerEntry {
        LedgerEntry {
            id: id.to_string(),
            pr_number: pr,
            commit_sha: sha.to_string(),
            tier,
            contributor_github: github.to_string(),
            payout_address_base: payout,
            pq_pubkey_hash: pq_key,
            credit_points: pts,
        }
    }

    fn hex20(s: &str) -> [u8; 20] {
        let raw = s.strip_prefix("0x").unwrap_or(s).as_bytes();
        let mut out = [0u8; 20];
        for i in 0..20 {
            let hi = (raw[2 * i] as char).to_digit(16).unwrap() as u8;
            let lo = (raw[2 * i + 1] as char).to_digit(16).unwrap() as u8;
            out[i] = (hi << 4) | lo;
        }
        out
    }

    fn live_ledger_snapshot() -> Vec<LedgerEntry> {
        let alex_addr = hex20("0x1659c37bc2f7bcc59EfA836d921585Dc87404aE2");
        let sera_addr = hex20("0xd75333FbA7Ce8aD546777e20108282d6D3A9aADd");
        let khang_addr = hex20("0xd23CCDA942989D346D6b73DFa67126dd9fe74473");
        vec![
            mk(
                "PAY-0001",
                14,
                "4954d7088ee2d530044115325727962ce8eba8cf",
                "AlexBotlord",
                Tier::T1,
                15,
                Some(alex_addr),
                None,
            ),
            mk(
                "PAY-0002",
                15,
                "118cfb5574027c0da9612eacc569cde792ad6a15",
                "AlexBotlord",
                Tier::T1,
                20,
                Some(alex_addr),
                None,
            ),
            mk(
                "PAY-0003",
                16,
                "efbf0d283cf4df4fa15198cc0effa04756069ce5",
                "AlexBotlord",
                Tier::T1,
                20,
                Some(alex_addr),
                None,
            ),
            mk(
                "PAY-0004",
                17,
                "3f0d85db73fd7654f43ee3e617038f8d04013f61",
                "AlexBotlord",
                Tier::T1,
                30,
                Some(alex_addr),
                None,
            ),
            mk(
                "PAY-0005",
                24,
                "5581ca3c6ab86fad58ea5c1391831d347483c154",
                "Seraphimchyk",
                Tier::T2,
                100,
                Some(sera_addr),
                None,
            ),
            mk(
                "PAY-0006",
                19,
                "5d89a233322d397a73fdc228c64503750b8d0fca",
                "khanglvm",
                Tier::T2,
                100,
                Some(khang_addr),
                None,
            ),
        ]
    }

    #[test]
    fn pr47_reproduction_matches_live_ledger_snapshot_exactly() {
        let entries = live_ledger_snapshot();
        let rep = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        assert_eq!(rep.leaves.len(), 6);
        assert_eq!(rep.entities.len(), 3);
        assert_eq!(rep.outcome.total_substantive_base_units, 15_750_000_000_000);
        assert_eq!(rep.outcome.total_micro_base_units, 1_750_000_000_000);
        assert_eq!(rep.outcome.total_minted_base_units, 17_500_000_000_000);
        assert_eq!(rep.outcome.total_burned_base_units, 35_000_000_000_000);
    }

    // BREAK 1A (CRITICAL): Exact and mixed-case duplicate (pr_number, commit_sha) bypasses
    // all validation in PR #47, letting one builder inflate allocation from 10.00% to 15.00%.
    #[test]
    fn break_1a_pr47_accepts_same_handle_duplicate_and_hexcase_commits() {
        let sha_lo = "5d89a233322d397a73fdc228c64503750b8d0fca";
        let sha_hi = "5D89A233322D397A73FDC228C64503750B8D0FCA";
        let mut entries = vec![
            mk("PAY-0001", 19, sha_lo, "alice", Tier::T2, 100, None, None),
            mk("PAY-0002", 19, sha_hi, "alice", Tier::T2, 100, None, None),
            mk("PAY-0003", 19, sha_lo, "alice", Tier::T2, 100, None, None),
        ];
        for i in 1..=9u64 {
            entries.push(mk(
                &format!("HON-{i:02}"),
                20 + i,
                &format!("{:040x}", 20 + i),
                &format!("honest-{i:02}"),
                Tier::T2,
                100,
                None,
                None,
            ));
        }

        // PR #47 accepts all 3 copies of PR #19 / commit `5d89a2...`, jumping alice from
        // 5,250,000,000,000 (10.00%) to 7,875,000,000,000 (15.00%).
        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .expect("PR #47 accepts duplicate commit_sha");
        let alice = vuln
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "alice")
            .unwrap();
        assert_eq!(alice.total_base_units, ENTITY_CAP_BASE_UNITS);

        // Hardened reference rejects duplicate canonical commit_sha outright.
        assert!(fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .is_err());
    }

    // BREAK 1B (CRITICAL): Replaying ONE merged commit across 7 distinct handles and PQ keys
    // in `MainnetStrict` mode mints 100.00% of `GENESIS_WORK_CAP` (525,000 coins) from one commit.
    #[test]
    fn break_1b_pr47_mainnet_strict_mints_100pct_cap_from_single_commit() {
        let sha_lo = "5d89a233322d397a73fdc228c64503750b8d0fca";
        let sha_hi = "5D89A233322D397A73FDC228C64503750B8D0FCA";
        let mut entries = Vec::new();
        for i in 1..=7u64 {
            let mut pk = [0u8; 32];
            pk[0] = i as u8;
            entries.push(mk(
                &format!("DUP-{i}"),
                19,
                if i % 2 == 0 { sha_hi } else { sha_lo },
                &format!("sybil-{i}"),
                Tier::T3,
                500,
                None,
                Some(pk),
            ));
        }

        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::MainnetStrict,
        )
        .expect("PR #47 MainnetStrict accepts 7x replay of one commit");
        assert_eq!(vuln.outcome.total_minted_base_units, GENESIS_WORK_CAP);
        assert_eq!(vuln.outcome.total_burned_base_units, 0);
        assert!(vuln
            .leaves
            .iter()
            .all(|l| l.pr_number == 19 && l.commit_sha == sha_lo));

        assert!(fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::MainnetStrict,
        )
        .is_err());
    }

    // BREAK 2A (CRITICAL): Transitive Union-Find over unauthenticated public `payout_address_base`
    // lets an attacker submit 8 one-point T0 PRs that collapse 8 independent honest T3 builders
    // into one 15% bucket (-84.62% slash each) and raise `evil-core` from 2.44% to 15.00% (6.15x).
    #[test]
    fn break_2a_pr47_union_find_griefing_slashes_honest_84pct_and_nets_attacker_6x_profit() {
        let mut honest_entries = Vec::new();
        for i in 1..=8u64 {
            let mut addr = [0u8; 20];
            addr[19] = i as u8;
            let mut pk = [0u8; 32];
            pk[31] = i as u8;
            honest_entries.push(mk(
                &format!("CORE-{i}"),
                i,
                &format!("{i:040x}"),
                &format!("honest-core-{i}"),
                Tier::T3,
                1_000,
                Some(addr),
                Some(pk),
            ));
        }
        let mut evil_addr = [0u8; 20];
        evil_addr[19] = 99;
        let mut evil_pk = [0u8; 32];
        evil_pk[31] = 99;
        honest_entries.push(mk(
            "EVIL-CORE",
            99,
            &format!("{:040x}", 99u64),
            "evil-core",
            Tier::T2,
            200,
            Some(evil_addr),
            Some(evil_pk),
        ));

        let baseline = pr47_vulnerable::audit_and_build_genesis(
            &honest_entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::MainnetStrict,
        )
        .unwrap();
        let evil_before = baseline
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "evil-core")
            .unwrap()
            .total_base_units;
        let honest1_before = baseline
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "honest-core-1")
            .unwrap()
            .total_base_units;
        assert_eq!(evil_before, 1_280_487_804_878); // 12,804.88 coins (2.44%)
        assert_eq!(honest1_before, 6_402_439_024_391); // 64,024.39 coins (12.20%)

        // Append 8 trivial 1-pt T0 entries by `bridge-bot` copying the 8 public payout addresses.
        let mut attacked = honest_entries.clone();
        for i in 1..=8u64 {
            let mut target_addr = [0u8; 20];
            target_addr[19] = i as u8;
            let mut bot_pk = [0xAAu8; 32];
            bot_pk[0] = i as u8;
            attacked.push(mk(
                &format!("GRIEF-{i}"),
                200 + i,
                &format!("{:040x}", 200 + i),
                "bridge-bot",
                Tier::T0,
                1,
                Some(target_addr),
                Some(bot_pk),
            ));
        }

        let vuln_after = pr47_vulnerable::audit_and_build_genesis(
            &attacked,
            GENESIS_WORK_CAP,
            KeyBindingMode::MainnetStrict,
        )
        .unwrap();
        assert_eq!(vuln_after.entities.len(), 2);
        let evil_after = vuln_after
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "evil-core")
            .unwrap()
            .total_base_units;
        let honest1_after = vuln_after
            .leaves
            .iter()
            .find(|l| l.canonical_github == "honest-core-1")
            .unwrap()
            .allocation_base_units;
        assert_eq!(evil_after, ENTITY_CAP_BASE_UNITS); // 78,750.00 coins (6.15x profit!)
        assert_eq!(honest1_after, 984_375_000_000); // 9,843.75 coins (-84.62% slash!)

        // Hardened reference keeps all 8 honest core builders separate from `bridge-bot`.
        let fixed = fixed_reference::audit_and_build_genesis(
            &attacked,
            GENESIS_WORK_CAP,
            KeyBindingMode::MainnetStrict,
        )
        .unwrap();
        assert_eq!(fixed.entities.len(), 10);
        let fixed_evil = fixed
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "evil-core")
            .unwrap()
            .total_base_units;
        let fixed_honest1 = fixed
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "honest-core-1")
            .unwrap()
            .total_base_units;
        assert!(fixed_evil <= 1_280_500_000_000);
        assert!(fixed_honest1 >= 6_396_000_000_000);
    }

    // BREAK 2B (CRITICAL): On the live repository `LEDGER.json`, 2 trivial 1-point T0 entries
    // referencing `khanglvm` and `seraphimchyk`'s real public Base addresses halve both core
    // contributors' payouts, halve `alexbotlord`'s payout, and burn 87,500 coins.
    #[test]
    fn break_2b_pr47_live_ledger_griefing_halves_all_existing_contributors() {
        let mut entries = live_ledger_snapshot();
        let sera_addr = hex20("0xd75333FbA7Ce8aD546777e20108282d6D3A9aADd");
        let khang_addr = hex20("0xd23CCDA942989D346D6b73DFa67126dd9fe74473");
        entries.push(mk(
            "GRIEF-A",
            501,
            &format!("{:040x}", 501u64),
            "griefer",
            Tier::T0,
            1,
            Some(khang_addr),
            None,
        ));
        entries.push(mk(
            "GRIEF-B",
            502,
            &format!("{:040x}", 502u64),
            "griefer",
            Tier::T0,
            1,
            Some(sera_addr),
            None,
        ));

        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let khang_leaf = vuln
            .leaves
            .iter()
            .find(|l| l.canonical_github == "khanglvm")
            .unwrap();
        let sera_leaf = vuln
            .leaves
            .iter()
            .find(|l| l.canonical_github == "seraphimchyk")
            .unwrap();
        let alex_alloc = vuln
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "alexbotlord")
            .unwrap();
        assert_eq!(khang_leaf.allocation_base_units, ENTITY_CAP_BASE_UNITS / 2); // 39,375 coins (-50%)
        assert_eq!(sera_leaf.allocation_base_units, ENTITY_CAP_BASE_UNITS / 2); // 39,375 coins (-50%)
        assert_eq!(alex_alloc.total_base_units, 875_000_000_000); // 8,750 coins (-50%!)
        assert_eq!(vuln.outcome.total_burned_base_units, 43_750_000_000_000); // +87,500 coins burned!

        let fixed = fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let khang_fixed = fixed
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "khanglvm")
            .unwrap();
        let sera_fixed = fixed
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "seraphimchyk")
            .unwrap();
        assert_eq!(khang_fixed.total_base_units, ENTITY_CAP_BASE_UNITS);
        assert_eq!(sera_fixed.total_base_units, ENTITY_CAP_BASE_UNITS);
    }

    // BREAK 3A (HIGH): Theorem 3 ("Zero Micro-Task Per-Point Premium") fails by 6,666.67x when a
    // capped T3 entity also holds T1 points: `typo-bot` receives 52,500 coins for 1 T0 point
    // while every T3 cryptographer receives 7.875 coins/point, passing all 9 invariants.
    #[test]
    fn break_3a_pr47_violates_theorem3_by_6667x_and_allows_25pct_collusion_capture() {
        let mut entries = Vec::new();
        for i in 1..=6u64 {
            entries.push(mk(
                &format!("CORE-{i}"),
                i,
                &format!("{i:040x}"),
                &format!("core-{i}"),
                Tier::T3,
                10_000,
                None,
                None,
            ));
        }
        entries.push(mk(
            "CORE1-M",
            100,
            &format!("{:040x}", 100u64),
            "core-1",
            Tier::T1,
            6_667,
            None,
            None,
        ));
        entries.push(mk(
            "TYPO-1",
            101,
            &format!("{:040x}", 101u64),
            "typo-bot",
            Tier::T0,
            1,
            None,
            None,
        ));

        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let typo_alloc = vuln
            .leaves
            .iter()
            .find(|l| l.canonical_github == "typo-bot")
            .unwrap()
            .allocation_base_units;
        let core_rate_per_pt = vuln.outcome.total_substantive_base_units / 60_000;
        assert_eq!(core_rate_per_pt, 787_500_000); // 7.875 coins/pt
        assert_eq!(typo_alloc, MICRO_POOL_ABS_CAP_BASE_UNITS); // 52,500 coins for 1 T0 pt!
        assert_eq!(typo_alloc / core_rate_per_pt, 6_666); // 6,666.67x per-point premium!
        // Colluding pair (`core-1` + `typo-bot`) captures 25.00% (131,250 coins) of GENESIS_WORK_CAP.
        let core1_alloc = vuln
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "core-1")
            .unwrap()
            .total_base_units;
        assert_eq!(core1_alloc + typo_alloc, 13_125_000_000_000);

        // Hardened reference enforces strict per-entity zero-premium parity: typo-bot <= 7.875 coins.
        let fixed = fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let typo_fixed = fixed
            .leaves
            .iter()
            .find(|l| l.canonical_github == "typo-bot")
            .unwrap()
            .allocation_base_units;
        assert_eq!(typo_fixed, 787_500_000); // Exact 1.000x parity with T3 (7.875 coins/pt)!
    }

    // BREAK 3B (HIGH): Theorem 3 also fails by 222.22x when ZERO entities hit the 15% cap in
    // Phase 1, whenever a mixed-tier entity saturates its residual Phase-2 headroom.
    #[test]
    fn break_3b_pr47_violates_theorem3_by_222x_with_zero_phase1_caps() {
        let mut entries = Vec::new();
        for i in 1..=10u64 {
            entries.push(mk(
                &format!("DEV-{i}"),
                i,
                &format!("{i:040x}"),
                &format!("dev-{i}"),
                Tier::T3,
                500,
                None,
                None,
            ));
        }
        entries.push(mk(
            "DEV1-M",
            100,
            &format!("{:040x}", 100u64),
            "dev-1",
            Tier::T1,
            5_000,
            None,
            None,
        ));
        entries.push(mk(
            "TYPO-B",
            101,
            &format!("{:040x}", 101u64),
            "typo-bot",
            Tier::T0,
            1,
            None,
            None,
        ));

        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let typo_alloc = vuln
            .leaves
            .iter()
            .find(|l| l.canonical_github == "typo-bot")
            .unwrap()
            .allocation_base_units;
        let sub_rate_per_pt = vuln.outcome.total_substantive_base_units / 5_000;
        assert_eq!(sub_rate_per_pt, 9_450_000_000); // 94.50 coins/pt
        assert_eq!(typo_alloc, 2_100_000_000_000); // 21,000 coins for 1 T0 pt!
        assert_eq!(typo_alloc / sub_rate_per_pt, 222); // 222.22x per-point premium!

        let fixed = fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let typo_fixed = fixed
            .leaves
            .iter()
            .find(|l| l.canonical_github == "typo-bot")
            .unwrap()
            .allocation_base_units;
        let fixed_sub_rate = fixed.outcome.total_substantive_base_units / 5_000;
        assert!(typo_fixed <= fixed_sub_rate);
    }

    // BREAK 4 (HIGH): Unabsorbed micro-pool reservation (`_mic_unabsorbed_burn`) burns 52,500 coins
    // (10.00% of cap) directly out of 20 uncapped honest T2 builders' pockets (-11.76% each) and
    // raises the capped whale's share of realized minted genesis from 15.00% to 16.67%.
    #[test]
    fn break_4_pr47_phantom_micro_burn_slashes_uncapped_builders_and_boosts_whale_share() {
        let mut base = vec![mk(
            "WHALE-S",
            1,
            &format!("{:040x}", 1u64),
            "whale",
            Tier::T3,
            10_000,
            None,
            None,
        )];
        for i in 1..=20u64 {
            base.push(mk(
                &format!("HON-{i:02}"),
                10 + i,
                &format!("{:040x}", 10 + i),
                &format!("honest-{i:02}"),
                Tier::T2,
                500,
                None,
                None,
            ));
        }

        let before = pr47_vulnerable::audit_and_build_genesis(
            &base,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        assert_eq!(before.outcome.total_burned_base_units, 0);
        let honest_before: u64 = before
            .leaves
            .iter()
            .filter(|l| l.canonical_github.starts_with("honest-"))
            .map(|l| l.allocation_base_units)
            .sum();
        assert_eq!(honest_before, 44_625_000_000_000); // 446,250 coins

        let mut with_t1 = base.clone();
        with_t1.push(mk(
            "WHALE-M",
            99,
            &format!("{:040x}", 99u64),
            "whale",
            Tier::T1,
            2_223,
            None,
            None,
        ));
        let after = pr47_vulnerable::audit_and_build_genesis(
            &with_t1,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        let honest_after: u64 = after
            .leaves
            .iter()
            .filter(|l| l.canonical_github.starts_with("honest-"))
            .map(|l| l.allocation_base_units)
            .sum();
        let whale_after = after
            .entity_allocations
            .iter()
            .find(|e| e.entity_id == "whale")
            .unwrap()
            .total_base_units;

        // 52,500 coins phantom-burned out of the 20 uncapped honest builders; whale rises to 16.67% of minted!
        assert_eq!(after.outcome.total_burned_base_units, MICRO_POOL_ABS_CAP_BASE_UNITS);
        assert_eq!(honest_before - honest_after, MICRO_POOL_ABS_CAP_BASE_UNITS);
        assert_eq!(whale_after, ENTITY_CAP_BASE_UNITS);
        assert_eq!(
            (whale_after as u128 * 10_000) / after.outcome.total_minted_base_units as u128,
            1_666 // 16.666...%
        );

        // Hardened reference returns unabsorbed micro reservation to uncapped substantive builders.
        let fixed = fixed_reference::audit_and_build_genesis(
            &with_t1,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        assert_eq!(fixed.outcome.total_burned_base_units, 0);
        let honest_fixed: u64 = fixed
            .leaves
            .iter()
            .filter(|l| l.canonical_github.starts_with("honest-"))
            .map(|l| l.allocation_base_units)
            .sum();
        assert_eq!(honest_fixed, 44_625_000_000_000);
    }

    // BREAK 5 (MEDIUM/HIGH): In `Phase0Preview`, substituting `phase0_unbound_pubkey_placeholder`
    // AFTER Union-Find and `verify_allocation_invariants` allows one `pq_pubkey_hash` in the
    // committed Merkle tree to hold 30.00% (157,500 coins = 2x entity cap).
    #[test]
    fn break_5_pr47_phase0_unbound_pq_key_collision_doubles_15pct_cap_to_30pct() {
        let alice_placeholder = phase0_unbound_pubkey_placeholder("alice");
        let entries = vec![
            mk("E-1", 1, &format!("{:040x}", 1u64), "alice", Tier::T3, 1_000, None, None),
            mk(
                "E-2",
                2,
                &format!("{:040x}", 2u64),
                "bob",
                Tier::T3,
                1_000,
                None,
                Some(alice_placeholder),
            ),
        ];

        let vuln = pr47_vulnerable::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .unwrap();
        assert_eq!(vuln.entities.len(), 2);
        let combined: u64 = vuln
            .leaves
            .iter()
            .filter(|l| l.pq_pubkey_hash == alice_placeholder)
            .map(|l| l.allocation_base_units)
            .sum();
        assert_eq!(combined, 2 * ENTITY_CAP_BASE_UNITS); // 157,500 coins = 30.00% on ONE pq_pubkey_hash!

        // Hardened reference rejects explicit pq_pubkey_hash colliding with any Phase-0 placeholder.
        assert!(fixed_reference::audit_and_build_genesis(
            &entries,
            GENESIS_WORK_CAP,
            KeyBindingMode::Phase0Preview,
        )
        .is_err());
    }
}
