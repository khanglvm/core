//! Clean-room zero-dependency RFC-004 verification crate:
//! - Deterministic 21,000,000 hard-cap integer emission (`97.5%` PoW + `<= 2.5%` zero-founder work-earned genesis)
//! - 6-month cliff + 4-year linear block-height timelock
//! - Domain-separated FIPS 180-4 SHA-256 Genesis Merkle tree over canonical `LEDGER.json` entries
//! - Anti-farming T0/T1 micro-task pool cap enforcement

pub mod emission;
pub mod merkle;
pub mod sha256;

#[cfg(test)]
mod tests {
    use crate::emission::{
        asymptotic_pow_supply, block_subsidy, cumulative_pow_supply, total_circulating_supply,
        unlocked_genesis_amount, GENESIS_WORK_CAP, HALVING_INTERVAL_120S, INITIAL_POW_SUBSIDY_120S,
        MAX_SUPPLY_CAP, POW_SUPPLY_BUDGET, TERMINAL_EPOCH_120S, TIMELOCK_CLIFF_HEIGHT,
        TIMELOCK_END_HEIGHT,
    };
    use crate::merkle::{
        audit_and_build_genesis, build_merkle_proof, hash_genesis_leaf, hash_internal_node,
        parse_ledger_json, verify_merkle_proof, LedgerEntry, Tier,
    };
    use crate::sha256::{sha256, to_hex};

    #[test]
    fn sha256_matches_nist_cavp_vectors() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn combined_pow_and_genesis_never_exceeds_21m_hard_cap() {
        let pow_max = asymptotic_pow_supply();
        assert!(pow_max <= POW_SUPPLY_BUDGET);
        assert_eq!(GENESIS_WORK_CAP + POW_SUPPLY_BUDGET, MAX_SUPPLY_CAP);
        assert!(pow_max + GENESIS_WORK_CAP <= MAX_SUPPLY_CAP);

        // Verify terminal epoch hits exact zero subsidy.
        assert_eq!(block_subsidy(TERMINAL_EPOCH_120S * HALVING_INTERVAL_120S), 0);
        assert_eq!(block_subsidy(0), INITIAL_POW_SUBSIDY_120S);

        // Verify monotonicity and cap across checkpoints including beyond terminal epoch.
        let heights = [
            0,
            1,
            TIMELOCK_CLIFF_HEIGHT - 1,
            TIMELOCK_CLIFF_HEIGHT,
            HALVING_INTERVAL_120S,
            TIMELOCK_END_HEIGHT,
            HALVING_INTERVAL_120S * 5,
            HALVING_INTERVAL_120S * TERMINAL_EPOCH_120S,
            HALVING_INTERVAL_120S * (TERMINAL_EPOCH_120S + 10),
        ];
        let mut prev = 0u64;
        for h in heights {
            let circ = total_circulating_supply(GENESIS_WORK_CAP, h).expect("must stay <= 21M");
            assert!(circ >= prev, "circulating supply must be monotonic");
            assert!(circ <= MAX_SUPPLY_CAP, "hard cap violated at height {h}");
            prev = circ;
        }
        assert_eq!(
            cumulative_pow_supply(HALVING_INTERVAL_120S * (TERMINAL_EPOCH_120S + 5)),
            pow_max
        );
    }

    #[test]
    fn timelock_enforces_zero_day0_supply_and_linear_vesting() {
        let alloc = 100_000_000_000u64;
        assert_eq!(unlocked_genesis_amount(alloc, 0), 0);
        assert_eq!(unlocked_genesis_amount(alloc, TIMELOCK_CLIFF_HEIGHT - 1), 0);
        assert_eq!(unlocked_genesis_amount(alloc, TIMELOCK_CLIFF_HEIGHT), 0);

        let mid = TIMELOCK_CLIFF_HEIGHT + (TIMELOCK_END_HEIGHT - TIMELOCK_CLIFF_HEIGHT) / 2;
        let mid_unlocked = unlocked_genesis_amount(alloc, mid);
        assert_eq!(mid_unlocked, alloc / 2);
        assert_eq!(unlocked_genesis_amount(alloc, TIMELOCK_END_HEIGHT), alloc);
        assert_eq!(unlocked_genesis_amount(alloc, TIMELOCK_END_HEIGHT + 500_000), alloc);
    }

    #[test]
    fn rejects_genesis_pool_above_2_5_percent_cap() {
        let raw = include_str!("../../../LEDGER.json");
        let entries = parse_ledger_json(raw).expect("repo LEDGER.json must parse");
        let err = audit_and_build_genesis(&entries, GENESIS_WORK_CAP + 1)
            .expect_err("must reject pool > 2.5% cap");
        assert!(err.contains("exceeds GENESIS_WORK_CAP"));
    }

    #[test]
    fn rejects_unbacked_founder_allocation_and_duplicate_commits() {
        let valid_sha = "5d89a233322d397a73fdc228c64503750b8d0fca".to_string();
        let unbacked = LedgerEntry {
            id: "FOUNDER-0001".to_string(),
            pr_number: 0,
            commit_sha: valid_sha.clone(),
            tier: Tier::T3,
            contributor_github: "founder".to_string(),
            credit_points: 1000,
            pq_pubkey_hash: [1u8; 32],
        };
        assert!(audit_and_build_genesis(&[unbacked], GENESIS_WORK_CAP).is_err());

        let dup_a = LedgerEntry {
            id: "PAY-0001".to_string(),
            pr_number: 19,
            commit_sha: valid_sha.clone(),
            tier: Tier::T2,
            contributor_github: "alice".to_string(),
            credit_points: 100,
            pq_pubkey_hash: [2u8; 32],
        };
        let mut dup_b = dup_a.clone();
        dup_b.id = "PAY-0002".to_string();
        assert!(audit_and_build_genesis(&[dup_a, dup_b], GENESIS_WORK_CAP).is_err());
    }

    #[test]
    fn micro_task_farming_clamped_to_10_percent_ceiling() {
        let mut entries = Vec::new();
        // 100 farmed T1 micro-PRs totaling 2,000 raw points vs 1 major T3 RFC worth 500 points.
        for i in 1..=100u64 {
            entries.push(LedgerEntry {
                id: format!("FARM-{i:04}"),
                pr_number: i,
                commit_sha: format!("{i:040x}"),
                tier: Tier::T1,
                contributor_github: format!("sybil-{i}"),
                credit_points: 20,
                pq_pubkey_hash: [3u8; 32],
            });
        }
        entries.push(LedgerEntry {
            id: "MAJOR-0001".to_string(),
            pr_number: 999,
            commit_sha: "ffffffffffffffffffffffffffffffffffffffff".to_string(),
            tier: Tier::T3,
            contributor_github: "cryptographer".to_string(),
            credit_points: 500,
            pq_pubkey_hash: [4u8; 32],
        });

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit succeeds");
        assert!(report.micro_task_clamped);
        let micro_alloc: u64 = report
            .leaves
            .iter()
            .filter(|l| l.tier.is_micro_task())
            .map(|l| l.allocated_base_units)
            .sum();
        let major_alloc: u64 = report
            .leaves
            .iter()
            .filter(|l| !l.tier.is_micro_task())
            .map(|l| l.allocated_base_units)
            .sum();
        // Micro-tasks strictly <= 10% of allocated pool even when 80% of raw points came from T1 farming.
        assert!(micro_alloc * 10 <= report.total_allocated_base_units + 100);
        assert!(major_alloc * 10 >= report.total_allocated_base_units * 89 / 10);
    }

    #[test]
    fn repo_ledger_audits_cleanly_with_valid_merkle_proofs_and_order_invariance() {
        let raw = include_str!("../../../LEDGER.json");
        let entries = parse_ledger_json(raw).expect("repo LEDGER.json must parse");
        assert!(entries.len() >= 6);

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit must pass");
        assert!(report.total_allocated_base_units <= GENESIS_WORK_CAP);
        assert_eq!(
            report.total_allocated_base_units + report.unallocated_burned_base_units,
            GENESIS_WORK_CAP
        );

        // Order invariance: reversing input entries produces identical Merkle root.
        let mut rev = entries.clone();
        rev.reverse();
        let report_rev = audit_and_build_genesis(&rev, GENESIS_WORK_CAP).expect("rev audit");
        assert_eq!(report.merkle_root, report_rev.merkle_root);

        // Inclusion proof verification + tamper rejection for every leaf.
        let leaf_hashes: Vec<[u8; 32]> = report.leaves.iter().map(hash_genesis_leaf).collect();
        for (idx, &lh) in leaf_hashes.iter().enumerate() {
            let proof = build_merkle_proof(&leaf_hashes, idx).expect("proof exists");
            assert!(verify_merkle_proof(lh, &proof, report.merkle_root));
            let mut tampered = lh;
            tampered[0] ^= 0x01;
            assert!(!verify_merkle_proof(tampered, &proof, report.merkle_root));
        }
    }

    #[test]
    fn domain_separation_blocks_internal_node_as_leaf_second_preimage() {
        let a = sha256(b"left");
        let b = sha256(b"right");
        let node = hash_internal_node(&a, &b);
        let mut fake_leaf_payload = Vec::with_capacity(65);
        fake_leaf_payload.push(0x00);
        fake_leaf_payload.extend_from_slice(&a);
        fake_leaf_payload.extend_from_slice(&b);
        assert_ne!(node, sha256(&fake_leaf_payload));
    }
}
