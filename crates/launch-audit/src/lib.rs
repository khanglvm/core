//! Clean-room zero-dependency RFC-004 verification crate:
//! - Deterministic 21,000,000 hard-cap integer emission (`97.5%` PoW + `<= 2.5%` zero-founder work-earned genesis)
//! - 6-month cliff + 4-year linear block-height timelock
//! - Domain-separated FIPS 180-4 SHA-256 Genesis Merkle tree over canonical `LEDGER.json` entries
//! - Anti-farming T0/T1 micro-task pool cap and 15% single-contributor concentration cap enforcement

pub mod emission;
pub mod merkle;
pub mod sha256;

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use crate::emission::{
        asymptotic_pow_supply, block_subsidy, cumulative_pow_supply, total_circulating_supply,
        unlocked_genesis_amount, GENESIS_WORK_CAP, HALVING_INTERVAL_120S, INITIAL_POW_SUBSIDY_120S,
        MAX_SUPPLY_CAP, POW_SUPPLY_BUDGET, TERMINAL_EPOCH_120S, TIMELOCK_CLIFF_HEIGHT,
        TIMELOCK_END_HEIGHT,
    };
    use crate::merkle::{
        audit_and_build_genesis, build_merkle_proof, hash_genesis_leaf, hash_internal_node,
        mul_div_u128, parse_ledger_json, verify_merkle_proof, LedgerEntry, Tier,
        SINGLE_CONTRIBUTOR_MAX_BPS,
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

        assert_eq!(
            block_subsidy(TERMINAL_EPOCH_120S * HALVING_INTERVAL_120S),
            0
        );
        assert_eq!(block_subsidy(0), INITIAL_POW_SUBSIDY_120S);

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
        assert_eq!(
            unlocked_genesis_amount(alloc, TIMELOCK_END_HEIGHT + 500_000),
            alloc
        );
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
    fn rejects_unbacked_founder_non_adjacent_duplicates_and_mixed_case_shas() {
        let sha_a = "5d89a233322d397a73fdc228c64503750b8d0fca".to_string();
        let sha_b = "1111111111111111111111111111111111111111".to_string();
        let sha_upper = "5D89A233322D397A73FDC228C64503750B8D0FCA".to_string();

        let unbacked = LedgerEntry {
            id: "FOUNDER-0001".to_string(),
            pr_number: 0,
            commit_sha: sha_a.clone(),
            tier: Tier::T3,
            contributor_github: "founder".to_string(),
            credit_points: 1000,
            pq_pubkey_hash: [1u8; 32],
        };
        assert!(audit_and_build_genesis(&[unbacked], GENESIS_WORK_CAP).is_err());

        // Regression #1 (PR #42): Non-adjacent duplicate (pr_number, commit_sha) interleaved by middle entry.
        let e1 = LedgerEntry {
            id: "PAY-0001".to_string(),
            pr_number: 19,
            commit_sha: sha_a.clone(),
            tier: Tier::T2,
            contributor_github: "alice".to_string(),
            credit_points: 100,
            pq_pubkey_hash: [2u8; 32],
        };
        let e_mid = LedgerEntry {
            id: "PAY-0002".to_string(),
            pr_number: 19,
            commit_sha: sha_b,
            tier: Tier::T2,
            contributor_github: "bob".to_string(),
            credit_points: 100,
            pq_pubkey_hash: [3u8; 32],
        };
        let mut e3 = e1.clone();
        e3.id = "PAY-0003".to_string();
        assert!(
            audit_and_build_genesis(&[e1.clone(), e_mid, e3], GENESIS_WORK_CAP).is_err(),
            "must reject non-adjacent duplicate (pr_number, commit_sha)"
        );

        // Regression #2 (PR #42): Uppercase / mixed-case hex commit SHA rejected as non-canonical.
        let mut e_upper = e1.clone();
        e_upper.id = "PAY-0004".to_string();
        e_upper.commit_sha = sha_upper;
        assert!(
            audit_and_build_genesis(&[e1, e_upper], GENESIS_WORK_CAP).is_err(),
            "must reject uppercase hex commit SHA"
        );
    }

    #[test]
    fn micro_task_farming_clamped_to_10_percent_ceiling() {
        let mut entries = Vec::new();
        // 10 farmed T1 micro-PRs totaling 2,000 raw points vs 2 major T3 RFCs totaling 500 points (12 handles < 20).
        for i in 1..=10u64 {
            entries.push(LedgerEntry {
                id: format!("FARM-{i:04}"),
                pr_number: i,
                commit_sha: format!("{i:040x}"),
                tier: Tier::T1,
                contributor_github: format!("sybil-{i}"),
                credit_points: 200,
                pq_pubkey_hash: [3u8; 32],
            });
        }
        entries.push(LedgerEntry {
            id: "MAJOR-0001".to_string(),
            pr_number: 998,
            commit_sha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".to_string(),
            tier: Tier::T3,
            contributor_github: "cryptographer-a".to_string(),
            credit_points: 250,
            pq_pubkey_hash: [4u8; 32],
        });
        entries.push(LedgerEntry {
            id: "MAJOR-0002".to_string(),
            pr_number: 999,
            commit_sha: "ffffffffffffffffffffffffffffffffffffffff".to_string(),
            tier: Tier::T3,
            contributor_github: "cryptographer-b".to_string(),
            credit_points: 250,
            pq_pubkey_hash: [5u8; 32],
        });

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit succeeds");
        assert!(report.micro_task_clamped);
        assert!(!report.concentration_capped);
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
        assert!(micro_alloc * 10 <= report.total_allocated_base_units + 100);
        assert!(major_alloc * 10 >= report.total_allocated_base_units * 89 / 10);
    }

    #[test]
    fn single_contributor_15_percent_cap_enforced_above_20_handles() {
        // Regression #3 (PR #42): 25 distinct handles where 1 whale holds 97.66% of raw points.
        let mut entries = Vec::new();
        entries.push(LedgerEntry {
            id: "WHALE-0001".to_string(),
            pr_number: 1,
            commit_sha: format!("{:040x}", 1u64),
            tier: Tier::T4,
            contributor_github: "whale".to_string(),
            credit_points: 100_000,
            pq_pubkey_hash: [9u8; 32],
        });
        for i in 2..=25u64 {
            entries.push(LedgerEntry {
                id: format!("DEV-{i:04}"),
                pr_number: i,
                commit_sha: format!("{i:040x}"),
                tier: Tier::T2,
                contributor_github: format!("dev-{i}"),
                credit_points: 100,
                pq_pubkey_hash: [i as u8; 32],
            });
        }

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit succeeds");
        assert!(report.concentration_capped);
        assert_eq!(report.unique_contributors, 25);

        let max_allowed =
            (GENESIS_WORK_CAP as u128 * SINGLE_CONTRIBUTOR_MAX_BPS as u128 / 10_000) as u64;
        let mut by_handle: BTreeMap<String, u64> = BTreeMap::new();
        for leaf in &report.leaves {
            *by_handle
                .entry(leaf.contributor_github.clone())
                .or_insert(0) += leaf.allocated_base_units;
        }
        assert!(
            by_handle["whale"] <= max_allowed,
            "whale exceeded 15% cap: {} > {}",
            by_handle["whale"],
            max_allowed
        );
        assert_eq!(by_handle["whale"], max_allowed);
        assert!(report.total_allocated_base_units <= GENESIS_WORK_CAP);
    }

    #[test]
    fn large_u64_point_totals_never_overflow_or_wrap_in_micro_clamp() {
        // Regression #4 (PR #42): major_raw = 2^60 and T1 = 2^60 previously overflowed u128 in debug/release.
        let huge = 1u64 << 60;
        let entries = vec![
            LedgerEntry {
                id: "BIG-MAJOR".to_string(),
                pr_number: 10,
                commit_sha: format!("{:040x}", 10u64),
                tier: Tier::T3,
                contributor_github: "alice".to_string(),
                credit_points: huge,
                pq_pubkey_hash: [1u8; 32],
            },
            LedgerEntry {
                id: "BIG-MICRO".to_string(),
                pr_number: 11,
                commit_sha: format!("{:040x}", 11u64),
                tier: Tier::T1,
                contributor_github: "bob".to_string(),
                credit_points: huge,
                pq_pubkey_hash: [2u8; 32],
            },
        ];

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP)
            .expect("must handle 2^60 points without overflow");
        assert!(report.micro_task_clamped);
        let micro_alloc = report
            .leaves
            .iter()
            .find(|l| l.tier.is_micro_task())
            .unwrap()
            .allocated_base_units;
        let major_alloc = report
            .leaves
            .iter()
            .find(|l| !l.tier.is_micro_task())
            .unwrap()
            .allocated_base_units;
        // Exact 10% / 90% split under anti-farming clamp.
        assert!(micro_alloc * 10 <= report.total_allocated_base_units + 10);
        assert!(major_alloc * 10 >= report.total_allocated_base_units * 9 - 10);

        // Direct 256-bit mul_div_u128 sanity check beyond u128::MAX intermediate product.
        let big_u128 = 1u128 << 100;
        assert_eq!(mul_div_u128(big_u128, big_u128, big_u128), big_u128);
    }

    #[test]
    fn repo_ledger_audits_cleanly_with_typed_merkle_proofs_and_rejects_forgery() {
        let raw = include_str!("../../../LEDGER.json");
        let entries = parse_ledger_json(raw).expect("repo LEDGER.json must parse");
        assert!(entries.len() >= 6);

        let report = audit_and_build_genesis(&entries, GENESIS_WORK_CAP).expect("audit must pass");
        assert!(report.total_allocated_base_units <= GENESIS_WORK_CAP);
        assert_eq!(
            report.total_allocated_base_units + report.unallocated_burned_base_units,
            GENESIS_WORK_CAP
        );

        let mut rev = entries.clone();
        rev.reverse();
        let report_rev = audit_and_build_genesis(&rev, GENESIS_WORK_CAP).expect("rev audit");
        assert_eq!(report.merkle_root, report_rev.merkle_root);

        let leaf_hashes: Vec<[u8; 32]> = report.leaves.iter().map(hash_genesis_leaf).collect();
        let n = report.leaves.len();
        for (idx, leaf) in report.leaves.iter().enumerate() {
            let proof = build_merkle_proof(&leaf_hashes, idx).expect("proof exists");
            assert!(verify_merkle_proof(
                leaf,
                idx,
                n,
                &proof,
                report.merkle_root
            ));

            // Tampered leaf allocation must fail.
            let mut tampered = leaf.clone();
            tampered.allocated_base_units += 1;
            assert!(!verify_merkle_proof(
                &tampered,
                idx,
                n,
                &proof,
                report.merkle_root
            ));

            // Regression #5 (PR #42): Empty depth-0 proof must fail for multi-leaf trees,
            // and wrong leaf_index / leaf_count=0 must fail.
            assert!(!verify_merkle_proof(leaf, idx, n, &[], report.merkle_root));
            assert!(!verify_merkle_proof(
                leaf,
                idx,
                0,
                &proof,
                report.merkle_root
            ));
            assert!(!verify_merkle_proof(
                leaf,
                (idx + 1) % n,
                n,
                &proof,
                report.merkle_root
            ));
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
