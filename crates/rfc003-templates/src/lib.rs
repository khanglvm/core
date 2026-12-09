//! Reference implementation and regression suite for RFC-003 (PR #35):
//!
//! - `templates`: Hardened verifier for all four fixed L1 spend templates (`P2PQH`,
//!   `P2PQH_CLTV`, `P2PQH_CSV`, and `HTLC_OR_MULTISIG`).
//! - `merkle`: RFC 6962-style domain-separated, exact-depth Merkle trees with sentinel
//!   padding and `(k, n, leaf_index)` leaf binding.
//! - `sig_guards`: Overflow-safe, panic-free FIPS 205 `SLH-DSA-SHA2-128s` and hash-sig
//!   parameter/header guards.
//! - `canonical_m31`: Canonical `Mersenne31` newtype enforcing `x < P = 2^31 - 1` at
//!   untrusted STARK witness deserialization boundaries.

pub mod canonical_m31;
pub mod merkle;
pub mod sha256;
pub mod sig_guards;
pub mod templates;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use crate::canonical_m31::{CanonicalM31, P, P_U64};
    use crate::merkle::{
        build_general_tree, build_keyset_root, general_node_hash, keyset_leaf_hash,
        keyset_node_hash, prove_general_leaf, prove_keyset_member, verify_general_proof,
        verify_keyset_proof, MerkleError, PubKey,
    };
    use crate::sha256::{sha256, Digest};
    use crate::sig_guards::{
        checked_xmss_sig_len, derive_fips205_128s_indices, validate_wots_param,
        validate_xmss_header, ParamError, FIPS205_SLH_DSA_SHA2_128S_PK_LEN,
        FIPS205_SLH_DSA_SHA2_128S_SIG_LEN,
    };
    use crate::templates::{
        compute_sighash, htlc_hashlock, pk_hash, verify_spend, BranchTag,
        DeterministicFipsSizedTestVerifier, HtlcOrMultisigMode, MultisigTuple, SpendContext,
        SpendError, TemplateCommitment, TemplateWitness, TEMPLATE_HTLC_OR_MULTISIG, TEMPLATE_P2PQH,
        TEMPLATE_P2PQH_CLTV, TEMPLATE_P2PQH_CSV, ZERO_DIGEST,
    };

    fn test_pk(id: u8) -> PubKey {
        let mut pk = [0u8; 32];
        pk[0] = id;
        pk[31] = id.wrapping_mul(17);
        pk
    }

    fn test_ctx(utxo_height: u64, spend_height: u64) -> SpendContext {
        SpendContext {
            txid: sha256(b"rfc003-test-txid"),
            input_index: 0,
            utxo_height,
            spend_height,
        }
    }

    fn make_tuple(k: u8, pks: &[PubKey], leaf_index: u8, ctx: &SpendContext) -> MultisigTuple {
        let sh = compute_sighash(
            &ctx.txid,
            ctx.input_index,
            TEMPLATE_HTLC_OR_MULTISIG,
            BranchTag::ClaimOrMultisig as u8,
        );
        MultisigTuple {
            leaf_index,
            pk: pks[leaf_index as usize],
            proof: prove_keyset_member(k, pks, leaf_index).unwrap(),
            sig: DeterministicFipsSizedTestVerifier::sign(&pks[leaf_index as usize], &sh),
        }
    }

    #[test]
    fn sha256_matches_nist_cavp_vectors() {
        assert_eq!(
            sha256(b""),
            [
                0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
                0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
                0x78, 0x52, 0xb8, 0x55,
            ]
        );
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    // =========================================================================
    // PR #44 Defense Tests: Tuple Replay, HTLC Branches, CSV Boundary, Padding
    // =========================================================================

    #[test]
    fn rejects_single_signer_tuple_replay_2_of_3() {
        let pks = [test_pk(1), test_pk(2), test_pk(3)];
        let root = build_keyset_root(2, &pks).unwrap();
        let ctx = test_ctx(100, 105);
        let commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 2,
            n: 3,
            claim_root: root,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        let t0 = make_tuple(2, &pks, 0, &ctx);
        let replayed = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![t0.clone(), t0],
        };
        let err = verify_spend(
            &commitment,
            &replayed,
            &ctx,
            &DeterministicFipsSizedTestVerifier,
        )
        .unwrap_err();
        assert_eq!(err, SpendError::NonCanonicalOrDuplicateLeafIndex);
    }

    #[test]
    fn rejects_single_signer_tuple_replay_15_of_15() {
        let pks: Vec<PubKey> = (1..=15u8).map(test_pk).collect();
        let root = build_keyset_root(15, &pks).unwrap();
        let ctx = test_ctx(100, 105);
        let commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 15,
            n: 15,
            claim_root: root,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        let t7 = make_tuple(15, &pks, 7, &ctx);
        let replayed = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![t7; 15],
        };
        let err = verify_spend(
            &commitment,
            &replayed,
            &ctx,
            &DeterministicFipsSizedTestVerifier,
        )
        .unwrap_err();
        assert_eq!(err, SpendError::NonCanonicalOrDuplicateLeafIndex);
    }

    #[test]
    fn rejects_duplicate_pubkey_in_distinct_leaves() {
        // Honest builder refuses duplicate pubkeys at construction time.
        let dup_pks = [test_pk(1), test_pk(1)];
        assert_eq!(
            build_keyset_root(2, &dup_pks),
            Err(MerkleError::DuplicatePubKey)
        );

        // Even if a malicious sender manually crafts a 2-leaf Merkle root placing the
        // same public key in leaf 0 and leaf 1, the spend verifier rejects DuplicatePubKey.
        let pk = test_pk(9);
        let l0 = keyset_leaf_hash(2, 2, 0, &pk);
        let l1 = keyset_leaf_hash(2, 2, 1, &pk);
        let forged_root = keyset_node_hash(&l0, &l1);
        let ctx = test_ctx(100, 105);
        let sh = compute_sighash(
            &ctx.txid,
            ctx.input_index,
            TEMPLATE_HTLC_OR_MULTISIG,
            BranchTag::ClaimOrMultisig as u8,
        );
        let sig = DeterministicFipsSizedTestVerifier::sign(&pk, &sh);
        let commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 2,
            n: 2,
            claim_root: forged_root,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        let witness = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![
                MultisigTuple {
                    leaf_index: 0,
                    pk,
                    proof: vec![l1],
                    sig: sig.clone(),
                },
                MultisigTuple {
                    leaf_index: 1,
                    pk,
                    proof: vec![l0],
                    sig,
                },
            ],
        };
        let err = verify_spend(
            &commitment,
            &witness,
            &ctx,
            &DeterministicFipsSizedTestVerifier,
        )
        .unwrap_err();
        assert_eq!(err, SpendError::DuplicatePubKey);
    }

    #[test]
    fn accepts_honest_distinct_signers_and_rejects_out_of_order_indices() {
        let pks = [test_pk(1), test_pk(2), test_pk(3)];
        let root = build_keyset_root(2, &pks).unwrap();
        let ctx = test_ctx(100, 105);
        let commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 2,
            n: 3,
            claim_root: root,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        let t0 = make_tuple(2, &pks, 0, &ctx);
        let t2 = make_tuple(2, &pks, 2, &ctx);

        // Strictly increasing indices (0, 2) succeed.
        let valid = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![t0.clone(), t2.clone()],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &valid,
                &ctx,
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // Reversed indices (2, 0) are rejected to prevent witness malleability.
        let reversed = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![t2, t0],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &reversed,
                &ctx,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::NonCanonicalOrDuplicateLeafIndex)
        );

        // Honest 15-of-15 distinct signers succeed.
        let pks15: Vec<PubKey> = (1..=15u8).map(test_pk).collect();
        let root15 = build_keyset_root(15, &pks15).unwrap();
        let commitment15 = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 15,
            n: 15,
            claim_root: root15,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        let tuples15: Vec<MultisigTuple> =
            (0..15u8).map(|i| make_tuple(15, &pks15, i, &ctx)).collect();
        assert_eq!(
            verify_spend(
                &commitment15,
                &TemplateWitness::ClaimOrMultisig {
                    preimage: None,
                    tuples: tuples15,
                },
                &ctx,
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );
    }

    #[test]
    fn htlc_branches_are_unambiguous_and_separate_claim_from_refund() {
        let claim_pks = [test_pk(10), test_pk(11), test_pk(12)];
        let refund_pk = test_pk(99);
        let claim_root = build_keyset_root(2, &claim_pks).unwrap();
        let preimage = [0x42u8; 32];
        let hashlock = htlc_hashlock(&preimage);
        let commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::Htlc,
            k: 2,
            n: 3,
            claim_root,
            hashlock,
            refund_pk_hash: pk_hash(&refund_pk),
            timeout_height: 200,
        };

        // 1. Preimage-only claim (0 signatures) is unconditionally rejected.
        let ctx_before = test_ctx(100, 150);
        let preimage_only = TemplateWitness::ClaimOrMultisig {
            preimage: Some(preimage),
            tuples: vec![],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &preimage_only,
                &ctx_before,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::InvalidTupleCount)
        );

        // 2. Claim branch with valid preimage + 2 distinct claimant signatures succeeds.
        let valid_claim = TemplateWitness::ClaimOrMultisig {
            preimage: Some(preimage),
            tuples: vec![
                make_tuple(2, &claim_pks, 0, &ctx_before),
                make_tuple(2, &claim_pks, 2, &ctx_before),
            ],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &valid_claim,
                &ctx_before,
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // 3. Claim branch with wrong preimage or missing preimage is rejected even after timeout.
        let ctx_at_timeout = test_ctx(100, 200);
        let wrong_preimage = TemplateWitness::ClaimOrMultisig {
            preimage: Some([0x99u8; 32]),
            tuples: vec![
                make_tuple(2, &claim_pks, 0, &ctx_at_timeout),
                make_tuple(2, &claim_pks, 1, &ctx_at_timeout),
            ],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &wrong_preimage,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::InvalidPreimage)
        );
        let missing_preimage = TemplateWitness::ClaimOrMultisig {
            preimage: None,
            tuples: vec![
                make_tuple(2, &claim_pks, 0, &ctx_at_timeout),
                make_tuple(2, &claim_pks, 1, &ctx_at_timeout),
            ],
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &missing_preimage,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::MissingPreimage)
        );

        // Cross-branch signature replay (claim-branch sig reused on timeout-refund branch) fails.
        let sh_claim_200 = compute_sighash(
            &ctx_at_timeout.txid,
            ctx_at_timeout.input_index,
            TEMPLATE_HTLC_OR_MULTISIG,
            BranchTag::ClaimOrMultisig as u8,
        );
        let cross_branch_refund = TemplateWitness::HtlcTimeoutRefund {
            refund_pk,
            refund_sig: DeterministicFipsSizedTestVerifier::sign(&refund_pk, &sh_claim_200),
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &cross_branch_refund,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::InvalidSignature)
        );

        // 4. Timeout refund fails at height 199, succeeds at height 200 with refund_pk.
        let ctx_199 = test_ctx(100, 199);
        let sh_refund_199 = compute_sighash(
            &ctx_199.txid,
            ctx_199.input_index,
            TEMPLATE_HTLC_OR_MULTISIG,
            BranchTag::HtlcTimeoutRefund as u8,
        );
        let refund_early = TemplateWitness::HtlcTimeoutRefund {
            refund_pk,
            refund_sig: DeterministicFipsSizedTestVerifier::sign(&refund_pk, &sh_refund_199),
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &refund_early,
                &ctx_199,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::TimeoutNotReached)
        );

        let sh_refund_200 = compute_sighash(
            &ctx_at_timeout.txid,
            ctx_at_timeout.input_index,
            TEMPLATE_HTLC_OR_MULTISIG,
            BranchTag::HtlcTimeoutRefund as u8,
        );
        let refund_ok = TemplateWitness::HtlcTimeoutRefund {
            refund_pk,
            refund_sig: DeterministicFipsSizedTestVerifier::sign(&refund_pk, &sh_refund_200),
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &refund_ok,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // 5. Claimant keys cannot execute the timeout refund branch.
        let claimant_as_refunder = TemplateWitness::HtlcTimeoutRefund {
            refund_pk: claim_pks[0],
            refund_sig: DeterministicFipsSizedTestVerifier::sign(&claim_pks[0], &sh_refund_200),
        };
        assert_eq!(
            verify_spend(
                &commitment,
                &claimant_as_refunder,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::InvalidPubKeyHash)
        );

        // 6. Pure multisig mode rejects timeout refund branch and unexpected preimage.
        let msig_commitment = TemplateCommitment::HtlcOrMultisig {
            mode: HtlcOrMultisigMode::MultisigOnly,
            k: 2,
            n: 3,
            claim_root,
            hashlock: ZERO_DIGEST,
            refund_pk_hash: ZERO_DIGEST,
            timeout_height: 0,
        };
        assert_eq!(
            verify_spend(
                &msig_commitment,
                &refund_ok,
                &ctx_at_timeout,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::InvalidBranchForMode)
        );
        assert_eq!(
            verify_spend(
                &msig_commitment,
                &valid_claim,
                &ctx_before,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::UnexpectedPreimage)
        );
    }

    #[test]
    fn csv_and_cltv_boundaries_are_exact_height_inequalities() {
        let pk = test_pk(5);
        let pkh = pk_hash(&pk);

        // CSV: UTXO at height 100, rel_blocks = 10 -> height 109 invalid, height 110 valid.
        let csv_commitment = TemplateCommitment::P2pqhCsv {
            pk_hash: pkh,
            rel_blocks: 10,
        };
        let ctx_109 = test_ctx(100, 109);
        let sh_csv = compute_sighash(&ctx_109.txid, ctx_109.input_index, TEMPLATE_P2PQH_CSV, 0);
        let sig_csv = DeterministicFipsSizedTestVerifier::sign(&pk, &sh_csv);
        let w_csv = TemplateWitness::SingleKey {
            pk,
            sig: sig_csv.clone(),
        };
        assert_eq!(
            verify_spend(
                &csv_commitment,
                &w_csv,
                &ctx_109,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::CsvNotReached)
        );

        let ctx_110 = test_ctx(100, 110);
        assert_eq!(
            verify_spend(
                &csv_commitment,
                &w_csv,
                &ctx_110,
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // CSV overflow (`u64::MAX + 10`) is rejected cleanly without wrapping.
        let ctx_overflow = test_ctx(u64::MAX, u64::MAX);
        assert_eq!(
            verify_spend(
                &csv_commitment,
                &w_csv,
                &ctx_overflow,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::TimelockOverflow)
        );

        // CSV with rel_blocks = 0 allows spend at spend_height == utxo_height.
        let csv_zero = TemplateCommitment::P2pqhCsv {
            pk_hash: pkh,
            rel_blocks: 0,
        };
        assert_eq!(
            verify_spend(
                &csv_zero,
                &w_csv,
                &test_ctx(100, 100),
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // CSV with spend_height < utxo_height is rejected cleanly.
        let ctx_before = test_ctx(100, 99);
        assert_eq!(
            verify_spend(
                &csv_commitment,
                &w_csv,
                &ctx_before,
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::SpendBeforeCreation)
        );

        // CLTV: unlock_height = 500 -> height 499 invalid, height 500 valid.
        let cltv_commitment = TemplateCommitment::P2pqhCltv {
            pk_hash: pkh,
            unlock_height: 500,
        };
        let sh_cltv = compute_sighash(&ctx_109.txid, ctx_109.input_index, TEMPLATE_P2PQH_CLTV, 0);
        let w_cltv = TemplateWitness::SingleKey {
            pk,
            sig: DeterministicFipsSizedTestVerifier::sign(&pk, &sh_cltv),
        };
        assert_eq!(
            verify_spend(
                &cltv_commitment,
                &w_cltv,
                &test_ctx(100, 499),
                &DeterministicFipsSizedTestVerifier
            ),
            Err(SpendError::CltvNotReached)
        );
        assert_eq!(
            verify_spend(
                &cltv_commitment,
                &w_cltv,
                &test_ctx(100, 500),
                &DeterministicFipsSizedTestVerifier
            ),
            Ok(())
        );

        // Standard P2PQH verifies with exact 7,856-byte FIPS 205 signature length.
        let p2pqh = TemplateCommitment::P2pqh { pk_hash: pkh };
        let sh_p2 = compute_sighash(&ctx_110.txid, ctx_110.input_index, TEMPLATE_P2PQH, 0);
        let w_p2 = TemplateWitness::SingleKey {
            pk,
            sig: DeterministicFipsSizedTestVerifier::sign(&pk, &sh_p2),
        };
        assert_eq!(
            verify_spend(&p2pqh, &w_p2, &ctx_110, &DeterministicFipsSizedTestVerifier),
            Ok(())
        );
    }

    #[test]
    fn merkle_root_binds_threshold_and_uses_sentinel_padding() {
        let pks = [test_pk(1), test_pk(2), test_pk(3)];
        let root_2_of_3 = build_keyset_root(2, &pks).unwrap();
        let root_3_of_3 = build_keyset_root(3, &pks).unwrap();
        assert_ne!(
            root_2_of_3, root_3_of_3,
            "same keyset with different threshold k must yield distinct roots"
        );

        // Pad index 3 in a 3-key tree is rejected even with a syntactically valid path.
        let proof_2 = prove_keyset_member(2, &pks, 2).unwrap();
        assert!(verify_keyset_proof(
            2,
            3,
            2,
            &pks[2],
            &proof_2,
            &root_2_of_3
        ));
        assert!(!verify_keyset_proof(
            2,
            3,
            3,
            &pks[2],
            &proof_2,
            &root_2_of_3
        ));
    }

    // =========================================================================
    // PR #45 Defense Tests: Verifier Overflow, Shift Overflow, w=0 DoS, 63-bit HT
    // =========================================================================

    #[test]
    fn xmss_header_rejects_pr45_overflow_height_and_shift_64_without_panicking() {
        // Exact PR #45 overflow vector: height = (usize::MAX / 32) - 67 with 4-byte sig.
        let overflow_height: usize = (usize::MAX / 32) - 67;
        let short_sig = [0u8; 4];
        assert_eq!(
            checked_xmss_sig_len(overflow_height),
            Err(ParamError::InvalidTreeHeight(overflow_height))
        );
        assert_eq!(
            validate_xmss_header(&short_sig, overflow_height),
            Err(ParamError::InvalidTreeHeight(overflow_height))
        );

        // Exact PR #45 shift-overflow vector: height = 64.
        let height_64_sig = vec![0u8; 4 + 32 + 67 * 32 + 64 * 32];
        assert_eq!(
            validate_xmss_header(&height_64_sig, 64),
            Err(ParamError::InvalidTreeHeight(64))
        );
        assert_eq!(
            validate_xmss_header(&short_sig, 0),
            Err(ParamError::InvalidTreeHeight(0))
        );

        // Valid height = 10 succeeds for leaf_idx < 1024 and rejects leaf_idx = 1024.
        let len_10 = checked_xmss_sig_len(10).unwrap();
        assert_eq!(len_10, 2500);
        let mut valid_sig = vec![0u8; len_10];
        valid_sig[0..4].copy_from_slice(&1023u32.to_be_bytes());
        assert_eq!(validate_xmss_header(&valid_sig, 10), Ok(1023));
        valid_sig[0..4].copy_from_slice(&1024u32.to_be_bytes());
        assert_eq!(
            validate_xmss_header(&valid_sig, 10),
            Err(ParamError::LeafIndexOutOfRange {
                leaf_idx: 1024,
                max_exclusive: 1024
            })
        );
    }

    #[test]
    fn wots_param_rejects_pr45_invalid_widths_including_w_zero_without_hang_or_panic() {
        assert_eq!(
            validate_wots_param(0),
            Err(ParamError::InvalidWinternitzWidth(0))
        );
        assert_eq!(
            validate_wots_param(4),
            Err(ParamError::InvalidWinternitzWidth(4))
        );
        assert_eq!(
            validate_wots_param(8),
            Err(ParamError::InvalidWinternitzWidth(8))
        );
        assert_eq!(
            validate_wots_param(usize::MAX),
            Err(ParamError::InvalidWinternitzWidth(usize::MAX))
        );

        let p16 = validate_wots_param(16).unwrap();
        assert_eq!((p16.chains, p16.max_steps), (67, 15));
        let p256 = validate_wots_param(256).unwrap();
        assert_eq!((p256.chains, p256.max_steps), (34, 255));
    }

    #[test]
    fn fips205_128s_wire_sizes_and_63bit_hypertree_slot_have_zero_collisions_over_1000_msgs() {
        assert_eq!(FIPS205_SLH_DSA_SHA2_128S_PK_LEN, 32);
        assert_eq!(FIPS205_SLH_DSA_SHA2_128S_SIG_LEN, 7_856);

        let r = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];
        let pk_root = [0x33u8; 16];
        let mut seen: HashSet<(u64, u16)> = HashSet::with_capacity(1000);
        let mut tree_or_bits = 0u64;

        for i in 0u32..1000 {
            let msg = format!("tx-payload-{i}");
            let idx = derive_fips205_128s_indices(&r, &pk_seed, &pk_root, msg.as_bytes());
            assert!(idx.tree_idx < (1u64 << 54));
            assert!(idx.leaf_idx < (1u16 << 9));
            for &fi in &idx.fors_indices {
                assert!(fi < (1u16 << 12));
            }
            tree_or_bits |= idx.tree_idx;
            assert!(
                seen.insert((idx.tree_idx, idx.leaf_idx)),
                "unexpected collision in 63-bit FIPS 205 hypertree space at message {i}"
            );
        }
        // Confirm tree_idx spans high bits well beyond the 6-bit toy space from PR #45.
        assert!(tree_or_bits > (1u64 << 40));
    }

    // =========================================================================
    // PR #46 Defense Tests: Merkle Second-Preimage Forgery & Canonical Mersenne31
    // =========================================================================

    #[test]
    fn merkle_rejects_pr46_internal_node_and_empty_proof_second_preimage_forgeries() {
        let leaves: [&[u8]; 4] = [b"leaf-0", b"leaf-1", b"leaf-2", b"leaf-3"];
        let (root, levels) = build_general_tree(&leaves).unwrap();
        let l0 = levels[0][0];
        let l1 = levels[0][1];
        let n01 = general_node_hash(&l0, &l1);
        let n23 = levels[1][1];
        assert_eq!(levels[1][0], n01);

        // 1. Legitimate depth-2 leaf proof passes.
        let valid_proof = prove_general_leaf(&levels, 0).unwrap();
        assert_eq!(valid_proof.len(), 2);
        assert!(verify_general_proof(b"leaf-0", 0, 4, &valid_proof, &root));

        // 2. Internal-node second-preimage forgery (`n01` with 1-step proof `[n23]`) is rejected
        //    both for `leaf_count = 4` (wrong depth) and `leaf_count = 2` (leaf/node domain separation).
        assert!(!verify_general_proof(&n01, 0, 4, &[n23], &root));
        assert!(!verify_general_proof(&n01, 0, 2, &[n23], &root));

        // 3. Empty-proof forgery (`root` as its own leaf with `&[]`) is rejected for both
        //    multi-leaf (`leaf_count = 4`) and single-leaf (`leaf_count = 1`) trees.
        assert!(!verify_general_proof(&root, 0, 4, &[], &root));
        assert!(!verify_general_proof(&root, 0, 1, &[], &root));

        // 4. Keyset Merkle verifier also rejects internal-node and empty-proof forgeries.
        let pks = [test_pk(1), test_pk(2), test_pk(3), test_pk(4)];
        let kroot = build_keyset_root(2, &pks).unwrap();
        let kn01: Digest = keyset_node_hash(
            &keyset_leaf_hash(2, 4, 0, &pks[0]),
            &keyset_leaf_hash(2, 4, 1, &pks[1]),
        );
        let kn23: Digest = keyset_node_hash(
            &keyset_leaf_hash(2, 4, 2, &pks[2]),
            &keyset_leaf_hash(2, 4, 3, &pks[3]),
        );
        assert!(!verify_keyset_proof(2, 4, 0, &kn01, &[kn23], &kroot));
        assert!(!verify_keyset_proof(2, 4, 0, &kroot, &[], &kroot));
        assert!(!verify_keyset_proof(1, 1, 0, &kroot, &[], &kroot));
    }

    #[test]
    fn canonical_m31_rejects_pr46_noncanonical_inputs_and_preserves_field_laws_in_debug_and_release(
    ) {
        // Strict deserialization boundary rejects P and u32::MAX cleanly without panicking.
        assert_eq!(CanonicalM31::from_canonical(P), None);
        assert_eq!(CanonicalM31::from_canonical(P + 1), None);
        assert_eq!(CanonicalM31::from_canonical(u32::MAX), None);
        assert_eq!(CanonicalM31::from_canonical(0), Some(CanonicalM31::ZERO));
        assert_eq!(CanonicalM31::from_canonical(P - 1).unwrap().as_u32(), P - 1);

        // Total reduction handles P and u32::MAX identically in debug and --release.
        let reduced_p = CanonicalM31::from_u32_reduced(P);
        assert_eq!(reduced_p, CanonicalM31::ZERO);
        assert_eq!(reduced_p.inv(), None); // Never returns Some(0)

        // u32::MAX = 2*P + 1 === 1 (mod P)
        let reduced_max = CanonicalM31::from_u32_reduced(u32::MAX);
        assert_eq!(reduced_max.as_u32(), ((u32::MAX as u64) % P_U64) as u32);
        assert_eq!(reduced_max.as_u32(), 1);

        // add(u32::MAX, u32::MAX) === 2 (mod P), never P.
        let sum = reduced_max.add(reduced_max);
        assert_eq!(sum.as_u32(), 2);
        assert!(sum.as_u32() < P);

        // neg(u32::MAX) === P - 1 (mod P) < P, never 2^31.
        let negated = reduced_max.neg();
        assert_eq!(negated.as_u32(), P - 1);
        assert!(negated.as_u32() < P);
        assert_eq!(reduced_max.add(negated), CanonicalM31::ZERO);

        // sub(0, u32::MAX) === P - 1 (mod P) < P, never 2^31.
        let diff = CanonicalM31::ZERO.sub(reduced_max);
        assert_eq!(diff.as_u32(), P - 1);
        assert!(diff.as_u32() < P);

        // Multiplicative inverse and edge-value reduction checks.
        for raw in [0u32, 1, P - 1, P, P + 1, 2 * P - 1, 2 * P, u32::MAX] {
            let r = CanonicalM31::from_u32_reduced(raw);
            assert_eq!(r.as_u32() as u64, (raw as u64) % P_U64);
            assert!(r.as_u32() < P);
        }
        let pm1 = CanonicalM31::from_canonical(P - 1).unwrap();
        assert_eq!(pm1.mul(pm1), CanonicalM31::ONE);
        assert_eq!(CanonicalM31::ZERO.neg(), CanonicalM31::ZERO);
        assert_eq!(CanonicalM31::ZERO.inv(), None);
        for x in [1u32, 2, 7, 123_456_789, P - 2, P - 1] {
            let elem = CanonicalM31::from_canonical(x).unwrap();
            let inv = elem.inv().expect("non-zero canonical element must invert");
            assert_eq!(elem.mul(inv), CanonicalM31::ONE);
        }
    }
}
