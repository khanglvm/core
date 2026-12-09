//! Architecture-neutral primitive types and formally verified monetary reference functions.
//!
//! Differential test vectors in `vectors/verified_vectors.json` are generated directly from
//! `lean/monetary-invariants` (`lake exe export-vectors`) and verified in CI.

pub mod emission;
pub mod merkle;
pub mod mersenne31;

/// 32-byte cryptographic digest.
pub type Hash32 = [u8; 32];

/// Monotonic block height.
pub type BlockHeight = u64;

/// Atomic base-unit monetary amount.
pub type Amount = u64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    SupplyCapExceeded,
    ConservationViolation,
    DoubleSpendDetected,
    InvalidProof,
    InvalidSignature,
    ArithmeticOverflow,
}

/// Checked value-conservation helper (`sum(outputs) == sum(inputs) + subsidy`).
pub fn verify_value_conservation(
    inputs: &[Amount],
    subsidy: Amount,
    outputs: &[Amount],
) -> Result<Amount, ProtocolError> {
    let mut input_total: Amount = 0;
    for &amt in inputs {
        input_total = input_total
            .checked_add(amt)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
    }
    let expected_total = input_total
        .checked_add(subsidy)
        .ok_or(ProtocolError::ArithmeticOverflow)?;

    let mut output_total: Amount = 0;
    for &amt in outputs {
        output_total = output_total
            .checked_add(amt)
            .ok_or(ProtocolError::ArithmeticOverflow)?;
    }

    if output_total != expected_total {
        return Err(ProtocolError::ConservationViolation);
    }
    Ok(output_total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::emission::{
        block_subsidy, cumulative_block_supply, cumulative_epoch_supply, HALVING_INTERVAL,
        INITIAL_SUBSIDY, MAX_SUPPLY_CAP, TERMINAL_HALVING_EPOCH,
    };
    use crate::merkle::{test_mix_hash, verify_merkle_proof, Direction, ProofStep};

    fn extract_u64_field(line: &str, key: &str) -> u64 {
        let needle = format!("\"{key}\": ");
        let start = line
            .find(&needle)
            .unwrap_or_else(|| panic!("missing key {key} in line: {line}"))
            + needle.len();
        let rest = &line[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end]
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("failed parsing {key} in {line}: {e}"))
    }

    fn extract_proof_steps(line: &str) -> Vec<ProofStep> {
        let needle = "\"proof\": [";
        let start = line.find(needle).expect("missing proof array") + needle.len();
        let end = line[start..].find(']').expect("missing closing ]") + start;
        let body = &line[start..end];
        let mut steps = Vec::new();
        for chunk in body.split("},") {
            let dir = if chunk.contains("\"dir\": \"left\"") {
                Direction::Left
            } else if chunk.contains("\"dir\": \"right\"") {
                Direction::Right
            } else {
                panic!("invalid direction in chunk: {chunk}");
            };
            let sibling = extract_u64_field(chunk, "sibling");
            steps.push(ProofStep { dir, sibling });
        }
        steps
    }

    #[test]
    fn value_conservation_accepts_balanced_transition() {
        assert_eq!(verify_value_conservation(&[100, 50], 25, &[120, 55]), Ok(175));
    }

    #[test]
    fn value_conservation_rejects_inflation() {
        assert_eq!(
            verify_value_conservation(&[100], 10, &[111]),
            Err(ProtocolError::ConservationViolation)
        );
    }

    #[test]
    fn value_conservation_rejects_overflow() {
        assert_eq!(
            verify_value_conservation(&[u64::MAX], 1, &[0]),
            Err(ProtocolError::ArithmeticOverflow)
        );
    }

    #[test]
    fn rust_matches_lean4_verified_emission_and_merkle_vectors() {
        let raw = include_str!("../../../vectors/verified_vectors.json");

        let mut emission_checked = 0usize;
        let mut merkle_checked = 0usize;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"halving_interval\":") {
                assert_eq!(extract_u64_field(trimmed, "halving_interval"), HALVING_INTERVAL);
            } else if trimmed.starts_with("\"initial_subsidy\":") {
                assert_eq!(extract_u64_field(trimmed, "initial_subsidy"), INITIAL_SUBSIDY);
            } else if trimmed.starts_with("\"max_supply_cap\":") {
                assert_eq!(extract_u64_field(trimmed, "max_supply_cap"), MAX_SUPPLY_CAP);
            } else if trimmed.starts_with("\"asymptotic_total_supply\":") {
                let expected = extract_u64_field(trimmed, "asymptotic_total_supply");
                let actual = cumulative_epoch_supply(TERMINAL_HALVING_EPOCH);
                assert_eq!(actual, expected);
                assert!(actual <= MAX_SUPPLY_CAP);
            } else if trimmed.starts_with("{\"height\":") {
                let height = extract_u64_field(trimmed, "height");
                let expected_subsidy = extract_u64_field(trimmed, "block_subsidy");
                let expected_supply = extract_u64_field(trimmed, "cumulative_supply");

                assert_eq!(block_subsidy(height), expected_subsidy, "subsidy mismatch at height {height}");
                assert_eq!(
                    cumulative_block_supply(height),
                    expected_supply,
                    "cumulative supply mismatch at height {height}"
                );
                assert!(expected_supply <= MAX_SUPPLY_CAP);
                emission_checked += 1;
            } else if trimmed.starts_with("{\"label\":") {
                let leaf = extract_u64_field(trimmed, "leaf");
                let root = extract_u64_field(trimmed, "root");
                let proof = extract_proof_steps(trimmed);

                assert!(
                    verify_merkle_proof(test_mix_hash, leaf, &proof, root),
                    "valid Lean 4 Merkle proof rejected for line: {trimmed}"
                );
                // Tampered leaf must fail verification.
                assert!(
                    !verify_merkle_proof(test_mix_hash, leaf.wrapping_add(1), &proof, root),
                    "tampered leaf unexpectedly verified for line: {trimmed}"
                );
                merkle_checked += 1;
            }
        }

        assert_eq!(emission_checked, 11, "expected 11 Lean-verified emission vectors");
        assert_eq!(merkle_checked, 4, "expected 4 Lean-verified Merkle vectors");
    }

    #[test]
    fn rust_matches_lean4_verified_mersenne31_vectors() {
        use crate::mersenne31::{m31_add, m31_mul, m31_neg, m31_reduce_fast, m31_sub, M31_PRIME};

        let raw = include_str!("../../../vectors/mersenne31_vectors.json");
        let mut arith_checked = 0usize;
        let mut reduce_checked = 0usize;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"modulus\":") {
                assert_eq!(extract_u64_field(trimmed, "modulus"), M31_PRIME);
            } else if trimmed.starts_with("{\"a\":") {
                let a = extract_u64_field(trimmed, "a");
                let b = extract_u64_field(trimmed, "b");
                assert_eq!(m31_add(a, b), extract_u64_field(trimmed, "add"), "m31_add mismatch for ({a}, {b})");
                assert_eq!(m31_sub(a, b), extract_u64_field(trimmed, "sub"), "m31_sub mismatch for ({a}, {b})");
                assert_eq!(m31_mul(a, b), extract_u64_field(trimmed, "mul"), "m31_mul mismatch for ({a}, {b})");
                assert_eq!(m31_neg(a), extract_u64_field(trimmed, "neg_a"), "m31_neg mismatch for {a}");
                arith_checked += 1;
            } else if trimmed.starts_with("{\"x\":") {
                let x = extract_u64_field(trimmed, "x");
                let expected_fast = extract_u64_field(trimmed, "fast_reduce");
                let expected_mod = extract_u64_field(trimmed, "nat_mod");
                assert_eq!(m31_reduce_fast(x), expected_fast, "m31_reduce_fast mismatch for {x}");
                assert_eq!(expected_fast, expected_mod, "fast_reduce != nat_mod for {x}");
                reduce_checked += 1;
            }
        }

        assert_eq!(arith_checked, 13, "expected 13 Lean-verified Mersenne31 arithmetic vectors");
        assert_eq!(reduce_checked, 11, "expected 11 Lean-verified Mersenne31 fast-reduce vectors");
    }
}
