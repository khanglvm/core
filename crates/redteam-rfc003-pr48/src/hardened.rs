//! Hardened reference L1 spend-template and FIPS 205 signer wrappers fixing all six
//! deterministic breaks reproduced against RFC-003 PR #48 (`408b54e7`).
//!
//! Changes relative to PR #48 `crates/slh-dsa-fips205`:
//! 1. Taproot-style all-inputs `sighash_v2` binding `chain_id`, `sha_amounts` (all spent
//!    input amounts), and `sha_templates` (all spent input template hashes) to block
//!    multi-input offline-signer fee siphoning.
//! 2. Strict separation between `verify_regular_transaction` (`subsidy == 0` always) and
//!    `verify_coinbase_transaction` (0 inputs, bounded by `core_types::emission::block_subsidy`).
//! 3. `verify_input_spend_hardened` computes `tx_core.txid()` directly (or checks
//!    `ct_eq(tx_core_hash, &tx_core.txid())`), eliminating unverified hash substitution.
//! 4. Unconditional `spend_height >= utxo.confirm_height` temporal check across all four
//!    templates, plus non-zero timelock validation (`unlock_height >= 1`, `timeout_height >= 1`,
//!    and `timeout_height > confirm_height` for `HtlcOrMultisig`).
//! 5. Chain-bound FIPS 205 context (`"PQR-L1-SIGHASH-V2" || chain_id`), strict `version == 1`
//!    gating, and non-zero output amount enforcement (`amount_atoms >= 1`).
//! 6. Zero-cost top-XMSS-root integrity check inside `slh_sign_checked` rejecting corrupted
//!    `SecretKey.pk_root` or transient signing faults before releasing signature bytes.

use core_types::emission::{block_subsidy, MAX_SUPPLY_CAP};
use core_types::{Amount, BlockHeight, Hash32};

use crate::fips205::{
    slh_sign_with_randomness, slh_verify, PublicKey, SecretKey, SlhDsaError, MAX_CTX_BYTES, N,
    SIG_BYTES,
};
use crate::pr48_templates::{
    pubkey_hash, ConservationSummary, InputWitness, OutPoint, SpendTemplate, SpentUtxo, TxCore,
    TxOutput, TxWitness, BRANCH_HTLC_HASHLOCK, BRANCH_HTLC_TIMEOUT_MULTISIG, BRANCH_P2PQH,
    BRANCH_P2PQH_CLTV, BRANCH_P2PQH_CSV, HTLC_PREIMAGE_BYTES, MAX_MULTISIG_SIGNERS,
    MAX_SUPPLY_ATOMS,
};
use crate::sha256::{ct_eq, sha256, Sha256};

pub const TX_VERSION_V1: u32 = 1;
const DOMAIN_SIGHASH_V2: &[u8] = b"PQR-L1-SIGHASH-V2";
const DOMAIN_SHA_AMOUNTS: &[u8] = b"PQR-L1-INPUT-AMOUNTS-V2";
const DOMAIN_SHA_TEMPLATES: &[u8] = b"PQR-L1-INPUT-TEMPLATES-V2";
const DOMAIN_CTX_V2_PREFIX: &[u8] = b"PQR-L1-SIGHASH-V2:";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardenedError {
    UnsupportedVersion,
    EmptyTransaction,
    NonEmptyCoinbaseInputs,
    InputWitnessCountMismatch,
    DuplicateInputOutPoint,
    OutPointMismatch,
    TxCoreHashMismatch,
    SpendBeforeConfirmation,
    TemplateHashMismatch,
    WitnessTemplateMismatch,
    InvalidAbsoluteTimelock,
    InvalidRelativeTimelock,
    InvalidHtlcTimeout,
    TimelockOverflow,
    TimelockNotSatisfied,
    InvalidMultisigThreshold,
    DuplicateMultisigPubkeyHash,
    InvalidMultisigWitnessCount,
    SignerIndexOutOfBounds,
    NonMonotonicSignerIndex,
    InvalidPreimageLength,
    InvalidHashlockPreimage,
    PubkeyHashMismatch,
    InvalidSignatureLength,
    InvalidSignature,
    ZeroValueOutput,
    ArithmeticOverflow,
    SupplyCapExceeded,
    SubsidyExceedsSchedule,
    InflationDetected,
    CorruptedSecretKeyRoot,
    SlhDsa(SlhDsaError),
}

/// Builds the 50-byte chain-bound FIPS 205 context `"PQR-L1-SIGHASH-V2:" || chain_id`.
pub fn chain_bound_context(chain_id: &Hash32) -> [u8; 50] {
    let mut ctx = [0u8; 50];
    ctx[..18].copy_from_slice(DOMAIN_CTX_V2_PREFIX);
    ctx[18..50].copy_from_slice(chain_id);
    ctx
}

/// Computes `SHA-256("PQR-L1-INPUT-AMOUNTS-V2" || amount_0 || ... || amount_{m-1})`.
pub fn hash_all_input_amounts(spent_utxos: &[SpentUtxo]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_SHA_AMOUNTS);
    h.update(&(spent_utxos.len() as u64).to_be_bytes());
    for u in spent_utxos {
        h.update(&u.amount_atoms.to_be_bytes());
    }
    h.finalize()
}

/// Computes `SHA-256("PQR-L1-INPUT-TEMPLATES-V2" || tpl_hash_0 || ... || tpl_hash_{m-1})`.
pub fn hash_all_input_templates(spent_utxos: &[SpentUtxo]) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_SHA_TEMPLATES);
    h.update(&(spent_utxos.len() as u64).to_be_bytes());
    for u in spent_utxos {
        h.update(&u.template_hash);
    }
    h.finalize()
}

/// Taproot-style v2 sighash committing to `chain_id`, `tx_core_hash`, all spent input
/// amounts (`sha_amounts`), all spent input template hashes (`sha_templates`), the spent
/// input's metadata, spend branch tag, and optional multisig `signer_index`.
#[allow(clippy::too_many_arguments)]
pub fn sighash_v2(
    chain_id: &Hash32,
    tx_core_hash: &Hash32,
    sha_amounts: &Hash32,
    sha_templates: &Hash32,
    input_index: u32,
    prevout: &OutPoint,
    spent_amount_atoms: Amount,
    template_hash: &Hash32,
    branch_tag: u8,
    signer_index: Option<u8>,
) -> Hash32 {
    let mut h = Sha256::new();
    h.update(DOMAIN_SIGHASH_V2);
    h.update(chain_id);
    h.update(tx_core_hash);
    h.update(sha_amounts);
    h.update(sha_templates);
    h.update(&input_index.to_be_bytes());
    h.update(&prevout.txid);
    h.update(&prevout.vout.to_be_bytes());
    h.update(&spent_amount_atoms.to_be_bytes());
    h.update(template_hash);
    h.update(&[branch_tag]);
    match signer_index {
        Some(idx) => h.update(&[1u8, idx]),
        None => h.update(&[0u8, 0u8]),
    }
    h.finalize()
}

/// Hardened template validation rejecting zero timelocks on CLTV, CSV, and HTLC templates.
pub fn validate_template_hardened(tpl: &SpendTemplate) -> Result<(), HardenedError> {
    match tpl {
        SpendTemplate::P2Pqh { .. } => Ok(()),
        SpendTemplate::P2PqhCltv { unlock_height, .. } => {
            if *unlock_height < 1 {
                return Err(HardenedError::InvalidAbsoluteTimelock);
            }
            Ok(())
        }
        SpendTemplate::P2PqhCsv {
            relative_blocks, ..
        } => {
            if *relative_blocks < 1 {
                return Err(HardenedError::InvalidRelativeTimelock);
            }
            Ok(())
        }
        SpendTemplate::HtlcOrMultisig {
            timeout_height,
            threshold_k,
            fallback_pubkey_hashes,
            ..
        } => {
            if *timeout_height < 1 {
                return Err(HardenedError::InvalidHtlcTimeout);
            }
            let n = fallback_pubkey_hashes.len();
            if n == 0 || n > MAX_MULTISIG_SIGNERS {
                return Err(HardenedError::InvalidMultisigThreshold);
            }
            let k = *threshold_k as usize;
            if k == 0 || k > n {
                return Err(HardenedError::InvalidMultisigThreshold);
            }
            for i in 0..n {
                for j in (i + 1)..n {
                    if fallback_pubkey_hashes[i] == fallback_pubkey_hashes[j] {
                        return Err(HardenedError::DuplicateMultisigPubkeyHash);
                    }
                }
            }
            Ok(())
        }
    }
}

/// Hardened FIPS 205 pure-mode signer that verifies the produced signature against `sk.public_key()`
/// (equivalent to checking `ct_eq(&top_root, &sk.pk_root)` at the end of signing) before
/// returning bytes, catching corrupted `SecretKey.pk_root` and transient signing faults.
pub fn slh_sign_checked(
    msg: &[u8],
    ctx: &[u8],
    sk: &SecretKey,
    addrnd: Option<[u8; N]>,
) -> Result<[u8; SIG_BYTES], HardenedError> {
    if ctx.len() > MAX_CTX_BYTES {
        return Err(HardenedError::SlhDsa(SlhDsaError::ContextTooLong));
    }
    let sig = slh_sign_with_randomness(msg, ctx, sk, addrnd).map_err(HardenedError::SlhDsa)?;
    if !slh_verify(msg, &sig, ctx, &sk.public_key()) {
        return Err(HardenedError::CorruptedSecretKeyRoot);
    }
    Ok(sig)
}

fn verify_single_sig_hardened(
    expected_pkh: &Hash32,
    pubkey: &PublicKey,
    signature: &[u8],
    digest: &Hash32,
    ctx: &[u8],
) -> Result<(), HardenedError> {
    if !ct_eq(&pubkey_hash(pubkey), expected_pkh) {
        return Err(HardenedError::PubkeyHashMismatch);
    }
    if signature.len() != SIG_BYTES {
        return Err(HardenedError::InvalidSignatureLength);
    }
    if !slh_verify(digest, signature, ctx, pubkey) {
        return Err(HardenedError::InvalidSignature);
    }
    Ok(())
}

/// Verifies one transaction input under hardened consensus rules.
/// Recomputes `tx_core.txid()` and checks `tx_core_hash` equality unconditionally.
#[allow(clippy::too_many_arguments)]
pub fn verify_input_spend_hardened(
    chain_id: &Hash32,
    tx_core: &TxCore,
    tx_core_hash: &Hash32,
    sha_amounts: &Hash32,
    sha_templates: &Hash32,
    input_index: u32,
    utxo: &SpentUtxo,
    witness: &InputWitness,
    spend_height: BlockHeight,
) -> Result<(), HardenedError> {
    if tx_core.version != TX_VERSION_V1 {
        return Err(HardenedError::UnsupportedVersion);
    }
    let computed_txid = tx_core.txid();
    if !ct_eq(tx_core_hash, &computed_txid) {
        return Err(HardenedError::TxCoreHashMismatch);
    }
    let input_core = tx_core
        .inputs
        .get(input_index as usize)
        .ok_or(HardenedError::InputWitnessCountMismatch)?;
    if utxo.outpoint != input_core.prevout {
        return Err(HardenedError::OutPointMismatch);
    }
    if spend_height < utxo.confirm_height {
        return Err(HardenedError::SpendBeforeConfirmation);
    }
    if tx_core.lock_time > spend_height {
        return Err(HardenedError::TimelockNotSatisfied);
    }

    validate_template_hardened(&utxo.template)?;
    let computed_template_hash = utxo.template.template_hash();
    if !ct_eq(&computed_template_hash, &utxo.template_hash) {
        return Err(HardenedError::TemplateHashMismatch);
    }

    let ctx = chain_bound_context(chain_id);

    match (&utxo.template, witness) {
        (
            SpendTemplate::P2Pqh { pubkey_hash: pkh },
            InputWitness::P2Pqh { pubkey, signature },
        ) => {
            let digest = sighash_v2(
                chain_id,
                &computed_txid,
                sha_amounts,
                sha_templates,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH,
                None,
            );
            verify_single_sig_hardened(pkh, pubkey, signature, &digest, &ctx)
        }
        (
            SpendTemplate::P2PqhCltv {
                pubkey_hash: pkh,
                unlock_height,
            },
            InputWitness::P2PqhCltv { pubkey, signature },
        ) => {
            if spend_height < *unlock_height || tx_core.lock_time < *unlock_height {
                return Err(HardenedError::TimelockNotSatisfied);
            }
            let digest = sighash_v2(
                chain_id,
                &computed_txid,
                sha_amounts,
                sha_templates,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH_CLTV,
                None,
            );
            verify_single_sig_hardened(pkh, pubkey, signature, &digest, &ctx)
        }
        (
            SpendTemplate::P2PqhCsv {
                pubkey_hash: pkh,
                relative_blocks,
            },
            InputWitness::P2PqhCsv { pubkey, signature },
        ) => {
            let unlock_height = utxo
                .confirm_height
                .checked_add(*relative_blocks)
                .ok_or(HardenedError::TimelockOverflow)?;
            if spend_height < unlock_height || input_core.sequence < *relative_blocks {
                return Err(HardenedError::TimelockNotSatisfied);
            }
            let digest = sighash_v2(
                chain_id,
                &computed_txid,
                sha_amounts,
                sha_templates,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_P2PQH_CSV,
                None,
            );
            verify_single_sig_hardened(pkh, pubkey, signature, &digest, &ctx)
        }
        (
            SpendTemplate::HtlcOrMultisig {
                hash_lock,
                receiver_pubkey_hash,
                ..
            },
            InputWitness::HtlcHashlock {
                preimage,
                receiver_pubkey,
                signature,
            },
        ) => {
            if preimage.len() != HTLC_PREIMAGE_BYTES {
                return Err(HardenedError::InvalidPreimageLength);
            }
            if !ct_eq(&sha256(preimage), hash_lock) {
                return Err(HardenedError::InvalidHashlockPreimage);
            }
            let digest = sighash_v2(
                chain_id,
                &computed_txid,
                sha_amounts,
                sha_templates,
                input_index,
                &input_core.prevout,
                utxo.amount_atoms,
                &utxo.template_hash,
                BRANCH_HTLC_HASHLOCK,
                None,
            );
            verify_single_sig_hardened(receiver_pubkey_hash, receiver_pubkey, signature, &digest, &ctx)
        }
        (
            SpendTemplate::HtlcOrMultisig {
                timeout_height,
                threshold_k,
                fallback_pubkey_hashes,
                ..
            },
            InputWitness::HtlcTimeoutMultisig { signers },
        ) => {
            if *timeout_height <= utxo.confirm_height {
                return Err(HardenedError::InvalidHtlcTimeout);
            }
            if spend_height < *timeout_height || tx_core.lock_time < *timeout_height {
                return Err(HardenedError::TimelockNotSatisfied);
            }
            if signers.len() != *threshold_k as usize {
                return Err(HardenedError::InvalidMultisigWitnessCount);
            }
            let mut prev_idx: Option<u8> = None;
            for sw in signers {
                if (sw.signer_index as usize) >= fallback_pubkey_hashes.len() {
                    return Err(HardenedError::SignerIndexOutOfBounds);
                }
                if let Some(prev) = prev_idx {
                    if sw.signer_index <= prev {
                        return Err(HardenedError::NonMonotonicSignerIndex);
                    }
                }
                prev_idx = Some(sw.signer_index);
                let expected_pkh = &fallback_pubkey_hashes[sw.signer_index as usize];
                if !ct_eq(&pubkey_hash(&sw.pubkey), expected_pkh) {
                    return Err(HardenedError::PubkeyHashMismatch);
                }
                if sw.signature.len() != SIG_BYTES {
                    return Err(HardenedError::InvalidSignatureLength);
                }
            }
            for sw in signers {
                let digest = sighash_v2(
                    chain_id,
                    &computed_txid,
                    sha_amounts,
                    sha_templates,
                    input_index,
                    &input_core.prevout,
                    utxo.amount_atoms,
                    &utxo.template_hash,
                    BRANCH_HTLC_TIMEOUT_MULTISIG,
                    Some(sw.signer_index),
                );
                if !slh_verify(&digest, &sw.signature, &ctx, &sw.pubkey) {
                    return Err(HardenedError::InvalidSignature);
                }
            }
            Ok(())
        }
        _ => Err(HardenedError::WitnessTemplateMismatch),
    }
}

fn check_outputs_nonzero_and_sum(outputs: &[TxOutput]) -> Result<Amount, HardenedError> {
    if outputs.is_empty() {
        return Err(HardenedError::EmptyTransaction);
    }
    let mut total: Amount = 0;
    for out in outputs {
        if out.amount_atoms == 0 {
            return Err(HardenedError::ZeroValueOutput);
        }
        total = total
            .checked_add(out.amount_atoms)
            .ok_or(HardenedError::ArithmeticOverflow)?;
    }
    if total > MAX_SUPPLY_ATOMS {
        return Err(HardenedError::SupplyCapExceeded);
    }
    Ok(total)
}

/// Validates a non-coinbase L1 transaction (`subsidy == 0` unconditionally).
pub fn verify_regular_transaction(
    chain_id: &Hash32,
    tx_core: &TxCore,
    tx_witness: &TxWitness,
    spent_utxos: &[SpentUtxo],
    spend_height: BlockHeight,
) -> Result<ConservationSummary, HardenedError> {
    if tx_core.version != TX_VERSION_V1 {
        return Err(HardenedError::UnsupportedVersion);
    }
    if tx_core.inputs.is_empty() || tx_core.outputs.is_empty() {
        return Err(HardenedError::EmptyTransaction);
    }
    if tx_core.inputs.len() != spent_utxos.len()
        || tx_core.inputs.len() != tx_witness.input_witnesses.len()
        || tx_core.inputs.len() > u32::MAX as usize
    {
        return Err(HardenedError::InputWitnessCountMismatch);
    }
    for i in 0..tx_core.inputs.len() {
        for j in (i + 1)..tx_core.inputs.len() {
            if tx_core.inputs[i].prevout == tx_core.inputs[j].prevout {
                return Err(HardenedError::DuplicateInputOutPoint);
            }
        }
    }

    let mut total_inputs: Amount = 0;
    for u in spent_utxos {
        total_inputs = total_inputs
            .checked_add(u.amount_atoms)
            .ok_or(HardenedError::ArithmeticOverflow)?;
    }
    if total_inputs > MAX_SUPPLY_ATOMS {
        return Err(HardenedError::SupplyCapExceeded);
    }

    let total_outputs = check_outputs_nonzero_and_sum(&tx_core.outputs)?;
    if total_outputs > total_inputs {
        return Err(HardenedError::InflationDetected);
    }

    let tx_core_hash = tx_core.txid();
    let sha_amounts = hash_all_input_amounts(spent_utxos);
    let sha_templates = hash_all_input_templates(spent_utxos);

    for (idx, (utxo, witness)) in spent_utxos
        .iter()
        .zip(tx_witness.input_witnesses.iter())
        .enumerate()
    {
        verify_input_spend_hardened(
            chain_id,
            tx_core,
            &tx_core_hash,
            &sha_amounts,
            &sha_templates,
            idx as u32,
            utxo,
            witness,
            spend_height,
        )?;
    }

    Ok(ConservationSummary {
        total_inputs,
        subsidy: 0,
        total_outputs,
        fee_atoms: total_inputs - total_outputs,
    })
}

/// Validates the single coinbase transaction per block (0 inputs, outputs bounded by
/// `core_types::emission::block_subsidy(block_height) + block_fees <= MAX_SUPPLY_CAP`).
pub fn verify_coinbase_transaction(
    tx_core: &TxCore,
    block_height: BlockHeight,
    claimed_subsidy: Amount,
    block_fees: Amount,
) -> Result<ConservationSummary, HardenedError> {
    if tx_core.version != TX_VERSION_V1 {
        return Err(HardenedError::UnsupportedVersion);
    }
    if !tx_core.inputs.is_empty() {
        return Err(HardenedError::NonEmptyCoinbaseInputs);
    }
    let allowed_subsidy = block_subsidy(block_height);
    if claimed_subsidy > allowed_subsidy {
        return Err(HardenedError::SubsidyExceedsSchedule);
    }
    let available = claimed_subsidy
        .checked_add(block_fees)
        .ok_or(HardenedError::ArithmeticOverflow)?;
    if available > MAX_SUPPLY_CAP {
        return Err(HardenedError::SupplyCapExceeded);
    }
    let total_outputs = check_outputs_nonzero_and_sum(&tx_core.outputs)?;
    if total_outputs > available {
        return Err(HardenedError::InflationDetected);
    }
    Ok(ConservationSummary {
        total_inputs: block_fees,
        subsidy: claimed_subsidy,
        total_outputs,
        fee_atoms: available - total_outputs,
    })
}
