//! Hardened reference verifier for the four fixed RFC-003 L1 spend templates:
//! - `0x01 P2PQH`
//! - `0x02 P2PQH_CLTV`
//! - `0x03 P2PQH_CSV`
//! - `0x04 HTLC_OR_MULTISIG` (explicit `mode` byte + explicit witness `branch_tag` byte)

use std::collections::BTreeSet;

use crate::merkle::{verify_keyset_proof, PubKey, MAX_MULTISIG_N};
use crate::sha256::{ct_eq32, sha256_domain, Digest};
use crate::sig_guards::FIPS205_SLH_DSA_SHA2_128S_SIG_LEN;

pub const TEMPLATE_P2PQH: u8 = 0x01;
pub const TEMPLATE_P2PQH_CLTV: u8 = 0x02;
pub const TEMPLATE_P2PQH_CSV: u8 = 0x03;
pub const TEMPLATE_HTLC_OR_MULTISIG: u8 = 0x04;

pub const DOMAIN_PKH: &[u8] = b"PQR_PKH_V1";
pub const DOMAIN_HTLC_PREIMAGE: &[u8] = b"PQR_HTLC_PREIMAGE_V1";
pub const DOMAIN_SIGHASH: &[u8] = b"PQR_SIGHASH_V1";
pub const ZERO_DIGEST: Digest = [0u8; 32];

/// Computes the 32-byte domain-separated public key hash `SHA256("PQR_PKH_V1" || pk)`.
pub fn pk_hash(pk: &PubKey) -> Digest {
    sha256_domain(DOMAIN_PKH, &[pk])
}

/// Computes the 32-byte domain-separated HTLC hashlock `SHA256("PQR_HTLC_PREIMAGE_V1" || preimage)`.
pub fn htlc_hashlock(preimage: &[u8; 32]) -> Digest {
    sha256_domain(DOMAIN_HTLC_PREIMAGE, &[preimage])
}

/// Computes the domain-separated signature hash binding `(txid, input_index, template_id, branch_tag)`.
pub fn compute_sighash(txid: &Digest, input_index: u32, template_id: u8, branch_tag: u8) -> Digest {
    sha256_domain(
        DOMAIN_SIGHASH,
        &[
            txid,
            &input_index.to_le_bytes(),
            &[template_id],
            &[branch_tag],
        ],
    )
}

/// Mode byte for template `0x04 HTLC_OR_MULTISIG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HtlcOrMultisigMode {
    MultisigOnly = 0x00,
    Htlc = 0x01,
}

/// Explicit witness branch selector for template `0x04 HTLC_OR_MULTISIG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BranchTag {
    ClaimOrMultisig = 0x01,
    HtlcTimeoutRefund = 0x02,
}

/// Consensus context for evaluating a single UTXO spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpendContext {
    pub txid: Digest,
    pub input_index: u32,
    /// Block height in which the spent UTXO was created.
    pub utxo_height: u64,
    /// Block height of the block including the spending transaction.
    pub spend_height: u64,
}

/// Fixed-schema UTXO commitment payload for the four ossified RFC-003 templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateCommitment {
    P2pqh {
        pk_hash: Digest,
    },
    P2pqhCltv {
        pk_hash: Digest,
        unlock_height: u64,
    },
    P2pqhCsv {
        pk_hash: Digest,
        rel_blocks: u32,
    },
    HtlcOrMultisig {
        mode: HtlcOrMultisigMode,
        k: u8,
        n: u8,
        claim_root: Digest,
        hashlock: Digest,
        refund_pk_hash: Digest,
        timeout_height: u64,
    },
}

/// One signer tuple in a `ClaimOrMultisig` witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultisigTuple {
    pub leaf_index: u8,
    pub pk: PubKey,
    pub proof: Vec<Digest>,
    pub sig: Vec<u8>,
}

/// Explicit witness payload corresponding to each spend template and branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateWitness {
    SingleKey {
        pk: PubKey,
        sig: Vec<u8>,
    },
    ClaimOrMultisig {
        preimage: Option<[u8; 32]>,
        tuples: Vec<MultisigTuple>,
    },
    HtlcTimeoutRefund {
        refund_pk: PubKey,
        refund_sig: Vec<u8>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendError {
    TemplateWitnessMismatch,
    MalformedCommitment,
    InvalidBranchForMode,
    CltvNotReached,
    SpendBeforeCreation,
    TimelockOverflow,
    CsvNotReached,
    TimeoutNotReached,
    UnexpectedPreimage,
    MissingPreimage,
    InvalidPreimage,
    InvalidTupleCount,
    NonCanonicalOrDuplicateLeafIndex,
    DuplicatePubKey,
    InvalidMerkleProof,
    InvalidPubKeyHash,
    InvalidSignatureLength,
    InvalidSignature,
}

/// Signature verification interface (production L1 uses NIST FIPS 205 `SLH-DSA-SHA2-128s`).
pub trait SignatureVerifier {
    fn verify(&self, pk: &PubKey, sighash: &Digest, sig: &[u8]) -> bool;
}

/// Deterministic, exact-length (`7,856 B`) test verifier for spend-template logic tests.
/// Production L1 consensus replaces this verifier with NIST FIPS 205 `SLH-DSA-SHA2-128s`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicFipsSizedTestVerifier;

impl DeterministicFipsSizedTestVerifier {
    pub fn sign(pk: &PubKey, sighash: &Digest) -> Vec<u8> {
        let tag = sha256_domain(b"PQR_TEST_SIG_V1", &[pk, sighash]);
        let mut sig = vec![0u8; FIPS205_SLH_DSA_SHA2_128S_SIG_LEN];
        sig[..32].copy_from_slice(&tag);
        sig
    }
}

impl SignatureVerifier for DeterministicFipsSizedTestVerifier {
    fn verify(&self, pk: &PubKey, sighash: &Digest, sig: &[u8]) -> bool {
        if sig.len() != FIPS205_SLH_DSA_SHA2_128S_SIG_LEN {
            return false;
        }
        let expected = sha256_domain(b"PQR_TEST_SIG_V1", &[pk, sighash]);
        let mut actual = [0u8; 32];
        actual.copy_from_slice(&sig[..32]);
        ct_eq32(&actual, &expected)
    }
}

fn verify_single_key<V: SignatureVerifier>(
    expected_pkh: &Digest,
    pk: &PubKey,
    sig: &[u8],
    sighash: &Digest,
    verifier: &V,
) -> Result<(), SpendError> {
    if !ct_eq32(&pk_hash(pk), expected_pkh) {
        return Err(SpendError::InvalidPubKeyHash);
    }
    if sig.len() != FIPS205_SLH_DSA_SHA2_128S_SIG_LEN {
        return Err(SpendError::InvalidSignatureLength);
    }
    if !verifier.verify(pk, sighash, sig) {
        return Err(SpendError::InvalidSignature);
    }
    Ok(())
}

/// Validates a spend against any of the four ossified RFC-003 L1 templates.
pub fn verify_spend<V: SignatureVerifier>(
    commitment: &TemplateCommitment,
    witness: &TemplateWitness,
    ctx: &SpendContext,
    verifier: &V,
) -> Result<(), SpendError> {
    match commitment {
        TemplateCommitment::P2pqh { pk_hash: pkh } => {
            let TemplateWitness::SingleKey { pk, sig } = witness else {
                return Err(SpendError::TemplateWitnessMismatch);
            };
            let sh = compute_sighash(&ctx.txid, ctx.input_index, TEMPLATE_P2PQH, 0x00);
            verify_single_key(pkh, pk, sig, &sh, verifier)
        }

        TemplateCommitment::P2pqhCltv {
            pk_hash: pkh,
            unlock_height,
        } => {
            let TemplateWitness::SingleKey { pk, sig } = witness else {
                return Err(SpendError::TemplateWitnessMismatch);
            };
            if ctx.spend_height < *unlock_height {
                return Err(SpendError::CltvNotReached);
            }
            let sh = compute_sighash(&ctx.txid, ctx.input_index, TEMPLATE_P2PQH_CLTV, 0x00);
            verify_single_key(pkh, pk, sig, &sh, verifier)
        }

        TemplateCommitment::P2pqhCsv {
            pk_hash: pkh,
            rel_blocks,
        } => {
            let TemplateWitness::SingleKey { pk, sig } = witness else {
                return Err(SpendError::TemplateWitnessMismatch);
            };
            if ctx.spend_height < ctx.utxo_height {
                return Err(SpendError::SpendBeforeCreation);
            }
            let unlock_height = ctx
                .utxo_height
                .checked_add(*rel_blocks as u64)
                .ok_or(SpendError::TimelockOverflow)?;
            if ctx.spend_height < unlock_height {
                return Err(SpendError::CsvNotReached);
            }
            let sh = compute_sighash(&ctx.txid, ctx.input_index, TEMPLATE_P2PQH_CSV, 0x00);
            verify_single_key(pkh, pk, sig, &sh, verifier)
        }

        TemplateCommitment::HtlcOrMultisig {
            mode,
            k,
            n,
            claim_root,
            hashlock,
            refund_pk_hash,
            timeout_height,
        } => {
            if *k == 0 || *k > *n || *n > MAX_MULTISIG_N {
                return Err(SpendError::MalformedCommitment);
            }
            match mode {
                HtlcOrMultisigMode::MultisigOnly => {
                    if *hashlock != ZERO_DIGEST
                        || *refund_pk_hash != ZERO_DIGEST
                        || *timeout_height != 0
                    {
                        return Err(SpendError::MalformedCommitment);
                    }
                }
                HtlcOrMultisigMode::Htlc => {
                    if *hashlock == ZERO_DIGEST
                        || *refund_pk_hash == ZERO_DIGEST
                        || *timeout_height == 0
                    {
                        return Err(SpendError::MalformedCommitment);
                    }
                }
            }

            match witness {
                TemplateWitness::ClaimOrMultisig { preimage, tuples } => {
                    match mode {
                        HtlcOrMultisigMode::MultisigOnly => {
                            if preimage.is_some() {
                                return Err(SpendError::UnexpectedPreimage);
                            }
                        }
                        HtlcOrMultisigMode::Htlc => {
                            let Some(pre) = preimage else {
                                return Err(SpendError::MissingPreimage);
                            };
                            if !ct_eq32(&htlc_hashlock(pre), hashlock) {
                                return Err(SpendError::InvalidPreimage);
                            }
                        }
                    }

                    if tuples.len() != *k as usize {
                        return Err(SpendError::InvalidTupleCount);
                    }

                    let sh = compute_sighash(
                        &ctx.txid,
                        ctx.input_index,
                        TEMPLATE_HTLC_OR_MULTISIG,
                        BranchTag::ClaimOrMultisig as u8,
                    );

                    let mut prev_leaf: Option<u8> = None;
                    let mut seen_pks: BTreeSet<PubKey> = BTreeSet::new();

                    for tuple in tuples {
                        if tuple.leaf_index >= *n {
                            return Err(SpendError::NonCanonicalOrDuplicateLeafIndex);
                        }
                        if let Some(prev) = prev_leaf {
                            if tuple.leaf_index <= prev {
                                return Err(SpendError::NonCanonicalOrDuplicateLeafIndex);
                            }
                        }
                        prev_leaf = Some(tuple.leaf_index);

                        if !seen_pks.insert(tuple.pk) {
                            return Err(SpendError::DuplicatePubKey);
                        }

                        if !verify_keyset_proof(
                            *k,
                            *n,
                            tuple.leaf_index,
                            &tuple.pk,
                            &tuple.proof,
                            claim_root,
                        ) {
                            return Err(SpendError::InvalidMerkleProof);
                        }

                        if tuple.sig.len() != FIPS205_SLH_DSA_SHA2_128S_SIG_LEN {
                            return Err(SpendError::InvalidSignatureLength);
                        }
                        if !verifier.verify(&tuple.pk, &sh, &tuple.sig) {
                            return Err(SpendError::InvalidSignature);
                        }
                    }
                    Ok(())
                }

                TemplateWitness::HtlcTimeoutRefund {
                    refund_pk,
                    refund_sig,
                } => {
                    if *mode != HtlcOrMultisigMode::Htlc {
                        return Err(SpendError::InvalidBranchForMode);
                    }
                    if ctx.spend_height < *timeout_height {
                        return Err(SpendError::TimeoutNotReached);
                    }
                    let sh = compute_sighash(
                        &ctx.txid,
                        ctx.input_index,
                        TEMPLATE_HTLC_OR_MULTISIG,
                        BranchTag::HtlcTimeoutRefund as u8,
                    );
                    verify_single_key(refund_pk_hash, refund_pk, refund_sig, &sh, verifier)
                }

                TemplateWitness::SingleKey { .. } => Err(SpendError::TemplateWitnessMismatch),
            }
        }
    }
}
