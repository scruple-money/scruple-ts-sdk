//! SIP-0002 v1.1 NIST FIPS-204 ML-DSA-65 guardian quorum attestation verification
//! and 1,024-leaf privacy subtree Merkle path reconstruction.
//!
//! Hardened per audit findings H3 & H4:
//! - `verify_and_extract_subtree_path` REQUIRES a verified `attested_root` (never optional)
//! - `verify_mint_response` and `verify_swap_response` strictly reject zero-output responses
//!   (`expected_leaf_count == 0` or `leaf_indices.is_empty()`) so quorum checks can never be bypassed
//! - All epoch verifiers support monotonic `min_epoch_id` / `min_epoch_timestamp` freshness checks

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use scruple_cash_core::{
    compute_federation_id, compute_mint_quote_attestation_digest_for, epoch_attestation_digest,
    merkle_leaf_hash, merkle_node_hash, validate_bft_quorum_numbers, validate_federation_quorum,
    validate_guardian_descriptors, FederationInfo, GuardianSignature, Hash32, MerklePath,
    MerkleRootResponse, MerkleSubtreeResponse, MintQuote, MintResponse, SwapResponse,
    MLDSA65_BFT_CONTEXT, TREE_DEPTH,
};

pub fn mldsa65_keygen() -> Result<(Vec<u8>, Vec<u8>), String> {
    let (pk, sk) = ml_dsa_65::try_keygen().map_err(|e| format!("ML-DSA-65 keygen failed: {e}"))?;
    Ok((pk.into_bytes().to_vec(), sk.into_bytes().to_vec()))
}

pub fn mldsa65_sign(sk_bytes: &[u8], msg: &[u8], context: &[u8]) -> Result<Vec<u8>, String> {
    let sk_arr = <[u8; ml_dsa_65::SK_LEN]>::try_from(sk_bytes)
        .map_err(|_| format!("invalid ML-DSA-65 secret key length {}", sk_bytes.len()))?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| format!("invalid ML-DSA-65 secret key: {e}"))?;
    let sig = sk
        .try_sign(msg, context)
        .map_err(|e| format!("ML-DSA-65 signing failed: {e}"))?;
    Ok(sig.to_vec())
}

pub fn verify_mldsa65_sig(pk_bytes: &[u8], digest: &[u8], sig_bytes: &[u8]) -> bool {
    let Ok(pk_arr) = <[u8; ml_dsa_65::PK_LEN]>::try_from(pk_bytes) else {
        return false;
    };
    let Ok(sig_arr) = <[u8; ml_dsa_65::SIG_LEN]>::try_from(sig_bytes) else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_arr) else {
        return false;
    };
    pk.verify(digest, &sig_arr, MLDSA65_BFT_CONTEXT)
}

pub fn verify_federation_info(info: &FederationInfo) -> Result<(), String> {
    validate_federation_quorum(
        info.custody.mode,
        info.custody.threshold,
        info.custody.guardians_total,
    )
    .map_err(|e| e.to_string())?;
    if info.custody.guardians.len() != info.custody.guardians_total as usize {
        return Err(format!(
            "guardian list length {} != guardians_total {}",
            info.custody.guardians.len(),
            info.custody.guardians_total
        ));
    }
    validate_guardian_descriptors(&info.custody.guardians).map_err(|e| e.to_string())?;
    let computed = compute_federation_id(
        info.custody.threshold,
        info.custody.guardians_total,
        info.suite_id,
        &info.custody.guardians,
    )
    .map_err(|e| e.to_string())?;
    if computed != info.federation_id {
        return Err(format!(
            "federation_id mismatch: declared {}, computed {}",
            hex::encode(info.federation_id),
            hex::encode(computed)
        ));
    }
    for g in &info.custody.guardians {
        if g.mldsa65_pk.len() != ml_dsa_65::PK_LEN {
            return Err(format!(
                "guardian {} has invalid ML-DSA-65 pubkey length {}",
                g.guardian_id,
                g.mldsa65_pk.len()
            ));
        }
    }
    Ok(())
}

fn verify_quorum_digest_sigs(
    info: &FederationInfo,
    digest: &Hash32,
    sigs: &[GuardianSignature],
    context_label: &str,
) -> Result<(), String> {
    verify_federation_info(info)?;
    let n_listed = u8::try_from(info.custody.guardians.len())
        .map_err(|_| "guardian descriptor count overflows u8".to_string())?;
    if n_listed != info.custody.guardians_total {
        return Err(format!(
            "guardian list length {n_listed} != guardians_total {}",
            info.custody.guardians_total
        ));
    }
    validate_bft_quorum_numbers(info.custody.threshold, info.custody.guardians_total)
        .map_err(|e| e.to_string())?;

    let max_sigs = info.custody.guardians_total as usize;
    if sigs.len() > max_sigs {
        return Err(format!(
            "{context_label} guardian signature count {} exceeds guardians_total {max_sigs}",
            sigs.len()
        ));
    }

    let threshold = info.custody.threshold as usize;
    let mut valid_signers = Vec::with_capacity(threshold);
    for s in sigs {
        if valid_signers.contains(&s.guardian_id) {
            continue;
        }
        if let Some(desc) = info
            .custody
            .guardians
            .iter()
            .find(|g| g.guardian_id == s.guardian_id)
        {
            if verify_mldsa65_sig(&desc.mldsa65_pk, digest, &s.signature) {
                valid_signers.push(s.guardian_id);
                if valid_signers.len() >= threshold {
                    return Ok(());
                }
            }
        }
    }
    Err(format!(
        "{context_label} has {} valid ML-DSA-65 guardian signatures < threshold {}",
        valid_signers.len(),
        info.custody.threshold
    ))
}

fn check_epoch_monotonicity(
    epoch_id: u64,
    epoch_timestamp: u64,
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<(), String> {
    if let Some(min_id) = min_epoch_id {
        if epoch_id < min_id {
            return Err(format!(
                "stale epoch_id {epoch_id} < minimum expected {min_id}"
            ));
        }
    }
    if let Some(min_ts) = min_epoch_timestamp {
        if epoch_timestamp < min_ts {
            return Err(format!(
                "stale epoch_timestamp {epoch_timestamp} < minimum expected {min_ts}"
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn verify_quorum_epoch_attestation(
    info: &FederationInfo,
    epoch_id: u64,
    epoch_timestamp: u64,
    tree_id: u32,
    leaf_count: u32,
    anchor_root: &Hash32,
    sigs: &[GuardianSignature],
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<(), String> {
    check_epoch_monotonicity(epoch_id, epoch_timestamp, min_epoch_id, min_epoch_timestamp)?;
    let digest = epoch_attestation_digest(
        &info.federation_id,
        epoch_id,
        epoch_timestamp,
        tree_id,
        leaf_count,
        anchor_root,
    );
    verify_quorum_digest_sigs(info, &digest, sigs, "epoch attestation")
}

pub fn verify_mint_quote_sigs(info: &FederationInfo, quote: &MintQuote) -> Result<(), String> {
    let digest = compute_mint_quote_attestation_digest_for(
        &info.federation_id,
        &quote.quote_id,
        &quote.address,
        quote.amount_grains,
        quote.expiry_unix,
        quote.claim_pubkey.as_ref(),
    );
    verify_quorum_digest_sigs(
        info,
        &digest,
        &quote.guardian_sigs,
        &format!("mint quote {}", quote.quote_id),
    )
}

pub fn verify_merkle_root_response(
    info: &FederationInfo,
    resp: &MerkleRootResponse,
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<(), String> {
    verify_quorum_epoch_attestation(
        info,
        resp.epoch_id,
        resp.epoch_timestamp,
        resp.tree_id,
        resp.leaf_count,
        &resp.anchor_root,
        &resp.guardian_sigs,
        min_epoch_id,
        min_epoch_timestamp,
    )
}

pub fn verify_mint_response(
    info: &FederationInfo,
    resp: &MintResponse,
    expected_leaf_count: usize,
    expected_quote_id: Option<&str>,
    expected_tree_id: Option<u32>,
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<(), String> {
    if expected_leaf_count == 0 {
        return Err("mint response expected_leaf_count must be >= 1".into());
    }
    if let Some(qid) = expected_quote_id {
        if resp.quote_id != qid {
            return Err(format!(
                "mint response quote_id {:?} != expected {:?}",
                resp.quote_id, qid
            ));
        }
    }
    if let Some(tid) = expected_tree_id {
        if resp.tree_id != tid {
            return Err(format!(
                "mint response tree_id {} != expected {tid}",
                resp.tree_id
            ));
        }
    }
    if resp.leaf_indices.len() != expected_leaf_count {
        return Err(format!(
            "mint response returned {} leaf_indices, expected {expected_leaf_count}",
            resp.leaf_indices.len()
        ));
    }
    let &last_idx = resp
        .leaf_indices
        .iter()
        .max()
        .ok_or("mint response contained no leaf_indices")?;
    let leaf_count = last_idx.checked_add(1).ok_or("leaf_count overflow")?;
    verify_quorum_epoch_attestation(
        info,
        resp.epoch_id,
        resp.epoch_timestamp,
        resp.tree_id,
        leaf_count,
        &resp.new_root,
        &resp.guardian_sigs,
        min_epoch_id,
        min_epoch_timestamp,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_swap_response(
    info: &FederationInfo,
    resp: &SwapResponse,
    expected_leaf_count: usize,
    expected_request_id: &str,
    expected_out_tree_id: u32,
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<(), String> {
    // H4: Never allow zero-output swap responses to bypass ML-DSA-65 quorum verification!
    if expected_leaf_count == 0 || resp.leaf_indices.is_empty() {
        return Err(
            "swap response must contain at least one output leaf to verify quorum attestation"
                .into(),
        );
    }
    if resp.request_id != expected_request_id {
        return Err(format!(
            "swap response request_id {:?} != expected {:?}",
            resp.request_id, expected_request_id
        ));
    }
    if resp.out_tree_id != expected_out_tree_id {
        return Err(format!(
            "swap response out_tree_id {} != expected {expected_out_tree_id}",
            resp.out_tree_id
        ));
    }
    if resp.leaf_indices.len() != expected_leaf_count {
        return Err(format!(
            "swap response returned {} leaf_indices, expected {expected_leaf_count}",
            resp.leaf_indices.len()
        ));
    }
    let &last_idx = resp
        .leaf_indices
        .iter()
        .max()
        .ok_or("swap response contained no leaf_indices")?;
    let leaf_count = last_idx.checked_add(1).ok_or("leaf_count overflow")?;
    verify_quorum_epoch_attestation(
        info,
        resp.epoch_id,
        resp.epoch_timestamp,
        resp.out_tree_id,
        leaf_count,
        &resp.new_root,
        &resp.guardian_sigs,
        min_epoch_id,
        min_epoch_timestamp,
    )
}

/// Strictly verify a `MerkleSubtreeResponse` against a mandatory ML-DSA-65 attested
/// `MerkleRootResponse` and extract the verified depth-28 `MerklePath` for `(leaf_index, expected_cm)`.
pub fn verify_and_extract_subtree_path(
    info: &FederationInfo,
    subtree: &MerkleSubtreeResponse,
    attested_root: &MerkleRootResponse,
    leaf_index: u32,
    expected_cm: &Hash32,
    min_epoch_id: Option<u64>,
    min_epoch_timestamp: Option<u64>,
) -> Result<MerklePath, String> {
    if (subtree.bucket_height as usize) > TREE_DEPTH {
        return Err(format!(
            "bucket_height {} > TREE_DEPTH {TREE_DEPTH}",
            subtree.bucket_height
        ));
    }
    let bucket_size = 1u32 << subtree.bucket_height;
    if subtree.leaves.len() != bucket_size as usize {
        return Err(format!(
            "subtree leaves len {} != bucket_size {bucket_size}",
            subtree.leaves.len()
        ));
    }
    let expected_upper = TREE_DEPTH - subtree.bucket_height as usize;
    if subtree.upper_siblings.len() != expected_upper {
        return Err(format!(
            "upper_siblings len {} != expected {expected_upper}",
            subtree.upper_siblings.len()
        ));
    }
    let expected_bucket = leaf_index / bucket_size;
    if expected_bucket != subtree.bucket_index {
        return Err(format!(
            "leaf_index {leaf_index} belongs to bucket {expected_bucket}, not {}",
            subtree.bucket_index
        ));
    }

    // H3: Always verify ML-DSA-65 quorum attestation on `attested_root` and strictly bind
    // tree_id, anchor_root, epoch_id, and epoch_timestamp!
    verify_merkle_root_response(info, attested_root, min_epoch_id, min_epoch_timestamp)?;
    if subtree.tree_id != attested_root.tree_id {
        return Err(format!(
            "subtree tree_id {} != attested root tree_id {}",
            subtree.tree_id, attested_root.tree_id
        ));
    }
    if attested_root.anchor_root != subtree.anchor_root {
        return Err(format!(
            "subtree anchor_root {} != attested root {}",
            hex::encode(subtree.anchor_root),
            hex::encode(attested_root.anchor_root)
        ));
    }
    let same_attestation = subtree.epoch_id == attested_root.epoch_id
        && subtree.epoch_timestamp == attested_root.epoch_timestamp
        && subtree.tree_id == attested_root.tree_id
        && subtree.guardian_sigs == attested_root.guardian_sigs;
    if !same_attestation {
        verify_quorum_epoch_attestation(
            info,
            subtree.epoch_id,
            subtree.epoch_timestamp,
            subtree.tree_id,
            attested_root.leaf_count,
            &subtree.anchor_root,
            &subtree.guardian_sigs,
            min_epoch_id,
            min_epoch_timestamp,
        )?;
    }

    let local_idx = (leaf_index % bucket_size) as usize;
    let expected_leaf_hash = merkle_leaf_hash(expected_cm);
    if subtree.leaves[local_idx] != expected_leaf_hash {
        return Err(format!(
            "leaf {leaf_index} in bucket {} does not match expected note commitment",
            subtree.bucket_index
        ));
    }

    let mut siblings = Vec::with_capacity(TREE_DEPTH);
    let mut level_nodes = subtree.leaves.clone();
    let mut cur_idx = local_idx;
    for _ in 0..subtree.bucket_height {
        siblings.push(level_nodes[cur_idx ^ 1]);
        let half = level_nodes.len() / 2;
        for i in 0..half {
            level_nodes[i] = merkle_node_hash(&level_nodes[2 * i], &level_nodes[2 * i + 1]);
        }
        level_nodes.truncate(half);
        cur_idx >>= 1;
    }
    siblings.extend_from_slice(&subtree.upper_siblings);

    let path = MerklePath { siblings };
    if !path.verify(expected_cm, leaf_index, &subtree.anchor_root) {
        return Err(
            "reconstructed depth-28 Merkle path does not verify against anchor_root".into(),
        );
    }
    Ok(path)
}
