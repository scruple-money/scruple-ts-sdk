//! `scruple-sdk-wasm` — Post-quantum WebAssembly engine for `@scruple/sdk`.
//!
//! Exports both Scruple L1 (SQIsign, BLAKE3, Bech32m, HD derivation, tx signing, FSS-RBF,
//! WalletFileEnvelope v1) and SIP-0002 eCash (Winterfell FRI STARK proving/verifying,
//! ML-DSA-65 federation attestations, Merkle subtree sync, P2PK/HTLC locks, `scashA` tokens,
//! and BIP-39 deterministic recovery hints).

mod ecash_attest;
mod l1_envelope;
mod l1_tx;

use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use bip39::{Language, Mnemonic};
use scruple_cash_core::{
    address_hash_from_pubkey, blake3_domain, blake3_hash, compute_commitment,
    compute_context_secret, compute_federation_id, compute_htlc_digest,
    compute_melt_bind_digest_with_refund, compute_mint_claim_digest,
    compute_mint_quote_attestation_digest_for, compute_note_id, compute_nullifier,
    compute_spend_digest, compute_swap_bind_digest, decrypt_recovery_hint, derive_child_seed,
    derive_hint_tag, derive_mint_claim_keypair, derive_multisig_keypair, derive_note_secret,
    encrypt_recovery_hint, epoch_attestation_digest, format_address, format_address_bech32m,
    generate_keypair_from_seed, generate_mnemonic_24, mnemonic_to_master_seed,
    multisig_address_hash, parse_address, parse_address_with_network, parse_mnemonic_24,
    sign_message, verify_merkle_path, verify_signature, CompactNote, FederationInfo, Hash32,
    HtlcLock, HtlcWitness, LockAuthorization, LockDescriptor, LockWitness, MeltRequest,
    MerkleRootResponse, MerkleSubtreeResponse, MintOutputSpec, MintQuote, MintResponse, Network,
    P2pkLock, P2pkWitness, RecoveryHintEnvelope, SwapRequest, SwapResponse, TokenV1,
    BEARER_LOCK_HASH, MLDSA65_BFT_CONTEXT, PK_LEN, SIG_LEN, TOKEN_VERSION_V1, TREE_DEPTH,
};
use scruple_cash_zk::{
    prove_swap_melt, verify_swap_melt, InputNoteWitness, OutputNoteWitness, StarkProofBytes,
    SwapMeltPublicInputs, SwapMeltWitness,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::l1_tx::{
    build_and_sign_single_sig_tx, rbf_shrink_sighash, OutPoint, Output, RbfShrinkProof,
    SingleSigInputSpec, Transaction, TxAuth, TxBump, Utxo, MAX_RBF_SHRINK_PROOFS,
};

/// Deterministic SQIsign HD account for SIP-0002 user P2PK / HTLC lock keys.
const USER_LOCK_SQISIGN_ACCOUNT: u32 = 2;

fn js_err(msg: impl ToString) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

fn decode_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("invalid {label} length (expected {N} bytes)"))
}

fn parse_network(s: &str) -> Result<Network, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!(
            "unknown network {other:?} (expected 'mainnet', 'testnet', or 'devnet')"
        )),
    }
}

fn network_str(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Devnet => "devnet",
    }
}

fn parse_u64_str(s: &str, label: &str) -> Result<u64, String> {
    s.trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid {label} u64: {s:?}"))
}

// ================================================================================================
// 1. MNEMONICS, HASHING, ADDRESSES & SQISIGN HD KEYS
// ================================================================================================

#[wasm_bindgen]
pub fn generate_mnemonic() -> Result<String, JsValue> {
    let m = generate_mnemonic_24().map_err(js_err)?;
    Ok(m.to_string())
}

#[wasm_bindgen]
pub fn validate_mnemonic(phrase: &str) -> bool {
    parse_mnemonic_24(phrase).is_ok()
}

#[derive(Serialize)]
struct SeedResult {
    master_seed_hex: String,
    entropy_hex: String,
}

#[wasm_bindgen]
pub fn mnemonic_to_seed(phrase: &str) -> Result<String, JsValue> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|e| js_err(format!("invalid BIP-39 mnemonic: {e}")))?;
    let seed = mnemonic_to_master_seed(&mnemonic, "");
    let entropy = mnemonic.to_entropy();
    serde_json::to_string(&SeedResult {
        master_seed_hex: hex::encode(*seed),
        entropy_hex: hex::encode(entropy),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn entropy_to_mnemonic(entropy_hex: &str) -> Result<String, JsValue> {
    let entropy =
        hex::decode(entropy_hex.trim()).map_err(|e| js_err(format!("invalid hex: {e}")))?;
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)
        .map_err(|e| js_err(format!("invalid entropy: {e}")))?;
    Ok(mnemonic.to_string())
}

#[wasm_bindgen]
pub fn blake3_hash_hex(data_hex: &str) -> Result<String, JsValue> {
    let bytes = hex::decode(data_hex.trim()).map_err(|e| js_err(format!("invalid hex: {e}")))?;
    Ok(hex::encode(blake3_hash(&bytes)))
}

#[wasm_bindgen]
pub fn blake3_domain_hash_hex(domain: &str, data_hex: &str) -> Result<String, JsValue> {
    let bytes = hex::decode(data_hex.trim()).map_err(|e| js_err(format!("invalid hex: {e}")))?;
    Ok(hex::encode(blake3_domain(domain.as_bytes(), &bytes)))
}

#[derive(Serialize)]
struct DerivedHdKey {
    index: u32,
    pubkey_hex: String,
    secret_key_hex: String,
    addr_hash_hex: String,
    legacy_address: String,
    mainnet_address: String,
    testnet_address: String,
    devnet_address: String,
}

fn derive_hd_key_inner(master_seed: &[u8; 64], index: u32) -> DerivedHdKey {
    let child_seed = derive_child_seed(master_seed, index);
    let (pk, sk) = generate_keypair_from_seed(child_seed);
    let hash = address_hash_from_pubkey(&pk);
    DerivedHdKey {
        index,
        pubkey_hex: hex::encode(pk),
        secret_key_hex: hex::encode(&*sk),
        addr_hash_hex: hex::encode(hash),
        legacy_address: format_address(1, &hash),
        mainnet_address: format_address_bech32m(Network::Mainnet, 1, &hash),
        testnet_address: format_address_bech32m(Network::Testnet, 1, &hash),
        devnet_address: format_address_bech32m(Network::Devnet, 1, &hash),
    }
}

#[wasm_bindgen]
pub fn derive_hd_key(master_seed_hex: &str, index: u32) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let key = derive_hd_key_inner(&seed, index);
    serde_json::to_string(&key).map_err(js_err)
}

#[wasm_bindgen]
pub fn derive_hd_keys_batch(master_seed_hex: &str, indices_json: &str) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let indices: Vec<u32> = serde_json::from_str(indices_json).map_err(js_err)?;
    let keys: Vec<DerivedHdKey> = indices
        .into_iter()
        .map(|idx| derive_hd_key_inner(&seed, idx))
        .collect();
    serde_json::to_string(&keys).map_err(js_err)
}

#[derive(Serialize)]
struct DerivedKeypair {
    pubkey_hex: String,
    secret_key_hex: String,
    addr_hash_hex: String,
}

#[wasm_bindgen]
pub fn derive_multisig_hd_key(
    master_seed_hex: &str,
    account: u32,
    index: u32,
) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let (pk, sk) = derive_multisig_keypair(&seed, account, index);
    let hash = address_hash_from_pubkey(&pk);
    serde_json::to_string(&DerivedKeypair {
        pubkey_hex: hex::encode(pk),
        secret_key_hex: hex::encode(&*sk),
        addr_hash_hex: hex::encode(hash),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn sqisign_sign_hex(secret_key_hex: &str, message_hex: &str) -> Result<String, JsValue> {
    let sk =
        hex::decode(secret_key_hex.trim()).map_err(|e| js_err(format!("invalid sk hex: {e}")))?;
    let msg =
        hex::decode(message_hex.trim()).map_err(|e| js_err(format!("invalid msg hex: {e}")))?;
    let sig = sign_message(&sk, &msg).map_err(js_err)?;
    Ok(hex::encode(sig))
}

#[wasm_bindgen]
pub fn sqisign_verify_hex(
    pubkey_hex: &str,
    message_hex: &str,
    sig_hex: &str,
) -> Result<bool, JsValue> {
    let pk = decode_hex_fixed::<PK_LEN>(pubkey_hex, "pubkey").map_err(js_err)?;
    let msg =
        hex::decode(message_hex.trim()).map_err(|e| js_err(format!("invalid msg hex: {e}")))?;
    let sig = decode_hex_fixed::<SIG_LEN>(sig_hex, "signature").map_err(js_err)?;
    Ok(verify_signature(&pk, &msg, &sig).is_ok())
}

#[wasm_bindgen]
pub fn address_hash_from_pubkey_hex(pubkey_hex: &str) -> Result<String, JsValue> {
    let pk = decode_hex_fixed::<PK_LEN>(pubkey_hex, "pubkey").map_err(js_err)?;
    Ok(hex::encode(address_hash_from_pubkey(&pk)))
}

#[wasm_bindgen]
pub fn multisig_address_hash_hex(threshold: u8, pubkeys_json: &str) -> Result<String, JsValue> {
    let pks_hex: Vec<String> = serde_json::from_str(pubkeys_json).map_err(js_err)?;
    let mut pks = Vec::with_capacity(pks_hex.len());
    for s in pks_hex {
        pks.push(decode_hex_fixed::<PK_LEN>(&s, "pubkey").map_err(js_err)?);
    }
    let hash = multisig_address_hash(threshold, &pks).map_err(js_err)?;
    Ok(hex::encode(hash))
}

#[wasm_bindgen]
pub fn format_address_bech32m_js(
    network: &str,
    version: u8,
    addr_hash_hex: &str,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(js_err)?;
    let hash = decode_hex_fixed::<32>(addr_hash_hex, "addr_hash").map_err(js_err)?;
    Ok(format_address_bech32m(net, version, &hash))
}

#[wasm_bindgen]
pub fn format_address_legacy_js(version: u8, addr_hash_hex: &str) -> Result<String, JsValue> {
    let hash = decode_hex_fixed::<32>(addr_hash_hex, "addr_hash").map_err(js_err)?;
    Ok(format_address(version, &hash))
}

#[derive(Serialize)]
struct ParsedAddressDto {
    version: u8,
    addr_hash_hex: String,
    network: Option<String>,
    is_bech32m: bool,
    legacy_address: String,
}

#[wasm_bindgen]
pub fn parse_address_js(
    address: &str,
    expected_network: Option<String>,
) -> Result<String, JsValue> {
    let trimmed = address.trim();
    let is_bech32m = !trimmed.contains(':');
    let (net_opt, version, hash) = if is_bech32m {
        let (net, ver, h) = parse_address_with_network(trimmed).map_err(js_err)?;
        let actual_net = net
            .ok_or_else(|| js_err("Bech32m address did not resolve to a valid Scruple network"))?;
        if let Some(exp) = expected_network.as_deref() {
            let exp_net = parse_network(exp).map_err(js_err)?;
            if actual_net != exp_net {
                return Err(js_err(format!(
                    "address network {} does not match expected {}",
                    network_str(actual_net),
                    network_str(exp_net)
                )));
            }
        }
        (Some(actual_net), ver, h)
    } else {
        // H5: Never allow unchecksummed, network-agnostic legacy `xsl1:` / `xsl2:` addresses
        // when the caller requested network validation via `expected_network`!
        if let Some(exp) = expected_network.as_deref() {
            return Err(js_err(format!(
                "legacy unchecksummed address is not accepted when expectedNetwork ({exp}) is required; use a Bech32m address or parseLegacyAddress() explicitly"
            )));
        }
        let (ver, h) = parse_address(trimmed).map_err(js_err)?;
        (None, ver, h)
    };

    serde_json::to_string(&ParsedAddressDto {
        version,
        addr_hash_hex: hex::encode(hash),
        network: net_opt.map(|n| network_str(n).to_string()),
        is_bech32m,
        legacy_address: format_address(version, &hash),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn parse_legacy_address_js(address: &str) -> Result<String, JsValue> {
    let trimmed = address.trim();
    if !trimmed.contains(':') {
        return Err(js_err(
            "expected legacy address format xsl1:<64-hex> or xsl2:<64-hex>",
        ));
    }
    let (version, hash) = parse_address(trimmed).map_err(js_err)?;
    serde_json::to_string(&ParsedAddressDto {
        version,
        addr_hash_hex: hex::encode(hash),
        network: None,
        is_bech32m: false,
        legacy_address: format_address(version, &hash),
    })
    .map_err(js_err)
}

// ================================================================================================
// 2. L1 TRANSACTIONS, SIGNING, VERIFICATION & FSS-RBF TXBUMP
// ================================================================================================

#[derive(Deserialize)]
struct OutPointDto {
    height: String,
    tx_index: u32,
    out_index: u32,
}

#[derive(Serialize)]
struct OutPointOutDto {
    height: String,
    tx_index: u32,
    out_index: u32,
}

#[derive(Deserialize)]
struct OutputDto {
    addr_version: u8,
    addr_hash_hex: String,
    amount: String,
}

#[derive(Serialize)]
struct OutputOutDto {
    addr_version: u8,
    addr_hash_hex: String,
    amount: String,
}

#[derive(Deserialize)]
struct BuildTxInputDto {
    outpoint: OutPointDto,
    txid_hex: String,
    amount: String,
    addr_version: u8,
    addr_hash_hex: String,
    #[serde(default)]
    is_coinbase: bool,
    pubkey_hex: String,
    secret_key_hex: String,
}

#[derive(Deserialize)]
struct BuildTxRequestDto {
    inputs: Vec<BuildTxInputDto>,
    outputs: Vec<OutputDto>,
}

#[derive(Serialize)]
struct BuildTxResponseDto {
    tx_hex: String,
    txid: String,
    wtxid: String,
    size_bytes: usize,
    fee_grains: String,
    inputs: Vec<OutPointOutDto>,
    outputs: Vec<OutputOutDto>,
}

fn parse_inputs_spec(inputs: Vec<BuildTxInputDto>) -> Result<Vec<SingleSigInputSpec>, String> {
    let mut specs = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let height = parse_u64_str(&inp.outpoint.height, "outpoint.height")?;
        let amount = parse_u64_str(&inp.amount, "input.amount")?;
        let txid = decode_hex_fixed::<32>(&inp.txid_hex, "input.txid_hex")?;
        let addr_hash = decode_hex_fixed::<32>(&inp.addr_hash_hex, "input.addr_hash_hex")?;
        let pubkey = decode_hex_fixed::<PK_LEN>(&inp.pubkey_hex, "input.pubkey_hex")?;
        let secret_key = hex::decode(inp.secret_key_hex.trim())
            .map_err(|e| format!("invalid input.secret_key_hex: {e}"))?;
        specs.push(SingleSigInputSpec {
            outpoint: OutPoint {
                height,
                tx_index: inp.outpoint.tx_index,
                out_index: inp.outpoint.out_index,
            },
            utxo: Utxo {
                txid,
                output: Output {
                    addr_version: inp.addr_version,
                    addr_hash,
                    amount,
                },
                is_coinbase: inp.is_coinbase,
            },
            pubkey,
            secret_key,
        });
    }
    Ok(specs)
}

fn parse_outputs(outputs: Vec<OutputDto>) -> Result<Vec<Output>, String> {
    let mut out = Vec::with_capacity(outputs.len());
    for o in outputs {
        out.push(Output {
            addr_version: o.addr_version,
            addr_hash: decode_hex_fixed::<32>(&o.addr_hash_hex, "output.addr_hash_hex")?,
            amount: parse_u64_str(&o.amount, "output.amount")?,
        });
    }
    Ok(out)
}

#[wasm_bindgen]
pub fn build_and_sign_tx(request_json: &str) -> Result<String, JsValue> {
    let req: BuildTxRequestDto = serde_json::from_str(request_json).map_err(js_err)?;
    let inputs = parse_inputs_spec(req.inputs).map_err(js_err)?;
    let outputs = parse_outputs(req.outputs).map_err(js_err)?;
    let (tx, fee) = build_and_sign_single_sig_tx(inputs, outputs).map_err(js_err)?;
    let raw = tx.to_bytes();
    serde_json::to_string(&BuildTxResponseDto {
        tx_hex: hex::encode(&raw),
        txid: hex::encode(tx.txid()),
        wtxid: hex::encode(tx.wtxid()),
        size_bytes: raw.len(),
        fee_grains: fee.to_string(),
        inputs: tx
            .inputs
            .iter()
            .map(|i| OutPointOutDto {
                height: i.height.to_string(),
                tx_index: i.tx_index,
                out_index: i.out_index,
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .map(|o| OutputOutDto {
                addr_version: o.addr_version,
                addr_hash_hex: hex::encode(o.addr_hash),
                amount: o.amount.to_string(),
            })
            .collect(),
    })
    .map_err(js_err)
}

#[derive(Deserialize)]
struct ShrinkProofSignerDto {
    old_txid_hex: String,
    pubkey_hex: String,
    secret_key_hex: String,
}

#[derive(Deserialize)]
struct BuildRbfBumpRequestDto {
    inputs: Vec<BuildTxInputDto>,
    outputs: Vec<OutputDto>,
    #[serde(default)]
    shrink_signers: Vec<ShrinkProofSignerDto>,
}

#[derive(Serialize)]
struct BuildRbfBumpResponseDto {
    bump_hex: String,
    tx_hex: String,
    txid: String,
    wtxid: String,
    size_bytes: usize,
    fee_grains: String,
    shrink_proof_count: usize,
}

#[wasm_bindgen]
pub fn build_and_sign_rbf_bump(request_json: &str) -> Result<String, JsValue> {
    let req: BuildRbfBumpRequestDto = serde_json::from_str(request_json).map_err(js_err)?;
    if req.shrink_signers.len() > MAX_RBF_SHRINK_PROOFS {
        return Err(js_err(format!(
            "shrink_signers count {} exceeds MAX_RBF_SHRINK_PROOFS ({MAX_RBF_SHRINK_PROOFS})",
            req.shrink_signers.len()
        )));
    }
    let inputs = parse_inputs_spec(req.inputs).map_err(js_err)?;
    let outputs = parse_outputs(req.outputs).map_err(js_err)?;
    let (tx, fee) = build_and_sign_single_sig_tx(inputs, outputs).map_err(js_err)?;
    let new_txid = tx.txid();

    let mut shrink_proofs = Vec::with_capacity(req.shrink_signers.len());
    for s in req.shrink_signers {
        let old_txid = decode_hex_fixed::<32>(&s.old_txid_hex, "old_txid_hex").map_err(js_err)?;
        let pubkey =
            decode_hex_fixed::<PK_LEN>(&s.pubkey_hex, "shrink.pubkey_hex").map_err(js_err)?;
        let sk = hex::decode(s.secret_key_hex.trim())
            .map_err(|e| js_err(format!("invalid shrink.secret_key_hex: {e}")))?;
        let digest = rbf_shrink_sighash(&old_txid, &new_txid);
        let sig = sign_message(&sk, &digest).map_err(js_err)?;
        shrink_proofs.push(RbfShrinkProof {
            old_txid,
            auth: TxAuth::SingleSig { pubkey, sig },
        });
    }

    let raw_tx = tx.to_bytes();
    let bump = TxBump { tx, shrink_proofs };
    let raw_bump = bump.to_bytes();
    serde_json::to_string(&BuildRbfBumpResponseDto {
        bump_hex: hex::encode(&raw_bump),
        tx_hex: hex::encode(&raw_tx),
        txid: hex::encode(new_txid),
        wtxid: hex::encode(bump.tx.wtxid()),
        size_bytes: raw_tx.len(),
        fee_grains: fee.to_string(),
        shrink_proof_count: bump.shrink_proofs.len(),
    })
    .map_err(js_err)
}

#[derive(Serialize)]
struct DecodedTxAuthDto {
    kind: String,
    addr_version: u8,
    addr_hash_hex: String,
    pubkey_hex: Option<String>,
    threshold: Option<u8>,
    pubkeys_hex: Option<Vec<String>>,
}

#[derive(Serialize)]
struct DecodedTxDto {
    coinbase_height: Option<String>,
    inputs: Vec<OutPointOutDto>,
    outputs: Vec<OutputOutDto>,
    auth: Vec<DecodedTxAuthDto>,
    txid: String,
    wtxid: String,
    size_bytes: usize,
}

fn tx_to_decoded_dto(tx: &Transaction, size_bytes: usize) -> Result<DecodedTxDto, String> {
    let mut auth = Vec::with_capacity(tx.auth.len());
    for a in &tx.auth {
        let addr_hash_hex = hex::encode(a.addr_hash()?);
        match a {
            TxAuth::SingleSig { pubkey, .. } => auth.push(DecodedTxAuthDto {
                kind: "single_sig".into(),
                addr_version: a.addr_version(),
                addr_hash_hex,
                pubkey_hex: Some(hex::encode(pubkey)),
                threshold: None,
                pubkeys_hex: None,
            }),
            TxAuth::Multisig {
                threshold, pubkeys, ..
            } => auth.push(DecodedTxAuthDto {
                kind: "multisig".into(),
                addr_version: a.addr_version(),
                addr_hash_hex,
                pubkey_hex: None,
                threshold: Some(*threshold),
                pubkeys_hex: Some(pubkeys.iter().map(hex::encode).collect()),
            }),
        }
    }
    Ok(DecodedTxDto {
        coinbase_height: tx.coinbase_height.map(|h| h.to_string()),
        inputs: tx
            .inputs
            .iter()
            .map(|i| OutPointOutDto {
                height: i.height.to_string(),
                tx_index: i.tx_index,
                out_index: i.out_index,
            })
            .collect(),
        outputs: tx
            .outputs
            .iter()
            .map(|o| OutputOutDto {
                addr_version: o.addr_version,
                addr_hash_hex: hex::encode(o.addr_hash),
                amount: o.amount.to_string(),
            })
            .collect(),
        auth,
        txid: hex::encode(tx.txid()),
        wtxid: hex::encode(tx.wtxid()),
        size_bytes,
    })
}

#[wasm_bindgen]
pub fn decode_tx(tx_hex: &str) -> Result<String, JsValue> {
    let raw = hex::decode(tx_hex.trim()).map_err(|e| js_err(format!("invalid tx_hex: {e}")))?;
    let tx = Transaction::from_bytes(&raw).map_err(js_err)?;
    let dto = tx_to_decoded_dto(&tx, raw.len()).map_err(js_err)?;
    serde_json::to_string(&dto).map_err(js_err)
}

#[derive(Deserialize)]
struct SpentUtxoVerifyDto {
    txid_hex: String,
    addr_version: u8,
    addr_hash_hex: String,
    amount: String,
    #[serde(default)]
    is_coinbase: bool,
}

#[wasm_bindgen]
pub fn verify_tx_signatures(tx_hex: &str, spent_utxos_json: &str) -> Result<bool, JsValue> {
    let raw = hex::decode(tx_hex.trim()).map_err(|e| js_err(format!("invalid tx_hex: {e}")))?;
    let tx = match Transaction::from_bytes(&raw) {
        Ok(t) => t,
        Err(_) => return Ok(false),
    };
    let dtos: Vec<SpentUtxoVerifyDto> = serde_json::from_str(spent_utxos_json).map_err(js_err)?;
    let mut utxos = Vec::with_capacity(dtos.len());
    for d in dtos {
        utxos.push(Utxo {
            txid: decode_hex_fixed::<32>(&d.txid_hex, "txid_hex").map_err(js_err)?,
            output: Output {
                addr_version: d.addr_version,
                addr_hash: decode_hex_fixed::<32>(&d.addr_hash_hex, "addr_hash_hex")
                    .map_err(js_err)?,
                amount: parse_u64_str(&d.amount, "amount").map_err(js_err)?,
            },
            is_coinbase: d.is_coinbase,
        });
    }
    // C3: Full consensus-equivalent validation (1:1 auth-to-spent-UTXO match, canonical ordering,
    // non-empty auth for non-coinbase, multisig structure/curve validation, and SQIsign verification).
    Ok(tx.verify_consensus_signatures(&utxos).is_ok())
}

#[derive(Serialize)]
struct DecodedTxBumpDto {
    tx: DecodedTxDto,
    shrink_proof_old_txids: Vec<String>,
}

#[wasm_bindgen]
pub fn decode_tx_bump(bump_hex: &str) -> Result<String, JsValue> {
    let raw = hex::decode(bump_hex.trim()).map_err(|e| js_err(format!("invalid bump_hex: {e}")))?;
    let bump = TxBump::from_bytes(&raw).map_err(js_err)?;
    let tx_size = bump.tx.to_bytes().len();
    let dto = DecodedTxBumpDto {
        tx: tx_to_decoded_dto(&bump.tx, tx_size).map_err(js_err)?,
        shrink_proof_old_txids: bump
            .shrink_proofs
            .iter()
            .map(|p| hex::encode(p.old_txid))
            .collect(),
    };
    serde_json::to_string(&dto).map_err(js_err)
}

// ================================================================================================
// 3. WALLET FILE ENVELOPE V1 (ARGON2ID + CHACHA20-POLY1305)
// ================================================================================================

#[wasm_bindgen]
pub fn encrypt_wallet_envelope_js(
    wallet_json: &str,
    passphrase: &str,
    storage_context: Option<String>,
) -> Result<String, JsValue> {
    l1_envelope::encrypt_wallet_envelope(wallet_json, passphrase, storage_context.as_deref())
        .map_err(js_err)
}

#[wasm_bindgen]
pub fn decrypt_encrypted_wallet_envelope_js(
    envelope_json: &str,
    passphrase: &str,
    expected_storage_context: Option<String>,
) -> Result<String, JsValue> {
    l1_envelope::decrypt_encrypted_wallet_envelope(
        envelope_json,
        passphrase,
        expected_storage_context.as_deref(),
    )
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn parse_plaintext_wallet_envelope_js(envelope_json: &str) -> Result<String, JsValue> {
    l1_envelope::parse_plaintext_wallet_envelope(envelope_json).map_err(js_err)
}

// ================================================================================================
// 4. SIP-0002 ECASH CRYPTOGRAPHY, ATTESTATIONS, TOKENS, LOCKS & WINTERFELL STARK
// ================================================================================================

#[derive(Serialize)]
struct MldsaKeypairDto {
    pubkey_hex: String,
    secret_key_hex: String,
}

#[wasm_bindgen]
pub fn mldsa65_keygen_js() -> Result<String, JsValue> {
    let (pk, sk) = ecash_attest::mldsa65_keygen().map_err(js_err)?;
    serde_json::to_string(&MldsaKeypairDto {
        pubkey_hex: hex::encode(pk),
        secret_key_hex: hex::encode(sk),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn mldsa65_sign_bft_js(secret_key_hex: &str, digest_hex: &str) -> Result<String, JsValue> {
    let sk =
        hex::decode(secret_key_hex.trim()).map_err(|e| js_err(format!("invalid sk hex: {e}")))?;
    let digest =
        hex::decode(digest_hex.trim()).map_err(|e| js_err(format!("invalid digest hex: {e}")))?;
    let sig = ecash_attest::mldsa65_sign(&sk, &digest, MLDSA65_BFT_CONTEXT).map_err(js_err)?;
    Ok(hex::encode(sig))
}

#[wasm_bindgen]
pub fn mldsa65_verify_bft_js(
    pubkey_hex: &str,
    digest_hex: &str,
    sig_hex: &str,
) -> Result<bool, JsValue> {
    let pk = hex::decode(pubkey_hex.trim()).map_err(|e| js_err(format!("invalid pk hex: {e}")))?;
    let digest =
        hex::decode(digest_hex.trim()).map_err(|e| js_err(format!("invalid digest hex: {e}")))?;
    let sig = hex::decode(sig_hex.trim()).map_err(|e| js_err(format!("invalid sig hex: {e}")))?;
    Ok(ecash_attest::verify_mldsa65_sig(&pk, &digest, &sig))
}

#[wasm_bindgen]
pub fn ecash_compute_federation_id_js(info_json: &str) -> Result<String, JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let id = compute_federation_id(
        info.custody.threshold,
        info.custody.guardians_total,
        info.suite_id,
        &info.custody.guardians,
    )
    .map_err(js_err)?;
    Ok(hex::encode(id))
}

#[wasm_bindgen]
pub fn ecash_epoch_attestation_digest_js(
    fed_id_hex: &str,
    epoch_id: String,
    epoch_timestamp: String,
    tree_id: u32,
    leaf_count: u32,
    anchor_root_hex: &str,
) -> Result<String, JsValue> {
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let anchor_root = decode_hex_fixed::<32>(anchor_root_hex, "anchor_root").map_err(js_err)?;
    let eid = parse_u64_str(&epoch_id, "epoch_id").map_err(js_err)?;
    let ets = parse_u64_str(&epoch_timestamp, "epoch_timestamp").map_err(js_err)?;
    let d = epoch_attestation_digest(&fed_id, eid, ets, tree_id, leaf_count, &anchor_root);
    Ok(hex::encode(d))
}

#[wasm_bindgen]
pub fn ecash_mint_quote_attestation_digest_js(
    fed_id_hex: &str,
    quote_id: &str,
    address: &str,
    amount_grains: String,
    expiry_unix: String,
    claim_pubkey_hex: Option<String>,
) -> Result<String, JsValue> {
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let amount = parse_u64_str(&amount_grains, "amount_grains").map_err(js_err)?;
    let expiry = parse_u64_str(&expiry_unix, "expiry_unix").map_err(js_err)?;
    let claim_pk = match claim_pubkey_hex {
        Some(h) => Some(decode_hex_fixed::<PK_LEN>(&h, "claim_pubkey").map_err(js_err)?),
        None => None,
    };
    let d = compute_mint_quote_attestation_digest_for(
        &fed_id,
        quote_id,
        address,
        amount,
        expiry,
        claim_pk.as_ref(),
    );
    Ok(hex::encode(d))
}

#[wasm_bindgen]
pub fn ecash_verify_federation_info(info_json: &str) -> Result<(), JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    ecash_attest::verify_federation_info(&info).map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_verify_mint_quote(info_json: &str, quote_json: &str) -> Result<(), JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let quote: MintQuote = serde_json::from_str(quote_json).map_err(js_err)?;
    ecash_attest::verify_mint_quote_sigs(&info, &quote).map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_verify_merkle_root(
    info_json: &str,
    root_json: &str,
    min_epoch_id: Option<String>,
    min_epoch_timestamp: Option<String>,
) -> Result<(), JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let root: MerkleRootResponse = serde_json::from_str(root_json).map_err(js_err)?;
    let min_eid = match min_epoch_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(parse_u64_str(s, "min_epoch_id").map_err(js_err)?),
        _ => None,
    };
    let min_ets = match min_epoch_timestamp.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            Some(parse_u64_str(s, "min_epoch_timestamp").map_err(js_err)?)
        }
        _ => None,
    };
    ecash_attest::verify_merkle_root_response(&info, &root, min_eid, min_ets).map_err(js_err)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn ecash_verify_mint_response(
    info_json: &str,
    resp_json: &str,
    expected_leaf_count: usize,
    expected_quote_id: Option<String>,
    expected_tree_id: Option<u32>,
    min_epoch_id: Option<String>,
    min_epoch_timestamp: Option<String>,
) -> Result<(), JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let resp: MintResponse = serde_json::from_str(resp_json).map_err(js_err)?;
    let min_eid = match min_epoch_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(parse_u64_str(s, "min_epoch_id").map_err(js_err)?),
        _ => None,
    };
    let min_ets = match min_epoch_timestamp.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            Some(parse_u64_str(s, "min_epoch_timestamp").map_err(js_err)?)
        }
        _ => None,
    };
    ecash_attest::verify_mint_response(
        &info,
        &resp,
        expected_leaf_count,
        expected_quote_id.as_deref(),
        expected_tree_id,
        min_eid,
        min_ets,
    )
    .map_err(js_err)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn ecash_verify_swap_response(
    info_json: &str,
    resp_json: &str,
    expected_leaf_count: usize,
    expected_request_id: &str,
    expected_out_tree_id: u32,
    min_epoch_id: Option<String>,
    min_epoch_timestamp: Option<String>,
) -> Result<(), JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let resp: SwapResponse = serde_json::from_str(resp_json).map_err(js_err)?;
    let min_eid = match min_epoch_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(parse_u64_str(s, "min_epoch_id").map_err(js_err)?),
        _ => None,
    };
    let min_ets = match min_epoch_timestamp.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            Some(parse_u64_str(s, "min_epoch_timestamp").map_err(js_err)?)
        }
        _ => None,
    };
    ecash_attest::verify_swap_response(
        &info,
        &resp,
        expected_leaf_count,
        expected_request_id,
        expected_out_tree_id,
        min_eid,
        min_ets,
    )
    .map_err(js_err)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn ecash_verify_and_extract_subtree_path(
    info_json: &str,
    subtree_json: &str,
    attested_root_json: &str,
    leaf_index: u32,
    expected_cm_hex: &str,
    min_epoch_id: Option<String>,
    min_epoch_timestamp: Option<String>,
) -> Result<String, JsValue> {
    let info: FederationInfo = serde_json::from_str(info_json).map_err(js_err)?;
    let subtree: MerkleSubtreeResponse = serde_json::from_str(subtree_json).map_err(js_err)?;
    let attested_root: MerkleRootResponse =
        serde_json::from_str(attested_root_json).map_err(js_err)?;
    let expected_cm = decode_hex_fixed::<32>(expected_cm_hex, "expected_cm").map_err(js_err)?;
    let min_eid = match min_epoch_id.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(parse_u64_str(s, "min_epoch_id").map_err(js_err)?),
        _ => None,
    };
    let min_ets = match min_epoch_timestamp.as_deref() {
        Some(s) if !s.trim().is_empty() => {
            Some(parse_u64_str(s, "min_epoch_timestamp").map_err(js_err)?)
        }
        _ => None,
    };
    let path = ecash_attest::verify_and_extract_subtree_path(
        &info,
        &subtree,
        &attested_root,
        leaf_index,
        &expected_cm,
        min_eid,
        min_ets,
    )
    .map_err(js_err)?;
    let siblings_hex: Vec<String> = path.siblings.iter().map(hex::encode).collect();
    serde_json::to_string(&siblings_hex).map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_verify_merkle_path(
    siblings_json: &str,
    cm_hex: &str,
    leaf_index: u32,
    anchor_root_hex: &str,
) -> Result<bool, JsValue> {
    let sibs_hex: Vec<String> = serde_json::from_str(siblings_json).map_err(js_err)?;
    let mut siblings = Vec::with_capacity(sibs_hex.len());
    for s in sibs_hex {
        siblings.push(decode_hex_fixed::<32>(&s, "sibling").map_err(js_err)?);
    }
    let sibs_arr: [Hash32; TREE_DEPTH] = siblings
        .try_into()
        .map_err(|_| js_err(format!("expected {TREE_DEPTH} merkle siblings")))?;
    let cm = decode_hex_fixed::<32>(cm_hex, "cm").map_err(js_err)?;
    let root = decode_hex_fixed::<32>(anchor_root_hex, "anchor_root").map_err(js_err)?;
    Ok(verify_merkle_path(&cm, leaf_index, &sibs_arr, &root))
}

#[derive(Serialize)]
struct NoteSecretDto {
    secret_hex: String,
    note_id_hex: String,
    hint_tag_hex: String,
}

#[wasm_bindgen]
pub fn ecash_derive_note_secret(
    master_seed_hex: &str,
    fed_id_hex: &str,
    tree_id: u32,
    counter: u32,
) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let secret = derive_note_secret(&seed, &fed_id, tree_id, counter);
    let note_id = compute_note_id(&secret);
    let hint_tag = derive_hint_tag(&secret);
    serde_json::to_string(&NoteSecretDto {
        secret_hex: hex::encode(*secret),
        note_id_hex: hex::encode(note_id),
        hint_tag_hex: hex::encode(hint_tag),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_derive_mint_claim_keypair(
    master_seed_hex: &str,
    fed_id_hex: &str,
    index: u32,
) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let (pk, sk) = derive_mint_claim_keypair(&seed, &fed_id, index);
    let hash = address_hash_from_pubkey(&pk);
    serde_json::to_string(&DerivedKeypair {
        pubkey_hex: hex::encode(pk),
        secret_key_hex: hex::encode(&*sk),
        addr_hash_hex: hex::encode(hash),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_derive_user_lock_keypair(master_seed_hex: &str) -> Result<String, JsValue> {
    let seed = decode_hex_fixed::<64>(master_seed_hex, "master_seed").map_err(js_err)?;
    let (pk, sk) = derive_multisig_keypair(&seed, USER_LOCK_SQISIGN_ACCOUNT, 0);
    let hash = address_hash_from_pubkey(&pk);
    serde_json::to_string(&DerivedKeypair {
        pubkey_hex: hex::encode(pk),
        secret_key_hex: hex::encode(&*sk),
        addr_hash_hex: hex::encode(hash),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_sign_mint_claim(
    secret_key_hex: &str,
    fed_id_hex: &str,
    quote_id: &str,
    tree_id: u32,
    credited_grains: String,
    outputs_json: &str,
) -> Result<String, JsValue> {
    let sk =
        hex::decode(secret_key_hex.trim()).map_err(|e| js_err(format!("invalid sk hex: {e}")))?;
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let credited = parse_u64_str(&credited_grains, "credited_grains").map_err(js_err)?;
    let outputs: Vec<MintOutputSpec> = serde_json::from_str(outputs_json).map_err(js_err)?;
    let digest = compute_mint_claim_digest(&fed_id, quote_id, tree_id, credited, &outputs);
    let sig = sign_message(&sk, &digest).map_err(js_err)?;
    Ok(hex::encode(sig))
}

#[wasm_bindgen]
pub fn ecash_encrypt_recovery_hint(
    secret_hex: &str,
    amount_str: &str,
    lock_hash_hex: &str,
) -> Result<String, JsValue> {
    let secret = decode_hex_fixed::<32>(secret_hex, "secret").map_err(js_err)?;
    let amount = parse_u64_str(amount_str, "amount").map_err(js_err)?;
    let lock_hash = decode_hex_fixed::<32>(lock_hash_hex, "lock_hash").map_err(js_err)?;
    let env = encrypt_recovery_hint(&secret, amount, &lock_hash).map_err(js_err)?;
    serde_json::to_string(&env).map_err(js_err)
}

#[derive(Serialize)]
struct DecryptedHintDto {
    amount: String,
    lock_hash_hex: String,
}

#[wasm_bindgen]
pub fn ecash_decrypt_recovery_hint(
    secret_hex: &str,
    ciphertext_hex: &str,
) -> Result<String, JsValue> {
    let secret = decode_hex_fixed::<32>(secret_hex, "secret").map_err(js_err)?;
    let ct =
        hex::decode(ciphertext_hex.trim()).map_err(|e| js_err(format!("invalid ct hex: {e}")))?;
    let pt = decrypt_recovery_hint(&secret, &ct).map_err(js_err)?;
    serde_json::to_string(&DecryptedHintDto {
        amount: pt.amount.to_string(),
        lock_hash_hex: hex::encode(pt.lock_hash),
    })
    .map_err(js_err)
}

#[derive(Serialize)]
struct NotePrimitivesDto {
    note_id_hex: String,
    commitment_hex: String,
    nullifier_hex: String,
}

#[wasm_bindgen]
pub fn ecash_compute_note_primitives(
    fed_id_hex: &str,
    tree_id: u32,
    amount_str: &str,
    lock_hash_hex: &str,
    secret_hex: &str,
) -> Result<String, JsValue> {
    let fed_id = decode_hex_fixed::<32>(fed_id_hex, "fed_id").map_err(js_err)?;
    let amount = parse_u64_str(amount_str, "amount").map_err(js_err)?;
    let lock_hash = decode_hex_fixed::<32>(lock_hash_hex, "lock_hash").map_err(js_err)?;
    let secret = decode_hex_fixed::<32>(secret_hex, "secret").map_err(js_err)?;
    let note_id = compute_note_id(&secret);
    let cm = compute_commitment(&fed_id, tree_id, amount, &lock_hash, &note_id).map_err(js_err)?;
    let nf = compute_nullifier(&fed_id, tree_id, &cm, &secret);
    serde_json::to_string(&NotePrimitivesDto {
        note_id_hex: hex::encode(note_id),
        commitment_hex: hex::encode(cm),
        nullifier_hex: hex::encode(nf),
    })
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_compute_htlc_digest_js(preimage_hex: &str) -> Result<String, JsValue> {
    let preimage = decode_hex_fixed::<32>(preimage_hex, "preimage").map_err(js_err)?;
    Ok(hex::encode(compute_htlc_digest(&preimage)))
}

#[wasm_bindgen]
pub fn ecash_compute_context_secret_js(
    context_hash_hex: &str,
    note_index: u32,
    salt_hex: &str,
) -> Result<String, JsValue> {
    let ctx = decode_hex_fixed::<32>(context_hash_hex, "context_hash").map_err(js_err)?;
    let salt = decode_hex_fixed::<32>(salt_hex, "salt").map_err(js_err)?;
    Ok(hex::encode(compute_context_secret(&ctx, note_index, &salt)))
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum LockDescriptorDto {
    P2pk {
        receiver_pk_hex: String,
        locktime: String,
        refund_pk_hex: String,
    },
    Htlc {
        htlc_digest_hex: String,
        receiver_pk_hex: String,
        locktime: String,
        refund_pk_hex: String,
    },
}

fn dto_to_lock_desc(dto: LockDescriptorDto) -> Result<LockDescriptor, String> {
    match dto {
        LockDescriptorDto::P2pk {
            receiver_pk_hex,
            locktime,
            refund_pk_hex,
        } => Ok(LockDescriptor::P2pk(P2pkLock {
            receiver_pk: decode_hex_fixed::<PK_LEN>(&receiver_pk_hex, "receiver_pk")?,
            locktime: parse_u64_str(&locktime, "locktime")?,
            refund_pk: decode_hex_fixed::<PK_LEN>(&refund_pk_hex, "refund_pk")?,
        })),
        LockDescriptorDto::Htlc {
            htlc_digest_hex,
            receiver_pk_hex,
            locktime,
            refund_pk_hex,
        } => Ok(LockDescriptor::Htlc(HtlcLock {
            htlc_digest: decode_hex_fixed::<32>(&htlc_digest_hex, "htlc_digest")?,
            receiver_pk: decode_hex_fixed::<PK_LEN>(&receiver_pk_hex, "receiver_pk")?,
            locktime: parse_u64_str(&locktime, "locktime")?,
            refund_pk: decode_hex_fixed::<PK_LEN>(&refund_pk_hex, "refund_pk")?,
        })),
    }
}

fn lock_desc_to_dto(desc: &LockDescriptor) -> LockDescriptorDto {
    match desc {
        LockDescriptor::P2pk(p) => LockDescriptorDto::P2pk {
            receiver_pk_hex: hex::encode(p.receiver_pk),
            locktime: p.locktime.to_string(),
            refund_pk_hex: hex::encode(p.refund_pk),
        },
        LockDescriptor::Htlc(h) => LockDescriptorDto::Htlc {
            htlc_digest_hex: hex::encode(h.htlc_digest),
            receiver_pk_hex: hex::encode(h.receiver_pk),
            locktime: h.locktime.to_string(),
            refund_pk_hex: hex::encode(h.refund_pk),
        },
    }
}

#[derive(Serialize)]
struct EncodedLockDto {
    lock_hash_hex: String,
    lock_desc_hex: String,
}

#[wasm_bindgen]
pub fn ecash_encode_lock_descriptor(lock_json: &str) -> Result<String, JsValue> {
    let dto: LockDescriptorDto = serde_json::from_str(lock_json).map_err(js_err)?;
    let desc = dto_to_lock_desc(dto).map_err(js_err)?;
    serde_json::to_string(&EncodedLockDto {
        lock_hash_hex: hex::encode(desc.lock_hash()),
        lock_desc_hex: hex::encode(desc.to_bytes()),
    })
    .map_err(js_err)
}

#[derive(Serialize)]
struct DecodedLockDto {
    lock_hash_hex: String,
    lock: LockDescriptorDto,
}

#[wasm_bindgen]
pub fn ecash_decode_lock_descriptor(lock_desc_hex: &str) -> Result<String, JsValue> {
    let bytes =
        hex::decode(lock_desc_hex.trim()).map_err(|e| js_err(format!("invalid hex: {e}")))?;
    let desc = LockDescriptor::from_bytes(&bytes).map_err(js_err)?;
    serde_json::to_string(&DecodedLockDto {
        lock_hash_hex: hex::encode(desc.lock_hash()),
        lock: lock_desc_to_dto(&desc),
    })
    .map_err(js_err)
}

#[derive(Deserialize, Serialize)]
struct TokenNoteDto {
    tree_id: u32,
    leaf_index: u32,
    amount: String,
    secret_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock_desc_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<LockDescriptorDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock_hash_hex: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct TokenDto {
    #[serde(default = "default_token_version")]
    version: u8,
    #[serde(default = "default_suite_id")]
    suite_id: u8,
    fed_id_hex: String,
    gateway_url: String,
    #[serde(default)]
    memo: String,
    notes: Vec<TokenNoteDto>,
}

fn default_token_version() -> u8 {
    TOKEN_VERSION_V1
}
fn default_suite_id() -> u8 {
    1
}

#[wasm_bindgen]
pub fn ecash_encode_token(token_json: &str) -> Result<String, JsValue> {
    let dto: TokenDto = serde_json::from_str(token_json).map_err(js_err)?;
    let fed_id = decode_hex_fixed::<32>(&dto.fed_id_hex, "fed_id_hex").map_err(js_err)?;
    let mut notes = Vec::with_capacity(dto.notes.len());
    for n in dto.notes {
        let lock_desc = match (n.lock_desc_hex, n.lock) {
            (Some(h), _) if !h.trim().is_empty() => Some(
                hex::decode(h.trim()).map_err(|e| js_err(format!("invalid lock_desc_hex: {e}")))?,
            ),
            (_, Some(l)) => Some(dto_to_lock_desc(l).map_err(js_err)?.to_bytes()),
            _ => None,
        };
        notes.push(CompactNote {
            tree_id: n.tree_id,
            leaf_index: n.leaf_index,
            amount: parse_u64_str(&n.amount, "note.amount").map_err(js_err)?,
            secret: decode_hex_fixed::<32>(&n.secret_hex, "note.secret_hex").map_err(js_err)?,
            lock_desc,
        });
    }
    let token = TokenV1 {
        version: dto.version,
        suite_id: dto.suite_id,
        fed_id,
        gateway_url: dto.gateway_url,
        memo: dto.memo,
        notes,
    };
    token.encode_string().map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_decode_token(token_str: &str) -> Result<String, JsValue> {
    let stripped = token_str
        .trim()
        .strip_prefix("scruple://ecash/")
        .or_else(|| token_str.trim().strip_prefix("scruple:ecash:"))
        .or_else(|| token_str.trim().strip_prefix("scruple:"))
        .or_else(|| token_str.trim().strip_prefix("ecash:"))
        .or_else(|| token_str.trim().strip_prefix("scash:"))
        .unwrap_or(token_str.trim());
    let token = TokenV1::decode_string(stripped).map_err(js_err)?;
    let mut notes = Vec::with_capacity(token.notes.len());
    for n in &token.notes {
        let (lock_desc_hex, lock, lock_hash_hex) = match &n.lock_desc {
            Some(bytes) => {
                let parsed = LockDescriptor::from_bytes(bytes).map_err(js_err)?;
                (
                    Some(hex::encode(bytes)),
                    Some(lock_desc_to_dto(&parsed)),
                    Some(hex::encode(parsed.lock_hash())),
                )
            }
            None => (None, None, Some(hex::encode(BEARER_LOCK_HASH))),
        };
        notes.push(TokenNoteDto {
            tree_id: n.tree_id,
            leaf_index: n.leaf_index,
            amount: n.amount.to_string(),
            secret_hex: hex::encode(n.secret),
            lock_desc_hex,
            lock,
            lock_hash_hex,
        });
    }
    serde_json::to_string(&TokenDto {
        version: token.version,
        suite_id: token.suite_id,
        fed_id_hex: hex::encode(token.fed_id),
        gateway_url: token.gateway_url,
        memo: token.memo,
        notes,
    })
    .map_err(js_err)
}

// ================================================================================================
// 5. WINTERFELL FRI STARK PROVING & VERIFICATION FOR SWAP AND MELT
// ================================================================================================

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
enum InputLockAuthSpec {
    Bearer,
    P2pkClaim {
        lock_desc_hex: String,
        signer_secret_key_hex: String,
    },
    P2pkRefund {
        lock_desc_hex: String,
        signer_secret_key_hex: String,
    },
    HtlcClaim {
        lock_desc_hex: String,
        preimage_hex: String,
        signer_secret_key_hex: String,
    },
    HtlcRefund {
        lock_desc_hex: String,
        signer_secret_key_hex: String,
    },
}

#[derive(Deserialize)]
struct ProveInputNoteDto {
    amount: String,
    lock_hash_hex: String,
    secret_hex: String,
    leaf_index: u32,
    merkle_siblings_hex: Vec<String>,
    #[serde(default)]
    lock_auth: Option<InputLockAuthSpec>,
}

#[derive(Deserialize)]
struct ProveOutputNoteDto {
    amount: String,
    lock_hash_hex: String,
    note_id_hex: String,
    #[serde(default)]
    recovery_hint: Option<RecoveryHintEnvelope>,
}

#[derive(Deserialize)]
struct PrepareSwapRequestDto {
    federation_id_hex: String,
    request_id: String,
    in_tree_id: u32,
    out_tree_id: u32,
    anchor_root_hex: String,
    fee: String,
    inputs: Vec<ProveInputNoteDto>,
    outputs: Vec<ProveOutputNoteDto>,
}

#[derive(Deserialize)]
struct PrepareMeltRequestDto {
    federation_id_hex: String,
    request_id: String,
    quote_id: String,
    in_tree_id: u32,
    out_tree_id: u32,
    anchor_root_hex: String,
    target_addr_version: u8,
    target_addr_hash_hex: String,
    payout_grains: String,
    fee_reserve_grains: String,
    fee: String,
    inputs: Vec<ProveInputNoteDto>,
    change_outputs: Vec<ProveOutputNoteDto>,
    #[serde(default)]
    refund_note_id_hex: Option<String>,
    #[serde(default)]
    refund_lock_hash_hex: Option<String>,
    #[serde(default)]
    refund_recovery_hint: Option<RecoveryHintEnvelope>,
}

#[allow(clippy::too_many_arguments)]
fn build_witness_and_lock_auths(
    fed_id: Hash32,
    in_tree_id: u32,
    out_tree_id: u32,
    anchor_root: Hash32,
    melt_amount: u64,
    fee: u64,
    bind_digest: Hash32,
    inputs_dto: Vec<ProveInputNoteDto>,
    outputs_dto: Vec<ProveOutputNoteDto>,
) -> Result<
    (
        SwapMeltPublicInputs,
        SwapMeltWitness,
        Vec<LockAuthorization>,
        Vec<RecoveryHintEnvelope>,
    ),
    String,
> {
    let mut nullifiers = Vec::with_capacity(inputs_dto.len());
    let mut in_lock_hashes = Vec::with_capacity(inputs_dto.len());
    let mut input_witnesses = Vec::with_capacity(inputs_dto.len());
    let mut lock_specs: Vec<(usize, Hash32, InputLockAuthSpec)> = Vec::new();

    for (idx, inp) in inputs_dto.into_iter().enumerate() {
        let amount = parse_u64_str(&inp.amount, "input.amount")?;
        let lock_hash = decode_hex_fixed::<32>(&inp.lock_hash_hex, "input.lock_hash")?;
        let secret = decode_hex_fixed::<32>(&inp.secret_hex, "input.secret")?;
        let mut siblings = Vec::with_capacity(inp.merkle_siblings_hex.len());
        for s in inp.merkle_siblings_hex {
            siblings.push(decode_hex_fixed::<32>(&s, "merkle_sibling")?);
        }
        let sibs_arr: [Hash32; TREE_DEPTH] = siblings
            .try_into()
            .map_err(|_| format!("expected {TREE_DEPTH} merkle siblings"))?;
        let note_id = compute_note_id(&secret);
        let cm = compute_commitment(&fed_id, in_tree_id, amount, &lock_hash, &note_id)
            .map_err(|e| e.to_string())?;
        let nf = compute_nullifier(&fed_id, in_tree_id, &cm, &secret);
        nullifiers.push(nf);
        in_lock_hashes.push(lock_hash);
        input_witnesses.push(InputNoteWitness {
            secret,
            amount,
            leaf_index: inp.leaf_index,
            merkle_path: sibs_arr,
        });
        if let Some(auth_spec) = inp.lock_auth {
            lock_specs.push((idx, lock_hash, auth_spec));
        } else if lock_hash != BEARER_LOCK_HASH {
            return Err(format!(
                "input {idx} has non-bearer lock_hash {} but no lock_auth was supplied",
                hex::encode(lock_hash)
            ));
        }
    }

    let mut out_commitments = Vec::with_capacity(outputs_dto.len());
    let mut output_witnesses = Vec::with_capacity(outputs_dto.len());
    let mut recovery_hints = Vec::new();
    for out in outputs_dto {
        let amount = parse_u64_str(&out.amount, "output.amount")?;
        let lock_hash = decode_hex_fixed::<32>(&out.lock_hash_hex, "output.lock_hash")?;
        let note_id = decode_hex_fixed::<32>(&out.note_id_hex, "output.note_id")?;
        let cm = compute_commitment(&fed_id, out_tree_id, amount, &lock_hash, &note_id)
            .map_err(|e| e.to_string())?;
        out_commitments.push(cm);
        output_witnesses.push(OutputNoteWitness {
            out_note_id: note_id,
            out_amount: amount,
            out_lock_hash: lock_hash,
        });
        if let Some(hint) = out.recovery_hint {
            recovery_hints.push(hint);
        }
    }

    let spend_digest = compute_spend_digest(
        &fed_id,
        in_tree_id,
        out_tree_id,
        &nullifiers,
        &out_commitments,
        melt_amount,
        fee,
        &bind_digest,
    )
    .map_err(|e| e.to_string())?;

    // M5: Strictly validate lock_hash match, descriptor kind/mode consistency, HTLC preimage
    // digest, and signer key ownership BEFORE emitting any lock authorization!
    let mut lock_witnesses = Vec::new();
    for (input_index, expected_lock_hash, spec) in lock_specs {
        match spec {
            InputLockAuthSpec::Bearer => {
                if expected_lock_hash != BEARER_LOCK_HASH {
                    return Err(format!(
                        "input {input_index} specified bearer auth for non-bearer lock_hash {}",
                        hex::encode(expected_lock_hash)
                    ));
                }
            }
            InputLockAuthSpec::P2pkClaim {
                lock_desc_hex,
                signer_secret_key_hex,
            } => {
                let descriptor = LockDescriptor::from_bytes(
                    &hex::decode(lock_desc_hex.trim()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if descriptor.lock_hash() != expected_lock_hash {
                    return Err(format!(
                        "input {input_index} lock descriptor hash does not match input lock_hash"
                    ));
                }
                let LockDescriptor::P2pk(ref p2pk) = descriptor else {
                    return Err(format!(
                        "input {input_index} P2pkClaim mode requires a P2PK lock descriptor"
                    ));
                };
                let sk = hex::decode(signer_secret_key_hex.trim()).map_err(|e| e.to_string())?;
                let sig = sign_message(&sk, &spend_digest).map_err(|e| e.to_string())?;
                verify_signature(&p2pk.receiver_pk, &spend_digest, &sig).map_err(|_| {
                    format!("input {input_index} signer secret key does not match P2PK receiver_pk")
                })?;
                lock_witnesses.push(LockAuthorization {
                    input_index,
                    descriptor,
                    witness: LockWitness::P2pk(P2pkWitness::Receiver { sig }),
                });
            }
            InputLockAuthSpec::P2pkRefund {
                lock_desc_hex,
                signer_secret_key_hex,
            } => {
                let descriptor = LockDescriptor::from_bytes(
                    &hex::decode(lock_desc_hex.trim()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if descriptor.lock_hash() != expected_lock_hash {
                    return Err(format!(
                        "input {input_index} lock descriptor hash does not match input lock_hash"
                    ));
                }
                let LockDescriptor::P2pk(ref p2pk) = descriptor else {
                    return Err(format!(
                        "input {input_index} P2pkRefund mode requires a P2PK lock descriptor"
                    ));
                };
                let sk = hex::decode(signer_secret_key_hex.trim()).map_err(|e| e.to_string())?;
                let sig = sign_message(&sk, &spend_digest).map_err(|e| e.to_string())?;
                verify_signature(&p2pk.refund_pk, &spend_digest, &sig).map_err(|_| {
                    format!("input {input_index} signer secret key does not match P2PK refund_pk")
                })?;
                lock_witnesses.push(LockAuthorization {
                    input_index,
                    descriptor,
                    witness: LockWitness::P2pk(P2pkWitness::Refund { sig }),
                });
            }
            InputLockAuthSpec::HtlcClaim {
                lock_desc_hex,
                preimage_hex,
                signer_secret_key_hex,
            } => {
                let descriptor = LockDescriptor::from_bytes(
                    &hex::decode(lock_desc_hex.trim()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if descriptor.lock_hash() != expected_lock_hash {
                    return Err(format!(
                        "input {input_index} lock descriptor hash does not match input lock_hash"
                    ));
                }
                let LockDescriptor::Htlc(ref htlc) = descriptor else {
                    return Err(format!(
                        "input {input_index} HtlcClaim mode requires an HTLC lock descriptor"
                    ));
                };
                let preimage = decode_hex_fixed::<32>(&preimage_hex, "preimage")?;
                if compute_htlc_digest(&preimage) != htlc.htlc_digest {
                    return Err(format!(
                        "input {input_index} HTLC preimage does not match descriptor htlc_digest"
                    ));
                }
                let sk = hex::decode(signer_secret_key_hex.trim()).map_err(|e| e.to_string())?;
                let sig = sign_message(&sk, &spend_digest).map_err(|e| e.to_string())?;
                verify_signature(&htlc.receiver_pk, &spend_digest, &sig).map_err(|_| {
                    format!("input {input_index} signer secret key does not match HTLC receiver_pk")
                })?;
                lock_witnesses.push(LockAuthorization {
                    input_index,
                    descriptor,
                    witness: LockWitness::Htlc(HtlcWitness::Claim { preimage, sig }),
                });
            }
            InputLockAuthSpec::HtlcRefund {
                lock_desc_hex,
                signer_secret_key_hex,
            } => {
                let descriptor = LockDescriptor::from_bytes(
                    &hex::decode(lock_desc_hex.trim()).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                if descriptor.lock_hash() != expected_lock_hash {
                    return Err(format!(
                        "input {input_index} lock descriptor hash does not match input lock_hash"
                    ));
                }
                let LockDescriptor::Htlc(ref htlc) = descriptor else {
                    return Err(format!(
                        "input {input_index} HtlcRefund mode requires an HTLC lock descriptor"
                    ));
                };
                let sk = hex::decode(signer_secret_key_hex.trim()).map_err(|e| e.to_string())?;
                let sig = sign_message(&sk, &spend_digest).map_err(|e| e.to_string())?;
                verify_signature(&htlc.refund_pk, &spend_digest, &sig).map_err(|_| {
                    format!("input {input_index} signer secret key does not match HTLC refund_pk")
                })?;
                lock_witnesses.push(LockAuthorization {
                    input_index,
                    descriptor,
                    witness: LockWitness::Htlc(HtlcWitness::Refund { sig }),
                });
            }
        }
    }

    let pub_inputs = SwapMeltPublicInputs {
        federation_id: fed_id,
        in_tree_id,
        out_tree_id,
        anchor_root,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        melt_amount,
        fee,
        bind_digest,
    };
    let witness = SwapMeltWitness {
        inputs: input_witnesses,
        outputs: output_witnesses,
    };

    Ok((pub_inputs, witness, lock_witnesses, recovery_hints))
}

#[wasm_bindgen]
pub fn ecash_prepare_and_prove_swap(request_json: &str) -> Result<String, JsValue> {
    let req: PrepareSwapRequestDto = serde_json::from_str(request_json).map_err(js_err)?;
    let fed_id = decode_hex_fixed::<32>(&req.federation_id_hex, "federation_id").map_err(js_err)?;
    let anchor_root =
        decode_hex_fixed::<32>(&req.anchor_root_hex, "anchor_root").map_err(js_err)?;
    let fee = parse_u64_str(&req.fee, "fee").map_err(js_err)?;

    let hints: Vec<RecoveryHintEnvelope> = req
        .outputs
        .iter()
        .filter_map(|o| o.recovery_hint.clone())
        .collect();
    let bind_digest = compute_swap_bind_digest(&req.request_id, &hints);

    let (pub_inputs, witness, lock_witnesses, recovery_hints) = build_witness_and_lock_auths(
        fed_id,
        req.in_tree_id,
        req.out_tree_id,
        anchor_root,
        0,
        fee,
        bind_digest,
        req.inputs,
        req.outputs,
    )
    .map_err(js_err)?;

    let proof = prove_swap_melt(&pub_inputs, &witness).map_err(js_err)?;
    let swap_req = SwapRequest {
        request_id: req.request_id,
        in_tree_id: pub_inputs.in_tree_id,
        out_tree_id: pub_inputs.out_tree_id,
        anchor_root: pub_inputs.anchor_root,
        nullifiers: pub_inputs.nullifiers,
        out_commitments: pub_inputs.out_commitments,
        in_lock_hashes: pub_inputs.in_lock_hashes,
        fee: pub_inputs.fee,
        bind_digest: pub_inputs.bind_digest,
        stark_proof_b64: BASE64_STD.encode(&proof.0),
        lock_witnesses,
        recovery_hints,
    };
    serde_json::to_string(&swap_req).map_err(js_err)
}

#[wasm_bindgen]
pub fn ecash_prepare_and_prove_melt(request_json: &str) -> Result<String, JsValue> {
    let req: PrepareMeltRequestDto = serde_json::from_str(request_json).map_err(js_err)?;
    let fed_id = decode_hex_fixed::<32>(&req.federation_id_hex, "federation_id").map_err(js_err)?;
    let anchor_root =
        decode_hex_fixed::<32>(&req.anchor_root_hex, "anchor_root").map_err(js_err)?;
    let target_addr_hash =
        decode_hex_fixed::<32>(&req.target_addr_hash_hex, "target_addr_hash").map_err(js_err)?;
    let payout_grains = parse_u64_str(&req.payout_grains, "payout_grains").map_err(js_err)?;
    let fee_reserve_grains =
        parse_u64_str(&req.fee_reserve_grains, "fee_reserve_grains").map_err(js_err)?;
    let fee = parse_u64_str(&req.fee, "fee").map_err(js_err)?;
    let melt_amount = payout_grains
        .checked_add(fee_reserve_grains)
        .ok_or_else(|| js_err("melt_amount overflow"))?;

    let refund_note_id = match &req.refund_note_id_hex {
        Some(h) if !h.trim().is_empty() => {
            Some(decode_hex_fixed::<32>(h, "refund_note_id").map_err(js_err)?)
        }
        _ => None,
    };
    let refund_lock_hash = match &req.refund_lock_hash_hex {
        Some(h) if !h.trim().is_empty() => {
            Some(decode_hex_fixed::<32>(h, "refund_lock_hash").map_err(js_err)?)
        }
        _ => None,
    };

    let hints: Vec<RecoveryHintEnvelope> = req
        .change_outputs
        .iter()
        .filter_map(|o| o.recovery_hint.clone())
        .collect();
    let zero_hash: Hash32 = [0u8; 32];
    let bind_digest = compute_melt_bind_digest_with_refund(
        &req.request_id,
        &req.quote_id,
        req.target_addr_version,
        &target_addr_hash,
        payout_grains,
        refund_note_id.as_ref().unwrap_or(&zero_hash),
        refund_lock_hash.as_ref().unwrap_or(&zero_hash),
        &hints,
        req.refund_recovery_hint.as_ref(),
    );

    let (pub_inputs, witness, lock_witnesses, recovery_hints) = build_witness_and_lock_auths(
        fed_id,
        req.in_tree_id,
        req.out_tree_id,
        anchor_root,
        melt_amount,
        fee,
        bind_digest,
        req.inputs,
        req.change_outputs,
    )
    .map_err(js_err)?;

    let proof = prove_swap_melt(&pub_inputs, &witness).map_err(js_err)?;
    let melt_req = MeltRequest {
        request_id: req.request_id,
        quote_id: req.quote_id,
        in_tree_id: pub_inputs.in_tree_id,
        out_tree_id: pub_inputs.out_tree_id,
        anchor_root: pub_inputs.anchor_root,
        nullifiers: pub_inputs.nullifiers,
        out_commitments: pub_inputs.out_commitments,
        in_lock_hashes: pub_inputs.in_lock_hashes,
        fee: pub_inputs.fee,
        bind_digest: pub_inputs.bind_digest,
        stark_proof_b64: BASE64_STD.encode(&proof.0),
        lock_witnesses,
        refund_note_id,
        refund_lock_hash,
        recovery_hints,
        refund_recovery_hint: req.refund_recovery_hint,
    };
    serde_json::to_string(&melt_req).map_err(js_err)
}

#[derive(Deserialize)]
struct VerifyStarkPublicInputsDto {
    federation_id_hex: String,
    in_tree_id: u32,
    out_tree_id: u32,
    anchor_root_hex: String,
    nullifiers_hex: Vec<String>,
    out_commitments_hex: Vec<String>,
    in_lock_hashes_hex: Vec<String>,
    melt_amount: String,
    fee: String,
    bind_digest_hex: String,
}

#[wasm_bindgen]
pub fn ecash_verify_stark_proof(
    public_inputs_json: &str,
    stark_proof_b64: &str,
) -> Result<bool, JsValue> {
    let dto: VerifyStarkPublicInputsDto =
        serde_json::from_str(public_inputs_json).map_err(js_err)?;
    let proof_bytes = BASE64_STD
        .decode(stark_proof_b64.trim())
        .map_err(|e| js_err(format!("invalid stark_proof_b64: {e}")))?;

    let mut nullifiers = Vec::with_capacity(dto.nullifiers_hex.len());
    for h in dto.nullifiers_hex {
        nullifiers.push(decode_hex_fixed::<32>(&h, "nullifier").map_err(js_err)?);
    }
    let mut out_commitments = Vec::with_capacity(dto.out_commitments_hex.len());
    for h in dto.out_commitments_hex {
        out_commitments.push(decode_hex_fixed::<32>(&h, "out_commitment").map_err(js_err)?);
    }
    let mut in_lock_hashes = Vec::with_capacity(dto.in_lock_hashes_hex.len());
    for h in dto.in_lock_hashes_hex {
        in_lock_hashes.push(decode_hex_fixed::<32>(&h, "in_lock_hash").map_err(js_err)?);
    }

    let pub_inputs = SwapMeltPublicInputs {
        federation_id: decode_hex_fixed::<32>(&dto.federation_id_hex, "federation_id")
            .map_err(js_err)?,
        in_tree_id: dto.in_tree_id,
        out_tree_id: dto.out_tree_id,
        anchor_root: decode_hex_fixed::<32>(&dto.anchor_root_hex, "anchor_root").map_err(js_err)?,
        nullifiers,
        out_commitments,
        in_lock_hashes,
        melt_amount: parse_u64_str(&dto.melt_amount, "melt_amount").map_err(js_err)?,
        fee: parse_u64_str(&dto.fee, "fee").map_err(js_err)?,
        bind_digest: decode_hex_fixed::<32>(&dto.bind_digest_hex, "bind_digest").map_err(js_err)?,
    };

    Ok(verify_swap_melt(&pub_inputs, &StarkProofBytes(proof_bytes)).is_ok())
}
