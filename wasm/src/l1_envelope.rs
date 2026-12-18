//! Scruple `WalletFileEnvelope` v1 encryption & decryption (Argon2id + ChaCha20-Poly1305).
//!
//! 100% compatible with `scruple` desktop, `scruple-android`, and `scruple-chrome` wallet files.
//! Enforces strict anti-downgrade rules: encrypted decryption paths REJECT `encrypted: false`
//! envelopes and optionally bind a storage slot/context identifier into the AEAD AAD.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const WALLET_FORMAT_VERSION: u32 = 1;
pub const ARGON2_M_COST: u32 = 19_456; // 19 MiB
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletFileEnvelopeRaw {
    pub version: u32,
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_m_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_t_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_p_cost: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciphertext_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_context: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet: Option<serde_json::Value>,
}

fn build_envelope_aad(
    version: u32,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt_hex: &str,
    storage_context: Option<&str>,
) -> String {
    match storage_context {
        Some(ctx) if !ctx.is_empty() => {
            format!("scruple-wallet-v{version}:argon2id:{m_cost}:{t_cost}:{p_cost}:{salt_hex}:ctx:{ctx}")
        }
        _ => format!("scruple-wallet-v{version}:argon2id:{m_cost}:{t_cost}:{p_cost}:{salt_hex}"),
    }
}

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| format!("invalid Argon2id parameters: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase, salt, key.as_mut())
        .map_err(|e| format!("Argon2id key derivation failed: {e}"))?;
    Ok(key)
}

pub fn encrypt_wallet_envelope(
    wallet_json: &str,
    passphrase: &str,
    storage_context: Option<&str>,
) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("passphrase cannot be empty".into());
    }
    let _: serde_json::Value =
        serde_json::from_str(wallet_json).map_err(|e| format!("invalid wallet JSON: {e}"))?;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let derived_key = derive_argon2id_key(
        passphrase.as_bytes(),
        &salt,
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;

    let salt_hex = hex::encode(salt);
    let nonce_hex = hex::encode(nonce_bytes);
    let normalized_ctx = storage_context.filter(|c| !c.is_empty());
    let aad = build_envelope_aad(
        WALLET_FORMAT_VERSION,
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
        &salt_hex,
        normalized_ctx,
    );

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: wallet_json.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "ChaCha20-Poly1305 encryption failed".to_string())?;

    let env = WalletFileEnvelopeRaw {
        version: WALLET_FORMAT_VERSION,
        encrypted: true,
        kdf: Some("argon2id".to_string()),
        kdf_m_cost: Some(ARGON2_M_COST),
        kdf_t_cost: Some(ARGON2_T_COST),
        kdf_p_cost: Some(ARGON2_P_COST),
        salt_hex: Some(salt_hex),
        nonce_hex: Some(nonce_hex),
        ciphertext_hex: Some(hex::encode(ciphertext)),
        storage_context: normalized_ctx.map(|s| s.to_string()),
        wallet: None,
    };

    serde_json::to_string_pretty(&env).map_err(|e| format!("envelope serialization failed: {e}"))
}

/// Strictly decrypt an Argon2id + ChaCha20-Poly1305 encrypted `WalletFileEnvelope` v1.
///
/// Always REJECTS plaintext (`encrypted: false`) envelopes (H2 anti-downgrade) and verifies
/// `expected_storage_context` inside the AEAD AAD when provided.
pub fn decrypt_encrypted_wallet_envelope(
    envelope_json: &str,
    passphrase: &str,
    expected_storage_context: Option<&str>,
) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("passphrase cannot be empty for encrypted wallet envelope".into());
    }
    let env: WalletFileEnvelopeRaw =
        serde_json::from_str(envelope_json).map_err(|e| format!("invalid envelope JSON: {e}"))?;
    if env.version != WALLET_FORMAT_VERSION {
        return Err(format!(
            "unsupported wallet envelope version {} (expected {WALLET_FORMAT_VERSION})",
            env.version
        ));
    }
    if !env.encrypted {
        return Err(
            "refusing plaintext wallet envelope (encrypted: false) in encrypted decryption path"
                .into(),
        );
    }

    let expected_ctx = expected_storage_context.filter(|c| !c.is_empty());
    let declared_ctx = env.storage_context.as_deref().filter(|c| !c.is_empty());
    if expected_ctx != declared_ctx {
        return Err(
            "wallet envelope storage context mismatch (possible cross-slot ciphertext replay)"
                .into(),
        );
    }

    if env.kdf.as_deref() != Some("argon2id") {
        return Err(format!("unsupported KDF: {:?}", env.kdf));
    }
    let m_cost = env.kdf_m_cost.ok_or("missing kdf_m_cost")?;
    let t_cost = env.kdf_t_cost.ok_or("missing kdf_t_cost")?;
    let p_cost = env.kdf_p_cost.ok_or("missing kdf_p_cost")?;
    if m_cost == 0 || m_cost > 262_144 || t_cost == 0 || t_cost > 16 || p_cost == 0 || p_cost > 16 {
        return Err("Argon2id parameters out of safe bounds".into());
    }

    let salt_hex = env.salt_hex.as_deref().ok_or("missing salt_hex")?;
    let nonce_hex = env.nonce_hex.as_deref().ok_or("missing nonce_hex")?;
    let ciphertext_hex = env
        .ciphertext_hex
        .as_deref()
        .ok_or("missing ciphertext_hex")?;

    let salt = hex::decode(salt_hex).map_err(|_| "invalid salt_hex")?;
    if salt.len() != SALT_LEN {
        return Err("invalid salt length".into());
    }
    let nonce_bytes = hex::decode(nonce_hex).map_err(|_| "invalid nonce_hex")?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err("invalid nonce length".into());
    }
    let ciphertext = hex::decode(ciphertext_hex).map_err(|_| "invalid ciphertext_hex")?;

    let derived_key = derive_argon2id_key(passphrase.as_bytes(), &salt, m_cost, t_cost, p_cost)?;
    let aad = build_envelope_aad(env.version, m_cost, t_cost, p_cost, salt_hex, expected_ctx);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&*derived_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                "decryption failed (wrong passphrase, mismatched context, or corrupted wallet envelope)"
                    .to_string()
            })?,
    );

    String::from_utf8(plaintext.to_vec())
        .map_err(|_| "decrypted wallet payload is not valid UTF-8".to_string())
}

/// Explicitly parse an unencrypted (`encrypted: false`) `WalletFileEnvelope` v1.
/// Rejects encrypted envelopes so callers must always explicitly choose encrypted vs plaintext import.
pub fn parse_plaintext_wallet_envelope(envelope_json: &str) -> Result<String, String> {
    let env: WalletFileEnvelopeRaw =
        serde_json::from_str(envelope_json).map_err(|e| format!("invalid envelope JSON: {e}"))?;
    if env.version != WALLET_FORMAT_VERSION {
        return Err(format!(
            "unsupported wallet envelope version {} (expected {WALLET_FORMAT_VERSION})",
            env.version
        ));
    }
    if env.encrypted {
        return Err(
            "wallet envelope is encrypted; use decrypt_encrypted_wallet_envelope with a passphrase"
                .into(),
        );
    }
    let wallet = env
        .wallet
        .ok_or_else(|| "plaintext envelope missing wallet field".to_string())?;
    serde_json::to_string(&wallet).map_err(|e| format!("wallet serialization failed: {e}"))
}
