//! SIP-0003: Deterministic One-Way Sub-Seed Derivation (`scruple-subseed-v1`)
//! and type-safe portable sub-seed envelope (`xslsubA...`).
//!
//! Normative rules:
//! - Standard BLAKE3 default hash mode (`blake3::Hasher::new()`), NEVER `derive_key`/`new_keyed`:
//!   `sub_seed_64 = BLAKE3_XOF("scruple-subseed-v1" || master_seed_64 || u32_le(subseed_index))[0..64]`
//! - Hard-reject `subseed_index == 0` everywhere (primary wallet uses raw `master_seed_64`).
//! - Strict 105-char `xslsubA...` envelope:
//!   `EncodedSubSeed := "xslsubA" || base64url_nopad(payload || checksum_4)`
//!   `payload := version (0x01) || u32_le(subseed_index) || sub_seed_64` (69 B)
//!   `checksum_4 := BLAKE3("scruple-subseed-token-v1" || payload)[0..4]` (4 B)
//!   Total raw length = 73 B -> 98 unpadded canonical base64url chars -> 105 ASCII chars.
//! - Zero secret leakage in error messages or `Debug` output; intermediate buffers zeroized.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

/// Domain separation tag for SIP-0003 §3.2 one-way sub-seed derivation (18 bytes).
pub const DOMAIN_SUBSEED: &[u8] = b"scruple-subseed-v1";
/// Domain separation tag for SIP-0003 §3.4 envelope integrity checksum (24 bytes).
pub const DOMAIN_SUBSEED_TOKEN: &[u8] = b"scruple-subseed-token-v1";
/// Canonical SIP-0003 §3.4 portable envelope prefix (7 ASCII characters).
pub const SUBSEED_TOKEN_PREFIX: &str = "xslsubA";
/// Envelope payload schema version (`0x01`).
pub const SUBSEED_TOKEN_VERSION_V1: u8 = 0x01;
/// Seed length in bytes (`64`).
pub const SUBSEED_SEED_LEN: usize = 64;
/// Payload length in bytes (`1 + 4 + 64 = 69`).
pub const SUBSEED_PAYLOAD_LEN: usize = 1 + 4 + SUBSEED_SEED_LEN;
/// BLAKE3 checksum length in bytes (`4`).
pub const SUBSEED_CHECKSUM_LEN: usize = 4;
/// Total decoded binary envelope length (`69 + 4 = 73` bytes).
pub const SUBSEED_RAW_LEN: usize = SUBSEED_PAYLOAD_LEN + SUBSEED_CHECKSUM_LEN;
/// Exact encoded ASCII length of `xslsubA...` (`7 + 98 = 105` characters).
pub const SUBSEED_TOKEN_LEN: usize = 105;

/// Decoded SIP-0003 `xslsubA...` sub-seed envelope.
///
/// Redacts `sub_seed` in `Debug` output and zeroizes secret bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedSubSeed {
    pub version: u8,
    pub subseed_index: u32,
    pub sub_seed: Zeroizing<[u8; SUBSEED_SEED_LEN]>,
}

impl fmt::Debug for DecodedSubSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedSubSeed")
            .field("version", &self.version)
            .field("subseed_index", &self.subseed_index)
            .field("sub_seed", &"<redacted>")
            .finish()
    }
}

/// Strictly decode a 64-byte hex-encoded secret seed without echoing any character of the input
/// in error messages.
pub fn decode_secret_hex_64(s: &str, label: &str) -> Result<Zeroizing<[u8; 64]>, String> {
    if s.len() != 128 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid {label}: expected exact 128 hexadecimal characters (64 bytes)"
        ));
    }
    let mut out = Zeroizing::new([0u8; 64]);
    hex::decode_to_slice(s, out.as_mut()).map_err(|_| {
        format!("invalid {label}: expected exact 128 hexadecimal characters (64 bytes)")
    })?;
    Ok(out)
}

/// Validate a JS `number` (`f64`) passed across the WASM FFI boundary as a strictly positive
/// `u32` sub-seed index (`1 <= subseed_index <= 0xFFFF_FFFF`), preventing JavaScript `ToUint32`
/// wraparound of negative, fractional, NaN, Infinity, or out-of-range numbers.
pub fn parse_js_subseed_index(index: f64) -> Result<u32, String> {
    if !index.is_finite() || index.fract() != 0.0 || index < 0.0 || index > (u32::MAX as f64) {
        return Err(
            "InvalidSubSeedIndex: subseed_index must be an integer in 1..=4294967295".into(),
        );
    }
    let idx = index as u32;
    if idx == 0 {
        return Err("InvalidSubSeedIndex(0): subseed_index must be >= 1".into());
    }
    Ok(idx)
}

/// Deterministically derive an isolated one-way 64-byte child sub-seed per SIP-0003 §3.2:
///
/// ```text
/// sub_seed_64 = BLAKE3_XOF(
///     "scruple-subseed-v1" || master_seed_64 || u32_le(subseed_index)
/// )[0..64]
/// ```
///
/// Hard-rejects `subseed_index == 0`.
pub fn derive_sub_seed(
    master_seed: &[u8; SUBSEED_SEED_LEN],
    subseed_index: u32,
) -> Result<Zeroizing<[u8; SUBSEED_SEED_LEN]>, String> {
    if subseed_index == 0 {
        return Err("InvalidSubSeedIndex(0): subseed_index must be >= 1".into());
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SUBSEED);
    hasher.update(master_seed);
    hasher.update(&subseed_index.to_le_bytes());
    let mut out = Zeroizing::new([0u8; SUBSEED_SEED_LEN]);
    hasher.finalize_xof().fill(out.as_mut());
    Ok(out)
}

fn compute_token_checksum(payload: &[u8]) -> [u8; SUBSEED_CHECKSUM_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_SUBSEED_TOKEN);
    hasher.update(payload);
    let digest = hasher.finalize();
    let mut checksum = [0u8; SUBSEED_CHECKSUM_LEN];
    checksum.copy_from_slice(&digest.as_bytes()[..SUBSEED_CHECKSUM_LEN]);
    checksum
}

/// Encode `(subseed_index, sub_seed)` into the canonical 105-character SIP-0003 §3.4
/// `xslsubA...` portable envelope.
///
/// Hard-rejects `subseed_index == 0` and all-zero `sub_seed`.
pub fn encode_sub_seed_token(
    subseed_index: u32,
    sub_seed: &[u8; SUBSEED_SEED_LEN],
) -> Result<Zeroizing<String>, String> {
    if subseed_index == 0 {
        return Err("InvalidSubSeedIndex(0): subseed_index must be >= 1".into());
    }
    if sub_seed.iter().all(|&b| b == 0) {
        return Err("invalid sub-seed: all-zero sub-seed is forbidden".into());
    }

    let mut raw = Zeroizing::new([0u8; SUBSEED_RAW_LEN]);
    raw[0] = SUBSEED_TOKEN_VERSION_V1;
    raw[1..5].copy_from_slice(&subseed_index.to_le_bytes());
    raw[5..SUBSEED_PAYLOAD_LEN].copy_from_slice(sub_seed);

    let checksum = compute_token_checksum(&raw[..SUBSEED_PAYLOAD_LEN]);
    raw[SUBSEED_PAYLOAD_LEN..].copy_from_slice(&checksum);

    let b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(&raw[..]));
    let mut token = Zeroizing::new(String::with_capacity(SUBSEED_TOKEN_LEN));
    token.push_str(SUBSEED_TOKEN_PREFIX);
    token.push_str(&b64);
    Ok(token)
}

fn is_base64url_nopad_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// Strictly decode and verify a 105-character SIP-0003 §3.4 `xslsubA...` envelope.
///
/// Enforces:
/// - Exact `"xslsubA"` prefix (no whitespace, no URI wrappers)
/// - No `'='` padding and strict RFC 4648 §5 base64url alphabet only
/// - Exact 105-character length (73 decoded bytes) and canonical trailing bits
/// - 4-byte BLAKE3 checksum verification BEFORE inspecting payload fields
/// - `version == 0x01`, `subseed_index >= 1`, and non-all-zero `sub_seed`
/// - Error messages NEVER echo any portion of the secret token
pub fn decode_sub_seed_token(token: &str) -> Result<DecodedSubSeed, String> {
    let Some(b64_part) = token.strip_prefix(SUBSEED_TOKEN_PREFIX) else {
        return Err("invalid sub-seed token: missing exact 'xslsubA' prefix".into());
    };

    if b64_part.as_bytes().contains(&b'=') {
        return Err("invalid sub-seed token: base64url padding '=' is forbidden".into());
    }
    if !b64_part.bytes().all(is_base64url_nopad_byte) {
        return Err("invalid sub-seed token: contains invalid base64url character".into());
    }
    if token.len() != SUBSEED_TOKEN_LEN {
        return Err(format!(
            "invalid sub-seed token: expected exact length {SUBSEED_TOKEN_LEN} characters"
        ));
    }

    let decoded = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(b64_part.as_bytes())
            .map_err(|_| "invalid sub-seed token: non-canonical base64url encoding".to_string())?,
    );
    if decoded.len() != SUBSEED_RAW_LEN {
        return Err(format!(
            "invalid sub-seed token: expected {SUBSEED_RAW_LEN} decoded bytes"
        ));
    }

    // Defense-in-depth canonical check against any non-canonical encoding representation.
    let reencoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(&decoded[..]));
    if reencoded.as_str() != b64_part {
        return Err("invalid sub-seed token: non-canonical base64url encoding".into());
    }

    // Normative §3.4 Rule 1: verify 4-byte BLAKE3 checksum BEFORE accepting payload fields.
    let (payload, checksum) = decoded.split_at(SUBSEED_PAYLOAD_LEN);
    let expected = compute_token_checksum(payload);
    let mut diff = 0u8;
    for i in 0..SUBSEED_CHECKSUM_LEN {
        diff |= checksum[i] ^ expected[i];
    }
    if diff != 0 {
        return Err("invalid sub-seed token: checksum verification failed".into());
    }

    let version = payload[0];
    if version != SUBSEED_TOKEN_VERSION_V1 {
        return Err(format!(
            "invalid sub-seed token: unsupported version {version} (expected {SUBSEED_TOKEN_VERSION_V1})"
        ));
    }

    let subseed_index = u32::from_le_bytes(payload[1..5].try_into().unwrap());
    if subseed_index == 0 {
        return Err("InvalidSubSeedIndex(0): subseed_index must be >= 1".into());
    }

    let mut sub_seed = Zeroizing::new([0u8; SUBSEED_SEED_LEN]);
    sub_seed.copy_from_slice(&payload[5..SUBSEED_PAYLOAD_LEN]);
    if sub_seed.iter().all(|&b| b == 0) {
        return Err("invalid sub-seed token: all-zero sub-seed is forbidden".into());
    }

    Ok(DecodedSubSeed {
        version,
        subseed_index,
        sub_seed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bip39::{Language, Mnemonic};
    use scruple_cash_core::{
        derive_child_seed, derive_note_secret, derive_send_note_secret, mnemonic_to_master_seed,
    };

    fn forge_raw_token(version: u8, subseed_index: u32, sub_seed: [u8; 64]) -> String {
        let mut raw = [0u8; SUBSEED_RAW_LEN];
        raw[0] = version;
        raw[1..5].copy_from_slice(&subseed_index.to_le_bytes());
        raw[5..SUBSEED_PAYLOAD_LEN].copy_from_slice(&sub_seed);
        let checksum = compute_token_checksum(&raw[..SUBSEED_PAYLOAD_LEN]);
        raw[SUBSEED_PAYLOAD_LEN..].copy_from_slice(&checksum);
        format!("{SUBSEED_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw))
    }

    #[test]
    fn sip0003_golden_vector_a_and_downstream_derivations() {
        let master_seed = [0x11u8; 64];

        // index = 0 MUST error
        let err0 = derive_sub_seed(&master_seed, 0).unwrap_err();
        assert!(err0.contains("InvalidSubSeedIndex(0)"));

        // index = 1
        let sub1 = derive_sub_seed(&master_seed, 1).unwrap();
        assert_eq!(
            hex::encode(*sub1),
            "569fdd821a79028dde4d9f3820a8178af950aee201e7984528c5dcb8d6558b9c5ab391ddfdbc440388a5b62a2c1788547d750193682f763877b4ca99ad5eea58"
        );
        let tok1 = encode_sub_seed_token(1, &sub1).unwrap();
        assert_eq!(tok1.len(), 105);
        assert_eq!(
            tok1.as_str(),
            "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA"
        );
        let dec1 = decode_sub_seed_token(&tok1).unwrap();
        assert_eq!(dec1.version, 1);
        assert_eq!(dec1.subseed_index, 1);
        assert_eq!(*dec1.sub_seed, *sub1);

        // Downstream L1 scruple-hd-v1 child seed (index = 0)
        let l1_child0 = derive_child_seed(&sub1, 0);
        assert_eq!(
            hex::encode(l1_child0),
            "49e7a30ec8b397aec61f3fe1cab286ef4e95871d1c8edf98c5d49e0d04bbb44c"
        );

        // Downstream SIP-0002 scruple-ecash-secret-v1 (fed_id = [0xAA; 32], tree_id = 0, counter = 0)
        let fed_id = [0xAAu8; 32];
        let ecash_sec0 = derive_note_secret(&sub1, &fed_id, 0, 0);
        assert_eq!(
            hex::encode(*ecash_sec0),
            "4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5"
        );

        // Downstream SIP-0002 scruple-ecash-send-secret-v1 (fed_id = [0xAA; 32], tree_id = 0, send_counter = 0)
        let send_sec0 = derive_send_note_secret(&sub1, &fed_id, 0, 0);
        assert_eq!(
            hex::encode(*send_sec0),
            "c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4"
        );

        // index = 2
        let sub2 = derive_sub_seed(&master_seed, 2).unwrap();
        assert_eq!(
            hex::encode(*sub2),
            "c5fd1e8b9d1ded3453b387d697c7a40734b5298425248869a8534a8e651ea28301150ee7f9060abe5d0f0b2722c1269b2a18696f8be3e104ba6a680ee4bf3429"
        );
        let tok2 = encode_sub_seed_token(2, &sub2).unwrap();
        assert_eq!(tok2.len(), 105);
        assert_eq!(
            tok2.as_str(),
            "xslsubAAQIAAADF_R6LnR3tNFOzh9aXx6QHNLUphCUkiGmoU0qOZR6igwEVDuf5Bgq-XQ8LJyLBJpsqGGlvi-PhBLpqaA7kvzQpDPVsOg"
        );
        let dec2 = decode_sub_seed_token(&tok2).unwrap();
        assert_eq!(dec2.subseed_index, 2);
        assert_eq!(*dec2.sub_seed, *sub2);
    }

    #[test]
    fn sip0003_golden_vector_b_bip39_zero_entropy() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase).unwrap();
        let master_seed = mnemonic_to_master_seed(&mnemonic, "");
        assert_eq!(
            hex::encode(*master_seed),
            "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
        );

        let sub1 = derive_sub_seed(&master_seed, 1).unwrap();
        assert_eq!(
            hex::encode(*sub1),
            "dda57fcdb087a72bf088590fc72d11b20a0b6874d13e545bdf098f386061cd5cb59c45f057f666cc4306608094d939c459c88ea4a5f7a285b83b296b9485ad10"
        );
        let tok1 = encode_sub_seed_token(1, &sub1).unwrap();
        assert_eq!(
            tok1.as_str(),
            "xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ"
        );
        let dec1 = decode_sub_seed_token(&tok1).unwrap();
        assert_eq!(dec1.subseed_index, 1);
        assert_eq!(*dec1.sub_seed, *sub1);
    }

    #[test]
    fn strict_decoder_negative_cases_and_no_secret_leakage() {
        let valid = "xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA";
        let valid2 = "xslsubAAQIAAADF_R6LnR3tNFOzh9aXx6QHNLUphCUkiGmoU0qOZR6igwEVDuf5Bgq-XQ8LJyLBJpsqGGlvi-PhBLpqaA7kvzQpDPVsOg";
        let secret_fragment = "Wn92CGnkCjd5";

        // Leading/trailing whitespace rejected
        for bad in [
            format!(" {valid}"),
            format!("{valid}\n"),
            format!("\t{valid}"),
        ] {
            let err = decode_sub_seed_token(&bad).unwrap_err();
            assert!(!err.contains(secret_fragment));
        }

        // Wrong prefix / URI wrapper / padding / std base64 chars
        for bad in [
            valid.replacen("xslsubA", "scashA", 1),
            format!("scruple:{valid}"),
            format!("{valid}=="),
            valid.replace('-', "+"),
            valid2.replace('_', "/"),
            valid[..104].to_string(),
            format!("{valid}A"),
        ] {
            let err = decode_sub_seed_token(&bad).unwrap_err();
            assert!(!err.contains(secret_fragment));
            assert!(!err.contains("DF_R6LnR3tNF"));
        }

        // Non-canonical trailing bits in last base64url char ('A' -> 'B')
        assert!(valid.ends_with('A'));
        let non_canonical = format!("{}B", &valid[..104]);
        let err = decode_sub_seed_token(&non_canonical).unwrap_err();
        assert!(!err.contains(secret_fragment));

        // Corrupted checksum (flip a payload char while keeping canonical last char)
        let mut flipped: Vec<u8> = valid.as_bytes().to_vec();
        flipped[15] = if flipped[15] == b'a' { b'b' } else { b'a' };
        let corrupted = String::from_utf8(flipped).unwrap();
        let err = decode_sub_seed_token(&corrupted).unwrap_err();
        assert!(err.contains("checksum"));
        assert!(!err.contains(secret_fragment));

        // Valid checksum but invalid version (0x02)
        let bad_ver = forge_raw_token(2, 1, [0x22u8; 64]);
        let err = decode_sub_seed_token(&bad_ver).unwrap_err();
        assert!(err.contains("version"));

        // Valid checksum but forbidden subseed_index == 0
        let zero_idx = forge_raw_token(1, 0, [0x22u8; 64]);
        let err = decode_sub_seed_token(&zero_idx).unwrap_err();
        assert!(err.contains("InvalidSubSeedIndex(0)"));

        // Valid checksum but all-zero sub_seed
        let zero_seed = forge_raw_token(1, 1, [0u8; 64]);
        let err = decode_sub_seed_token(&zero_seed).unwrap_err();
        assert!(err.contains("all-zero"));

        // Encode rejects index 0 and all-zero seed
        assert!(encode_sub_seed_token(0, &[0x22u8; 64]).is_err());
        assert!(encode_sub_seed_token(1, &[0u8; 64]).is_err());

        // Debug output redacts sub_seed
        let dec = decode_sub_seed_token(valid).unwrap();
        let dbg = format!("{dec:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("569fdd82"));

        // JS index validation rejects 0, negative, float, NaN, Infinity, > u32::MAX
        for bad_idx in [
            0.0,
            -1.0,
            1.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            4_294_967_296.0,
        ] {
            assert!(parse_js_subseed_index(bad_idx).is_err());
        }
        assert_eq!(parse_js_subseed_index(1.0).unwrap(), 1);
        assert_eq!(parse_js_subseed_index(u32::MAX as f64).unwrap(), u32::MAX);
    }
}
