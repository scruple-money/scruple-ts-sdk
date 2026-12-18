//! Scruple L1 canonical transaction binary codec, non-malleable txid/wtxid,
//! reorg-safe sighash, consensus-equivalent single-sig/multisig verification,
//! and Ownership-Proven FSS-RBF (`TxBump`).
//!
//! Bit-for-bit compatible with `scruple/src/types.rs`, `scruple/src/codec.rs`,
//! and `scruple/src/chain.rs` (`validate_transaction`).

use std::collections::{BTreeMap, BTreeSet};

use scruple_cash_core::{
    address_hash_from_pubkey, blake3_domain, check_signature_hints_fast, is_supported_addr_version,
    multisig_address_hash, sign_message, validate_public_key_curve, verify_signature, Decoder,
    Encoder, Hash32, ADDR_VERSION_MULTISIG_SQISIGN_L1, ADDR_VERSION_SQISIGN_L1, MAX_MULTISIG_KEYS,
    PK_LEN, SIG_LEN,
};

pub const MAX_TX_IO: usize = 1_024;
pub const MAX_TX_SIZE: usize = 100_000;
pub const MIN_TX_AUTH_BYTES: usize = 1 + PK_LEN + SIG_LEN;
pub const MAX_RBF_SHRINK_PROOFS: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub height: u64,
    pub tx_index: u32,
    pub out_index: u32,
}

impl OutPoint {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_varint(self.height);
        enc.write_varint(self.tx_index as u64);
        enc.write_varint(self.out_index as u64);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, String> {
        let height = dec.read_varint().map_err(|e| e.to_string())?;
        let tx_index = dec
            .read_varint_usize(u32::MAX as usize)
            .map_err(|e| e.to_string())? as u32;
        let out_index = dec
            .read_varint_usize(u32::MAX as usize)
            .map_err(|e| e.to_string())? as u32;
        Ok(Self {
            height,
            tx_index,
            out_index,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Output {
    pub addr_version: u8,
    pub addr_hash: Hash32,
    pub amount: u64,
}

impl Output {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_u8(self.addr_version);
        enc.write_bytes(&self.addr_hash);
        enc.write_varint(self.amount);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, String> {
        let addr_version = dec.read_u8().map_err(|e| e.to_string())?;
        let addr_hash = dec.read_array::<32>().map_err(|e| e.to_string())?;
        let amount = dec.read_varint().map_err(|e| e.to_string())?;
        Ok(Self {
            addr_version,
            addr_hash,
            amount,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum TxAuth {
    SingleSig {
        pubkey: [u8; PK_LEN],
        sig: [u8; SIG_LEN],
    },
    Multisig {
        threshold: u8,
        pubkeys: Vec<[u8; PK_LEN]>,
        sigs: Vec<(u8, [u8; SIG_LEN])>,
    },
}

impl TxAuth {
    pub fn addr_version(&self) -> u8 {
        match self {
            Self::SingleSig { .. } => ADDR_VERSION_SQISIGN_L1,
            Self::Multisig { .. } => ADDR_VERSION_MULTISIG_SQISIGN_L1,
        }
    }

    pub fn addr_hash(&self) -> Result<Hash32, String> {
        match self {
            Self::SingleSig { pubkey, .. } => Ok(address_hash_from_pubkey(pubkey)),
            Self::Multisig {
                threshold, pubkeys, ..
            } => multisig_address_hash(*threshold, pubkeys).map_err(|e| e.to_string()),
        }
    }

    /// Structural & canonical-ordering validation matching `scruple/src/types.rs::TxAuth::validate_structure`.
    pub fn validate_structure(&self) -> Result<(), String> {
        match self {
            Self::SingleSig { .. } => Ok(()),
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                if pubkeys.is_empty() || pubkeys.len() > MAX_MULTISIG_KEYS {
                    return Err(format!(
                        "multisig key count {} out of range 1..={MAX_MULTISIG_KEYS}",
                        pubkeys.len()
                    ));
                }
                if *threshold == 0 || (*threshold as usize) > pubkeys.len() {
                    return Err(format!(
                        "multisig threshold {threshold} out of range 1..={}",
                        pubkeys.len()
                    ));
                }
                for w in pubkeys.windows(2) {
                    if w[0] >= w[1] {
                        return Err(
                            "multisig pubkeys must be strictly sorted ascending without duplicates"
                                .into(),
                        );
                    }
                }
                if sigs.len() != *threshold as usize {
                    return Err(format!(
                        "multisig signature count {} != threshold {threshold}",
                        sigs.len()
                    ));
                }
                let n = pubkeys.len() as u8;
                for (i, (signer_idx, _)) in sigs.iter().enumerate() {
                    if *signer_idx >= n {
                        return Err(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        ));
                    }
                    if i > 0 && sigs[i - 1].0 >= *signer_idx {
                        return Err(
                            "multisig signer indices must be strictly sorted ascending without duplicates"
                                .into(),
                        );
                    }
                }
                Ok(())
            }
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        match self {
            Self::SingleSig { pubkey, sig } => {
                enc.write_u8(ADDR_VERSION_SQISIGN_L1);
                enc.write_bytes(pubkey);
                enc.write_bytes(sig);
            }
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                enc.write_u8(ADDR_VERSION_MULTISIG_SQISIGN_L1);
                enc.write_u8(*threshold);
                enc.write_u8(u8::try_from(pubkeys.len()).unwrap_or(u8::MAX));
                for pk in pubkeys {
                    enc.write_bytes(pk);
                }
                enc.write_u8(u8::try_from(sigs.len()).unwrap_or(u8::MAX));
                for (signer_idx, sig) in sigs {
                    enc.write_u8(*signer_idx);
                    enc.write_bytes(sig);
                }
            }
        }
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, String> {
        let tag = dec.read_u8().map_err(|e| e.to_string())?;
        match tag {
            ADDR_VERSION_SQISIGN_L1 => {
                let pubkey = dec.read_array::<PK_LEN>().map_err(|e| e.to_string())?;
                let sig = dec.read_array::<SIG_LEN>().map_err(|e| e.to_string())?;
                Ok(Self::SingleSig { pubkey, sig })
            }
            ADDR_VERSION_MULTISIG_SQISIGN_L1 => {
                let threshold = dec.read_u8().map_err(|e| e.to_string())?;
                let n = dec.read_u8().map_err(|e| e.to_string())?;
                if threshold == 0 {
                    return Err("multisig threshold cannot be 0".into());
                }
                if n == 0 || (n as usize) > MAX_MULTISIG_KEYS {
                    return Err(format!(
                        "multisig key count {n} out of range 1..={MAX_MULTISIG_KEYS}"
                    ));
                }
                if threshold > n {
                    return Err(format!(
                        "multisig threshold {threshold} exceeds key count {n}"
                    ));
                }
                let mut pubkeys = Vec::with_capacity(n as usize);
                for i in 0..(n as usize) {
                    let pk = dec.read_array::<PK_LEN>().map_err(|e| e.to_string())?;
                    if i > 0 && pubkeys[i - 1] >= pk {
                        return Err("multisig pubkeys must be strictly sorted ascending".into());
                    }
                    pubkeys.push(pk);
                }
                let m = dec.read_u8().map_err(|e| e.to_string())?;
                if m != threshold {
                    return Err(format!(
                        "multisig signature count {m} != threshold {threshold}"
                    ));
                }
                let mut sigs: Vec<(u8, [u8; SIG_LEN])> = Vec::with_capacity(m as usize);
                for i in 0..(m as usize) {
                    let signer_idx = dec.read_u8().map_err(|e| e.to_string())?;
                    if signer_idx >= n {
                        return Err(format!(
                            "multisig signer index {signer_idx} >= key count {n}"
                        ));
                    }
                    if i > 0 && sigs[i - 1].0 >= signer_idx {
                        return Err(
                            "multisig signer indices must be strictly sorted ascending".into()
                        );
                    }
                    let sig = dec.read_array::<SIG_LEN>().map_err(|e| e.to_string())?;
                    sigs.push((signer_idx, sig));
                }
                Ok(Self::Multisig {
                    threshold,
                    pubkeys,
                    sigs,
                })
            }
            _ => Err(format!("unsupported TxAuth tag {tag}")),
        }
    }

    pub fn verify(&self, message: &[u8]) -> Result<(), String> {
        self.validate_structure()?;
        match self {
            Self::SingleSig { pubkey, sig } => {
                check_signature_hints_fast(pubkey, sig).map_err(|e| e.to_string())?;
                verify_signature(pubkey, message, sig).map_err(|e| e.to_string())
            }
            Self::Multisig {
                threshold,
                pubkeys,
                sigs,
            } => {
                if sigs.len() != *threshold as usize {
                    return Err(format!(
                        "multisig sig count {} != threshold {threshold}",
                        sigs.len()
                    ));
                }
                for pk in pubkeys {
                    validate_public_key_curve(pk).map_err(|e| e.to_string())?;
                }
                for (idx, sig) in sigs {
                    let pk = pubkeys
                        .get(*idx as usize)
                        .ok_or_else(|| format!("multisig signer index {idx} out of bounds"))?;
                    check_signature_hints_fast(pk, sig).map_err(|e| e.to_string())?;
                    verify_signature(pk, message, sig).map_err(|e| e.to_string())?;
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub txid: Hash32,
    pub output: Output,
    pub is_coinbase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub coinbase_height: Option<u64>,
    pub inputs: Vec<OutPoint>,
    pub outputs: Vec<Output>,
    pub auth: Vec<TxAuth>,
}

impl Transaction {
    pub fn is_coinbase(&self) -> bool {
        self.coinbase_height.is_some()
    }

    pub fn encode_body(&self, enc: &mut Encoder) {
        match self.coinbase_height {
            Some(h) => {
                enc.write_u8(1);
                enc.write_varint(h);
            }
            None => {
                enc.write_u8(0);
                enc.write_varint(self.inputs.len() as u64);
                for inp in &self.inputs {
                    inp.encode(enc);
                }
            }
        }
        enc.write_varint(self.outputs.len() as u64);
        for out in &self.outputs {
            out.encode(enc);
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        self.encode_body(enc);
        if !self.is_coinbase() {
            enc.write_varint(self.auth.len() as u64);
            for a in &self.auth {
                a.encode(enc);
            }
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(320);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, String> {
        let flag = dec.read_u8().map_err(|e| e.to_string())?;
        let (coinbase_height, inputs) = match flag {
            1 => {
                let h = dec.read_varint().map_err(|e| e.to_string())?;
                (Some(h), Vec::new())
            }
            0 => {
                let in_len = dec
                    .read_varint_usize(MAX_TX_IO)
                    .map_err(|e| e.to_string())?;
                let mut inputs = Vec::with_capacity(in_len.min(dec.remaining() / 3));
                for _ in 0..in_len {
                    inputs.push(OutPoint::decode(dec)?);
                }
                (None, inputs)
            }
            _ => return Err(format!("invalid tx type flag {flag}")),
        };

        let out_len = dec
            .read_varint_usize(MAX_TX_IO)
            .map_err(|e| e.to_string())?;
        let mut outputs = Vec::with_capacity(out_len.min(dec.remaining() / 34));
        for _ in 0..out_len {
            outputs.push(Output::decode(dec)?);
        }

        let auth = if coinbase_height.is_some() {
            Vec::new()
        } else {
            let auth_len = dec
                .read_varint_usize(MAX_TX_IO)
                .map_err(|e| e.to_string())?;
            let mut auth = Vec::with_capacity(auth_len.min(dec.remaining() / MIN_TX_AUTH_BYTES));
            for _ in 0..auth_len {
                auth.push(TxAuth::decode(dec)?);
            }
            auth
        };

        Ok(Self {
            coinbase_height,
            inputs,
            outputs,
            auth,
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut dec = Decoder::new(bytes);
        let tx = Self::decode(&mut dec)?;
        dec.ensure_eof().map_err(|e| e.to_string())?;
        Ok(tx)
    }

    pub fn txid(&self) -> Hash32 {
        let mut enc = Encoder::with_capacity(128);
        self.encode_body(&mut enc);
        blake3_domain(b"scruple-txid-v1", enc.as_slice())
    }

    pub fn wtxid(&self) -> Hash32 {
        let bytes = self.to_bytes();
        blake3_domain(b"scruple-wtxid-v1", &bytes)
    }

    pub fn sighash(&self, spent_utxos: &[Utxo]) -> Result<Hash32, String> {
        if self.inputs.len() != spent_utxos.len() {
            return Err(format!(
                "input count {} != spent_utxos count {}",
                self.inputs.len(),
                spent_utxos.len()
            ));
        }
        let mut enc = Encoder::with_capacity(64 + spent_utxos.len() * 48);
        enc.write_bytes(&self.txid());
        for u in spent_utxos {
            enc.write_bytes(&u.txid);
            u.output.encode(&mut enc);
        }
        Ok(blake3_domain(b"scruple-sighash-v1", enc.as_slice()))
    }

    /// Consensus-equivalent transaction & signature verification mirroring `scruple/src/chain.rs`.
    ///
    /// Enforces:
    /// - Serialized size <= `MAX_TX_SIZE`
    /// - Non-empty inputs & outputs (for normal txs) within `MAX_TX_IO`
    /// - Strictly ascending `inputs` (no duplicate outpoints)
    /// - Non-decreasing `outputs` with `amount > 0` and supported `addr_version`
    /// - `inputs.len() == spent_utxos.len()` and `total_in >= total_out` (checked sums)
    /// - Structural validation & strictly ascending `(addr_version, addr_hash)` order on `tx.auth`
    /// - Exact 1-to-1 equality between `tx.auth` addresses and unique spent UTXO addresses
    /// - Valid SQIsign Round-3 Level 1 signatures (and basis hints / multisig curve checks) over `sighash`
    pub fn verify_consensus_signatures(&self, spent_utxos: &[Utxo]) -> Result<(), String> {
        let raw_len = self.to_bytes().len();
        if raw_len > MAX_TX_SIZE {
            return Err(format!(
                "tx size {raw_len} exceeds MAX_TX_SIZE ({MAX_TX_SIZE})"
            ));
        }

        if self.outputs.is_empty() || self.outputs.len() > MAX_TX_IO {
            return Err(format!(
                "invalid output count {} (expected 1..={MAX_TX_IO})",
                self.outputs.len()
            ));
        }

        let mut total_out: u64 = 0;
        for (i, out) in self.outputs.iter().enumerate() {
            if !is_supported_addr_version(out.addr_version) {
                return Err(format!(
                    "unsupported output addr_version {}",
                    out.addr_version
                ));
            }
            if out.amount == 0 {
                return Err("output amount must be > 0".into());
            }
            if i > 0 && self.outputs[i - 1] > *out {
                return Err("outputs must be canonically sorted non-decreasing".into());
            }
            total_out = total_out
                .checked_add(out.amount)
                .ok_or_else(|| "output sum overflow".to_string())?;
        }

        if self.is_coinbase() {
            if !self.inputs.is_empty() || !self.auth.is_empty() || !spent_utxos.is_empty() {
                return Err(
                    "coinbase transaction must not carry inputs, auth, or spent UTXOs".into(),
                );
            }
            return Ok(());
        }

        if self.inputs.is_empty() || self.inputs.len() > MAX_TX_IO {
            return Err(format!(
                "invalid input count {} (expected 1..={MAX_TX_IO})",
                self.inputs.len()
            ));
        }
        for w in self.inputs.windows(2) {
            if w[0] >= w[1] {
                return Err("inputs must be strictly sorted ascending without duplicates".into());
            }
        }
        if self.inputs.len() != spent_utxos.len() {
            return Err(format!(
                "input count {} != spent_utxos count {}",
                self.inputs.len(),
                spent_utxos.len()
            ));
        }

        let mut required_addrs: BTreeSet<(u8, Hash32)> = BTreeSet::new();
        let mut total_in: u64 = 0;
        for u in spent_utxos {
            if !is_supported_addr_version(u.output.addr_version) {
                return Err(format!(
                    "unsupported spent UTXO addr_version {}",
                    u.output.addr_version
                ));
            }
            total_in = total_in
                .checked_add(u.output.amount)
                .ok_or_else(|| "input sum overflow".to_string())?;
            required_addrs.insert((u.output.addr_version, u.output.addr_hash));
        }

        if total_in < total_out {
            return Err(format!(
                "insufficient input value ({total_in} < {total_out})"
            ));
        }

        if self.auth.is_empty() {
            return Err("non-coinbase transaction must contain at least one auth entry".into());
        }

        let mut auth_addrs: Vec<(u8, Hash32)> = Vec::with_capacity(self.auth.len());
        for a in &self.auth {
            a.validate_structure()?;
            auth_addrs.push((a.addr_version(), a.addr_hash()?));
        }
        for w in auth_addrs.windows(2) {
            if w[0] >= w[1] {
                return Err(
                    "auth entries must be strictly sorted ascending by (addr_version, addr_hash)"
                        .into(),
                );
            }
        }
        let expected_addrs: Vec<(u8, Hash32)> = required_addrs.into_iter().collect();
        if auth_addrs != expected_addrs {
            return Err("auth entries do not match spent UTXO addresses 1-to-1".into());
        }

        let sighash = self.sighash(spent_utxos)?;
        for a in &self.auth {
            a.verify(&sighash)?;
        }
        Ok(())
    }
}

pub fn rbf_shrink_sighash(old_txid: &Hash32, new_txid: &Hash32) -> Hash32 {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(old_txid);
    data[32..].copy_from_slice(new_txid);
    blake3_domain(b"scruple-rbf-shrink-v1", &data)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RbfShrinkProof {
    pub old_txid: Hash32,
    pub auth: TxAuth,
}

impl RbfShrinkProof {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.write_bytes(&self.old_txid);
        self.auth.encode(enc);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, String> {
        let old_txid = dec.read_array::<32>().map_err(|e| e.to_string())?;
        let auth = TxAuth::decode(dec)?;
        Ok(Self { old_txid, auth })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxBump {
    pub tx: Transaction,
    pub shrink_proofs: Vec<RbfShrinkProof>,
}

impl TxBump {
    pub fn encode(&self, enc: &mut Encoder) {
        self.tx.encode(enc);
        enc.write_varint(self.shrink_proofs.len() as u64);
        for p in &self.shrink_proofs {
            p.encode(enc);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(512);
        self.encode(&mut enc);
        enc.into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let mut dec = Decoder::new(bytes);
        let tx = Transaction::decode(&mut dec)?;
        let count = dec
            .read_varint_usize(MAX_RBF_SHRINK_PROOFS)
            .map_err(|e| e.to_string())?;
        let mut shrink_proofs = Vec::with_capacity(count);
        for _ in 0..count {
            shrink_proofs.push(RbfShrinkProof::decode(&mut dec)?);
        }
        dec.ensure_eof().map_err(|e| e.to_string())?;
        Ok(Self { tx, shrink_proofs })
    }
}

pub struct SingleSigInputSpec {
    pub outpoint: OutPoint,
    pub utxo: Utxo,
    pub pubkey: [u8; PK_LEN],
    pub secret_key: Vec<u8>,
}

/// Build, canonically sort, and sign a single-sig v1 Scruple transaction.
pub fn build_and_sign_single_sig_tx(
    mut inputs_spec: Vec<SingleSigInputSpec>,
    mut outputs: Vec<Output>,
) -> Result<(Transaction, u64), String> {
    if inputs_spec.is_empty() {
        return Err("transaction must have at least one input".into());
    }
    if outputs.is_empty() {
        return Err("transaction must have at least one output".into());
    }
    if inputs_spec.len() > MAX_TX_IO || outputs.len() > MAX_TX_IO {
        return Err("input or output count exceeds MAX_TX_IO".into());
    }

    inputs_spec.sort_by_key(|i| i.outpoint);
    for w in inputs_spec.windows(2) {
        if w[0].outpoint == w[1].outpoint {
            return Err("duplicate input outpoint".into());
        }
    }

    let mut total_out: u64 = 0;
    for o in &outputs {
        if !is_supported_addr_version(o.addr_version) {
            return Err(format!(
                "unsupported output addr_version {}",
                o.addr_version
            ));
        }
        if o.amount == 0 {
            return Err("output amount must be > 0".into());
        }
        total_out = total_out
            .checked_add(o.amount)
            .ok_or_else(|| "total output amount overflow".to_string())?;
    }
    outputs.sort();

    let mut total_in: u64 = 0;
    let mut unique_signers: BTreeMap<(u8, Hash32), ([u8; PK_LEN], Vec<u8>)> = BTreeMap::new();
    for spec in &inputs_spec {
        if spec.utxo.output.addr_version != ADDR_VERSION_SQISIGN_L1 {
            return Err(format!(
                "single-sig builder cannot spend addr_version {}",
                spec.utxo.output.addr_version
            ));
        }
        let derived_hash = address_hash_from_pubkey(&spec.pubkey);
        if derived_hash != spec.utxo.output.addr_hash {
            return Err("input pubkey does not match spent UTXO addr_hash".into());
        }
        total_in = total_in
            .checked_add(spec.utxo.output.amount)
            .ok_or_else(|| "total input amount overflow".to_string())?;
        unique_signers
            .entry((ADDR_VERSION_SQISIGN_L1, derived_hash))
            .or_insert_with(|| (spec.pubkey, spec.secret_key.clone()));
    }

    let fee = total_in
        .checked_sub(total_out)
        .ok_or_else(|| format!("insufficient input value ({total_in} < {total_out})"))?;

    let inputs: Vec<OutPoint> = inputs_spec.iter().map(|s| s.outpoint).collect();
    let spent_utxos: Vec<Utxo> = inputs_spec.iter().map(|s| s.utxo.clone()).collect();

    let mut tx = Transaction {
        coinbase_height: None,
        inputs,
        outputs,
        auth: Vec::with_capacity(unique_signers.len()),
    };

    let sighash = tx.sighash(&spent_utxos)?;
    for ((_, _), (pubkey, sk)) in unique_signers {
        let sig = sign_message(&sk, &sighash).map_err(|e| format!("SQIsign sign failed: {e}"))?;
        tx.auth.push(TxAuth::SingleSig { pubkey, sig });
    }

    let raw = tx.to_bytes();
    if raw.len() > MAX_TX_SIZE {
        return Err(format!(
            "signed transaction size {} exceeds MAX_TX_SIZE ({MAX_TX_SIZE})",
            raw.len()
        ));
    }

    Ok((tx, fee))
}
