/**
 * Ergonomic TypeScript wrapper around the Scruple post-quantum WebAssembly engine.
 *
 * Covers both:
 * - Scruple L1: BIP-39 mnemonics, SQIsign Round-3 Level 1 HD derivation (`scruple-hd-v1` /
 *   `scruple-ms-hd-v1`), BLAKE3-256, Bech32m & legacy addresses, canonical binary tx building &
 *   signing, FSS-RBF `TxBump` with shrink proofs, and `WalletFileEnvelope` v1 encryption.
 * - SIP-0002 eCash: ML-DSA-65 guardian quorum attestation verification, 1,024-leaf privacy
 *   subtree Merkle path reconstruction, HD note secrets & ChaCha20-Poly1305 recovery hints,
 *   P2PK, BLAKE3 HTLC (0x02) & SHA-256 HTLC (0x03) locks, `scashA...` bearer tokens, and Winterfell FRI STARK proving/verifying.
 */

import { initScrupleCrypto, isScrupleCryptoInitialized, type WasmInitSource } from './wasm-loader.js';
import { bytesToHex, type NetworkId } from '../types/common.js';
import type {
  DecodedTransaction,
  DerivedHdKey,
  OutPoint,
  ParsedAddress,
  SignedRbfBumpResult,
  SignedTransactionResult,
  TxOutput,
} from '../types/onchain.js';
import type {
  DecodedToken,
  FederationInfo,
  LockDescriptor,
  MeltRequest,
  MerkleRootResponse,
  MerkleSubtreeResponse,
  MintOutputSpec,
  MintQuote,
  MintResponse,
  RecoveryHintEnvelope,
  SwapRequest,
  SwapResponse,
  TokenNote,
} from '../types/ecash.js';
import { AttestationError, CryptoError, InvalidAddressError } from '../types/errors.js';

export { initScrupleCrypto, isScrupleCryptoInitialized, type WasmInitSource };

function wrapError<T>(fn: () => T, ErrorCtor: new (msg: string, cause?: unknown) => Error = CryptoError): T {
  try {
    return fn();
  } catch (err) {
    if (err instanceof ErrorCtor) throw err;
    throw new ErrorCtor(err instanceof Error ? err.message : String(err), err);
  }
}

async function wrapAsyncError<T>(
  fn: () => Promise<T>,
  ErrorCtor: new (msg: string, cause?: unknown) => Error = CryptoError,
): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err instanceof ErrorCtor) throw err;
    throw new ErrorCtor(err instanceof Error ? err.message : String(err), err);
  }
}

/**
 * Optional native STARK prover backend for Node.js / server runtimes (e.g., a native Rust
 * binary or N-API addon wrapping `scruple-cash-zk` with Rayon multithreading + SIMD/AVX2).
 *
 * Methods receive and return the exact same wire JSON DTOs as `scruple-sdk-wasm`.
 */
export interface NativeEcashProver {
  prepareAndProveSwap(requestJson: string): Promise<string>;
  prepareAndProveMelt?(requestJson: string): Promise<string>;
  verifyStarkProof?(publicInputsJson: string, starkProofB64: string): Promise<boolean>;
}

let registeredNativeProver: NativeEcashProver | null = null;

/**
 * Register a process-wide native STARK prover backend to accelerate `prepareAndProveSwap`,
 * `prepareAndProveMelt`, and optionally `verifyStarkProof`. Pass `null` to restore the
 * built-in WebAssembly engine.
 */
export function setNativeEcashProver(prover: NativeEcashProver | null): void {
  registeredNativeProver = prover;
}

/** Return the currently registered native STARK prover backend, or `null` if using WASM. */
export function getNativeEcashProver(): NativeEcashProver | null {
  return registeredNativeProver;
}

// ================================================================================================
// 1. MNEMONICS, HASHING, ADDRESSES & SQISIGN HD DERIVATION
// ================================================================================================

export async function generateMnemonic(): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.generate_mnemonic());
}

export async function validateMnemonic(phrase: string): Promise<boolean> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.validate_mnemonic(phrase));
}

export async function mnemonicToSeed(
  phrase: string,
): Promise<{ masterSeedHex: string; entropyHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.mnemonic_to_seed(phrase)) as {
      master_seed_hex: string;
      entropy_hex: string;
    };
    return {
      masterSeedHex: raw.master_seed_hex,
      entropyHex: raw.entropy_hex,
    };
  });
}

export async function entropyToMnemonic(entropyHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.entropy_to_mnemonic(entropyHex));
}

export async function blake3Hash(dataHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.blake3_hash_hex(dataHex));
}

export async function blake3DomainHash(domain: string, dataHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.blake3_domain_hash_hex(domain, dataHex));
}

// ================================================================================================
// 1b. SIP-0003 DETERMINISTIC ONE-WAY SUB-SEED DERIVATION (`scruple-subseed-v1` / `xslsubA...`)
// ================================================================================================

/** Canonical SIP-0003 §3.4 portable sub-seed envelope prefix. */
export const SUBSEED_TOKEN_PREFIX = 'xslsubA';
/** SIP-0003 §3.4 binary payload schema version (`0x01`). */
export const SUBSEED_TOKEN_VERSION_V1 = 1;
/** Exact ASCII length of a canonical `xslsubA...` envelope (`7 + 98 = 105`). */
export const SUBSEED_TOKEN_LENGTH = 105;
/** Maximum valid `u32` SIP-0003 sub-seed index (`0xFFFF_FFFF`). */
export const MAX_SUBSEED_INDEX = 0xffff_ffff;
/** Recommended default blind-recovery sub-seed gap limit (SIP-0003 §3.5). */
export const DEFAULT_SUBSEED_GAP_LIMIT = 5;

/** Decoded contents of a verified SIP-0003 `xslsubA...` envelope. */
export interface DecodedSubSeed {
  readonly version: number;
  readonly subseedIndex: number;
  readonly subSeedHex: string;
}

/**
 * Accepted input for `fromSubSeed()` wallet constructors:
 * - A strict 105-character `xslsubA...` envelope string (raw hex & raw mnemonics are rejected), OR
 * - An explicitly typed `{ subseedIndex, subSeedHex }` object (e.g., returned by `decodeSubSeedToken`).
 */
export type SubSeedInput = string | Pick<DecodedSubSeed, 'subseedIndex' | 'subSeedHex'>;

function assertValidSubSeedIndex(subseedIndex: number): number {
  if (
    typeof subseedIndex !== 'number' ||
    !Number.isInteger(subseedIndex) ||
    subseedIndex < 1 ||
    subseedIndex > MAX_SUBSEED_INDEX
  ) {
    if (subseedIndex === 0) {
      throw new CryptoError('InvalidSubSeedIndex(0): subseedIndex must be >= 1');
    }
    throw new CryptoError(
      `InvalidSubSeedIndex: subseedIndex must be an integer in 1..${MAX_SUBSEED_INDEX}`,
    );
  }
  return subseedIndex;
}

function normalizeSeed64Hex(seed: string | Uint8Array, label: string): string {
  if (seed instanceof Uint8Array) {
    if (seed.length !== 64) {
      throw new CryptoError(`Invalid ${label} length (expected 64 bytes)`);
    }
    return bytesToHex(seed);
  }
  if (typeof seed !== 'string' || !/^[0-9a-fA-F]{128}$/.test(seed)) {
    throw new CryptoError(`Invalid ${label}: expected exact 64-byte hex string (128 hex chars)`);
  }
  return seed.toLowerCase();
}

/**
 * Deterministically derive an isolated one-way 64-byte child sub-seed per SIP-0003 §3.2:
 *
 * `sub_seed_64 = BLAKE3_XOF("scruple-subseed-v1" || master_seed_64 || u32_le(subseed_index))[0..64]`
 *
 * Hard-rejects `subseedIndex === 0`, non-integers, negative values, and values `> 0xFFFF_FFFF`.
 * Returns the derived 64-byte sub-seed as a 128-character lowercase hex string.
 */
export async function deriveSubSeed(
  masterSeed: string | Uint8Array,
  subseedIndex: number,
): Promise<string> {
  const idx = assertValidSubSeedIndex(subseedIndex);
  const masterSeedHex = normalizeSeed64Hex(masterSeed, 'masterSeed');
  const w = await initScrupleCrypto();
  return wrapError(() => w.derive_sub_seed(masterSeedHex, idx));
}

/**
 * Encode `(subseedIndex, subSeed)` into a canonical 105-character SIP-0003 §3.4 `xslsubA...`
 * portable envelope with a 4-byte BLAKE3 checksum (`scruple-subseed-token-v1`).
 *
 * Hard-rejects `subseedIndex === 0` (or out-of-range/non-integer) and all-zero 64-byte `subSeed`.
 */
export async function encodeSubSeedToken(
  subseedIndex: number,
  subSeed: string | Uint8Array,
): Promise<string> {
  const idx = assertValidSubSeedIndex(subseedIndex);
  const subSeedHex = normalizeSeed64Hex(subSeed, 'subSeed');
  const w = await initScrupleCrypto();
  return wrapError(() => w.encode_sub_seed_token(idx, subSeedHex));
}

/**
 * Strictly decode and verify a 105-character SIP-0003 §3.4 `xslsubA...` sub-seed envelope.
 *
 * Rejects missing prefix, whitespace, padding (`=`), non-canonical base64url, decoded length != 73,
 * bad 4-byte BLAKE3 checksum (checked before payload fields), `version !== 1`, `subseedIndex === 0`,
 * and all-zero `subSeed`. Error messages never echo secret input.
 */
export async function decodeSubSeedToken(token: string): Promise<DecodedSubSeed> {
  if (typeof token !== 'string') {
    throw new CryptoError('invalid sub-seed token: expected string');
  }
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.decode_sub_seed_token(token)) as {
      version: number;
      subseed_index: number;
      sub_seed_hex: string;
    };
    return {
      version: raw.version,
      subseedIndex: raw.subseed_index,
      subSeedHex: raw.sub_seed_hex,
    };
  });
}

/** Return `true` if and only if `token` is a strictly valid SIP-0003 `xslsubA...` envelope. */
export async function validateSubSeedToken(token: string): Promise<boolean> {
  try {
    await decodeSubSeedToken(token);
    return true;
  } catch {
    return false;
  }
}

/**
 * Convenience helper: derive child sub-seed at `subseedIndex >= 1` from `masterSeed` and encode
 * it directly into the canonical 105-character `xslsubA...` portable envelope.
 */
export async function deriveSubSeedToken(
  masterSeed: string | Uint8Array,
  subseedIndex: number,
): Promise<string> {
  const subSeedHex = await deriveSubSeed(masterSeed, subseedIndex);
  return encodeSubSeedToken(subseedIndex, subSeedHex);
}

interface RawDerivedHdKey {
  index: number;
  pubkey_hex: string;
  secret_key_hex: string;
  addr_hash_hex: string;
  legacy_address: string;
  mainnet_address: string;
  testnet_address: string;
  devnet_address: string;
}

function mapHdKey(k: RawDerivedHdKey): DerivedHdKey {
  return {
    index: k.index,
    pubkeyHex: k.pubkey_hex,
    secretKeyHex: k.secret_key_hex,
    addrHashHex: k.addr_hash_hex,
    legacyAddress: k.legacy_address,
    mainnetAddress: k.mainnet_address,
    testnetAddress: k.testnet_address,
    devnetAddress: k.devnet_address,
  };
}

/** Derive a deterministic SQIsign Round-3 Level 1 HD key (`scruple-hd-v1`). Even=receive, odd=change. */
export async function deriveHdKey(masterSeedHex: string, index: number): Promise<DerivedHdKey> {
  const w = await initScrupleCrypto();
  return wrapError(() => mapHdKey(JSON.parse(w.derive_hd_key(masterSeedHex, index)) as RawDerivedHdKey));
}

export async function deriveHdKeysBatch(
  masterSeedHex: string,
  indices: number[],
): Promise<DerivedHdKey[]> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.derive_hd_keys_batch(masterSeedHex, JSON.stringify(indices))) as RawDerivedHdKey[];
    return raw.map(mapHdKey);
  });
}

export async function deriveMultisigHdKey(
  masterSeedHex: string,
  account: number,
  index: number,
): Promise<{ pubkeyHex: string; secretKeyHex: string; addrHashHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.derive_multisig_hd_key(masterSeedHex, account, index)) as {
      pubkey_hex: string;
      secret_key_hex: string;
      addr_hash_hex: string;
    };
    return {
      pubkeyHex: raw.pubkey_hex,
      secretKeyHex: raw.secret_key_hex,
      addrHashHex: raw.addr_hash_hex,
    };
  });
}

export async function sqisignSign(secretKeyHex: string, messageHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.sqisign_sign_hex(secretKeyHex, messageHex));
}

export async function sqisignVerify(
  pubkeyHex: string,
  messageHex: string,
  signatureHex: string,
): Promise<boolean> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.sqisign_verify_hex(pubkeyHex, messageHex, signatureHex));
}

export async function addressHashFromPubkey(pubkeyHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.address_hash_from_pubkey_hex(pubkeyHex));
}

export async function multisigAddressHash(
  threshold: number,
  sortedPubkeysHex: string[],
): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.multisig_address_hash_hex(threshold, JSON.stringify(sortedPubkeysHex)));
}

export async function formatAddressBech32m(
  network: NetworkId,
  version: number,
  addrHashHex: string,
): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.format_address_bech32m_js(network, version, addrHashHex));
}

export async function formatAddressLegacy(version: number, addrHashHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.format_address_legacy_js(version, addrHashHex));
}

export async function parseAddress(
  address: string,
  expectedNetwork?: NetworkId,
): Promise<ParsedAddress> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.parse_address_js(address, expectedNetwork)) as {
      version: number;
      addr_hash_hex: string;
      network: NetworkId | null;
      is_bech32m: boolean;
      legacy_address: string;
    };
    return {
      version: raw.version,
      addrHashHex: raw.addr_hash_hex,
      network: raw.network ?? undefined,
      isBech32m: raw.is_bech32m,
      legacyAddress: raw.legacy_address,
    };
  }, InvalidAddressError);
}

/**
 * Explicitly parse a legacy unchecksummed, network-agnostic Scruple address (`xsl1:<64-hex>` / `xsl2:<64-hex>`).
 * Network-aware flows MUST prefer `parseAddress(addr, expectedNetwork)` which rejects legacy formats.
 */
export async function parseLegacyAddress(address: string): Promise<ParsedAddress> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.parse_legacy_address_js(address)) as {
      version: number;
      addr_hash_hex: string;
      network: NetworkId | null;
      is_bech32m: boolean;
      legacy_address: string;
    };
    return {
      version: raw.version,
      addrHashHex: raw.addr_hash_hex,
      network: undefined,
      isBech32m: false,
      legacyAddress: raw.legacy_address,
    };
  }, InvalidAddressError);
}

export async function validateAddress(
  address: string,
  expectedNetwork?: NetworkId,
): Promise<boolean> {
  try {
    await parseAddress(address, expectedNetwork);
    return true;
  } catch {
    return false;
  }
}

// ================================================================================================
// 2. L1 TRANSACTIONS, SIGNING, VERIFICATION & FSS-RBF TXBUMP
// ================================================================================================

export interface BuildSingleSigTxInput {
  outpoint: OutPoint;
  txidHex: string;
  amount: bigint;
  addrVersion: number;
  addrHashHex: string;
  isCoinbase?: boolean;
  pubkeyHex: string;
  secretKeyHex: string;
}

export interface ShrinkProofSigner {
  oldTxidHex: string;
  pubkeyHex: string;
  secretKeyHex: string;
}

function mapInputsToWire(inputs: BuildSingleSigTxInput[]) {
  return inputs.map((i) => ({
    outpoint: {
      height: i.outpoint.height.toString(),
      tx_index: i.outpoint.txIndex,
      out_index: i.outpoint.outIndex,
    },
    txid_hex: i.txidHex,
    amount: i.amount.toString(),
    addr_version: i.addrVersion,
    addr_hash_hex: i.addrHashHex,
    is_coinbase: Boolean(i.isCoinbase),
    pubkey_hex: i.pubkeyHex,
    secret_key_hex: i.secretKeyHex,
  }));
}

function mapOutputsToWire(outputs: TxOutput[]) {
  return outputs.map((o) => ({
    addr_version: o.addrVersion,
    addr_hash_hex: o.addrHashHex,
    amount: o.amount.toString(),
  }));
}

export async function buildAndSignTx(
  inputs: BuildSingleSigTxInput[],
  outputs: TxOutput[],
): Promise<SignedTransactionResult> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.build_and_sign_tx(
        JSON.stringify({
          inputs: mapInputsToWire(inputs),
          outputs: mapOutputsToWire(outputs),
        }),
      ),
    ) as {
      tx_hex: string;
      txid: string;
      wtxid: string;
      size_bytes: number;
      fee_grains: string;
      inputs: Array<{ height: string; tx_index: number; out_index: number }>;
      outputs: Array<{ addr_version: number; addr_hash_hex: string; amount: string }>;
    };
    return {
      txHex: raw.tx_hex,
      txid: raw.txid,
      wtxid: raw.wtxid,
      sizeBytes: raw.size_bytes,
      feeGrains: BigInt(raw.fee_grains),
      inputs: raw.inputs.map((i) => ({
        height: BigInt(i.height),
        txIndex: i.tx_index,
        outIndex: i.out_index,
      })),
      outputs: raw.outputs.map((o) => ({
        addrVersion: o.addr_version,
        addrHashHex: o.addr_hash_hex,
        amount: BigInt(o.amount),
      })),
    };
  });
}

export async function buildAndSignRbfBump(
  inputs: BuildSingleSigTxInput[],
  outputs: TxOutput[],
  shrinkSigners: ShrinkProofSigner[] = [],
): Promise<SignedRbfBumpResult> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.build_and_sign_rbf_bump(
        JSON.stringify({
          inputs: mapInputsToWire(inputs),
          outputs: mapOutputsToWire(outputs),
          shrink_signers: shrinkSigners.map((s) => ({
            old_txid_hex: s.oldTxidHex,
            pubkey_hex: s.pubkeyHex,
            secret_key_hex: s.secretKeyHex,
          })),
        }),
      ),
    ) as {
      bump_hex: string;
      tx_hex: string;
      txid: string;
      wtxid: string;
      size_bytes: number;
      fee_grains: string;
      shrink_proof_count: number;
    };
    return {
      bumpHex: raw.bump_hex,
      txHex: raw.tx_hex,
      txid: raw.txid,
      wtxid: raw.wtxid,
      sizeBytes: raw.size_bytes,
      feeGrains: BigInt(raw.fee_grains),
      shrinkProofCount: raw.shrink_proof_count,
    };
  });
}

interface RawDecodedTx {
  coinbase_height: string | null;
  inputs: Array<{ height: string; tx_index: number; out_index: number }>;
  outputs: Array<{ addr_version: number; addr_hash_hex: string; amount: string }>;
  auth: Array<{
    kind: 'single_sig' | 'multisig';
    addr_version: number;
    addr_hash_hex: string;
    pubkey_hex: string | null;
    threshold: number | null;
    pubkeys_hex: string[] | null;
  }>;
  txid: string;
  wtxid: string;
  size_bytes: number;
}

function mapDecodedTx(raw: RawDecodedTx): DecodedTransaction {
  return {
    coinbaseHeight: raw.coinbase_height !== null ? BigInt(raw.coinbase_height) : undefined,
    inputs: raw.inputs.map((i) => ({
      height: BigInt(i.height),
      txIndex: i.tx_index,
      outIndex: i.out_index,
    })),
    outputs: raw.outputs.map((o) => ({
      addrVersion: o.addr_version,
      addrHashHex: o.addr_hash_hex,
      amount: BigInt(o.amount),
    })),
    auth: raw.auth.map((a) => ({
      kind: a.kind,
      addrVersion: a.addr_version,
      addrHashHex: a.addr_hash_hex,
      pubkeyHex: a.pubkey_hex ?? undefined,
      threshold: a.threshold ?? undefined,
      pubkeysHex: a.pubkeys_hex ?? undefined,
    })),
    txid: raw.txid,
    wtxid: raw.wtxid,
    sizeBytes: raw.size_bytes,
  };
}

export async function decodeTransaction(txHex: string): Promise<DecodedTransaction> {
  const w = await initScrupleCrypto();
  return wrapError(() => mapDecodedTx(JSON.parse(w.decode_tx(txHex)) as RawDecodedTx));
}

export async function verifyTransactionSignatures(
  txHex: string,
  spentUtxos: Array<{
    txidHex: string;
    addrVersion: number;
    addrHashHex: string;
    amount: bigint;
    isCoinbase?: boolean;
  }>,
): Promise<boolean> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.verify_tx_signatures(
      txHex,
      JSON.stringify(
        spentUtxos.map((u) => ({
          txid_hex: u.txidHex,
          addr_version: u.addrVersion,
          addr_hash_hex: u.addrHashHex,
          amount: u.amount.toString(),
          is_coinbase: Boolean(u.isCoinbase),
        })),
      ),
    ),
  );
}

export async function decodeTxBump(
  bumpHex: string,
): Promise<{ tx: DecodedTransaction; shrinkProofOldTxids: string[] }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.decode_tx_bump(bumpHex)) as {
      tx: RawDecodedTx;
      shrink_proof_old_txids: string[];
    };
    return {
      tx: mapDecodedTx(raw.tx),
      shrinkProofOldTxids: raw.shrink_proof_old_txids,
    };
  });
}

// ================================================================================================
// 3. WALLET FILE ENVELOPE V1 (DESKTOP & ANDROID COMPATIBLE)
// ================================================================================================

export async function encryptWalletEnvelope(
  walletJson: string | object,
  passphrase: string,
  storageContext?: string,
): Promise<string> {
  const w = await initScrupleCrypto();
  const payload = typeof walletJson === 'string' ? walletJson : JSON.stringify(walletJson);
  return wrapError(() => w.encrypt_wallet_envelope_js(payload, passphrase, storageContext));
}

/**
 * Strictly decrypt an Argon2id + ChaCha20-Poly1305 encrypted `WalletFileEnvelope` v1.
 * Always REJECTS plaintext (`encrypted: false`) envelopes (H2 anti-downgrade) and enforces
 * `storageContext` AEAD binding when provided.
 */
export async function decryptWalletEnvelope(
  envelopeJson: string,
  passphrase: string,
  expectedStorageContext?: string,
): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.decrypt_encrypted_wallet_envelope_js(envelopeJson, passphrase, expectedStorageContext),
  );
}

/**
 * Explicitly parse a plaintext (`encrypted: false`) `WalletFileEnvelope` v1 for migration/import.
 * Rejects encrypted envelopes.
 */
export async function parsePlaintextWalletEnvelope(envelopeJson: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.parse_plaintext_wallet_envelope_js(envelopeJson));
}

// ================================================================================================
// 4. SIP-0002 ECASH CRYPTO, ATTESTATIONS, LOCKS, TOKENS & WINTERFELL STARKS
// ================================================================================================

export async function mldsa65Keygen(): Promise<{ pubkeyHex: string; secretKeyHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.mldsa65_keygen_js()) as {
      pubkey_hex: string;
      secret_key_hex: string;
    };
    return { pubkeyHex: raw.pubkey_hex, secretKeyHex: raw.secret_key_hex };
  });
}

export async function mldsa65SignBft(secretKeyHex: string, digestHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.mldsa65_sign_bft_js(secretKeyHex, digestHex));
}

export async function mldsa65VerifyBft(
  pubkeyHex: string,
  digestHex: string,
  sigHex: string,
): Promise<boolean> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.mldsa65_verify_bft_js(pubkeyHex, digestHex, sigHex));
}

export async function computeFederationId(info: FederationInfo): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.ecash_compute_federation_id_js(JSON.stringify(info)));
}

export async function computeEpochAttestationDigest(params: {
  federationId: string;
  epochId: bigint | number;
  epochTimestamp: bigint | number;
  treeId: number;
  leafCount: number;
  anchorRootHex: string;
}): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.ecash_epoch_attestation_digest_js(
      params.federationId,
      params.epochId.toString(),
      params.epochTimestamp.toString(),
      params.treeId,
      params.leafCount,
      params.anchorRootHex,
    ),
  );
}

export async function computeMintQuoteAttestationDigest(params: {
  federationId: string;
  quoteId: string;
  address: string;
  amountGrains: bigint | number;
  expiryUnix: bigint | number;
  claimPubkeyHex?: string;
}): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.ecash_mint_quote_attestation_digest_js(
      params.federationId,
      params.quoteId,
      params.address,
      params.amountGrains.toString(),
      params.expiryUnix.toString(),
      params.claimPubkeyHex,
    ),
  );
}

export async function verifyFederationInfo(info: FederationInfo): Promise<void> {
  const w = await initScrupleCrypto();
  wrapError(() => w.ecash_verify_federation_info(JSON.stringify(info)), AttestationError);
}

export async function verifyMintQuoteAttestation(
  info: FederationInfo,
  quote: MintQuote,
): Promise<void> {
  const w = await initScrupleCrypto();
  wrapError(
    () => w.ecash_verify_mint_quote(JSON.stringify(info), JSON.stringify(quote)),
    AttestationError,
  );
}

export interface EpochFreshnessOptions {
  minEpochId?: bigint | number;
  minEpochTimestamp?: bigint | number;
}

export async function verifyMerkleRootAttestation(
  info: FederationInfo,
  root: MerkleRootResponse,
  freshness?: EpochFreshnessOptions,
): Promise<void> {
  const w = await initScrupleCrypto();
  wrapError(
    () =>
      w.ecash_verify_merkle_root(
        JSON.stringify(info),
        JSON.stringify(root),
        freshness?.minEpochId?.toString(),
        freshness?.minEpochTimestamp?.toString(),
      ),
    AttestationError,
  );
}

export async function verifyMintResponseAttestation(
  info: FederationInfo,
  resp: MintResponse,
  expectedLeafCount: number,
  options?: EpochFreshnessOptions & { expectedQuoteId?: string; expectedTreeId?: number },
): Promise<void> {
  const w = await initScrupleCrypto();
  wrapError(
    () =>
      w.ecash_verify_mint_response(
        JSON.stringify(info),
        JSON.stringify(resp),
        expectedLeafCount,
        options?.expectedQuoteId,
        options?.expectedTreeId,
        options?.minEpochId?.toString(),
        options?.minEpochTimestamp?.toString(),
      ),
    AttestationError,
  );
}

export async function verifySwapResponseAttestation(
  info: FederationInfo,
  resp: SwapResponse,
  expectedLeafCount: number,
  expectedRequestId: string,
  expectedOutTreeId: number,
  freshness?: EpochFreshnessOptions,
): Promise<void> {
  const w = await initScrupleCrypto();
  wrapError(
    () =>
      w.ecash_verify_swap_response(
        JSON.stringify(info),
        JSON.stringify(resp),
        expectedLeafCount,
        expectedRequestId,
        expectedOutTreeId,
        freshness?.minEpochId?.toString(),
        freshness?.minEpochTimestamp?.toString(),
      ),
    AttestationError,
  );
}

/**
 * Verify a 1,024-leaf privacy subtree against a MANDATORY ML-DSA-65 quorum-attested
 * `MerkleRootResponse` (H3) and extract the verified depth-28 Merkle inclusion path.
 */
export async function verifyAndExtractSubtreePath(
  info: FederationInfo,
  subtree: MerkleSubtreeResponse,
  attestedRoot: MerkleRootResponse,
  leafIndex: number,
  expectedCommitmentHex: string,
  freshness?: EpochFreshnessOptions,
): Promise<string[]> {
  if (!attestedRoot) {
    throw new AttestationError(
      'attestedRoot is required for verifyAndExtractSubtreePath (unverified subtree extraction is forbidden)',
    );
  }
  const w = await initScrupleCrypto();
  return wrapError(
    () =>
      JSON.parse(
        w.ecash_verify_and_extract_subtree_path(
          JSON.stringify(info),
          JSON.stringify(subtree),
          JSON.stringify(attestedRoot),
          leafIndex,
          expectedCommitmentHex,
          freshness?.minEpochId?.toString(),
          freshness?.minEpochTimestamp?.toString(),
        ),
      ) as string[],
    AttestationError,
  );
}

export async function verifyMerklePath(
  siblingsHex: string[],
  commitmentHex: string,
  leafIndex: number,
  anchorRootHex: string,
): Promise<boolean> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.ecash_verify_merkle_path(JSON.stringify(siblingsHex), commitmentHex, leafIndex, anchorRootHex),
  );
}

export async function deriveEcashNoteSecret(
  masterSeedHex: string,
  federationIdHex: string,
  treeId: number,
  counter: number,
): Promise<{ secretHex: string; noteIdHex: string; hintTagHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.ecash_derive_note_secret(masterSeedHex, federationIdHex, treeId, counter),
    ) as { secret_hex: string; note_id_hex: string; hint_tag_hex: string };
    return {
      secretHex: raw.secret_hex,
      noteIdHex: raw.note_id_hex,
      hintTagHex: raw.hint_tag_hex,
    };
  });
}

/**
 * Deterministically derive a SIP-0002 §3.6 outgoing sent-note secret (`scruple-ecash-send-secret-v1`).
 */
export async function deriveEcashSendNoteSecret(
  masterSeedHex: string,
  federationIdHex: string,
  treeId: number,
  counter: number,
): Promise<{ secretHex: string; noteIdHex: string; hintTagHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.ecash_derive_send_note_secret(masterSeedHex, federationIdHex, treeId, counter),
    ) as { secret_hex: string; note_id_hex: string; hint_tag_hex: string };
    return {
      secretHex: raw.secret_hex,
      noteIdHex: raw.note_id_hex,
      hintTagHex: raw.hint_tag_hex,
    };
  });
}

export async function deriveMintClaimKeypair(
  masterSeedHex: string,
  federationIdHex: string,
  index: number,
): Promise<{ pubkeyHex: string; secretKeyHex: string; addrHashHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.ecash_derive_mint_claim_keypair(masterSeedHex, federationIdHex, index),
    ) as { pubkey_hex: string; secret_key_hex: string; addr_hash_hex: string };
    return {
      pubkeyHex: raw.pubkey_hex,
      secretKeyHex: raw.secret_key_hex,
      addrHashHex: raw.addr_hash_hex,
    };
  });
}

export async function deriveUserLockKeypair(
  masterSeedHex: string,
): Promise<{ pubkeyHex: string; secretKeyHex: string; addrHashHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.ecash_derive_user_lock_keypair(masterSeedHex)) as {
      pubkey_hex: string;
      secret_key_hex: string;
      addr_hash_hex: string;
    };
    return {
      pubkeyHex: raw.pubkey_hex,
      secretKeyHex: raw.secret_key_hex,
      addrHashHex: raw.addr_hash_hex,
    };
  });
}

export async function signMintClaim(params: {
  secretKeyHex: string;
  federationId: string;
  quoteId: string;
  treeId: number;
  creditedGrains: bigint;
  outputs: MintOutputSpec[];
}): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.ecash_sign_mint_claim(
      params.secretKeyHex,
      params.federationId,
      params.quoteId,
      params.treeId,
      params.creditedGrains.toString(),
      JSON.stringify(params.outputs),
    ),
  );
}

export async function encryptRecoveryHint(
  secretHex: string,
  amountGrains: bigint,
  lockHashHex: string,
): Promise<RecoveryHintEnvelope> {
  const w = await initScrupleCrypto();
  return wrapError(
    () =>
      JSON.parse(
        w.ecash_encrypt_recovery_hint(secretHex, amountGrains.toString(), lockHashHex),
      ) as RecoveryHintEnvelope,
  );
}

export async function decryptRecoveryHint(
  secretHex: string,
  ciphertextHex: string,
): Promise<{ amountGrains: bigint; lockHashHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.ecash_decrypt_recovery_hint(secretHex, ciphertextHex)) as {
      amount: string;
      lock_hash_hex: string;
    };
    return {
      amountGrains: BigInt(raw.amount),
      lockHashHex: raw.lock_hash_hex,
    };
  });
}

export async function computeNotePrimitives(params: {
  federationId: string;
  treeId: number;
  amountGrains: bigint;
  lockHashHex: string;
  secretHex: string;
}): Promise<{ noteIdHex: string; commitmentHex: string; nullifierHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(
      w.ecash_compute_note_primitives(
        params.federationId,
        params.treeId,
        params.amountGrains.toString(),
        params.lockHashHex,
        params.secretHex,
      ),
    ) as { note_id_hex: string; commitment_hex: string; nullifier_hex: string };
    return {
      noteIdHex: raw.note_id_hex,
      commitmentHex: raw.commitment_hex,
      nullifierHex: raw.nullifier_hex,
    };
  });
}

export async function computeHtlcDigest(preimageHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.ecash_compute_htlc_digest_js(preimageHex));
}

/**
 * Compute a Lightning-compatible SHA-256 HTLC digest: `SHA256(preimage_32)`.
 * Matches BOLT-11 / Bitcoin `OP_SHA256` payment hashes (no domain tag).
 */
export async function computeHtlcSha256Digest(preimageHex: string): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.ecash_compute_htlc_sha256_digest_js(preimageHex));
}

export async function computeContextSecret(
  contextHashHex: string,
  noteIndex: number,
  saltHex: string,
): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() => w.ecash_compute_context_secret_js(contextHashHex, noteIndex, saltHex));
}

type RawLockDto =
  | { kind: 'p2pk'; receiver_pk_hex: string; locktime: string; refund_pk_hex: string }
  | {
      kind: 'htlc';
      htlc_digest_hex: string;
      receiver_pk_hex: string;
      locktime: string;
      refund_pk_hex: string;
    }
  | {
      kind: 'htlc_sha256';
      htlc_digest_hex: string;
      receiver_pk_hex: string;
      locktime: string;
      refund_pk_hex: string;
    };

function lockToRaw(lock: LockDescriptor): RawLockDto {
  if (lock.kind === 'p2pk') {
    return {
      kind: 'p2pk',
      receiver_pk_hex: lock.receiverPkHex,
      locktime: lock.locktime.toString(),
      refund_pk_hex: lock.refundPkHex,
    };
  }
  return {
    kind: lock.kind,
    htlc_digest_hex: lock.htlcDigestHex,
    receiver_pk_hex: lock.receiverPkHex,
    locktime: lock.locktime.toString(),
    refund_pk_hex: lock.refundPkHex,
  };
}

function rawToLock(raw: RawLockDto): LockDescriptor {
  if (raw.kind === 'p2pk') {
    return {
      kind: 'p2pk',
      receiverPkHex: raw.receiver_pk_hex,
      locktime: BigInt(raw.locktime),
      refundPkHex: raw.refund_pk_hex,
    };
  }
  return {
    kind: raw.kind,
    htlcDigestHex: raw.htlc_digest_hex,
    receiverPkHex: raw.receiver_pk_hex,
    locktime: BigInt(raw.locktime),
    refundPkHex: raw.refund_pk_hex,
  };
}

export async function encodeLockDescriptor(
  lock: LockDescriptor,
): Promise<{ lockHashHex: string; lockDescHex: string }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.ecash_encode_lock_descriptor(JSON.stringify(lockToRaw(lock)))) as {
      lock_hash_hex: string;
      lock_desc_hex: string;
    };
    return { lockHashHex: raw.lock_hash_hex, lockDescHex: raw.lock_desc_hex };
  });
}

export async function decodeLockDescriptor(
  lockDescHex: string,
): Promise<{ lockHashHex: string; lock: LockDescriptor }> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.ecash_decode_lock_descriptor(lockDescHex)) as {
      lock_hash_hex: string;
      lock: RawLockDto;
    };
    return { lockHashHex: raw.lock_hash_hex, lock: rawToLock(raw.lock) };
  });
}

export async function encodeEcashToken(token: {
  federationId: string;
  gatewayUrl: string;
  memo?: string;
  suiteId?: number;
  notes: Array<{
    treeId: number;
    leafIndex: number;
    amount: bigint;
    secretHex: string;
    lockDescHex?: string;
    lock?: LockDescriptor;
  }>;
}): Promise<string> {
  const w = await initScrupleCrypto();
  return wrapError(() =>
    w.ecash_encode_token(
      JSON.stringify({
        version: 1,
        suite_id: token.suiteId ?? 1,
        fed_id_hex: token.federationId,
        gateway_url: token.gatewayUrl,
        memo: token.memo ?? '',
        notes: token.notes.map((n) => ({
          tree_id: n.treeId,
          leaf_index: n.leafIndex,
          amount: n.amount.toString(),
          secret_hex: n.secretHex,
          lock_desc_hex: n.lockDescHex,
          lock: n.lock ? lockToRaw(n.lock) : undefined,
        })),
      }),
    ),
  );
}

export async function decodeEcashToken(tokenStr: string): Promise<DecodedToken> {
  const w = await initScrupleCrypto();
  return wrapError(() => {
    const raw = JSON.parse(w.ecash_decode_token(tokenStr)) as {
      version: number;
      suite_id: number;
      fed_id_hex: string;
      gateway_url: string;
      memo: string;
      notes: Array<{
        tree_id: number;
        leaf_index: number;
        amount: string;
        secret_hex: string;
        lock_desc_hex?: string;
        lock?: RawLockDto;
        lock_hash_hex?: string;
      }>;
    };
    let totalGrains = 0n;
    const notes: TokenNote[] = raw.notes.map((n) => {
      const amount = BigInt(n.amount);
      totalGrains += amount;
      return {
        treeId: n.tree_id,
        leafIndex: n.leaf_index,
        amount,
        secretHex: n.secret_hex,
        lockDescHex: n.lock_desc_hex,
        lock: n.lock ? rawToLock(n.lock) : undefined,
        lockHashHex: n.lock_hash_hex ?? '0'.repeat(64),
      };
    });
    return {
      version: raw.version,
      suiteId: raw.suite_id,
      federationId: raw.fed_id_hex,
      gatewayUrl: raw.gateway_url,
      memo: raw.memo,
      notes,
      totalGrains,
    };
  });
}

export type InputLockAuthInput =
  | { mode: 'bearer' }
  | { mode: 'p2pkclaim'; lockDescHex: string; signerSecretKeyHex: string }
  | { mode: 'p2pkrefund'; lockDescHex: string; signerSecretKeyHex: string }
  | { mode: 'htlcclaim'; lockDescHex: string; preimageHex: string; signerSecretKeyHex: string }
  | { mode: 'htlcrefund'; lockDescHex: string; signerSecretKeyHex: string }
  | {
      mode: 'htlcsha256claim';
      lockDescHex: string;
      preimageHex: string;
      signerSecretKeyHex: string;
    }
  | { mode: 'htlcsha256refund'; lockDescHex: string; signerSecretKeyHex: string };

export interface ProveInputNote {
  amount: bigint;
  lockHashHex: string;
  secretHex: string;
  leafIndex: number;
  merkleSiblingsHex: string[];
  lockAuth?: InputLockAuthInput;
}

export interface ProveOutputNote {
  amount: bigint;
  lockHashHex: string;
  noteIdHex: string;
  recoveryHint?: RecoveryHintEnvelope;
}

function mapLockAuth(a?: InputLockAuthInput) {
  if (!a || a.mode === 'bearer') return undefined;
  if (a.mode === 'p2pkclaim') {
    return {
      mode: 'p2pkclaim',
      lock_desc_hex: a.lockDescHex,
      signer_secret_key_hex: a.signerSecretKeyHex,
    };
  }
  if (a.mode === 'p2pkrefund') {
    return {
      mode: 'p2pkrefund',
      lock_desc_hex: a.lockDescHex,
      signer_secret_key_hex: a.signerSecretKeyHex,
    };
  }
  if (a.mode === 'htlcclaim') {
    return {
      mode: 'htlcclaim',
      lock_desc_hex: a.lockDescHex,
      preimage_hex: a.preimageHex,
      signer_secret_key_hex: a.signerSecretKeyHex,
    };
  }
  if (a.mode === 'htlcrefund') {
    return {
      mode: 'htlcrefund',
      lock_desc_hex: a.lockDescHex,
      signer_secret_key_hex: a.signerSecretKeyHex,
    };
  }
  if (a.mode === 'htlcsha256claim') {
    return {
      mode: 'htlcsha256claim',
      lock_desc_hex: a.lockDescHex,
      preimage_hex: a.preimageHex,
      signer_secret_key_hex: a.signerSecretKeyHex,
    };
  }
  return {
    mode: 'htlcsha256refund',
    lock_desc_hex: a.lockDescHex,
    signer_secret_key_hex: a.signerSecretKeyHex,
  };
}

export async function prepareAndProveSwap(params: {
  federationId: string;
  requestId: string;
  inTreeId: number;
  outTreeId: number;
  anchorRootHex: string;
  feeGrains: bigint;
  inputs: ProveInputNote[];
  outputs: ProveOutputNote[];
}): Promise<SwapRequest> {
  const requestJson = JSON.stringify({
    federation_id_hex: params.federationId,
    request_id: params.requestId,
    in_tree_id: params.inTreeId,
    out_tree_id: params.outTreeId,
    anchor_root_hex: params.anchorRootHex,
    fee: params.feeGrains.toString(),
    inputs: params.inputs.map((i) => ({
      amount: i.amount.toString(),
      lock_hash_hex: i.lockHashHex,
      secret_hex: i.secretHex,
      leaf_index: i.leafIndex,
      merkle_siblings_hex: i.merkleSiblingsHex,
      lock_auth: mapLockAuth(i.lockAuth),
    })),
    outputs: params.outputs.map((o) => ({
      amount: o.amount.toString(),
      lock_hash_hex: o.lockHashHex,
      note_id_hex: o.noteIdHex,
      recovery_hint: o.recoveryHint ?? null,
    })),
  });

  const nativeProver = registeredNativeProver;
  if (nativeProver) {
    return wrapAsyncError(async () => JSON.parse(await nativeProver.prepareAndProveSwap(requestJson)) as SwapRequest);
  }

  const w = await initScrupleCrypto();
  return wrapError(() => JSON.parse(w.ecash_prepare_and_prove_swap(requestJson)) as SwapRequest);
}

export async function prepareAndProveMelt(params: {
  federationId: string;
  requestId: string;
  quoteId: string;
  inTreeId: number;
  outTreeId: number;
  anchorRootHex: string;
  targetAddrVersion: number;
  targetAddrHashHex: string;
  payoutGrains: bigint;
  feeReserveGrains: bigint;
  feeGrains: bigint;
  inputs: ProveInputNote[];
  changeOutputs: ProveOutputNote[];
  refundNoteIdHex?: string;
  refundLockHashHex?: string;
  refundRecoveryHint?: RecoveryHintEnvelope;
}): Promise<MeltRequest> {
  const requestJson = JSON.stringify({
    federation_id_hex: params.federationId,
    request_id: params.requestId,
    quote_id: params.quoteId,
    in_tree_id: params.inTreeId,
    out_tree_id: params.outTreeId,
    anchor_root_hex: params.anchorRootHex,
    target_addr_version: params.targetAddrVersion,
    target_addr_hash_hex: params.targetAddrHashHex,
    payout_grains: params.payoutGrains.toString(),
    fee_reserve_grains: params.feeReserveGrains.toString(),
    fee: params.feeGrains.toString(),
    inputs: params.inputs.map((i) => ({
      amount: i.amount.toString(),
      lock_hash_hex: i.lockHashHex,
      secret_hex: i.secretHex,
      leaf_index: i.leafIndex,
      merkle_siblings_hex: i.merkleSiblingsHex,
      lock_auth: mapLockAuth(i.lockAuth),
    })),
    change_outputs: params.changeOutputs.map((o) => ({
      amount: o.amount.toString(),
      lock_hash_hex: o.lockHashHex,
      note_id_hex: o.noteIdHex,
      recovery_hint: o.recoveryHint ?? null,
    })),
    refund_note_id_hex: params.refundNoteIdHex,
    refund_lock_hash_hex: params.refundLockHashHex,
    refund_recovery_hint: params.refundRecoveryHint ?? null,
  });

  const nativeProver = registeredNativeProver;
  if (nativeProver?.prepareAndProveMelt) {
    return wrapAsyncError(async () => JSON.parse(await nativeProver.prepareAndProveMelt!(requestJson)) as MeltRequest);
  }

  const w = await initScrupleCrypto();
  return wrapError(() => JSON.parse(w.ecash_prepare_and_prove_melt(requestJson)) as MeltRequest);
}

export async function verifyStarkProof(
  publicInputs: {
    federationId: string;
    inTreeId: number;
    outTreeId: number;
    anchorRootHex: string;
    nullifiersHex: string[];
    outCommitmentsHex: string[];
    inLockHashesHex: string[];
    meltAmountGrains: bigint;
    feeGrains: bigint;
    bindDigestHex: string;
  },
  starkProofB64: string,
): Promise<boolean> {
  const publicInputsJson = JSON.stringify({
    federation_id_hex: publicInputs.federationId,
    in_tree_id: publicInputs.inTreeId,
    out_tree_id: publicInputs.outTreeId,
    anchor_root_hex: publicInputs.anchorRootHex,
    nullifiers_hex: publicInputs.nullifiersHex,
    out_commitments_hex: publicInputs.outCommitmentsHex,
    in_lock_hashes_hex: publicInputs.inLockHashesHex,
    melt_amount: publicInputs.meltAmountGrains.toString(),
    fee: publicInputs.feeGrains.toString(),
    bind_digest_hex: publicInputs.bindDigestHex,
  });

  const nativeProver = registeredNativeProver;
  if (nativeProver?.verifyStarkProof) {
    return wrapAsyncError(() => nativeProver.verifyStarkProof!(publicInputsJson, starkProofB64));
  }

  const w = await initScrupleCrypto();
  return wrapError(() => w.ecash_verify_stark_proof(publicInputsJson, starkProofB64));
}
