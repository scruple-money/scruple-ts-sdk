import type { NetworkId } from './common.js';

export interface OutPoint {
  height: bigint;
  txIndex: number;
  outIndex: number;
}

export interface TxOutput {
  addrVersion: number;
  addrHashHex: string;
  amount: bigint;
}

export interface SpendableUtxo {
  outpoint: OutPoint;
  txid: string;
  addrVersion: number;
  addrHashHex: string;
  amount: bigint;
  isCoinbase: boolean;
  mature: boolean;
  spentInMempool?: boolean;
}

export interface ParsedAddress {
  version: number;
  addrHashHex: string;
  network?: NetworkId;
  isBech32m: boolean;
  legacyAddress: string;
}

export interface DerivedHdKey {
  index: number;
  pubkeyHex: string;
  secretKeyHex: string;
  addrHashHex: string;
  legacyAddress: string;
  mainnetAddress: string;
  testnetAddress: string;
  devnetAddress: string;
}

export interface KeyRecord {
  /** Legacy `xsl1:<64-hex>` format for 100% compatibility with desktop/Android `wallet.json`. */
  address: string;
  addrHashHex: string;
  pubkeyHex: string;
  secretKeyHex: string;
  hdIndex?: number;
  isChange?: boolean;
  label?: string;
}

export interface OnChainBalance {
  /** Total confirmed grains (mature + immature). */
  confirmed: bigint;
  /** Spendable confirmed grains (coinbase outputs past maturity). */
  confirmedMature: bigint;
  /** Confirmed coinbase grains not yet past maturity. */
  confirmedImmature: bigint;
  /** Net unconfirmed mempool delta (may be negative for outgoing unconfirmed txs). */
  unconfirmed: bigint;
  /** Spendable balance right now (mature UTXOs minus frozen and pending-spent). */
  spendable: bigint;
}

export interface AddressHistoryEntry {
  txid: string;
  height?: number | null;
  timestamp?: number | null;
  netDelta: bigint;
  fee?: bigint | null;
  confirmed: boolean;
}

export interface DecodedTxAuth {
  kind: 'single_sig' | 'multisig';
  addrVersion: number;
  addrHashHex: string;
  pubkeyHex?: string;
  threshold?: number;
  pubkeysHex?: string[];
}

export interface DecodedTransaction {
  coinbaseHeight?: bigint;
  inputs: OutPoint[];
  outputs: TxOutput[];
  auth: DecodedTxAuth[];
  txid: string;
  wtxid: string;
  sizeBytes: number;
}

export interface SignedTransactionResult {
  txHex: string;
  txid: string;
  wtxid: string;
  sizeBytes: number;
  feeGrains: bigint;
  inputs: OutPoint[];
  outputs: TxOutput[];
}

export interface SignedRbfBumpResult {
  bumpHex: string;
  txHex: string;
  txid: string;
  wtxid: string;
  sizeBytes: number;
  feeGrains: bigint;
  shrinkProofCount: number;
}

export interface PendingOutgoingTx {
  txid: string;
  txHex: string;
  createdAtUnix: number;
  feeGrains: bigint;
  sizeBytes: number;
  spentOutpoints: OutPoint[];
  spentUtxos: SpendableUtxo[];
  outputs: TxOutput[];
  changeAddrHashHex?: string;
  replacedByTxid?: string;
}

export interface ChainTipInfo {
  network: NetworkId;
  height: number;
  bestBlockHash?: string;
  mempoolCount?: number;
  coinbaseMaturity: number;
  dustFloor: bigint;
  minRelayFeePerByte: bigint;
}

export interface DoubleSpendProofSummary {
  outpoint: OutPoint;
  originalTxid: string;
  conflictingTxid?: string;
  rawHex?: string;
}

/**
 * Desktop / Android compatible `WalletFileEnvelope` v1 plaintext payload shape.
 * Matches `scruple/src/wallet.rs` (`Wallet`).
 */
export interface ScrupleDesktopWalletJson {
  master_seed_hex?: string | null;
  mnemonic_entropy_hex?: string | null;
  /** SIP-0003: Present (>= 1) ONLY when this wallet was initialized from a one-way sub-seed. */
  subseed_index?: number | null;
  next_index: number;
  next_receive_index: number;
  next_change_index: number;
  keys: Array<{
    address: string;
    pubkey_hex: string;
    secret_key_hex: string;
    hd_index?: number;
    label?: string;
  }>;
  frozen_outpoints?: string[];
  labels?: Record<string, string>;
}

export interface SendOnChainRecipient {
  address: string;
  amount: bigint;
}

export interface SendOnChainOptions {
  /** Fee rate in grains/byte (defaults to provider estimate or `MIN_RELAY_FEE_PER_BYTE`). */
  feeRatePerByte?: bigint;
  /** Optional explicit change address (defaults to next unused odd HD change address). */
  changeAddress?: string;
  /** Broadcast with fast fluff flag if supported by node/Electrum. */
  fastFluff?: boolean;
  /** Optional dry-run: build & sign without broadcasting or marking UTXOs pending. */
  dryRun?: boolean;
}

export interface BumpFeeOptions {
  /** New target fee rate in grains/byte (must strictly exceed original fee & satisfy RBF delta). */
  newFeeRatePerByte?: bigint;
  /** Or explicit total new fee in grains. */
  newFeeGrains?: bigint;
  /** Dry-run without broadcasting. */
  dryRun?: boolean;
}
