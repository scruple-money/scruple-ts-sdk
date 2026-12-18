import type {
  AddressHistoryEntry,
  ChainTipInfo,
  DoubleSpendProofSummary,
  SpendableUtxo,
} from '../types/onchain.js';

/**
 * Unified backend interface for Scruple on-chain wallets.
 * Implemented by both `ScrupleElectrumClient` (HTTP + WebSocket JSON-RPC 2.0) and
 * `ScrupleRpcClient` (`scrupled` HTTP/1.1 JSON-RPC).
 */
export interface ChainProvider {
  readonly kind: 'electrum' | 'rpc' | string;

  /** Fetch chain tip height, network parameters, coinbase maturity, and relay policies. */
  getChainInfo(): Promise<ChainTipInfo>;

  /** Fetch all confirmed UTXOs across the given 64-char hex `addr_hash` list. */
  getUtxos(addrHashes: string[]): Promise<SpendableUtxo[]>;

  /**
   * Return the subset of `addrHashes` that have ever appeared on-chain or in the mempool.
   * Used for HD gap-limit address discovery and seed recovery.
   */
  getSeenAddresses(addrHashes: string[]): Promise<string[]>;

  /** Fetch transaction history across the given 64-char hex `addr_hash` list. */
  getAddressHistory(
    addrHashes: string[],
    options?: { limit?: number; offset?: number },
  ): Promise<AddressHistoryEntry[]>;

  /** Fetch raw transaction hex by 64-char hex txid (`null` if unknown). */
  getRawTransaction(txid: string): Promise<string | null>;

  /** Broadcast a signed canonical L1 transaction hex; returns the txid. */
  broadcastTransaction(txHex: string, options?: { fastFluff?: boolean }): Promise<string>;

  /** Broadcast an Ownership-Proven FSS-RBF `TxBump` hex bundle; returns the replacement txid. */
  bumpTransaction(bumpHex: string): Promise<string>;

  /** Estimate recommended fee rate in grains per serialized byte (always `>= 1n`). */
  estimateFeeRate(targetBlocks?: number): Promise<bigint>;

  /** Optional: list active 0-conf double-spend fraud proofs. */
  getDoubleSpendProofs?(): Promise<DoubleSpendProofSummary[]>;

  /** Optional: subscribe to live address status updates (supported by WebSocket Electrum). */
  subscribeAddress?(
    addrHashHex: string,
    onChange: (statusHash: string | null) => void,
  ): Promise<() => Promise<void>>;

  /** Optional: subscribe to live new block header notifications. */
  subscribeHeaders?(
    onHeader: (header: { height: number; hash: string; timestamp: number }) => void,
  ): Promise<() => Promise<void>>;

  /** Optional cleanup hook (closes open WebSocket connections, timers, etc.). */
  close?(): Promise<void>;
}
