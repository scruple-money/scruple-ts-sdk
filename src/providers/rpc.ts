/**
 * `scrupled` Full Node HTTP/1.1 JSON-RPC client.
 *
 * Strictly enforces `scrupled` protocol & security invariants:
 * - Custom envelope: `{"method": "...", "params": {...}}` -> `{"ok": bool, "result": ..., "error": ...}`
 * - Fixed `Content-Length` (never chunked transfer encoding)
 * - Authentication via `X-Scruple-Cookie` and HTTP Basic `__cookie__:<token>`
 * - Request AND response body size cap (`MAX_RPC_BODY_BYTES = 2,065,536` B) (L1)
 * - Automatic 1,000-address batching for `utxos`, `seen_addresses`, AND `address_history` (M9)
 * - Schema-accurate parsing of `scrupled` `ChainInfo` (`mempool_len`, `tip_hash`) and `dsproofs`
 *   string outpoints `"height:tx_index:out_index"` (M9)
 * - Strict network validation (never silently defaults unknown networks to mainnet) (L2)
 */

import type { ChainProvider } from './chain-provider.js';
import {
  parseNetworkIdStrict,
  parseOutPointLike,
  readResponseTextWithLimit,
} from './http-limit.js';
import {
  DUST_FLOOR_GRAINS,
  MIN_RELAY_FEE_PER_BYTE,
  bytesToHex,
  getNetworkConfig,
  type NetworkId,
} from '../types/common.js';
import type {
  AddressHistoryEntry,
  ChainTipInfo,
  DoubleSpendProofSummary,
  SpendableUtxo,
} from '../types/onchain.js';
import { NetworkError, RpcError } from '../types/errors.js';

export const MAX_RPC_BODY_BYTES = 2_065_536;
export const MAX_RPC_ADDR_BATCH = 1_000;
export const DEFAULT_MAX_FEE_RATE_PER_BYTE = 10_000n;

export interface ScrupleRpcClientOptions {
  /** Node RPC URL (e.g. `http://127.0.0.1:18332`). */
  url: string;
  /** RPC cookie token from `<data_dir>/.cookie` or `--rpc-token`. */
  cookieToken: string;
  /** Optional expected network; mismatches throw immediately on `getChainInfo()`. */
  expectedNetwork?: NetworkId;
  /** Request timeout in ms (default: 20,000). */
  timeoutMs?: number;
  /** Maximum accepted response body size in bytes (default: `MAX_RPC_BODY_BYTES`). */
  maxResponseBytes?: number;
  /** Maximum fee rate returned by `estimateFeeRate()` in grains/byte (default: 10,000). */
  maxFeeRatePerByte?: bigint;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
}

interface RawRpcEnvelope<T = unknown> {
  ok: boolean;
  result?: T;
  error?: string;
}

function normalizeHash32(value: string | number[]): string {
  if (typeof value === 'string') {
    const clean = value.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(clean)) {
      throw new RpcError('parse', `Invalid 32-byte hex hash: "${value}"`);
    }
    return clean;
  }
  if (Array.isArray(value) && value.length === 32) {
    return bytesToHex(Uint8Array.from(value));
  }
  throw new RpcError('parse', `Invalid 32-byte hash representation: ${typeof value}`);
}

function encodeBase64Utf8(str: string): string {
  if (typeof btoa === 'function') {
    return btoa(str);
  }
  return Buffer.from(str, 'utf8').toString('base64');
}

export class ScrupleRpcClient implements ChainProvider {
  readonly kind = 'rpc' as const;

  private readonly url: string;
  private readonly cookieToken: string;
  private readonly expectedNetwork?: NetworkId;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly maxFeeRatePerByte: bigint;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options: ScrupleRpcClientOptions) {
    this.url = options.url.replace(/\/+$/, '');
    this.cookieToken = options.cookieToken;
    this.expectedNetwork = options.expectedNetwork;
    this.timeoutMs = options.timeoutMs ?? 20_000;
    this.maxResponseBytes = options.maxResponseBytes ?? MAX_RPC_BODY_BYTES;
    this.maxFeeRatePerByte = options.maxFeeRatePerByte ?? DEFAULT_MAX_FEE_RATE_PER_BYTE;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
  }

  /** Execute any of `scrupled`'s JSON-RPC methods with fixed Content-Length and cookie auth. */
  async call<T = unknown>(method: string, params: Record<string, unknown> = {}): Promise<T> {
    const bodyText = JSON.stringify({ method, params });
    const bodyBytes = new TextEncoder().encode(bodyText);
    if (bodyBytes.byteLength > MAX_RPC_BODY_BYTES) {
      throw new RpcError(
        method,
        `Request body (${bodyBytes.byteLength} B) exceeds MAX_RPC_BODY_BYTES (${MAX_RPC_BODY_BYTES} B)`,
      );
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'Content-Length': String(bodyBytes.byteLength),
        'X-Scruple-Cookie': this.cookieToken,
        Authorization: `Basic ${encodeBase64Utf8(`__cookie__:${this.cookieToken}`)}`,
      };

      const resp = await this.fetchImpl(`${this.url}/`, {
        method: 'POST',
        headers,
        body: bodyBytes,
        signal: controller.signal,
      });

      const text = await readResponseTextWithLimit(
        resp,
        this.maxResponseBytes,
        `scrupled RPC "${method}"`,
      );
      if (!resp.ok) {
        throw new NetworkError(`scrupled RPC HTTP ${resp.status}: ${text}`, {
          status: resp.status,
        });
      }

      const envelope = JSON.parse(text) as RawRpcEnvelope<T>;
      if (!envelope || typeof envelope.ok !== 'boolean') {
        throw new RpcError(method, 'Malformed RPC response envelope');
      }
      if (!envelope.ok) {
        throw new RpcError(method, envelope.error ?? 'unknown node error');
      }
      return envelope.result as T;
    } catch (err) {
      if (err instanceof RpcError || err instanceof NetworkError) throw err;
      throw new NetworkError(
        `scrupled RPC "${method}" failed: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Direct scrupled RPC methods ----

  async getInfo(): Promise<Record<string, unknown>> {
    return this.call<Record<string, unknown>>('info', {});
  }

  async waitTip(knownHeight: number, timeoutSecs = 15): Promise<Record<string, unknown>> {
    return this.call<Record<string, unknown>>('wait_tip', {
      known_height: knownHeight,
      timeout_secs: timeoutSecs,
    });
  }

  async getMempool(): Promise<unknown> {
    return this.call('mempool', {});
  }

  async getBlock(hashOrHeight: string | number): Promise<unknown> {
    return this.call(
      'get_block',
      typeof hashOrHeight === 'number' ? { height: hashOrHeight } : { hash: hashOrHeight },
    );
  }

  async getHeaders(startHeight: number, count = 2000): Promise<unknown> {
    return this.call('get_headers', { start_height: startHeight, count });
  }

  async getPeers(): Promise<unknown> {
    return this.call('peers', {});
  }

  async addPeer(addr: string): Promise<unknown> {
    return this.call('add_peer', { addr });
  }

  async getBanList(): Promise<unknown> {
    return this.call('ban_list', {});
  }

  async mine(address: string, blocks = 1): Promise<unknown> {
    return this.call('mine', { address, blocks });
  }

  // ---- ChainProvider Implementation ----

  async getChainInfo(): Promise<ChainTipInfo> {
    const info = await this.getInfo();
    // L2: Strictly validate network string (never default unknown network to mainnet).
    const network = parseNetworkIdStrict(info.network, 'scrupled RPC info');
    if (this.expectedNetwork && network !== this.expectedNetwork) {
      throw new NetworkError(
        `scrupled node network "${network}" does not match expected "${this.expectedNetwork}"`,
      );
    }
    const netCfg = getNetworkConfig(network);
    const height = Number(info.height);
    if (!Number.isFinite(height) || height < 0) {
      throw new RpcError('info', `Invalid chain height: ${String(info.height)}`);
    }

    // M9: `scrupled` returns `mempool_len` and `tip_hash` (accept `mempool_count`/`best_block_hash` too).
    const mempoolCount =
      typeof info.mempool_len === 'number'
        ? info.mempool_len
        : typeof info.mempool_count === 'number'
          ? info.mempool_count
          : undefined;
    const bestBlockHash =
      typeof info.tip_hash === 'string'
        ? info.tip_hash
        : typeof info.best_block_hash === 'string'
          ? info.best_block_hash
          : undefined;

    return {
      network,
      height,
      bestBlockHash,
      mempoolCount,
      coinbaseMaturity:
        typeof info.coinbase_maturity === 'number' && info.coinbase_maturity > 0
          ? info.coinbase_maturity
          : netCfg.coinbaseMaturity,
      dustFloor:
        typeof info.dust_floor === 'number' || typeof info.dust_floor === 'string'
          ? BigInt(info.dust_floor)
          : DUST_FLOOR_GRAINS,
      minRelayFeePerByte:
        typeof info.min_relay_fee_per_byte === 'number' ||
        typeof info.min_relay_fee_per_byte === 'string'
          ? BigInt(info.min_relay_fee_per_byte)
          : MIN_RELAY_FEE_PER_BYTE,
    };
  }

  async getUtxos(addrHashes: string[]): Promise<SpendableUtxo[]> {
    if (addrHashes.length === 0) return [];
    const all: SpendableUtxo[] = [];

    for (let i = 0; i < addrHashes.length; i += MAX_RPC_ADDR_BATCH) {
      const chunk = addrHashes.slice(i, i + MAX_RPC_ADDR_BATCH).map((h) => h.toLowerCase());
      const chunkSet = new Set(chunk);
      const rows = await this.call<
        Array<{
          outpoint: { height: number; tx_index: number; out_index: number };
          utxo: {
            txid: string | number[];
            output: { addr_version: number; addr_hash: string | number[]; amount: number };
            is_coinbase: boolean;
          };
          mature: boolean;
        }>
      >('utxos', { addr_hashes: chunk });

      for (const row of rows ?? []) {
        const addrHashHex = normalizeHash32(row.utxo.output.addr_hash);
        if (!chunkSet.has(addrHashHex)) {
          throw new RpcError(
            'utxos',
            `Node returned UTXO for unrequested addr_hash ${addrHashHex}`,
          );
        }
        all.push({
          outpoint: parseOutPointLike(row.outpoint, 'scrupled utxos'),
          txid: normalizeHash32(row.utxo.txid),
          addrVersion: row.utxo.output.addr_version,
          addrHashHex,
          amount: BigInt(row.utxo.output.amount),
          isCoinbase: row.utxo.is_coinbase,
          mature: row.mature,
        });
      }
    }
    return all;
  }

  async getSeenAddresses(addrHashes: string[]): Promise<string[]> {
    if (addrHashes.length === 0) return [];
    const seen = new Set<string>();
    for (let i = 0; i < addrHashes.length; i += MAX_RPC_ADDR_BATCH) {
      const chunk = addrHashes.slice(i, i + MAX_RPC_ADDR_BATCH).map((h) => h.toLowerCase());
      const res = await this.call<Array<string | number[]>>('seen_addresses', {
        addr_hashes: chunk,
      });
      for (const entry of res ?? []) {
        seen.add(normalizeHash32(entry));
      }
    }
    return [...seen];
  }

  /**
   * Fetch address history across arbitrarily many addresses (auto-batched in 1,000-address chunks,
   * deduplicated by `txid`, sorted newest-first, and globally sliced by `offset`/`limit`) (M9).
   */
  async getAddressHistory(
    addrHashes: string[],
    options?: { limit?: number; offset?: number },
  ): Promise<AddressHistoryEntry[]> {
    if (addrHashes.length === 0) return [];
    const limit = Math.max(0, options?.limit ?? 100);
    const offset = Math.max(0, options?.offset ?? 0);
    const perChunkLimit = offset + limit;
    const merged = new Map<string, AddressHistoryEntry>();

    for (let i = 0; i < addrHashes.length; i += MAX_RPC_ADDR_BATCH) {
      const chunk = addrHashes.slice(i, i + MAX_RPC_ADDR_BATCH).map((h) => h.toLowerCase());
      const entries = await this.call<
        Array<{
          txid: string;
          amount: number;
          fee: number;
          block_height?: number | null;
          timestamp?: number | null;
        }>
      >('address_history', {
        addr_hashes: chunk,
        include_mempool: true,
        limit: perChunkLimit,
        offset: 0,
      });

      for (const e of entries ?? []) {
        const txid = normalizeHash32(e.txid);
        const confirmed = e.block_height !== undefined && e.block_height !== null;
        const existing = merged.get(txid);
        if (existing) {
          existing.netDelta += BigInt(e.amount);
        } else {
          merged.set(txid, {
            txid,
            height: confirmed ? e.block_height! : null,
            timestamp: e.timestamp ?? null,
            netDelta: BigInt(e.amount),
            fee: BigInt(e.fee),
            confirmed,
          });
        }
      }
    }

    const sorted = [...merged.values()].sort((a, b) => {
      if (!a.confirmed && b.confirmed) return -1;
      if (a.confirmed && !b.confirmed) return 1;
      return (b.height ?? 0) - (a.height ?? 0);
    });
    return sorted.slice(offset, offset + limit);
  }

  async getRawTransaction(txid: string): Promise<string | null> {
    try {
      const res = await this.call<{ raw_hex?: string; hex?: string } | string | null>('get_tx', {
        txid,
      });
      if (typeof res === 'string') return res;
      if (res && typeof res === 'object') {
        return res.raw_hex ?? res.hex ?? null;
      }
      return null;
    } catch (err) {
      if (err instanceof RpcError && /not found/i.test(err.message)) return null;
      throw err;
    }
  }

  async broadcastTransaction(txHex: string, options?: { fastFluff?: boolean }): Promise<string> {
    const res = await this.call<{ txid?: string } | string>('submit_tx', {
      tx_hex: txHex,
      fast_fluff: Boolean(options?.fastFluff),
    });
    return typeof res === 'string' ? res : (res.txid ?? '');
  }

  async bumpTransaction(bumpHex: string): Promise<string> {
    const res = await this.call<{ txid?: string } | string>('bump_tx', { bump_hex: bumpHex });
    return typeof res === 'string' ? res : (res.txid ?? '');
  }

  /**
   * Estimate fee rate in grains/byte. Inspects live mempool fee rates if available and clamps
   * to `[minRelayFeePerByte, maxFeeRatePerByte]`.
   */
  async estimateFeeRate(): Promise<bigint> {
    const info = await this.getChainInfo();
    let rate =
      info.minRelayFeePerByte < MIN_RELAY_FEE_PER_BYTE
        ? MIN_RELAY_FEE_PER_BYTE
        : info.minRelayFeePerByte;

    try {
      const mempool = await this.getMempool();
      if (Array.isArray(mempool) && mempool.length > 0) {
        const rates: number[] = [];
        for (const item of mempool) {
          if (item && typeof item === 'object') {
            const o = item as Record<string, unknown>;
            if (typeof o.fee_per_byte === 'number' && Number.isFinite(o.fee_per_byte)) {
              rates.push(o.fee_per_byte);
            } else if (
              typeof o.fee === 'number' &&
              typeof o.bytes === 'number' &&
              o.bytes > 0
            ) {
              rates.push(o.fee / o.bytes);
            }
          }
        }
        if (rates.length > 0) {
          rates.sort((a, b) => a - b);
          const median = rates[Math.floor(rates.length / 2)]!;
          const candidate = BigInt(Math.ceil(median));
          if (candidate > rate) rate = candidate;
        }
      }
    } catch {
      // Fall back to min relay fee if mempool call is unavailable
    }

    if (rate > this.maxFeeRatePerByte) {
      throw new RpcError(
        'estimateFeeRate',
        `Estimated fee rate (${rate} grains/B) exceeds safety cap (${this.maxFeeRatePerByte} grains/B)`,
      );
    }
    return rate;
  }

  async getDoubleSpendProofs(): Promise<DoubleSpendProofSummary[]> {
    const raw = await this.call<
      Array<{
        outpoint: string | { height: number; tx_index: number; out_index: number };
        original_txid: string | number[];
        conflicting_txid?: string;
        raw_hex?: string;
      }>
    >('dsproofs', {});
    return (raw ?? []).map((d) => ({
      // M9: `scrupled` returns outpoint as `"height:tx_index:out_index"` string.
      outpoint: parseOutPointLike(d.outpoint, 'scrupled dsproofs'),
      originalTxid: normalizeHash32(d.original_txid),
      conflictingTxid: d.conflicting_txid ? normalizeHash32(d.conflicting_txid) : undefined,
      rawHex: d.raw_hex,
    }));
  }
}
