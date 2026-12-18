/**
 * `scrupled` Full Node HTTP/1.1 JSON-RPC client.
 *
 * Strictly handles all `scrupled` protocol invariants:
 * - Custom envelope: `{"method": "...", "params": {...}}` -> `{"ok": bool, "result": ..., "error": ...}`
 * - Fixed `Content-Length` (never chunked transfer encoding)
 * - Authentication via `X-Scruple-Cookie` and HTTP Basic `__cookie__:<token>`
 * - Client-side 2,065,536-byte body guard
 * - Automatic 1,000-address batching for `utxos` and `seen_addresses`
 */

import type { ChainProvider } from './chain-provider.js';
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

export interface ScrupleRpcClientOptions {
  /** Node RPC URL (e.g. `http://127.0.0.1:18332`). */
  url: string;
  /** RPC cookie token from `<data_dir>/.cookie` or `--rpc-token`. */
  cookieToken: string;
  /** Request timeout in ms (default: 20,000). */
  timeoutMs?: number;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
}

interface RawRpcEnvelope<T = unknown> {
  ok: boolean;
  result?: T;
  error?: string;
}

function normalizeHash32(value: string | number[]): string {
  if (typeof value === 'string') return value.toLowerCase();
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
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options: ScrupleRpcClientOptions) {
    this.url = options.url.replace(/\/+$/, '');
    this.cookieToken = options.cookieToken;
    this.timeoutMs = options.timeoutMs ?? 20_000;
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

      const text = await resp.text();
      if (!resp.ok) {
        throw new NetworkError(`scrupled RPC HTTP ${resp.status}: ${text}`, {
          status: resp.status,
        });
      }

      const envelope = JSON.parse(text) as RawRpcEnvelope<T>;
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
    const rawNet = String(info.network ?? 'mainnet').toLowerCase();
    const network: NetworkId =
      rawNet === 'testnet' || rawNet === 'devnet' ? rawNet : 'mainnet';
    const netCfg = getNetworkConfig(network);
    return {
      network,
      height: Number(info.height ?? 0),
      bestBlockHash:
        typeof info.best_block_hash === 'string'
          ? info.best_block_hash
          : typeof info.tip_hash === 'string'
            ? info.tip_hash
            : undefined,
      mempoolCount: typeof info.mempool_count === 'number' ? info.mempool_count : undefined,
      coinbaseMaturity: Number(info.coinbase_maturity ?? netCfg.coinbaseMaturity),
      dustFloor: BigInt(
        typeof info.dust_floor === 'number' || typeof info.dust_floor === 'string'
          ? info.dust_floor
          : DUST_FLOOR_GRAINS,
      ),
      minRelayFeePerByte: BigInt(
        typeof info.min_relay_fee_per_byte === 'number' ||
          typeof info.min_relay_fee_per_byte === 'string'
          ? info.min_relay_fee_per_byte
          : MIN_RELAY_FEE_PER_BYTE,
      ),
    };
  }

  async getUtxos(addrHashes: string[]): Promise<SpendableUtxo[]> {
    if (addrHashes.length === 0) return [];
    const all: SpendableUtxo[] = [];

    for (let i = 0; i < addrHashes.length; i += MAX_RPC_ADDR_BATCH) {
      const chunk = addrHashes.slice(i, i + MAX_RPC_ADDR_BATCH).map((h) => h.toLowerCase());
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
        all.push({
          outpoint: {
            height: BigInt(row.outpoint.height),
            txIndex: row.outpoint.tx_index,
            outIndex: row.outpoint.out_index,
          },
          txid: normalizeHash32(row.utxo.txid),
          addrVersion: row.utxo.output.addr_version,
          addrHashHex: normalizeHash32(row.utxo.output.addr_hash),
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

  async getAddressHistory(
    addrHashes: string[],
    options?: { limit?: number; offset?: number },
  ): Promise<AddressHistoryEntry[]> {
    if (addrHashes.length === 0) return [];
    const entries = await this.call<
      Array<{
        txid: string;
        amount: number;
        fee: number;
        block_height?: number | null;
        timestamp?: number | null;
      }>
    >('address_history', {
      addr_hashes: addrHashes.slice(0, MAX_RPC_ADDR_BATCH).map((h) => h.toLowerCase()),
      include_mempool: true,
      limit: options?.limit ?? 100,
      offset: options?.offset ?? 0,
    });

    return (entries ?? []).map((e) => ({
      txid: e.txid.toLowerCase(),
      height: e.block_height ?? null,
      timestamp: e.timestamp ?? null,
      netDelta: BigInt(e.amount),
      fee: BigInt(e.fee),
      confirmed: e.block_height !== undefined && e.block_height !== null,
    }));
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

  async estimateFeeRate(): Promise<bigint> {
    const info = await this.getChainInfo();
    return info.minRelayFeePerByte < MIN_RELAY_FEE_PER_BYTE
      ? MIN_RELAY_FEE_PER_BYTE
      : info.minRelayFeePerByte;
  }

  async getDoubleSpendProofs(): Promise<DoubleSpendProofSummary[]> {
    const raw = await this.call<
      Array<{
        outpoint: { height: number; tx_index: number; out_index: number };
        original_txid: string | number[];
        conflicting_txid?: string;
        raw_hex?: string;
      }>
    >('dsproofs', {});
    return (raw ?? []).map((d) => ({
      outpoint: {
        height: BigInt(d.outpoint.height),
        txIndex: d.outpoint.tx_index,
        outIndex: d.outpoint.out_index,
      },
      originalTxid: normalizeHash32(d.original_txid),
      conflictingTxid: d.conflicting_txid,
      rawHex: d.raw_hex,
    }));
  }
}
