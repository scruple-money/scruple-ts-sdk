/**
 * Universal `scruple-electrum` JSON-RPC 2.0 client supporting both:
 * - Stateless HTTP (`POST /`) — works everywhere (`fetch`)
 * - Stateful WebSocket (`GET /ws`) — supports batching + push subscriptions
 *   (`blockchain.headers.subscribe`, `blockchain.address.subscribe`, `blockchain.dsproof.subscribe`)
 *
 * Hardened per audit findings M9, L1, L4:
 * - Streaming HTTP response byte-size cap & WebSocket inbound message size cap
 * - Schema-accurate `/health` parsing (`tip_hash`, timeout, status handling)
 * - Strict `features.network` validation (no undefined dereference or silent fallback)
 * - Public `subscribeDoubleSpendProofs()` subscription API
 * - Global history deduplication & pagination semantics + UTXO row validation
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
  getNetworkConfig,
  type NetworkId,
} from '../types/common.js';
import type {
  AddressHistoryEntry,
  ChainTipInfo,
  DoubleSpendProofSummary,
  SpendableUtxo,
} from '../types/onchain.js';
import { ElectrumError, NetworkError } from '../types/errors.js';

export const DEFAULT_MAX_ELECTRUM_RESPONSE_BYTES = 4_194_304; // 4 MiB
export const DEFAULT_MAX_ELECTRUM_WS_MESSAGE_BYTES = 2_097_152; // 2 MiB
export const DEFAULT_MAX_ELECTRUM_FEE_RATE = 10_000n;

export interface ElectrumClientOptions {
  /** Base HTTP(S) URL (e.g. `https://electrum.scruple.money`) or WebSocket URL (`wss://.../ws`). */
  url: string;
  /** Transport preference: `'auto'` (WS if `ws://`/`wss://`, else HTTP), `'http'`, or `'ws'`. */
  transport?: 'auto' | 'http' | 'ws';
  /** Optional expected network; mismatches fail `getChainInfo()` immediately. */
  expectedNetwork?: NetworkId;
  /** Request timeout in milliseconds (default: 15,000). */
  timeoutMs?: number;
  /** Max JSON-RPC batch size per request (default: 100, matching `scruple-electrum`). */
  maxBatchSize?: number;
  /** Max HTTP response size in bytes (default: 4 MiB). */
  maxResponseBytes?: number;
  /** Max inbound WebSocket frame size in bytes (default: 2 MiB). */
  maxWsMessageBytes?: number;
  /** Upper safety cap on estimated fee rate in grains/byte (default: 10,000). */
  maxFeeRatePerByte?: bigint;
  /** Keepalive ping interval for WebSocket connections in ms (default: 30,000). */
  pingIntervalMs?: number;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Optional WebSocket constructor override (e.g. `ws` package in older Node versions). */
  WebSocket?: WebSocketCtorLike;
  /** Optional extra HTTP headers (for HTTP transport). */
  headers?: Record<string, string>;
}

interface WebSocketLike {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: string, listener: (ev: { data?: unknown }) => void): void;
  removeEventListener(type: string, listener: (ev: { data?: unknown }) => void): void;
}

type WebSocketCtorLike = new (url: string) => WebSocketLike;

export interface ElectrumServerFeatures {
  server_version: string;
  protocol_min: string;
  protocol_max: string;
  network: NetworkId;
  genesis_hash: string;
  hash_function: string;
  coinbase_maturity: number;
  block_reward: number;
  dust_floor: number;
  min_relay_fee_per_byte: number;
  max_tx_size: number;
  max_standard_tx_outputs: number;
  max_batch_size: number;
  max_subscriptions: number;
}

export interface ElectrumHeaderSummary {
  height: number;
  hash: string;
  prev_hash: string;
  merkle_root: string;
  timestamp: number;
  target_bits: number;
  target_bits_hex: string;
  nonce: number;
  hex: string;
}

export interface ElectrumAddressBalance {
  confirmed: bigint;
  confirmedMature: bigint;
  confirmedImmature: bigint;
  unconfirmed: bigint;
}

export interface ElectrumMerkleProof {
  block_height: number;
  pos: number;
  tx_branch: string[];
  wt_root: string;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: number | string | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
  method?: string;
  params?: unknown[];
}

function parseDsProofItem(item: {
  outpoint: { height: number; tx_index: number; out_index: number } | string;
  original_txid: string;
  conflicting_txid?: string;
  raw_hex?: string;
}): DoubleSpendProofSummary {
  return {
    outpoint: parseOutPointLike(item.outpoint, 'electrum dsproof'),
    originalTxid: String(item.original_txid).toLowerCase(),
    conflictingTxid: item.conflicting_txid ? String(item.conflicting_txid).toLowerCase() : undefined,
    rawHex: item.raw_hex,
  };
}

export class ScrupleElectrumClient implements ChainProvider {
  readonly kind = 'electrum' as const;

  private readonly httpUrl: string;
  private readonly wsUrl: string;
  private readonly transportMode: 'http' | 'ws';
  private readonly expectedNetwork?: NetworkId;
  private readonly timeoutMs: number;
  private readonly maxBatchSize: number;
  private readonly maxResponseBytes: number;
  private readonly maxWsMessageBytes: number;
  private readonly maxFeeRatePerByte: bigint;
  private readonly pingIntervalMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly wsCtorOverride?: WebSocketCtorLike;
  private readonly extraHeaders: Record<string, string>;

  private nextId = 1;
  private ws: WebSocketLike | null = null;
  private wsConnectPromise: Promise<WebSocketLike> | null = null;
  private pingTimer: ReturnType<typeof setInterval> | null = null;
  private pending = new Map<
    number,
    {
      resolve: (v: unknown) => void;
      reject: (e: Error) => void;
      method: string;
      timer: ReturnType<typeof setTimeout>;
    }
  >();
  private addressListeners = new Map<string, Set<(statusHash: string | null) => void>>();
  private headerListeners = new Set<(header: ElectrumHeaderSummary) => void>();
  private dsproofListeners = new Set<(proof: DoubleSpendProofSummary) => void>();

  constructor(options: ElectrumClientOptions) {
    const trimmed = options.url.replace(/\/+$/, '');
    const isWs = trimmed.startsWith('ws://') || trimmed.startsWith('wss://');
    this.transportMode =
      options.transport === 'http'
        ? 'http'
        : options.transport === 'ws'
          ? 'ws'
          : isWs
            ? 'ws'
            : 'http';

    if (isWs) {
      this.wsUrl = trimmed.endsWith('/ws') ? trimmed : `${trimmed}/ws`;
      this.httpUrl = trimmed.replace(/^ws/, 'http').replace(/\/ws$/, '');
    } else {
      this.httpUrl = trimmed;
      this.wsUrl = `${trimmed.replace(/^http/, 'ws')}/ws`;
    }

    this.expectedNetwork = options.expectedNetwork;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.maxBatchSize = options.maxBatchSize ?? 100;
    this.maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_ELECTRUM_RESPONSE_BYTES;
    this.maxWsMessageBytes = options.maxWsMessageBytes ?? DEFAULT_MAX_ELECTRUM_WS_MESSAGE_BYTES;
    this.maxFeeRatePerByte = options.maxFeeRatePerByte ?? DEFAULT_MAX_ELECTRUM_FEE_RATE;
    this.pingIntervalMs = options.pingIntervalMs ?? 30_000;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.wsCtorOverride = options.WebSocket;
    this.extraHeaders = options.headers ?? {};
  }

  private async resolveWebSocketCtor(): Promise<WebSocketCtorLike> {
    if (this.wsCtorOverride) return this.wsCtorOverride;
    if (typeof globalThis.WebSocket !== 'undefined') {
      return globalThis.WebSocket as unknown as WebSocketCtorLike;
    }
    try {
      const mod = (await import('ws')) as {
        default?: WebSocketCtorLike;
        WebSocket?: WebSocketCtorLike;
      };
      const ctor = mod.default ?? mod.WebSocket;
      if (ctor) return ctor;
    } catch {
      // fall through
    }
    throw new NetworkError(
      'WebSocket is not available in this runtime; pass a WebSocket constructor in ElectrumClientOptions or use HTTP transport.',
    );
  }

  private async ensureWs(): Promise<WebSocketLike> {
    if (this.ws && this.ws.readyState === 1) return this.ws;
    if (this.wsConnectPromise) return this.wsConnectPromise;

    this.wsConnectPromise = (async () => {
      const WsCtor = await this.resolveWebSocketCtor();
      return await new Promise<WebSocketLike>((resolve, reject) => {
        const socket = new WsCtor(this.wsUrl);
        const timer = setTimeout(() => {
          try {
            socket.close();
          } catch {
            // ignore
          }
          reject(new NetworkError(`Electrum WebSocket connection timed out: ${this.wsUrl}`));
        }, this.timeoutMs);

        socket.addEventListener('open', () => {
          clearTimeout(timer);
          this.ws = socket;
          this.startPingTimer();
          resolve(socket);
        });

        socket.addEventListener('error', () => {
          clearTimeout(timer);
          reject(new NetworkError(`Electrum WebSocket error connecting to ${this.wsUrl}`));
        });

        socket.addEventListener('message', (ev) => {
          const text = typeof ev.data === 'string' ? ev.data : String(ev.data ?? '');
          // L1 / L4: Enforce inbound WebSocket message byte limit before JSON parsing.
          if (new TextEncoder().encode(text).byteLength > this.maxWsMessageBytes) {
            try {
              socket.close(1009, 'message too large');
            } catch {
              // ignore
            }
            return;
          }
          this.handleWsMessage(text);
        });

        socket.addEventListener('close', () => {
          this.ws = null;
          this.stopPingTimer();
          for (const [id, entry] of this.pending.entries()) {
            clearTimeout(entry.timer);
            entry.reject(new NetworkError('Electrum WebSocket closed while request was in flight'));
            this.pending.delete(id);
          }
        });
      });
    })().finally(() => {
      this.wsConnectPromise = null;
    });

    return this.wsConnectPromise;
  }

  private startPingTimer(): void {
    this.stopPingTimer();
    if (this.pingIntervalMs <= 0) return;
    this.pingTimer = setInterval(() => {
      this.call('server.ping', []).catch(() => undefined);
    }, this.pingIntervalMs);
    if (typeof (this.pingTimer as { unref?: () => void }).unref === 'function') {
      (this.pingTimer as { unref: () => void }).unref();
    }
  }

  private stopPingTimer(): void {
    if (this.pingTimer !== null) {
      clearInterval(this.pingTimer);
      this.pingTimer = null;
    }
  }

  private handleWsMessage(raw: string): void {
    let parsed: JsonRpcResponse | JsonRpcResponse[];
    try {
      parsed = JSON.parse(raw) as JsonRpcResponse | JsonRpcResponse[];
    } catch {
      return;
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const msg of items) {
      if (msg.id !== undefined && msg.id !== null) {
        const entry = this.pending.get(Number(msg.id));
        if (!entry) continue;
        clearTimeout(entry.timer);
        this.pending.delete(Number(msg.id));
        if (msg.error) {
          entry.reject(new ElectrumError(entry.method, msg.error.message, msg.error.code));
        } else {
          entry.resolve(msg.result);
        }
      } else if (msg.method && Array.isArray(msg.params)) {
        this.handleNotification(msg.method, msg.params);
      }
    }
  }

  private handleNotification(method: string, params: unknown[]): void {
    if (method === 'blockchain.address.subscribe') {
      const addrHash = String(params[0] ?? '').toLowerCase();
      const statusHash = params[1] === null || params[1] === undefined ? null : String(params[1]);
      const listeners = this.addressListeners.get(addrHash);
      if (listeners) {
        for (const fn of [...listeners]) {
          try {
            fn(statusHash);
          } catch {
            // isolate listener errors
          }
        }
      }
    } else if (method === 'blockchain.headers.subscribe') {
      const header = params[0] as ElectrumHeaderSummary | undefined;
      if (header) {
        for (const fn of [...this.headerListeners]) {
          try {
            fn(header);
          } catch {
            // isolate listener errors
          }
        }
      }
    } else if (method === 'blockchain.dsproof.subscribe') {
      const rawProof = params[0] as
        | {
            outpoint: { height: number; tx_index: number; out_index: number } | string;
            original_txid: string;
            conflicting_txid?: string;
            raw_hex?: string;
          }
        | undefined;
      if (rawProof) {
        try {
          const parsed = parseDsProofItem(rawProof);
          for (const fn of [...this.dsproofListeners]) {
            try {
              fn(parsed);
            } catch {
              // isolate listener errors
            }
          }
        } catch {
          // ignore malformed dsproof notification
        }
      }
    }
  }

  /** Execute a single JSON-RPC 2.0 call. */
  async call<T = unknown>(method: string, params: unknown[] = []): Promise<T> {
    if (this.transportMode === 'ws' || (this.ws && this.ws.readyState === 1)) {
      return this.callWs<T>(method, params);
    }
    return this.callHttp<T>(method, params);
  }

  /** Execute a batched JSON-RPC 2.0 call (auto-chunked to `maxBatchSize`). */
  async batch<T = unknown>(calls: Array<{ method: string; params?: unknown[] }>): Promise<T[]> {
    if (calls.length === 0) return [];
    const results: T[] = [];
    for (let i = 0; i < calls.length; i += this.maxBatchSize) {
      const chunk = calls.slice(i, i + this.maxBatchSize);
      if (this.transportMode === 'ws' || (this.ws && this.ws.readyState === 1)) {
        const res = await Promise.all(chunk.map((c) => this.callWs<T>(c.method, c.params ?? [])));
        results.push(...res);
      } else {
        const res = await this.batchHttp<T>(chunk);
        results.push(...res);
      }
    }
    return results;
  }

  private async callWs<T>(method: string, params: unknown[]): Promise<T> {
    const socket = await this.ensureWs();
    const id = this.nextId++;
    return await new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new ElectrumError(method, `Request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      this.pending.set(id, {
        resolve: resolve as (v: unknown) => void,
        reject,
        method,
        timer,
      });

      try {
        socket.send(JSON.stringify({ jsonrpc: '2.0', id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new NetworkError(`Failed to send WebSocket message for ${method}`, { cause: err }));
      }
    });
  }

  private async callHttp<T>(method: string, params: unknown[]): Promise<T> {
    const id = this.nextId++;
    const body = JSON.stringify({ jsonrpc: '2.0', id, method, params });
    const text = await this.postHttpText(body, method);
    const parsed = JSON.parse(text) as JsonRpcResponse;
    if (parsed.error) {
      throw new ElectrumError(method, parsed.error.message, parsed.error.code);
    }
    return parsed.result as T;
  }

  private async batchHttp<T>(
    calls: Array<{ method: string; params?: unknown[] }>,
  ): Promise<T[]> {
    const payload = calls.map((c) => ({
      jsonrpc: '2.0' as const,
      id: this.nextId++,
      method: c.method,
      params: c.params ?? [],
    }));
    const text = await this.postHttpText(JSON.stringify(payload), 'batch');
    const parsed = JSON.parse(text) as JsonRpcResponse[];
    if (!Array.isArray(parsed)) {
      throw new ElectrumError('batch', 'Expected JSON array response for JSON-RPC 2.0 batch');
    }
    const byId = new Map<number, JsonRpcResponse>();
    for (const item of parsed) {
      if (item.id !== undefined && item.id !== null) {
        byId.set(Number(item.id), item);
      }
    }
    return payload.map((req) => {
      const res = byId.get(req.id);
      if (!res) {
        throw new ElectrumError(req.method, `Missing response for batch id ${req.id}`);
      }
      if (res.error) {
        throw new ElectrumError(req.method, res.error.message, res.error.code);
      }
      return res.result as T;
    });
  }

  private async postHttpText(body: string, label: string): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const resp = await this.fetchImpl(`${this.httpUrl}/`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...this.extraHeaders,
        },
        body,
        signal: controller.signal,
      });
      const text = await readResponseTextWithLimit(
        resp,
        this.maxResponseBytes,
        `Electrum HTTP "${label}"`,
      );
      if (!resp.ok) {
        throw new NetworkError(`Electrum HTTP ${resp.status}: ${text}`, {
          status: resp.status,
        });
      }
      return text;
    } catch (err) {
      if (err instanceof NetworkError || err instanceof ElectrumError) throw err;
      throw new NetworkError(
        `Electrum HTTP request failed: ${err instanceof Error ? err.message : String(err)}`,
        { cause: err },
      );
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Typed Electrum Protocol Methods ----

  async serverVersion(
    clientName = '@scruple/sdk/0.1.0',
    protocolVersion = '1.0',
  ): Promise<[string, string]> {
    return this.call<[string, string]>('server.version', [clientName, protocolVersion]);
  }

  async serverPing(): Promise<null> {
    return this.call<null>('server.ping', []);
  }

  async serverFeatures(): Promise<ElectrumServerFeatures> {
    return this.call<ElectrumServerFeatures>('server.features', []);
  }

  async getBlockHeader(height: number): Promise<ElectrumHeaderSummary> {
    return this.call<ElectrumHeaderSummary>('blockchain.block.header', [height]);
  }

  async getBlockHeaders(
    startHeight: number,
    count: number,
  ): Promise<{ count: number; max: number; hex: string; headers: ElectrumHeaderSummary[] }> {
    return this.call('blockchain.block.headers', [startHeight, count]);
  }

  async getAddressBalance(addressOrHash: string): Promise<ElectrumAddressBalance> {
    const raw = await this.call<{
      confirmed: number;
      confirmed_mature: number;
      confirmed_immature: number;
      unconfirmed: number;
    }>('blockchain.address.get_balance', [addressOrHash]);
    return {
      confirmed: BigInt(raw.confirmed),
      confirmedMature: BigInt(raw.confirmed_mature),
      confirmedImmature: BigInt(raw.confirmed_immature),
      unconfirmed: BigInt(raw.unconfirmed),
    };
  }

  async getTransactionMerkle(txHash: string): Promise<ElectrumMerkleProof> {
    return this.call<ElectrumMerkleProof>('blockchain.transaction.get_merkle', [txHash]);
  }

  async getFeeHistogram(): Promise<Array<[number, number]>> {
    return this.call<Array<[number, number]>>('mempool.get_fee_histogram', []);
  }

  // ---- ChainProvider Implementation ----

  async getChainInfo(): Promise<ChainTipInfo> {
    const features = await this.serverFeatures();
    // M9: Strictly validate features.network (no silent undefined dereference).
    const network = parseNetworkIdStrict(features.network, 'scruple-electrum server.features');
    if (this.expectedNetwork && network !== this.expectedNetwork) {
      throw new NetworkError(
        `Electrum server network "${network}" does not match expected "${this.expectedNetwork}"`,
      );
    }
    const netCfg = getNetworkConfig(network);

    let height = 0;
    let bestBlockHash: string | undefined;
    let mempoolCount: number | undefined;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(this.timeoutMs, 5_000));
    try {
      const resp = await this.fetchImpl(`${this.httpUrl}/health`, {
        signal: controller.signal,
      });
      if (resp.ok) {
        const text = await readResponseTextWithLimit(resp, 65_536, 'Electrum /health');
        const health = JSON.parse(text) as {
          height?: number;
          tip_hash?: string | null;
          best_block_hash?: string | null;
          mempool_txs?: number;
        };
        if (typeof health.height === 'number' && Number.isFinite(health.height)) {
          height = health.height;
        }
        // M9: `scruple-electrum/src/server.rs` returns `tip_hash` (accept `best_block_hash` too).
        if (typeof health.tip_hash === 'string') bestBlockHash = health.tip_hash;
        else if (typeof health.best_block_hash === 'string') bestBlockHash = health.best_block_hash;
        if (typeof health.mempool_txs === 'number') mempoolCount = health.mempool_txs;
      }
    } catch {
      // Optional /health endpoint may be disabled on custom reverse proxies.
    } finally {
      clearTimeout(timer);
    }

    return {
      network,
      height,
      bestBlockHash,
      mempoolCount,
      coinbaseMaturity: features.coinbase_maturity ?? netCfg.coinbaseMaturity,
      dustFloor: BigInt(features.dust_floor ?? Number(DUST_FLOOR_GRAINS)),
      minRelayFeePerByte: BigInt(
        features.min_relay_fee_per_byte ?? Number(MIN_RELAY_FEE_PER_BYTE),
      ),
    };
  }

  async getUtxos(addrHashes: string[]): Promise<SpendableUtxo[]> {
    if (addrHashes.length === 0) return [];
    const results = await this.batch<
      Array<{
        tx_hash: string;
        height: number;
        tx_index: number;
        out_index: number;
        value: number;
        addr_version: number;
        is_coinbase: boolean;
        mature: boolean;
        spent_in_mempool?: boolean;
      }>
    >(addrHashes.map((h) => ({ method: 'blockchain.address.listunspent', params: [h] })));

    const utxos: SpendableUtxo[] = [];
    for (let i = 0; i < results.length; i++) {
      const addrHashHex = addrHashes[i]!.toLowerCase();
      for (const item of results[i] ?? []) {
        // L4: Validate row fields instead of trusting raw server output blindly.
        if (
          typeof item.tx_hash !== 'string' ||
          !/^[0-9a-fA-F]{64}$/.test(item.tx_hash) ||
          typeof item.height !== 'number' ||
          item.height < 0 ||
          typeof item.value !== 'number' ||
          item.value <= 0 ||
          (item.addr_version !== 1 && item.addr_version !== 2)
        ) {
          throw new ElectrumError(
            'blockchain.address.listunspent',
            `Malformed UTXO row returned for ${addrHashHex}`,
          );
        }
        utxos.push({
          outpoint: {
            height: BigInt(item.height),
            txIndex: item.tx_index,
            outIndex: item.out_index,
          },
          txid: item.tx_hash.toLowerCase(),
          addrVersion: item.addr_version,
          addrHashHex,
          amount: BigInt(item.value),
          isCoinbase: Boolean(item.is_coinbase),
          mature: Boolean(item.mature),
          spentInMempool: Boolean(item.spent_in_mempool),
        });
      }
    }
    return utxos;
  }

  async getSeenAddresses(addrHashes: string[]): Promise<string[]> {
    if (addrHashes.length === 0) return [];
    const histories = await this.batch<{ total: number; items: unknown[] }>(
      addrHashes.map((h) => ({ method: 'blockchain.address.get_history', params: [h, 0, 1] })),
    );
    const seen: string[] = [];
    for (let i = 0; i < histories.length; i++) {
      const h = histories[i];
      if (h && (h.total > 0 || (h.items && h.items.length > 0))) {
        seen.push(addrHashes[i]!.toLowerCase());
      }
    }
    return seen;
  }

  /**
   * Fetch paginated transaction history across multiple addresses with consistent global
   * deduplication, newest-first sorting, and global `offset`/`limit` slicing (L4).
   */
  async getAddressHistory(
    addrHashes: string[],
    options?: { limit?: number; offset?: number },
  ): Promise<AddressHistoryEntry[]> {
    if (addrHashes.length === 0) return [];
    const limit = Math.max(0, options?.limit ?? 100);
    const offset = Math.max(0, options?.offset ?? 0);
    const perAddressLimit = Math.min(1000, offset + limit);

    const batches = await this.batch<{
      items: Array<{
        tx_hash: string;
        height: number;
        timestamp?: number | null;
        fee?: number | null;
        net_delta: number;
      }>;
    }>(
      addrHashes.map((h) => ({
        method: 'blockchain.address.get_history',
        params: [h, 0, perAddressLimit],
      })),
    );

    const merged = new Map<string, AddressHistoryEntry>();
    for (const res of batches) {
      for (const item of res?.items ?? []) {
        const txid = item.tx_hash.toLowerCase();
        const confirmed = item.height >= 0;
        const existing = merged.get(txid);
        if (existing) {
          existing.netDelta += BigInt(item.net_delta);
        } else {
          merged.set(txid, {
            txid,
            height: confirmed ? item.height : null,
            timestamp: item.timestamp ?? null,
            netDelta: BigInt(item.net_delta),
            fee: item.fee !== undefined && item.fee !== null ? BigInt(item.fee) : null,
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
      const res = await this.call<string | { hex?: string } | null>('blockchain.transaction.get', [
        txid,
        false,
      ]);
      if (typeof res === 'string') return res;
      if (res && typeof res === 'object' && typeof res.hex === 'string') return res.hex;
      return null;
    } catch (err) {
      if (err instanceof ElectrumError && err.rpcCode === -32004) return null;
      throw err;
    }
  }

  async broadcastTransaction(txHex: string, options?: { fastFluff?: boolean }): Promise<string> {
    const params: unknown[] = options?.fastFluff ? [txHex, true] : [txHex];
    return this.call<string>('blockchain.transaction.broadcast', params);
  }

  async bumpTransaction(bumpHex: string): Promise<string> {
    return this.call<string>('blockchain.transaction.bump', [bumpHex]);
  }

  async estimateFeeRate(targetBlocks = 1): Promise<bigint> {
    const rate = await this.call<number>('blockchain.estimatefee', [targetBlocks]);
    if (!Number.isFinite(rate) || rate < 0) {
      throw new ElectrumError('blockchain.estimatefee', `Invalid fee rate: ${String(rate)}`);
    }
    const rounded = BigInt(Math.ceil(rate));
    const clamped = rounded < MIN_RELAY_FEE_PER_BYTE ? MIN_RELAY_FEE_PER_BYTE : rounded;
    if (clamped > this.maxFeeRatePerByte) {
      throw new ElectrumError(
        'blockchain.estimatefee',
        `Estimated fee rate (${clamped} grains/B) exceeds safety cap (${this.maxFeeRatePerByte} grains/B)`,
      );
    }
    return clamped;
  }

  async getDoubleSpendProofs(): Promise<DoubleSpendProofSummary[]> {
    const raw = await this.call<
      Array<{
        outpoint: { height: number; tx_index: number; out_index: number } | string;
        original_txid: string;
        conflicting_txid?: string;
        raw_hex?: string;
      }>
    >('blockchain.dsproof.list', []);
    return (raw ?? []).map(parseDsProofItem);
  }

  /** Subscribe to live 0-conf double-spend fraud proofs over WebSocket (L4). */
  async subscribeDoubleSpendProofs(
    onProof: (proof: DoubleSpendProofSummary) => void,
  ): Promise<() => Promise<void>> {
    const isFirst = this.dsproofListeners.size === 0;
    this.dsproofListeners.add(onProof);
    if (isFirst) {
      const existing = await this.callWs<
        Array<{
          outpoint: { height: number; tx_index: number; out_index: number } | string;
          original_txid: string;
          conflicting_txid?: string;
          raw_hex?: string;
        }>
      >('blockchain.dsproof.subscribe', []);
      if (Array.isArray(existing)) {
        for (const item of existing) {
          onProof(parseDsProofItem(item));
        }
      }
    }
    return async () => {
      this.dsproofListeners.delete(onProof);
    };
  }

  async subscribeAddress(
    addrHashHex: string,
    onChange: (statusHash: string | null) => void,
  ): Promise<() => Promise<void>> {
    const key = addrHashHex.toLowerCase();
    let set = this.addressListeners.get(key);
    const isFirst = !set || set.size === 0;
    if (!set) {
      set = new Set();
      this.addressListeners.set(key, set);
    }
    set.add(onChange);

    if (isFirst) {
      const initial = await this.callWs<string | null>('blockchain.address.subscribe', [key]);
      onChange(initial);
    }

    return async () => {
      const listeners = this.addressListeners.get(key);
      if (!listeners) return;
      listeners.delete(onChange);
      if (listeners.size === 0) {
        this.addressListeners.delete(key);
        if (this.ws && this.ws.readyState === 1) {
          await this.callWs('blockchain.address.unsubscribe', [key]).catch(() => undefined);
        }
      }
    };
  }

  async subscribeHeaders(
    onHeader: (header: ElectrumHeaderSummary) => void,
  ): Promise<() => Promise<void>> {
    const isFirst = this.headerListeners.size === 0;
    this.headerListeners.add(onHeader);
    if (isFirst) {
      const tip = await this.callWs<ElectrumHeaderSummary>('blockchain.headers.subscribe', []);
      onHeader(tip);
    }
    return async () => {
      this.headerListeners.delete(onHeader);
    };
  }

  async close(): Promise<void> {
    this.stopPingTimer();
    if (this.ws) {
      try {
        this.ws.close(1000, 'client closed');
      } catch {
        // ignore
      }
      this.ws = null;
    }
    this.addressListeners.clear();
    this.headerListeners.clear();
    this.dsproofListeners.clear();
  }
}
