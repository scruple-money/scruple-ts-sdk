/**
 * HTTP REST client for SIP-0002 v1.1 Scruple Federated eCash Mint gateways.
 *
 * Security-hardened per audit findings H1, C2, L1, L3:
 * - Multi-guardian quorum queries (`queryGuardians`, `queryQuorum`) in addition to failover
 * - Streaming response byte-size cap (`MAX_MINT_RESPONSE_BYTES = 1,048,576` B)
 * - Exact `bigint`-safe JSON serialization for `u64` grain amounts (no `Number` precision loss above 2^53)
 * - Automatic single retry on stale keep-alive socket reset after CPU-heavy WASM STARK proving
 */

import { readResponseTextWithLimit } from '../providers/http-limit.js';
import {
  getSupportedLockTags,
  type CheckStateResponse,
  type FederationInfo,
  type MeltQuote,
  type MeltRequest,
  type MeltResponse,
  type MeltSpeed,
  type MerklePathResponse,
  type MerkleRootResponse,
  type MerkleSubtreeResponse,
  type MintQuote,
  type MintRequest,
  type MintResponse,
  type RestoreResponse,
  type SwapRequest,
  type SwapResponse,
} from '../types/ecash.js';
import { AttestationError, MintApiError, NetworkError } from '../types/errors.js';

export const MAX_MINT_RESPONSE_BYTES = 1_048_576; // 1 MiB (1,024-leaf subtree JSON is ~100 KiB)
const MAX_NOTE_AMOUNT_EXCLUSIVE = 1n << 62n;

export interface MintClientOptions {
  /** One or more guardian gateway URLs. */
  urls: string[];
  /** Per-request timeout in milliseconds (default: 20,000). */
  timeoutMs?: number;
  /** Maximum accepted HTTP response body size in bytes (default: 1 MiB). */
  maxResponseBytes?: number;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Extra headers to include on every request. */
  headers?: Record<string, string>;
}

/** Validate a positive SIP-0002 note/quote amount (`1 <= grains < 2^62`) and return decimal digits. */
function validatePositiveU62Decimal(amountGrains: bigint, label: string): string {
  if (amountGrains <= 0n || amountGrains >= MAX_NOTE_AMOUNT_EXCLUSIVE) {
    throw new NetworkError(
      `${label} (${amountGrains}) out of valid SIP-0002 range 1..2^62-1`,
    );
  }
  return amountGrains.toString(10);
}

/** Canonicalize a guardian gateway URL for deterministic quorum comparison. */
function canonicalizeGuardianUrl(url: string): string {
  const trimmed = url.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    const auth = parsed.username
      ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@`
      : '';
    const normalizedPath = parsed.pathname.replace(/\/+$/, '');
    return `${parsed.protocol}//${auth}${parsed.host}${normalizedPath}${parsed.search}${parsed.hash}`;
  } catch {
    return trimmed;
  }
}

export class ScrupleMintClient {
  private readonly urls: string[];
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly extraHeaders: Record<string, string>;

  constructor(options: MintClientOptions) {
    const cleaned = [
      ...new Set(options.urls.map((u) => u.trim().replace(/\/+$/, '')).filter(Boolean)),
    ];
    if (cleaned.length === 0) {
      throw new NetworkError('ScrupleMintClient requires at least one gateway URL');
    }
    this.urls = cleaned;
    this.timeoutMs = options.timeoutMs ?? 20_000;
    this.maxResponseBytes = options.maxResponseBytes ?? MAX_MINT_RESPONSE_BYTES;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.extraHeaders = options.headers ?? {};
  }

  getGatewayUrls(): string[] {
    return [...this.urls];
  }

  private async requestUrl<T>(
    baseUrl: string,
    method: 'GET' | 'POST',
    path: string,
    rawBody?: string,
  ): Promise<T> {
    let lastError: unknown;
    // Allow 1 immediate retry on stale keep-alive socket resets (e.g. after CPU-heavy STARK proving).
    for (let attempt = 0; attempt < 2; attempt++) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      try {
        const resp = await this.fetchImpl(`${baseUrl}${path}`, {
          method,
          headers: {
            Accept: 'application/json',
            ...(rawBody !== undefined ? { 'Content-Type': 'application/json' } : {}),
            ...this.extraHeaders,
          },
          body: rawBody,
          signal: controller.signal,
        });

        const text = await readResponseTextWithLimit(
          resp,
          this.maxResponseBytes,
          `Mint ${method} ${path}`,
        );
        if (resp.ok) {
          return JSON.parse(text) as T;
        }

        let parsedErr: { code?: number; detail?: string } | null = null;
        try {
          parsedErr = JSON.parse(text) as { code?: number; detail?: string };
        } catch {
          // non-JSON error
        }

        const apiError =
          parsedErr && typeof parsedErr.code === 'number'
            ? new MintApiError(resp.status, parsedErr.code, parsedErr.detail ?? text)
            : new NetworkError(`Mint HTTP ${resp.status} on ${method} ${path}: ${text}`, {
                status: resp.status,
              });

        throw apiError;
      } catch (err) {
        if (err instanceof MintApiError && err.httpStatus < 500) {
          throw err;
        }
        const causeCode = (err as { cause?: { code?: string } })?.cause?.code;
        const isStaleSocket =
          attempt === 0 &&
          (causeCode === 'ECONNRESET' || causeCode === 'UND_ERR_SOCKET' || causeCode === 'EPIPE');
        if (isStaleSocket) {
          continue;
        }
        lastError =
          err instanceof MintApiError || err instanceof NetworkError
            ? err
            : new NetworkError(
                `Mint request ${method} ${baseUrl}${path} failed: ${err instanceof Error ? err.message : String(err)}`,
                { cause: err },
              );
        break;
      } finally {
        clearTimeout(timer);
      }
    }
    throw lastError ?? new NetworkError(`Mint request failed for ${baseUrl}${path}`);
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    const rawBody =
      body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    let lastError: unknown;
    for (const baseUrl of this.urls) {
      try {
        return await this.requestUrl<T>(baseUrl, method, path, rawBody);
      } catch (err) {
        if (err instanceof MintApiError && err.httpStatus < 500) {
          throw err;
        }
        lastError = err;
      }
    }
    throw lastError ?? new NetworkError(`All mint gateways failed for ${method} ${path}`);
  }

  /**
   * Query up to all distinct guardian URLs in parallel and return all successful responses.
   * Used for multi-guardian BFT cross-checks (H1, C2, M7).
   */
  async queryGuardians<T>(
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
  ): Promise<Array<{ url: string; data: T }>> {
    const rawBody =
      body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body);
    const settled = await Promise.allSettled(
      this.urls.map(async (url) => ({
        url,
        data: await this.requestUrl<T>(url, method, path, rawBody),
      })),
    );
    const results: Array<{ url: string; data: T }> = [];
    for (const s of settled) {
      if (s.status === 'fulfilled') {
        results.push(s.value);
      }
    }
    return results;
  }

  /**
   * Query independent guardian URLs in parallel and require at least `requiredAgreement`
   * responses to agree on `canonicalKey(data)` (C2, H1).
   *
   * Note: When a federation advertises `k` distinct guardian URLs (`k < requiredAgreement`, e.g.
   * single-gateway deployments or devnet), `effectiveRequired = min(requiredAgreement, urls.length)`
   * unless `strictDistinctUrls: true` is passed.
   */
  async queryQuorum<T>(
    method: 'GET' | 'POST',
    path: string,
    body: unknown,
    options: {
      requiredAgreement: number;
      canonicalKey: (data: T) => string;
      strictDistinctUrls?: boolean;
      label?: string;
    },
  ): Promise<T> {
    const needed = options.strictDistinctUrls
      ? options.requiredAgreement
      : Math.max(1, Math.min(options.requiredAgreement, this.urls.length));

    if (this.urls.length < needed) {
      throw new AttestationError(
        `${options.label ?? path}: only ${this.urls.length} distinct guardian URL(s) available, need ${needed} for quorum`,
      );
    }

    const responses = await this.queryGuardians<T>(method, path, body);
    if (responses.length < needed) {
      throw new AttestationError(
        `${options.label ?? path}: only ${responses.length} guardian(s) responded, need ${needed} for quorum`,
      );
    }

    const counts = new Map<string, { count: number; sample: T }>();
    for (const r of responses) {
      const k = options.canonicalKey(r.data);
      const entry = counts.get(k);
      if (entry) {
        entry.count++;
        if (entry.count >= needed) return entry.sample;
      } else {
        const fresh = { count: 1, sample: r.data };
        counts.set(k, fresh);
        if (fresh.count >= needed) return fresh.sample;
      }
    }

    throw new AttestationError(
      `${options.label ?? path}: guardians disagreed (no canonical response reached quorum of ${needed} across ${responses.length} responses)`,
    );
  }

  async getHealth(): Promise<{ status: string }> {
    return this.request('GET', '/health');
  }

  async getInfo(): Promise<FederationInfo> {
    return this.request<FederationInfo>('GET', '/v1/info');
  }

  /**
   * Fetch `/v1/info` across independent guardian URLs and require `requiredAgreement` responses
   * to agree on canonical federation policy (including normalized `supported_lock_tags`, where
   * absent/empty normalizes to `[1, 2]` for rolling-upgrade compatibility).
   */
  async getInfoQuorum(requiredAgreement: number): Promise<FederationInfo> {
    return this.queryQuorum<FederationInfo>('GET', '/v1/info', undefined, {
      requiredAgreement,
      label: 'GET /v1/info',
      canonicalKey: (info) =>
        JSON.stringify({
          federation_id: info.federation_id.toLowerCase(),
          network: info.network,
          suite_id: info.suite_id,
          status: info.status,
          migration_target_fed_id: info.migration_target_fed_id ?? null,
          migration_deadline_unix: info.migration_deadline_unix ?? null,
          custody: {
            mode: info.custody.mode,
            threshold: info.custody.threshold,
            guardians_total: info.custody.guardians_total,
            guardians: [...info.custody.guardians]
              .sort((a, b) => {
                if (a.guardian_id !== b.guardian_id) return a.guardian_id - b.guardian_id;
                const aPk = a.mldsa65_pk.toLowerCase();
                const bPk = b.mldsa65_pk.toLowerCase();
                if (aPk !== bPk) return aPk < bPk ? -1 : 1;
                const aUrl = canonicalizeGuardianUrl(a.url ?? '');
                const bUrl = canonicalizeGuardianUrl(b.url ?? '');
                return aUrl < bUrl ? -1 : aUrl > bUrl ? 1 : 0;
              })
              .map((g) => ({
                guardian_id: g.guardian_id,
                url: canonicalizeGuardianUrl(g.url ?? ''),
                mldsa65_pk: g.mldsa65_pk.toLowerCase(),
                cold_master_pk: g.cold_master_pk.toLowerCase(),
                hot_master_pk: g.hot_master_pk.toLowerCase(),
              })),
            cold_vault_addrs: info.custody.cold_vault_addrs,
            hot_pool_addrs: info.custody.hot_pool_addrs,
            hot_pool_cap_grains: info.custody.hot_pool_cap_grains,
            hot_hourly_rate_limit_grains: info.custody.hot_hourly_rate_limit_grains,
            hot_daily_rate_limit_grains: info.custody.hot_daily_rate_limit_grains,
            hot_refill_threshold_grains: info.custody.hot_refill_threshold_grains,
          },
          fees: info.fees,
          limits: info.limits,
          l1_policy: info.l1_policy,
          supported_lock_tags: getSupportedLockTags(info),
          trees: {
            active_tree_id: info.trees.active_tree_id,
            retired_trees: [...info.trees.retired_trees].sort((a, b) => a.tree_id - b.tree_id),
          },
        }),
    });
  }

  async getReserves(): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('GET', '/v1/reserves');
  }

  async getMerkleRoot(treeId: number): Promise<MerkleRootResponse> {
    return this.request<MerkleRootResponse>('GET', `/v1/merkle/root/${treeId}`);
  }

  async getMerkleSubtree(treeId: number, bucketIndex: number): Promise<MerkleSubtreeResponse> {
    return this.request<MerkleSubtreeResponse>(
      'GET',
      `/v1/merkle/subtree/${treeId}/${bucketIndex}`,
    );
  }

  async getMerklePath(treeId: number, leafIndex: number): Promise<MerklePathResponse> {
    return this.request<MerklePathResponse>('GET', `/v1/merkle/path/${treeId}/${leafIndex}`);
  }

  /** L3: Serialize `amount_grains` directly as an exact decimal JSON integer (lossless > 2^53). */
  async createMintQuote(amountGrains: bigint, claimPubkeyHex: string): Promise<MintQuote> {
    const amountDecimal = validatePositiveU62Decimal(amountGrains, 'amount_grains');
    const rawBody = `{"amount_grains":${amountDecimal},"claim_pubkey":${JSON.stringify(claimPubkeyHex)}}`;
    return this.request<MintQuote>('POST', '/v1/mint/quote/xsl', rawBody);
  }

  async getMintQuote(quoteId: string): Promise<MintQuote> {
    return this.request<MintQuote>('GET', `/v1/mint/quote/xsl/${encodeURIComponent(quoteId)}`);
  }

  async submitMint(req: MintRequest): Promise<MintResponse> {
    return this.request<MintResponse>('POST', '/v1/mint/xsl', req);
  }

  async submitSwap(req: SwapRequest): Promise<SwapResponse> {
    return this.request<SwapResponse>('POST', '/v1/swap', req);
  }

  /** L3: Serialize `amount_grains` directly as an exact decimal JSON integer (lossless > 2^53). */
  async createMeltQuote(
    address: string,
    amountGrains: bigint,
    speed: MeltSpeed = 'batched',
  ): Promise<MeltQuote> {
    const amountDecimal = validatePositiveU62Decimal(amountGrains, 'amount_grains');
    const rawBody = `{"address":${JSON.stringify(address)},"amount_grains":${amountDecimal},"speed":${JSON.stringify(speed)}}`;
    return this.request<MeltQuote>('POST', '/v1/melt/quote/xsl', rawBody);
  }

  async getMeltQuote(quoteId: string): Promise<MeltQuote> {
    return this.request<MeltQuote>('GET', `/v1/melt/quote/xsl/${encodeURIComponent(quoteId)}`);
  }

  async getMeltQuoteQuorum(quoteId: string, requiredAgreement: number): Promise<MeltQuote> {
    return this.queryQuorum<MeltQuote>(
      'GET',
      `/v1/melt/quote/xsl/${encodeURIComponent(quoteId)}`,
      undefined,
      {
        requiredAgreement,
        label: `GET /v1/melt/quote/xsl/${quoteId}`,
        canonicalKey: (q) =>
          JSON.stringify({
            quote_id: q.quote_id,
            address: q.address,
            amount_grains: q.amount_grains,
            fee_reserve_grains: q.fee_reserve_grains,
            state: q.state,
            change_leaf_indices: q.change_leaf_indices ?? [],
            refund_leaf_index: q.refund_leaf_index ?? null,
          }),
      },
    );
  }

  async submitMelt(req: MeltRequest): Promise<MeltResponse> {
    return this.request<MeltResponse>('POST', '/v1/melt/xsl', req);
  }

  async checkState(treeId: number, nullifiersHex: string[]): Promise<CheckStateResponse> {
    return this.request<CheckStateResponse>('POST', '/v1/checkstate', {
      tree_id: treeId,
      nullifiers: nullifiersHex,
    });
  }

  async checkStateQuorum(
    treeId: number,
    nullifiersHex: string[],
    requiredAgreement: number,
  ): Promise<CheckStateResponse> {
    return this.queryQuorum<CheckStateResponse>(
      'POST',
      '/v1/checkstate',
      { tree_id: treeId, nullifiers: nullifiersHex },
      {
        requiredAgreement,
        label: 'POST /v1/checkstate',
        canonicalKey: (r) => JSON.stringify({ tree_id: r.tree_id, states: r.states }),
      },
    );
  }

  async restoreHints(hintTagsHex: string[]): Promise<RestoreResponse> {
    return this.request<RestoreResponse>('POST', '/v1/restore', {
      hint_tags: hintTagsHex,
    });
  }

  /**
   * Query all distinct guardians for `/v1/restore` hints and return the deduplicated union
   * of all returned hint entries (each candidate is subsequently Merkle-inclusion verified
   * against an ML-DSA-65 quorum-attested root by `EcashWallet.restoreFromSeed`!).
   */
  async restoreHintsMultiGuardian(
    hintTagsHex: string[],
    minResponders: number,
  ): Promise<RestoreResponse> {
    const needed = Math.max(1, Math.min(minResponders, this.urls.length));
    const responses = await this.queryGuardians<RestoreResponse>('POST', '/v1/restore', {
      hint_tags: hintTagsHex,
    });
    if (responses.length < needed) {
      throw new AttestationError(
        `POST /v1/restore: only ${responses.length} guardian(s) responded, need ${needed}`,
      );
    }
    const seen = new Map<string, RestoreResponse['hints'][number]>();
    for (const r of responses) {
      for (const h of r.data.hints ?? []) {
        const key = `${h.tree_id}:${h.leaf_index}:${h.tag.toLowerCase()}`;
        if (!seen.has(key)) seen.set(key, h);
      }
    }
    return { hints: [...seen.values()] };
  }
}
