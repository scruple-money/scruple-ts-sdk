/**
 * HTTP REST client for SIP-0002 v1.1 Scruple Federated eCash Mint gateways.
 *
 * Supports multi-guardian URL failover, structured `MintApiError` parsing, and every
 * public endpoint specified in `scruple-mint-api/src/router.rs`.
 */

import type {
  CheckStateResponse,
  FederationInfo,
  MeltQuote,
  MeltRequest,
  MeltResponse,
  MeltSpeed,
  MerklePathResponse,
  MerkleRootResponse,
  MerkleSubtreeResponse,
  MintQuote,
  MintRequest,
  MintResponse,
  RestoreResponse,
  SwapRequest,
  SwapResponse,
} from '../types/ecash.js';
import { MintApiError, NetworkError } from '../types/errors.js';

export interface MintClientOptions {
  /** One or more guardian gateway URLs (tried in order on transport / 5xx failover). */
  urls: string[];
  /** Per-request timeout in milliseconds (default: 20,000). */
  timeoutMs?: number;
  /** Custom `fetch` implementation (defaults to `globalThis.fetch`). */
  fetch?: typeof globalThis.fetch;
  /** Extra headers to include on every request. */
  headers?: Record<string, string>;
}

export class ScrupleMintClient {
  private readonly urls: string[];
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly extraHeaders: Record<string, string>;

  constructor(options: MintClientOptions) {
    const cleaned = [...new Set(options.urls.map((u) => u.trim().replace(/\/+$/, '')).filter(Boolean))];
    if (cleaned.length === 0) {
      throw new NetworkError('ScrupleMintClient requires at least one gateway URL');
    }
    this.urls = cleaned;
    this.timeoutMs = options.timeoutMs ?? 20_000;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.extraHeaders = options.headers ?? {};
  }

  getGatewayUrls(): string[] {
    return [...this.urls];
  }

  private async request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
    let lastError: unknown;

    for (const baseUrl of this.urls) {
      // Allow 1 immediate retry per gateway on stale keep-alive socket resets (e.g. after CPU-heavy STARK proving).
      for (let attempt = 0; attempt < 2; attempt++) {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), this.timeoutMs);
        try {
          const resp = await this.fetchImpl(`${baseUrl}${path}`, {
            method,
            headers: {
              Accept: 'application/json',
              ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
              ...this.extraHeaders,
            },
            body: body !== undefined ? JSON.stringify(body) : undefined,
            signal: controller.signal,
          });

          const text = await resp.text();
          if (resp.ok) {
            return JSON.parse(text) as T;
          }

          // Parse SIP-0002 structured error envelope `{ "code": u32, "detail": string }`.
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

          // Only fail over to another guardian on 5xx / 503; 4xx client errors are definitive.
          if (resp.status >= 500 && resp.status < 600) {
            lastError = apiError;
            break;
          }
          throw apiError;
        } catch (err) {
          if (err instanceof MintApiError && err.httpStatus < 500) {
            throw err;
          }
          const causeCode = (err as { cause?: { code?: string } })?.cause?.code;
          const isStaleSocket =
            attempt === 0 &&
            (causeCode === 'ECONNRESET' ||
              causeCode === 'UND_ERR_SOCKET' ||
              causeCode === 'EPIPE');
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
    }

    throw lastError ?? new NetworkError(`All mint gateways failed for ${method} ${path}`);
  }

  async getHealth(): Promise<{ status: string }> {
    return this.request('GET', '/health');
  }

  async getInfo(): Promise<FederationInfo> {
    return this.request<FederationInfo>('GET', '/v1/info');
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

  async createMintQuote(amountGrains: bigint, claimPubkeyHex: string): Promise<MintQuote> {
    return this.request<MintQuote>('POST', '/v1/mint/quote/xsl', {
      amount_grains: Number(amountGrains),
      claim_pubkey: claimPubkeyHex,
    });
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

  async createMeltQuote(
    address: string,
    amountGrains: bigint,
    speed: MeltSpeed = 'batched',
  ): Promise<MeltQuote> {
    return this.request<MeltQuote>('POST', '/v1/melt/quote/xsl', {
      address,
      amount_grains: Number(amountGrains),
      speed,
    });
  }

  async getMeltQuote(quoteId: string): Promise<MeltQuote> {
    return this.request<MeltQuote>('GET', `/v1/melt/quote/xsl/${encodeURIComponent(quoteId)}`);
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

  async restoreHints(hintTagsHex: string[]): Promise<RestoreResponse> {
    return this.request<RestoreResponse>('POST', '/v1/restore', {
      hint_tags: hintTagsHex,
    });
  }
}
