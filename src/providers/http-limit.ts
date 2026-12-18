import type { NetworkId } from '../types/common.js';
import { NetworkError } from '../types/errors.js';

/** Strictly validate a network string without silently falling back to mainnet (L2). */
export function parseNetworkIdStrict(raw: unknown, sourceLabel: string): NetworkId {
  if (typeof raw !== 'string') {
    throw new NetworkError(`${sourceLabel} returned missing or non-string network`);
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'mainnet' || normalized === 'testnet' || normalized === 'devnet') {
    return normalized;
  }
  throw new NetworkError(
    `${sourceLabel} returned unknown network "${raw}" (expected mainnet, testnet, or devnet)`,
  );
}

/**
 * Read a Fetch `Response` body as UTF-8 text while strictly enforcing `maxBytes` (L1).
 * Rejects immediately on oversize `Content-Length` header AND aborts while streaming chunks
 * if the actual body exceeds `maxBytes`.
 */
export async function readResponseTextWithLimit(
  resp: Response,
  maxBytes: number,
  label: string,
): Promise<string> {
  const clHeader = resp.headers.get('content-length');
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await resp.body?.cancel();
      } catch {
        // ignore cancel errors
      }
      throw new NetworkError(
        `${label} response Content-Length (${declared} B) exceeds maximum allowed (${maxBytes} B)`,
        { status: resp.status },
      );
    }
  }

  if (!resp.body) {
    const text = await resp.text();
    const byteLen = new TextEncoder().encode(text).byteLength;
    if (byteLen > maxBytes) {
      throw new NetworkError(
        `${label} response body (${byteLen} B) exceeds maximum allowed (${maxBytes} B)`,
        { status: resp.status },
      );
    }
    return text;
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new NetworkError(
          `${label} response body exceeded maximum allowed size (${maxBytes} B)`,
          { status: resp.status },
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder('utf-8').decode(merged);
}

/** Parse either `"height:tx_index:out_index"` or `{ height, tx_index, out_index }` (M9). */
export function parseOutPointLike(
  raw: unknown,
  label: string,
): { height: bigint; txIndex: number; outIndex: number } {
  if (typeof raw === 'string') {
    const parts = raw.trim().split(':');
    if (parts.length !== 3 || parts.some((p) => !/^\d+$/.test(p))) {
      throw new NetworkError(`${label}: invalid outpoint string "${raw}"`);
    }
    return {
      height: BigInt(parts[0]!),
      txIndex: Number(parts[1]!),
      outIndex: Number(parts[2]!),
    };
  }
  if (raw && typeof raw === 'object') {
    const o = raw as Record<string, unknown>;
    if (
      (typeof o.height === 'number' || typeof o.height === 'string') &&
      typeof o.tx_index === 'number' &&
      typeof o.out_index === 'number'
    ) {
      return {
        height: BigInt(o.height),
        txIndex: o.tx_index,
        outIndex: o.out_index,
      };
    }
  }
  throw new NetworkError(`${label}: invalid outpoint payload`);
}
