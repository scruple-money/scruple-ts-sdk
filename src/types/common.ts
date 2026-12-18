/**
 * Common Scruple (XSL / ℈) network parameters, lossless `bigint` grain currency utilities,
 * and shared helper primitives.
 */

export type NetworkId = 'mainnet' | 'testnet' | 'devnet';

/** 1 XSL (1 ℈) = 100,000,000 grains (8 decimal places). */
export const GRAINS_PER_XSL = 100_000_000n;
/** Standard dust floor for L1 outputs and eCash mint/melt minimums (5,000 grains = 0.00005 XSL). */
export const DUST_FLOOR_GRAINS = 5_000n;
/** Minimum relay fee rate in grains per serialized transaction byte (1:1 byte weight). */
export const MIN_RELAY_FEE_PER_BYTE = 1n;
/** Consensus maximum transaction size in bytes. */
export const MAX_TX_SIZE = 100_000;
/** Consensus maximum inputs or outputs per transaction. */
export const MAX_TX_IO = 1_024;
/** Mempool standard maximum outputs per transaction. */
export const MAX_STANDARD_TX_OUTPUTS = 64;
/** Maximum M-of-N multisig keys. */
export const MAX_MULTISIG_KEYS = 15;
/** Single-sig address version (SQIsign Round-3 Level 1). */
export const ADDR_VERSION_SQISIGN_L1 = 1;
/** Multisig address version (native M-of-N SQIsign Round-3 Level 1). */
export const ADDR_VERSION_MULTISIG_SQISIGN_L1 = 2;
/** Default HD gap limit for receive and change chains. */
export const DEFAULT_GAP_LIMIT = 20;
/** SQIsign Round-3 Level 1 public key size in bytes. */
export const SQISIGN_PK_LEN = 83;
/** SQIsign Round-3 Level 1 compressed signature size in bytes. */
export const SQISIGN_SIG_LEN = 176;
/** Currency symbol for Scruple. */
export const SCRUPLE_SYMBOL = '℈';
export const SCRUPLE_TICKER = 'XSL';

export interface NetworkConfig {
  readonly id: NetworkId;
  readonly hrp: 'xsl' | 'txsl' | 'dxsl';
  readonly rpcPort: number;
  readonly p2pPort: number;
  readonly coinbaseMaturity: number;
  readonly defaultMintUrl?: string;
}

export const NETWORK_CONFIGS: Record<NetworkId, NetworkConfig> = {
  mainnet: {
    id: 'mainnet',
    hrp: 'xsl',
    rpcPort: 18332,
    p2pPort: 18333,
    coinbaseMaturity: 24,
    defaultMintUrl: 'https://scruple.grownostr.org',
  },
  testnet: {
    id: 'testnet',
    hrp: 'txsl',
    rpcPort: 28332,
    p2pPort: 28333,
    coinbaseMaturity: 6,
    defaultMintUrl: 'https://testmint.scruple.money',
  },
  devnet: {
    id: 'devnet',
    hrp: 'dxsl',
    rpcPort: 18332,
    p2pPort: 18333,
    coinbaseMaturity: 2,
  },
};

export function getNetworkConfig(network: NetworkId): NetworkConfig {
  return NETWORK_CONFIGS[network];
}

/**
 * Format an exact `bigint` amount in grains as a human-readable XSL decimal string.
 * Examples:
 * - `formatXsl(100_000_000n)` -> `"1"`
 * - `formatXsl(150_000_000n, { fixedDecimals: 8 })` -> `"1.50000000"`
 * - `formatXsl(5_000n, { symbol: true })` -> `"0.00005 XSL"`
 */
export function formatXsl(
  grains: bigint,
  options?: { fixedDecimals?: number; symbol?: boolean; unicodeSymbol?: boolean },
): string {
  const negative = grains < 0n;
  const abs = negative ? -grains : grains;
  const whole = abs / GRAINS_PER_XSL;
  const frac = (abs % GRAINS_PER_XSL).toString().padStart(8, '0');

  let numStr: string;
  if (options?.fixedDecimals !== undefined) {
    const decimals = Math.max(0, Math.min(8, options.fixedDecimals));
    numStr = decimals === 0 ? whole.toString() : `${whole}.${frac.slice(0, decimals)}`;
  } else {
    const trimmed = frac.replace(/0+$/, '');
    numStr = trimmed.length > 0 ? `${whole}.${trimmed}` : whole.toString();
  }

  const signed = negative ? `-${numStr}` : numStr;
  if (options?.unicodeSymbol) return `${SCRUPLE_SYMBOL}${signed}`;
  if (options?.symbol) return `${signed} ${SCRUPLE_TICKER}`;
  return signed;
}

/**
 * Parse a decimal XSL string (e.g. `"1.25"`, `"0.00005"`, `"℈10.5"`, `"2 XSL"`) into exact `bigint` grains.
 * Rejects more than 8 decimal places or invalid syntax to prevent silent precision loss.
 */
export function parseXsl(input: string): bigint {
  const cleaned = input
    .trim()
    .replace(/^℈\s*/, '')
    .replace(/\s*XSL$/i, '')
    .replace(/_/g, '');

  if (!/^-?\d+(?:\.\d+)?$/.test(cleaned)) {
    throw new Error(`Invalid XSL amount: "${input}"`);
  }
  const negative = cleaned.startsWith('-');
  const unsigned = negative ? cleaned.slice(1) : cleaned;
  const [wholePart = '0', fracPart = ''] = unsigned.split('.');
  if (fracPart.length > 8) {
    throw new Error(`XSL amount "${input}" exceeds 8 decimal places (grain precision)`);
  }
  const grains = BigInt(wholePart) * GRAINS_PER_XSL + BigInt(fracPart.padEnd(8, '0'));
  return negative ? -grains : grains;
}

/** Convert a `bigint | number | string` into `bigint` safely. */
export function toBigInt(value: bigint | number | string, label = 'value'): bigint {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Error(`${label} (${value}) is not a safe integer; pass bigint or string instead`);
    }
    return BigInt(value);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^-?\d+$/.test(trimmed)) {
      throw new Error(`Invalid integer string for ${label}: "${value}"`);
    }
    return BigInt(trimmed);
  }
  throw new Error(`Unsupported ${label} type`);
}

/** Generate cryptographically secure random bytes across browser and Node.js. */
export function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error(`Invalid hex string (len=${clean.length})`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function randomHex(byteLength: number): string {
  return bytesToHex(randomBytes(byteLength));
}

/** Simple async mutex to serialize mutating wallet operations cleanly. */
export class AsyncMutex {
  private tail: Promise<void> = Promise.resolve();

  async run<T>(fn: () => Promise<T>): Promise<T> {
    const prev = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prev;
    try {
      return await fn();
    } finally {
      release();
    }
  }
}

/** Minimal typed event emitter with zero external dependencies (universal browser + Node). */
export class TypedEventEmitter<Events extends Record<string, unknown>> {
  private listeners = new Map<keyof Events, Set<(payload: never) => void>>();

  on<K extends keyof Events>(event: K, listener: (payload: Events[K]) => void): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener as (payload: never) => void);
    return () => this.off(event, listener);
  }

  off<K extends keyof Events>(event: K, listener: (payload: Events[K]) => void): void {
    this.listeners.get(event)?.delete(listener as (payload: never) => void);
  }

  protected emit<K extends keyof Events>(event: K, payload: Events[K]): void {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const fn of [...set]) {
      try {
        (fn as (p: Events[K]) => void)(payload);
      } catch {
        // Never allow a user event listener to break wallet state transitions.
      }
    }
  }
}
