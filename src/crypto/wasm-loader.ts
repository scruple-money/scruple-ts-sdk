/**
 * Universal WebAssembly loader for `@scruple/sdk`.
 *
 * Works seamlessly in:
 * - Node.js (auto-loads the bundled `.wasm` via `node:fs/promises`)
 * - Browsers / Vite / Webpack / Chrome MV3 extensions (fetches relative `.wasm` URL or accepts explicit `wasmSource`)
 * - Custom environments (pass a `Uint8Array`, `ArrayBuffer`, `Response`, `URL`, or `WebAssembly.Module`)
 */

import initWasm, * as wasmModule from '../wasm/pkg/scruple_sdk_wasm.js';
import { CryptoError } from '../types/errors.js';

export type WasmInitSource =
  | string
  | URL
  | Request
  | Response
  | BufferSource
  | WebAssembly.Module;

export type RawWasmBindings = typeof wasmModule;

let initPromise: Promise<RawWasmBindings> | null = null;
let initialized = false;

function isNodeRuntime(): boolean {
  return (
    typeof process !== 'undefined' &&
    typeof process.versions === 'object' &&
    typeof process.versions.node === 'string'
  );
}

async function resolveDefaultNodeWasmBytes(): Promise<Uint8Array> {
  const [{ readFile }, { fileURLToPath }, { dirname, resolve }] = await Promise.all([
    import('node:fs/promises'),
    import('node:url'),
    import('node:path'),
  ]);

  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    // Built package (`dist/crypto/index.js` or `dist/index.js` -> `dist/wasm/scruple_sdk_wasm_bg.wasm`)
    resolve(here, '../wasm/scruple_sdk_wasm_bg.wasm'),
    resolve(here, './wasm/scruple_sdk_wasm_bg.wasm'),
    // Source / Vitest execution (`src/crypto/wasm-loader.ts` -> `src/wasm/pkg/scruple_sdk_wasm_bg.wasm`)
    resolve(here, '../wasm/pkg/scruple_sdk_wasm_bg.wasm'),
    resolve(here, '../../src/wasm/pkg/scruple_sdk_wasm_bg.wasm'),
    resolve(here, '../../dist/wasm/scruple_sdk_wasm_bg.wasm'),
  ];

  for (const candidate of candidates) {
    try {
      const buf = await readFile(candidate);
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch {
      // try next candidate
    }
  }
  throw new CryptoError(
    `Could not locate scruple_sdk_wasm_bg.wasm in Node.js (searched: ${candidates.join(', ')})`,
  );
}

/**
 * Initialize the Scruple post-quantum WebAssembly module (idempotent).
 * Safe to call multiple times; concurrent callers share the same initialization promise.
 */
export async function initScrupleCrypto(source?: WasmInitSource): Promise<RawWasmBindings> {
  if (initialized) {
    return wasmModule;
  }
  if (!initPromise) {
    initPromise = (async () => {
      try {
        if (source !== undefined) {
          await initWasm({ module_or_path: source });
        } else if (isNodeRuntime()) {
          const bytes = await resolveDefaultNodeWasmBytes();
          await initWasm({ module_or_path: bytes });
        } else {
          await initWasm();
        }
        initialized = true;
        return wasmModule;
      } catch (err) {
        initPromise = null;
        throw new CryptoError(
          `Failed to initialize Scruple WASM engine: ${err instanceof Error ? err.message : String(err)}`,
          err,
        );
      }
    })();
  }
  return initPromise;
}

/** Synchronously return initialized WASM bindings, throwing if `initScrupleCrypto()` has not completed. */
export function getWasmSync(): RawWasmBindings {
  if (!initialized) {
    throw new CryptoError(
      'Scruple WASM engine is not initialized. Await initScrupleCrypto() or use an async SDK method first.',
    );
  }
  return wasmModule;
}

/** Check whether the WASM engine has already been initialized. */
export function isScrupleCryptoInitialized(): boolean {
  return initialized;
}
