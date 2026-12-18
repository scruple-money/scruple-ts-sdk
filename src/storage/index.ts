/**
 * Pluggable async storage adapters for `@scruple/sdk` wallets.
 *
 * Includes universal in-memory storage, atomic Node.js JSON file storage (`0600` mode),
 * browser IndexedDB storage, Chrome extension `chrome.storage.local` adapter, and an
 * Argon2id + ChaCha20-Poly1305 encrypted-at-rest wrapper (`EncryptedStorageAdapter`).
 */

import { decryptWalletEnvelope, encryptWalletEnvelope } from '../crypto/index.js';
import { StorageError } from '../types/errors.js';

export interface StorageAdapter {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Ephemeral in-memory adapter — ideal for tests, serverless functions, and hot sessions. */
export class MemoryStorageAdapter implements StorageAdapter {
  private readonly store = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async set(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }

  clear(): void {
    this.store.clear();
  }
}

/**
 * Node.js directory-backed file adapter with atomic write-rename and `0600` file permissions.
 * Each key maps to `<dir>/<sanitized-key>.json`.
 */
export class JsonFileStorageAdapter implements StorageAdapter {
  constructor(private readonly dirPath: string) {}

  private sanitizeKey(key: string): string {
    const safe = key.replace(/[^a-zA-Z0-9._-]/g, '_');
    if (!safe || safe === '.' || safe === '..') {
      throw new StorageError(`Invalid storage key: "${key}"`);
    }
    return `${safe}.json`;
  }

  async get(key: string): Promise<string | null> {
    const [{ readFile }, { join }] = await Promise.all([
      import('node:fs/promises'),
      import('node:path'),
    ]);
    try {
      return await readFile(join(this.dirPath, this.sanitizeKey(key)), 'utf8');
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null;
      throw new StorageError(`Failed to read key "${key}"`, err);
    }
  }

  async set(key: string, value: string): Promise<void> {
    const [{ mkdir, writeFile, rename, chmod }, { join }] = await Promise.all([
      import('node:fs/promises'),
      import('node:path'),
    ]);
    try {
      await mkdir(this.dirPath, { recursive: true, mode: 0o700 });
      const target = join(this.dirPath, this.sanitizeKey(key));
      const tmp = `${target}.tmp.${Date.now()}.${Math.random().toString(16).slice(2)}`;
      await writeFile(tmp, value, { encoding: 'utf8', mode: 0o600 });
      await chmod(tmp, 0o600).catch(() => undefined);
      await rename(tmp, target);
    } catch (err) {
      throw new StorageError(`Failed to write key "${key}"`, err);
    }
  }

  async delete(key: string): Promise<void> {
    const [{ unlink }, { join }] = await Promise.all([
      import('node:fs/promises'),
      import('node:path'),
    ]);
    try {
      await unlink(join(this.dirPath, this.sanitizeKey(key)));
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return;
      throw new StorageError(`Failed to delete key "${key}"`, err);
    }
  }
}

/** Browser IndexedDB adapter with zero external dependencies. */
export class IndexedDbStorageAdapter implements StorageAdapter {
  private readonly dbName: string;
  private readonly storeName: string;

  constructor(options?: { dbName?: string; storeName?: string }) {
    this.dbName = options?.dbName ?? 'scruple-sdk';
    this.storeName = options?.storeName ?? 'kv';
  }

  private openDb(): Promise<IDBDatabase> {
    if (typeof indexedDB === 'undefined') {
      return Promise.reject(new StorageError('IndexedDB is not available in this runtime'));
    }
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(this.dbName, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(this.storeName)) {
          db.createObjectStore(this.storeName);
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(new StorageError('Failed to open IndexedDB', req.error));
    });
  }

  async get(key: string): Promise<string | null> {
    const db = await this.openDb();
    try {
      return await new Promise<string | null>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readonly');
        const req = tx.objectStore(this.storeName).get(key);
        req.onsuccess = () => resolve(typeof req.result === 'string' ? req.result : null);
        req.onerror = () => reject(new StorageError(`IndexedDB get("${key}") failed`, req.error));
      });
    } finally {
      db.close();
    }
  }

  async set(key: string, value: string): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        tx.objectStore(this.storeName).put(value, key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(new StorageError(`IndexedDB set("${key}") failed`, tx.error));
      });
    } finally {
      db.close();
    }
  }

  async delete(key: string): Promise<void> {
    const db = await this.openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(this.storeName, 'readwrite');
        tx.objectStore(this.storeName).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(new StorageError(`IndexedDB delete("${key}") failed`, tx.error));
      });
    } finally {
      db.close();
    }
  }
}

export interface ChromeStorageAreaLike {
  get(keys: string | string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string | string[]): Promise<void>;
}

/** Chrome / WebExtension `chrome.storage.local` adapter. */
export class ChromeStorageAdapter implements StorageAdapter {
  private readonly area: ChromeStorageAreaLike;
  private readonly prefix: string;

  constructor(area?: ChromeStorageAreaLike, prefix = 'scruple:') {
    const fallback = (globalThis as { chrome?: { storage?: { local?: ChromeStorageAreaLike } } })
      .chrome?.storage?.local;
    const resolved = area ?? fallback;
    if (!resolved) {
      throw new StorageError('chrome.storage.local is not available in this runtime');
    }
    this.area = resolved;
    this.prefix = prefix;
  }

  async get(key: string): Promise<string | null> {
    const full = `${this.prefix}${key}`;
    const res = await this.area.get(full);
    return typeof res[full] === 'string' ? (res[full] as string) : null;
  }

  async set(key: string, value: string): Promise<void> {
    await this.area.set({ [`${this.prefix}${key}`]: value });
  }

  async delete(key: string): Promise<void> {
    await this.area.remove(`${this.prefix}${key}`);
  }
}

/**
 * Decorator wrapping any `StorageAdapter` with Scruple's standard Argon2id + ChaCha20-Poly1305
 * `WalletFileEnvelope` v1 encryption so secrets are never persisted in plaintext.
 *
 * Security invariants (H2):
 * - Strictly rejects plaintext (`encrypted: false`) envelopes on `get()`.
 * - Binds the storage slot `key` into the ChaCha20-Poly1305 AEAD AAD so ciphertext from one
 *   storage slot cannot be replayed into another.
 */
export class EncryptedStorageAdapter implements StorageAdapter {
  constructor(
    private readonly inner: StorageAdapter,
    private readonly passphrase: string,
  ) {
    if (!passphrase) {
      throw new StorageError('EncryptedStorageAdapter requires a non-empty passphrase');
    }
  }

  async get(key: string): Promise<string | null> {
    const raw = await this.inner.get(key);
    if (raw === null) return null;
    try {
      return await decryptWalletEnvelope(raw, this.passphrase, key);
    } catch (err) {
      throw new StorageError(`Failed to decrypt stored key "${key}"`, err);
    }
  }

  async set(key: string, value: string): Promise<void> {
    try {
      const envelope = await encryptWalletEnvelope(value, this.passphrase, key);
      await this.inner.set(key, envelope);
    } catch (err) {
      throw new StorageError(`Failed to encrypt and store key "${key}"`, err);
    }
  }

  async delete(key: string): Promise<void> {
    await this.inner.delete(key);
  }
}
