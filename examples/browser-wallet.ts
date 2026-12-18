/**
 * Browser / Vite / Chrome Extension example using IndexedDB + WebSocket Electrum.
 */

import {
  IndexedDbStorageAdapter,
  ScrupleElectrumClient,
  ScrupleWallet,
  initScrupleCrypto,
} from '@scruple/sdk';

export async function createBrowserWallet(wasmUrl?: string) {
  // Optional: pass an explicit URL/Response/Uint8Array if your bundler serves the .wasm elsewhere.
  await initScrupleCrypto(wasmUrl);

  const provider = new ScrupleElectrumClient({
    url: 'wss://electrum.scruple.money/ws',
    transport: 'ws',
  });

  const storage = new IndexedDbStorageAdapter({ dbName: 'my-scruple-wallet' });

  const existing = await ScrupleWallet.load({ network: 'mainnet', provider, storage });
  if (existing) return existing;

  const { wallet } = await ScrupleWallet.create({ network: 'mainnet', provider, storage });
  return wallet;
}
