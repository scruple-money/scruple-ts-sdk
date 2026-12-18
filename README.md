# `@scruple/sdk`

[![CI](https://github.com/scruple-money/scruple-ts-sdk/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/scruple-money/scruple-ts-sdk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)
[![TypeScript 5.8+](https://img.shields.io/badge/TypeScript-5.8%2B-3178c6.svg)](https://www.typescriptlang.org/)
[![Node.js 20+](https://img.shields.io/badge/node-20%2B-339933.svg)](https://nodejs.org/)
[![WASM](https://img.shields.io/badge/crypto-Rust%20%E2%86%92%20WASM-654ff0.svg)](./wasm/)
[![Post-Quantum](https://img.shields.io/badge/post--quantum-SQIsign%20%7C%20STARK%20%7C%20ML--DSA--65-0e8a16.svg)](https://github.com/scruple-money/sips/blob/master/sip-0002.md)

The official universal **TypeScript SDK** for building **[Scruple (`XSL` / `℈`)](https://scruple.money)** post-quantum **on-chain** and **SIP-0002 federated eCash** wallets across Node.js, web browsers, and Chrome/WebExtension apps.

[Quickstart](#quickstart) · [Architecture](#architecture) · [Subpath Exports](#subpath-exports) · [Examples](./examples/) · [Contributing](./CONTRIBUTING.md) · [Security Policy](./SECURITY.md) · [Changelog](./CHANGELOG.md)

---

## Architecture

```text
  Your App (Node.js / Browser / Vite / Next.js / Chrome Extension)
                               |
                               v
  +-------------------------------------------------------------------+
  |                         @scruple/sdk                              |
  |                                                                   |
  |   +-----------------------------------------------------------+   |
  |   |          ScrupleWallet (Single 24-Word BIP-39 Seed)       |   |
  |   |     depositToMint()  <======>  withdrawFromMint()         |   |
  |   +-------------+-----------------------------+---------------+   |
  |                 |                             |                   |
  |                 v                             v                   |
  |   +---------------------------+ +-----------------------------+   |
  |   |      OnChainWallet        | |        EcashWallet          |   |
  |   | - scruple-hd-v1 HD keys   | | - SIP-0002 v1.1 federations |   |
  |   | - Bech32m xsl1 / txsl1    | | - ML-DSA-65 quorum verify   |   |
  |   | - LEB128 coin selection   | | - 1,024-leaf subtree sync   |   |
  |   | - Ownership FSS-RBF bump  | | - Bearer / P2PK / HTLC      |   |
  |   | - WalletFileEnvelope v1   | | - Path A & B atomic melts   |   |
  |   +-------------+-------------+ +--------------+--------------+   |
  |                 |                              |                  |
  |   +-------------+-------------+ +--------------+--------------+   |
  |   |  ChainProvider            | |  ScrupleMintClient          |   |
  |   |  - ScrupleElectrumClient  | |  - Multi-guardian failover  |   |
  |   |    (HTTP + WebSocket)     | |  - Typed SIP-0002 REST API  |   |
  |   |  - ScrupleRpcClient       | |  - Stale-socket auto-retry  |   |
  |   |    (scrupled .cookie RPC) | |                             |   |
  |   +---------------------------+ +-----------------------------+   |
  |                                                                   |
  |   +-----------------------------------------------------------+   |
  |   |  Rust -> WebAssembly Crypto Engine (scruple-sdk-wasm)     |   |
  |   |  SQIsign R3 L1 (=0.6.1) · BLAKE3 · Argon2id + ChaCha20    |   |
  |   |  Winterfell FRI STARKs (scruple-cash-zk) · FIPS-204 MLDSA |   |
  |   +-----------------------------------------------------------+   |
  |                                                                   |
  |   +-----------------------------------------------------------+   |
  |   |  Pluggable StorageAdapter                                 |   |
  |   |  Memory · JsonFile (0600) · IndexedDB · Chrome · Encrypted|   |
  |   +-----------------------------------------------------------+   |
  +-------------------------------------------------------------------+
```

---

## Feature Matrix

| Layer | Capabilities |
| --- | --- |
| **Post-Quantum Cryptography** | **SQIsign Round-3 Level 1** (`sqisign-rs =0.6.1`, bit-for-bit identical to desktop/Android `scruple-hd-v1`), **BLAKE3-256**, **BIP-39** 24-word mnemonics, **BIP-350 Bech32m** (`xsl1` / `txsl1` / `dxsl1`) & legacy (`xsl1:` / `xsl2:`) addresses, **Argon2id + ChaCha20-Poly1305** `WalletFileEnvelope` v1, **Winterfell FRI STARK** proving & verification, and **NIST FIPS-204 ML-DSA-65** quorum attestations. |
| **On-Chain L1 Wallet** | Deterministic receive (even) / change (odd) HD chains, gap-limit discovery, exact canonical LEB128 byte sizing & coin selection, `send` & `sendMax`, **Ownership-Proven FSS-RBF** (`bumpFee` with automatic change-shrink proof signing), UTXO freezing, and desktop/Android `wallet.json` import/export. |
| **SIP-0002 Federated eCash** | Strict `3M > 2N` BFT quorum & `federation_id` verification, ML-DSA-65 quote/root/mint/swap verification, 1,024-leaf privacy subtree Merkle sync, owner-authenticated minting, portable `scashA...` bearer tokens, SQIsign P2PK & context-bound tips, mandatory STARK swap-on-receipt, **Path A & Path B** confirmation-atomic melts, BLAKE3 + SQIsign HTLCs, privacy-padded BIP-39 seed recovery, crash recovery, and retired-tree migration. |
| **Network Backends** | `ScrupleElectrumClient` (HTTP `POST /` + WebSocket `GET /ws` with JSON-RPC 2.0 batching, address/header push subscriptions, SPV Merkle proofs, and DSProofs) and `ScrupleRpcClient` (`scrupled` HTTP/1.1 JSON-RPC with fixed `Content-Length`, `__cookie__` auth, 2 MB cap, and 1,000-address auto-batching). |
| **Lossless Currency Math** | Exact `bigint` grains (`1 XSL = 100_000_000n grains`, dust floor `5_000n`) everywhere in TS with `formatXsl()` and `parseXsl()`. |

---

## Quickstart

### Unified Single-Seed Wallet (On-Chain + eCash)

```ts
import {
  ScrupleElectrumClient,
  ScrupleWallet,
  EncryptedStorageAdapter,
  JsonFileStorageAdapter,
  formatXsl,
  parseXsl,
} from '@scruple/sdk';

// 1. Connect to a Scruple Electrum server (HTTP or WebSocket)
const provider = new ScrupleElectrumClient({
  url: 'https://electrum.scruple.money',
  transport: 'http',
});

// 2. Persist state encrypted at rest (Argon2id + ChaCha20-Poly1305)
const storage = new EncryptedStorageAdapter(
  new JsonFileStorageAdapter('./.scruple-wallet'),
  'your-strong-passphrase',
);

// 3. Create (or restore via ScrupleWallet.fromMnemonic) a unified wallet
const { wallet, mnemonic } = await ScrupleWallet.create({
  network: 'mainnet',
  provider,
  storage,
});

console.log('Backup seed:', mnemonic);
console.log('L1 address:', await wallet.onchain.getPrimaryAddress());

// 4. Sync on-chain UTXOs & check balance
await wallet.onchain.sync();
console.log('On-chain:', formatXsl(wallet.onchain.getBalance().spendable, { symbol: true }));

// 5. Send on-chain XSL & optionally fee-bump via Ownership-Proven FSS-RBF
const tx = await wallet.onchain.send({ address: 'xsl1p...', amount: parseXsl('0.25') });
const bumped = await wallet.onchain.bumpFee(tx.txid, { newFeeRatePerByte: 3n });

// 6. Join a SIP-0002 eCash federation (verifies 3M > 2N quorum, fed_id & ML-DSA-65 keys)
const fed = await wallet.ecash.joinFederation('https://scruple.grownostr.org');

// 7. Bridge on-chain XSL -> eCash in one call
const { quote } = await wallet.depositToMint(fed.federation_id, parseXsl('1.0'));
await wallet.ecash.watchMintQuote(fed.federation_id, quote.quote_id);

// 8. Send & receive portable post-quantum scashA... eCash tokens
const sent = await wallet.ecash.send(fed.federation_id, parseXsl('0.05'), { memo: 'Coffee' });
const received = await wallet.ecash.receive(sent.token);

// 9. Withdraw eCash back to L1 on-chain
await wallet.withdrawFromMint(fed.federation_id, parseXsl('0.5'), { refundMode: 'pathA' });
```

### Connecting Directly to a Local `scrupled` Full Node

```ts
import { ScrupleRpcClient, OnChainWallet } from '@scruple/sdk';

const rpc = new ScrupleRpcClient({
  url: 'http://127.0.0.1:18332',
  cookieToken: process.env.SCRUPLE_RPC_TOKEN!, // or contents of <data_dir>/.cookie
});

const wallet = await OnChainWallet.fromMnemonic(mnemonic, {
  network: 'mainnet',
  provider: rpc,
});
await wallet.sync({ discover: true });
```

### Browser / Vite / Chrome Extension Setup

```ts
import {
  IndexedDbStorageAdapter,
  ScrupleElectrumClient,
  ScrupleWallet,
  initScrupleCrypto,
} from '@scruple/sdk';

// Optional: pass an explicit URL/Response/Uint8Array if your bundler serves the .wasm elsewhere.
await initScrupleCrypto();

const provider = new ScrupleElectrumClient({
  url: 'wss://electrum.scruple.money/ws',
  transport: 'ws',
});

const storage = new IndexedDbStorageAdapter({ dbName: 'scruple-wallet' });
const { wallet } = await ScrupleWallet.create({ network: 'mainnet', provider, storage });
```

---

## Subpath Exports

`@scruple/sdk` ships dual ESM + CJS builds with full `.d.ts` declarations and modular tree-shakeable entrypoints:

| Import Path | Contents |
| --- | --- |
| `@scruple/sdk` | Full barrel export + unified `ScrupleWallet` |
| `@scruple/sdk/onchain` | `OnChainWallet`, `selectCoins`, `estimateSingleSigTxBytes` |
| `@scruple/sdk/ecash` | `EcashWallet`, `ScrupleMintClient`, `verifyHtlcLocktimeMargin` |
| `@scruple/sdk/electrum` | `ScrupleElectrumClient` (HTTP + WebSocket JSON-RPC 2.0) |
| `@scruple/sdk/rpc` | `ScrupleRpcClient` (`scrupled` HTTP/1.1 JSON-RPC) |
| `@scruple/sdk/crypto` | `initScrupleCrypto`, SQIsign, Bech32m, tx/RBF, ML-DSA-65, STARKs, `scashA` |
| `@scruple/sdk/storage` | `MemoryStorageAdapter`, `JsonFileStorageAdapter`, `IndexedDbStorageAdapter`, `ChromeStorageAdapter`, `EncryptedStorageAdapter` |
| `@scruple/sdk/wasm` | Compiled `scruple_sdk_wasm_bg.wasm` binary asset |

---

## Building from Source

Requires **Node.js 20+**, **Rust stable** with `wasm32-unknown-unknown`, and **`wasm-bindgen-cli =0.2.130`**:

```bash
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130 --locked

git clone https://github.com/scruple-money/scruple-ts-sdk.git
cd scruple-ts-sdk
npm install
npm run build      # compiles Rust -> WASM + bundles ESM/CJS/d.ts
npm run typecheck
npm test           # runs L1, Electrum/RPC, ML-DSA-65 & Winterfell STARK test suites
```

---

## Related Projects

- [`scruple`](https://github.com/scruple-money/scruple) — Post-quantum Scruple (`XSL` / `℈`) full node, CLI, and desktop wallet
- [`scruple-mint`](https://github.com/scruple-money/scruple-mint) — Reference Rust SIP-0002 federated eCash mint & Kotlin/Android SDK
- [`scruple-electrum`](https://github.com/scruple-money/scruple-electrum) — High-performance pure-Rust Electrum HTTP + WebSocket server
- [`sips`](https://github.com/scruple-money/sips) — Scruple Improvement Proposals (including [SIP-0002](https://github.com/scruple-money/sips/blob/master/sip-0002.md))

---

## Security & License

- **Security:** Never report security vulnerabilities via public GitHub issues. See [SECURITY.md](./SECURITY.md) for private disclosure instructions.
- **License:** Dual-friendly permissive [MIT License](./LICENSE) © 2026 Scruple Developers.
