# Changelog

All notable changes to `@scruple/sdk` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security & Hardening

- **C1**: Enforced mandatory depth-28 BLAKE3 Merkle inclusion verification against ML-DSA-65 quorum-attested roots for every newly created eCash output leaf (mint claims, internal swaps, receives, melt change/refund outputs, and seed restore).
- **C2**: Hardened melt settlement with multi-guardian `N - M + 1` quorum cross-checks, strict quote-field binding against `PendingMeltRecord`, and strict Path A vs Path B branching (zero fallthrough).
- **C3**: Made `verifyTransactionSignatures()` consensus-equivalent to `scruple/src/chain.rs` (rejects zero-auth non-coinbase txs, missing/extra/reordered/duplicate auth entries, malformed multisig, and invalid basis hints).
- **H1 / M7**: Added multi-guardian quorum reads (`queryQuorum`, `checkStateQuorum`, `getMeltQuoteQuorum`, `restoreHintsMultiGuardian`) and leaf-by-leaf Merkle inclusion verification during `restoreFromSeed()` and `recoverPending()`.
- **H2**: Blocked plaintext `WalletFileEnvelope` downgrade in `decryptWalletEnvelope()` / `EncryptedStorageAdapter` (added explicit `parsePlaintextWalletEnvelope()` / `OnChainWallet.fromPlaintextEnvelope()` for migration) and bound storage slot keys into ChaCha20-Poly1305 AEAD AAD.
- **H3 / H4**: Made `attestedRoot` mandatory in `verifyAndExtractSubtreePath()`, rejected zero-output swap/mint responses, and enforced monotonic `epoch_id` / `epoch_timestamp` freshness checks.
- **H5**: Rejected unchecksummed legacy `xsl1:` / `xsl2:` addresses whenever `expectedNetwork` is passed to `parseAddress()` (added explicit `parseLegacyAddress()` for legacy compatibility).
- **M1–M6, M8**: Removed swap fee from `melt()` (`fee = 0` parity), added WAL persist-before-broadcast across on-chain and eCash flows, restricted automatic note selection to bearer notes, hardened HTLC validation/preimage persistence/root-attested timestamps, validated lock descriptors & signer pubkeys in the WASM witness builder, added schema/network/fee-cap/RBF-signer checks, enforced multi-input anchor root agreement, and added federation pinning (`expectedFederationId`, opt-in `autoJoinFederation`).
- **M9 / L1–L5**: Fixed `scrupled` RPC (`mempool_len`, `tip_hash`, string DSProof outpoints, batched `address_history`) and `scruple-electrum` (`/health` `tip_hash`, timeout, strict network validation, public `subscribeDoubleSpendProofs()`) schemas, enforced streaming response byte limits across all HTTP/WS clients, preserved lossless `bigint` precision in Mint JSON requests, and hardened CI/Release workflows with SHA-pinned GitHub Actions, `--locked` Cargo builds, per-job permissions, tag/version checks, and browser bundling checks.

### Added

- **Post-Quantum Rust → WebAssembly Crypto Engine (`scruple-sdk-wasm`)**:
  - Scruple L1: BIP-39 24-word mnemonics, deterministic SQIsign Round-3 Level 1 HD derivation (`scruple-hd-v1` / `scruple-ms-hd-v1`, pinned `sqisign-rs =0.6.1`), BLAKE3-256, BIP-350 Bech32m (`xsl1` / `txsl1` / `dxsl1`) and legacy (`xsl1:` / `xsl2:`) address codecs, canonical LEB128 binary transaction signing & verification, Ownership-Proven FSS-RBF (`TxBump`), and desktop/Android-compatible `WalletFileEnvelope` v1 encryption (Argon2id + ChaCha20-Poly1305).
  - SIP-0002 v1.1 eCash: Winterfell FRI STARK proving & verification (`scruple-cash-zk`), NIST FIPS-204 ML-DSA-65 guardian quorum attestation verification (`3M > 2N`), 1,024-leaf privacy subtree Merkle path reconstruction, SQIsign P2PK & BLAKE3 HTLC locks, `scashA...` bearer token codec, and ChaCha20-Poly1305 HD recovery hints.
- **Unified `ScrupleWallet` Facade**: Single 24-word BIP-39 seed powering both `OnChainWallet` and `EcashWallet`, plus `depositToMint()` and `withdrawFromMint()` L1 ↔ eCash bridge helpers.
- **On-Chain HD Wallet (`OnChainWallet`)**: Gap-limit discovery, exact LEB128 coin selection, `send`, `sendMax`, Ownership-Proven FSS-RBF `bumpFee`, UTXO freezing, and `WalletFileEnvelope` v1 import/export.
- **Multi-Federation eCash Wallet (`EcashWallet` & `ScrupleMintClient`)**: Verified federation join/sync, multi-guardian HTTP failover, owner-authenticated mint quotes, bearer/P2PK/context-bound sends, mandatory STARK swap-on-receipt, Path A & Path B confirmation-atomic melts, BLAKE3 + SQIsign HTLCs, privacy-padded BIP-39 seed restore, pending recovery, and retired-tree migration.
- **Dual On-Chain Network Providers**: `ScrupleElectrumClient` (HTTP + WebSocket JSON-RPC 2.0 with batching & push subscriptions) and `ScrupleRpcClient` (`scrupled` HTTP/1.1 JSON-RPC with fixed `Content-Length`, `__cookie__` auth, 2 MB guard, and 1,000-address batching).
- **Pluggable Storage Adapters**: `MemoryStorageAdapter`, atomic `0600` `JsonFileStorageAdapter`, `IndexedDbStorageAdapter`, `ChromeStorageAdapter`, and `EncryptedStorageAdapter`.
- **Modular Subpath Exports**: `@scruple/sdk`, `/crypto`, `/onchain`, `/ecash`, `/electrum`, `/rpc`, `/storage`, `/wasm` with full ESM, CJS, and TypeScript `.d.ts` declarations.
