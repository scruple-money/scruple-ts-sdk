/**
 * `@scruple/sdk` — Universal TypeScript SDK for Scruple (XSL / ℈)
 * Post-Quantum On-Chain & SIP-0002 Federated eCash Wallets.
 */

// Unified Wallet
export {
  ScrupleWallet,
  type ScrupleWalletOptions,
  type UnifiedBalanceSummary,
} from './wallet/scruple-wallet.js';

// On-Chain Wallet & Coin Selection
export * from './onchain/index.js';

// SIP-0002 eCash Wallet & Mint Client
export * from './ecash/index.js';

// Network Providers (Electrum & Full Node RPC)
export type { ChainProvider } from './providers/chain-provider.js';
export {
  ScrupleElectrumClient,
  type ElectrumAddressBalance,
  type ElectrumClientOptions,
  type ElectrumHeaderSummary,
  type ElectrumMerkleProof,
  type ElectrumServerFeatures,
} from './providers/electrum.js';
export {
  MAX_RPC_ADDR_BATCH,
  MAX_RPC_BODY_BYTES,
  ScrupleRpcClient,
  type ScrupleRpcClientOptions,
} from './providers/rpc.js';

// Storage Adapters
export * from './storage/index.js';

// Cryptographic Engine & WASM Loader
export * from './crypto/index.js';

// Types, Currency Units & Structured Errors
export * from './types/common.js';
export * from './types/errors.js';
export * from './types/onchain.js';
export * from './types/ecash.js';
