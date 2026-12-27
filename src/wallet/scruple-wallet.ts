/**
 * Unified `ScrupleWallet` — a single 24-word BIP-39 mnemonic powers BOTH:
 * - Scruple L1 on-chain XSL (`wallet.onchain`)
 * - SIP-0002 post-quantum federated eCash (`wallet.ecash`)
 *
 * Also provides one-liner L1 <-> eCash bridge helpers (`depositToMint`, `withdrawFromMint`)
 * and unified balance/sync APIs.
 */

import { generateMnemonic, type SubSeedInput } from '../crypto/index.js';
import { resolveSubSeedInput } from '../crypto/subseed-input.js';
import { EcashWallet } from '../ecash/wallet.js';
import { OnChainWallet } from '../onchain/wallet.js';
import type { ChainProvider } from '../providers/chain-provider.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/index.js';
import type { NetworkId } from '../types/common.js';
import { ScrupleError } from '../types/errors.js';
import type {
  EcashFederationBalance,
  ImportPreparedReceiveOptions,
  ImportPreparedReceiveResult,
  MeltQuote,
  MeltResponse,
  MeltSpeed,
  MintQuote,
  PreparedReceiveBundle,
  PreparedReceiveReceipt,
} from '../types/ecash.js';
import type {
  OnChainBalance,
  SendOnChainOptions,
  SignedTransactionResult,
} from '../types/onchain.js';

export interface ScrupleWalletOptions {
  network: NetworkId;
  /** On-chain provider (`ScrupleElectrumClient` or `ScrupleRpcClient`). */
  provider?: ChainProvider;
  /** Shared storage adapter (defaults to `MemoryStorageAdapter`). */
  storage?: StorageAdapter;
  /** Optional prefix for storage keys (default: `'wallet'`). */
  storagePrefix?: string;
  /** Custom `fetch` implementation for eCash mint requests. */
  fetch?: typeof globalThis.fetch;
  /** HD gap limit for on-chain address discovery. */
  gapLimit?: number;
}

export interface UnifiedBalanceSummary {
  onchain: OnChainBalance;
  ecashTotal: bigint;
  ecashByFederation: EcashFederationBalance[];
  totalSpendable: bigint;
}

export class ScrupleWallet {
  readonly network: NetworkId;
  readonly onchain: OnChainWallet;
  readonly ecash: EcashWallet;

  private constructor(network: NetworkId, onchain: OnChainWallet, ecash: EcashWallet) {
    this.network = network;
    this.onchain = onchain;
    this.ecash = ecash;
  }

  /** Create a brand-new unified Scruple wallet with a fresh 24-word BIP-39 mnemonic. */
  static async create(
    options: ScrupleWalletOptions,
  ): Promise<{ wallet: ScrupleWallet; mnemonic: string }> {
    const mnemonic = await generateMnemonic();
    const wallet = await ScrupleWallet.fromMnemonic(mnemonic, options);
    return { wallet, mnemonic };
  }

  /** Restore or initialize a unified Scruple wallet from a single 24-word BIP-39 mnemonic. */
  static async fromMnemonic(
    mnemonic: string,
    options: ScrupleWalletOptions,
  ): Promise<ScrupleWallet> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const prefix = options.storagePrefix ?? 'wallet';

    const onchain = await OnChainWallet.fromMnemonic(mnemonic, {
      network: options.network,
      provider: options.provider,
      storage,
      storageKey: `${prefix}:onchain:${options.network}`,
      gapLimit: options.gapLimit,
    });
    const ecash = await EcashWallet.fromMasterSeed(onchain.getMasterSeedHex(), {
      network: options.network,
      storage,
      storageKey: `${prefix}:ecash:${options.network}`,
      fetch: options.fetch,
    });

    return new ScrupleWallet(options.network, onchain, ecash);
  }

  /**
   * Initialize or restore an isolated SIP-0003 unified sub-wallet (both L1 on-chain and
   * SIP-0002 eCash) from a checksummed `xslsubA...` envelope (or a verified `DecodedSubSeed`).
   *
   * Sub-seed wallets never persist master mnemonics and refuse deriving nested sub-seeds.
   */
  static async fromSubSeed(
    subSeed: SubSeedInput,
    options: ScrupleWalletOptions,
  ): Promise<ScrupleWallet> {
    const decoded = await resolveSubSeedInput(subSeed);
    const storage = options.storage ?? new MemoryStorageAdapter();
    const prefix = options.storagePrefix ?? 'wallet';

    const onchain = await OnChainWallet.fromSubSeed(decoded, {
      network: options.network,
      provider: options.provider,
      storage,
      storageKey: `${prefix}:onchain:${options.network}`,
      gapLimit: options.gapLimit,
    });
    const ecash = await EcashWallet.fromSubSeed(decoded, {
      network: options.network,
      storage,
      storageKey: `${prefix}:ecash:${options.network}`,
      fetch: options.fetch,
    });

    return new ScrupleWallet(options.network, onchain, ecash);
  }

  /** Load an existing unified wallet from its `StorageAdapter` (returns `null` if absent). */
  static async load(options: ScrupleWalletOptions): Promise<ScrupleWallet | null> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const prefix = options.storagePrefix ?? 'wallet';

    const onchain = await OnChainWallet.load({
      network: options.network,
      provider: options.provider,
      storage,
      storageKey: `${prefix}:onchain:${options.network}`,
      gapLimit: options.gapLimit,
    });
    if (!onchain) return null;

    let ecash = await EcashWallet.load({
      network: options.network,
      storage,
      storageKey: `${prefix}:ecash:${options.network}`,
      fetch: options.fetch,
    });
    if (!ecash) {
      const subseedIndex = onchain.getSubSeedIndex();
      ecash =
        subseedIndex !== null
          ? await EcashWallet.fromSubSeed(
              { subseedIndex, subSeedHex: onchain.getMasterSeedHex() },
              {
                network: options.network,
                storage,
                storageKey: `${prefix}:ecash:${options.network}`,
                fetch: options.fetch,
              },
            )
          : await EcashWallet.fromMasterSeed(onchain.getMasterSeedHex(), {
              network: options.network,
              storage,
              storageKey: `${prefix}:ecash:${options.network}`,
              fetch: options.fetch,
            });
    } else if (onchain.getSubSeedIndex() !== ecash.getSubSeedIndex()) {
      throw new ScrupleError(
        'INVALID_WALLET_STATE',
        'Stored on-chain and eCash wallets disagree on SIP-0003 subseedIndex',
      );
    }

    return new ScrupleWallet(options.network, onchain, ecash);
  }

  /** Return `true` if this unified wallet was initialized from a SIP-0003 one-way sub-seed. */
  isSubSeedWallet(): boolean {
    return this.onchain.isSubSeedWallet() || this.ecash.isSubSeedWallet();
  }

  /** Return the SIP-0003 `subseedIndex` (`>= 1`) for sub-seed wallets, or `null` for primary wallets. */
  getSubSeedIndex(): number | null {
    return this.onchain.getSubSeedIndex();
  }

  /**
   * Derive a SIP-0003 `xslsubA...` portable sub-seed envelope for slot `subseedIndex >= 1`.
   *
   * Strictly permitted ONLY on primary mnemonic-backed wallets; sub-seed wallets refuse nested
   * sub-seed derivation (`SUBSEED_DERIVATION_FORBIDDEN`).
   */
  async deriveSubSeedToken(subseedIndex: number): Promise<string> {
    if (this.isSubSeedWallet()) {
      throw new ScrupleError(
        'SUBSEED_DERIVATION_FORBIDDEN',
        'Cannot derive nested sub-seeds from a sub-seed wallet',
      );
    }
    return this.onchain.deriveSubSeedToken(subseedIndex);
  }

  /** Return the 24-word BIP-39 recovery phrase if stored (`null` on sub-seed wallets). */
  async getMnemonic(): Promise<string | null> {
    return this.onchain.getMnemonic();
  }

  /** Combined on-chain + eCash balance summary. */
  getBalance(): UnifiedBalanceSummary {
    const onchain = this.onchain.getBalance();
    const ecashByFederation = this.ecash.getBalances();
    const ecashTotal = ecashByFederation.reduce((acc, f) => acc + f.unspentGrains, 0n);
    return {
      onchain,
      ecashTotal,
      ecashByFederation,
      totalSpendable: onchain.spendable + ecashTotal,
    };
  }

  /** Sync both on-chain UTXOs and all joined eCash federations (plus pending melt reconciliation). */
  async syncAll(options?: { discoverOnChain?: boolean }): Promise<UnifiedBalanceSummary> {
    await this.onchain.sync({ discover: options?.discoverOnChain });
    for (const fed of this.ecash.listFederations()) {
      await this.ecash.syncFederation(fed.federation_id);
    }
    await this.ecash.recoverPending();
    return this.getBalance();
  }

  /**
   * Prepare or refill a bounded pool (`1..=32`) of SIP-0002 §3.6 prepared receive secrets for
   * seedless bearer swap-on-receipt while this unified wallet is locked.
   *
   * Works identically on both primary mnemonic wallets and SIP-0003 sub-seed wallets.
   * See `EcashWallet.prepareReceiveSecrets` for the post-import bearer secret exposure boundary.
   */
  async prepareReceiveSecrets(
    federationId: string,
    targetCount: number,
    options?: { softBalanceCapGrains?: bigint },
  ): Promise<PreparedReceiveBundle> {
    return this.ecash.prepareReceiveSecrets(federationId, targetCount, options);
  }

  /**
   * Verify and import a seedlessly received `PreparedReceiveReceipt` upon wallet unlock.
   * Delegates to `this.ecash.importPreparedReceive`.
   */
  async importPreparedReceive(
    receipt: PreparedReceiveReceipt,
    options?: ImportPreparedReceiveOptions,
  ): Promise<ImportPreparedReceiveResult> {
    return this.ecash.importPreparedReceive(receipt, options);
  }

  /**
   * Bridge on-chain XSL -> eCash in a single call:
   * 1. Requests an ML-DSA-65 verified mint quote from `federationId`.
   * 2. Sends the exact deposit amount from `wallet.onchain` to the quote's `xsl2:` vault address.
   *
   * Call `wallet.ecash.watchMintQuote(federationId, quote.quote_id)` afterwards to claim once confirmed.
   */
  async depositToMint(
    federationId: string,
    amountGrains: bigint,
    options?: SendOnChainOptions,
  ): Promise<{ quote: MintQuote; l1Tx: SignedTransactionResult }> {
    const quote = await this.ecash.requestMintQuote(federationId, amountGrains);
    const l1Tx = await this.onchain.send(
      { address: quote.address, amount: amountGrains },
      options,
    );
    return { quote, l1Tx };
  }

  /**
   * Bridge eCash -> on-chain XSL in a single call:
   * 1. Allocates a fresh on-chain receiving address (or uses `options.toAddress`).
   * 2. Requests a melt quote and submits the Winterfell FRI STARK melt request.
   */
  async withdrawFromMint(
    federationId: string,
    amountGrains: bigint,
    options?: {
      toAddress?: string;
      speed?: MeltSpeed;
      refundMode?: 'pathA' | 'pathB';
    },
  ): Promise<{ address: string; quote: MeltQuote; melt: MeltResponse }> {
    const address =
      options?.toAddress ?? (await this.onchain.getNewReceiveAddress('eCash Melt')).address;
    const quote = await this.ecash.requestMeltQuote(
      federationId,
      address,
      amountGrains,
      options?.speed ?? 'batched',
    );
    const melt = await this.ecash.melt(federationId, quote, {
      refundMode: options?.refundMode,
    });
    return { address, quote, melt };
  }
}
