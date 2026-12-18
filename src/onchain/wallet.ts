/**
 * High-level Scruple L1 Post-Quantum HD Wallet (`OnChainWallet`).
 *
 * Features:
 * - Single 24-word BIP-39 mnemonic -> deterministic `scruple-hd-v1` SQIsign Round-3 Level 1 keys
 *   (even indices = receive, odd indices = change, gap-limit discovery)
 * - 100% compatible with `scruple` desktop & Android `WalletFileEnvelope` v1 (Argon2id + ChaCha20-Poly1305)
 * - Works with both `ScrupleElectrumClient` and `ScrupleRpcClient` via `ChainProvider`
 * - Smart UTXO coin selection, `send`, `sendMax`, UTXO freezing, address labels
 * - Full Ownership-Proven FSS-RBF (`bumpFee`) with automatic change-shrink proof signing
 */

import {
  buildAndSignRbfBump,
  buildAndSignTx,
  decryptWalletEnvelope,
  deriveHdKey,
  encryptWalletEnvelope,
  entropyToMnemonic,
  formatAddressBech32m,
  generateMnemonic,
  mnemonicToSeed,
  parseAddress,
  type BuildSingleSigTxInput,
  type ShrinkProofSigner,
} from '../crypto/index.js';
import type { ChainProvider } from '../providers/chain-provider.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/index.js';
import {
  ADDR_VERSION_SQISIGN_L1,
  AsyncMutex,
  DEFAULT_GAP_LIMIT,
  DUST_FLOOR_GRAINS,
  MIN_RELAY_FEE_PER_BYTE,
  TypedEventEmitter,
  type NetworkId,
} from '../types/common.js';
import type {
  AddressHistoryEntry,
  BumpFeeOptions,
  KeyRecord,
  OnChainBalance,
  PendingOutgoingTx,
  ScrupleDesktopWalletJson,
  SendOnChainOptions,
  SendOnChainRecipient,
  SignedRbfBumpResult,
  SignedTransactionResult,
  SpendableUtxo,
  TxOutput,
} from '../types/onchain.js';
import { InsufficientFundsError, ScrupleError } from '../types/errors.js';
import {
  estimateSingleSigTxBytes,
  outpointKey,
  selectCoins,
} from './coin-selection.js';

export interface OnChainWalletOptions {
  network: NetworkId;
  provider?: ChainProvider;
  storage?: StorageAdapter;
  storageKey?: string;
  gapLimit?: number;
}

export interface OnChainWalletEvents extends Record<string, unknown> {
  sync: { height: number; balance: OnChainBalance; utxoCount: number };
  'tx:sent': SignedTransactionResult;
  'tx:bumped': { oldTxid: string; bump: SignedRbfBumpResult };
}

interface PersistedOnChainState {
  version: 1;
  network: NetworkId;
  masterSeedHex: string;
  mnemonicEntropyHex?: string;
  nextReceiveIndex: number;
  nextChangeIndex: number;
  keys: KeyRecord[];
  frozenOutpoints: string[];
  labels: Record<string, string>;
  pendingTxs: Array<{
    txid: string;
    txHex: string;
    createdAtUnix: number;
    feeGrains: string;
    sizeBytes: number;
    spentOutpoints: Array<{ height: string; txIndex: number; outIndex: number }>;
    spentUtxos: Array<{
      outpoint: { height: string; txIndex: number; outIndex: number };
      txid: string;
      addrVersion: number;
      addrHashHex: string;
      amount: string;
      isCoinbase: boolean;
      mature: boolean;
    }>;
    outputs: Array<{ addrVersion: number; addrHashHex: string; amount: string }>;
    changeAddrHashHex?: string;
    replacedByTxid?: string;
  }>;
}

export class OnChainWallet extends TypedEventEmitter<OnChainWalletEvents> {
  readonly network: NetworkId;

  private provider?: ChainProvider;
  private readonly storage: StorageAdapter;
  private readonly storageKey: string;
  private readonly gapLimit: number;
  private readonly mutex = new AsyncMutex();

  private masterSeedHex: string;
  private mnemonicEntropyHex?: string;
  private nextReceiveIndex: number;
  private nextChangeIndex: number;
  private keys: KeyRecord[];
  private keysByHash = new Map<string, KeyRecord>();
  private keysByIndex = new Map<number, KeyRecord>();
  private frozenOutpoints = new Set<string>();
  private labels: Record<string, string>;
  private pendingTxs = new Map<string, PendingOutgoingTx>();
  private cachedUtxos: SpendableUtxo[] = [];
  private cachedHeight = 0;

  private constructor(state: PersistedOnChainState, options: OnChainWalletOptions) {
    super();
    this.network = options.network;
    this.provider = options.provider;
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.storageKey = options.storageKey ?? `onchain:${options.network}`;
    this.gapLimit = options.gapLimit ?? DEFAULT_GAP_LIMIT;

    this.masterSeedHex = state.masterSeedHex;
    this.mnemonicEntropyHex = state.mnemonicEntropyHex;
    this.nextReceiveIndex = state.nextReceiveIndex;
    this.nextChangeIndex = state.nextChangeIndex;
    this.keys = state.keys;
    for (const k of this.keys) {
      this.keysByHash.set(k.addrHashHex.toLowerCase(), k);
      if (k.hdIndex !== undefined) this.keysByIndex.set(k.hdIndex, k);
    }
    this.frozenOutpoints = new Set(state.frozenOutpoints);
    this.labels = { ...state.labels };

    for (const p of state.pendingTxs) {
      this.pendingTxs.set(p.txid, {
        txid: p.txid,
        txHex: p.txHex,
        createdAtUnix: p.createdAtUnix,
        feeGrains: BigInt(p.feeGrains),
        sizeBytes: p.sizeBytes,
        spentOutpoints: p.spentOutpoints.map((op) => ({
          height: BigInt(op.height),
          txIndex: op.txIndex,
          outIndex: op.outIndex,
        })),
        spentUtxos: p.spentUtxos.map((u) => ({
          outpoint: {
            height: BigInt(u.outpoint.height),
            txIndex: u.outpoint.txIndex,
            outIndex: u.outpoint.outIndex,
          },
          txid: u.txid,
          addrVersion: u.addrVersion,
          addrHashHex: u.addrHashHex,
          amount: BigInt(u.amount),
          isCoinbase: u.isCoinbase,
          mature: u.mature,
        })),
        outputs: p.outputs.map((o) => ({
          addrVersion: o.addrVersion,
          addrHashHex: o.addrHashHex,
          amount: BigInt(o.amount),
        })),
        changeAddrHashHex: p.changeAddrHashHex,
        replacedByTxid: p.replacedByTxid,
      });
    }
  }

  /** Create a brand-new HD wallet with a fresh 24-word BIP-39 mnemonic. */
  static async create(
    options: OnChainWalletOptions,
  ): Promise<{ wallet: OnChainWallet; mnemonic: string }> {
    const mnemonic = await generateMnemonic();
    const wallet = await OnChainWallet.fromMnemonic(mnemonic, options);
    return { wallet, mnemonic };
  }

  /** Create or restore an HD wallet from a 24-word BIP-39 mnemonic. */
  static async fromMnemonic(
    mnemonic: string,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const { masterSeedHex, entropyHex } = await mnemonicToSeed(mnemonic);
    const key0 = await deriveHdKey(masterSeedHex, 0);
    const state: PersistedOnChainState = {
      version: 1,
      network: options.network,
      masterSeedHex,
      mnemonicEntropyHex: entropyHex,
      nextReceiveIndex: 2,
      nextChangeIndex: 1,
      keys: [
        {
          address: key0.legacyAddress,
          addrHashHex: key0.addrHashHex,
          pubkeyHex: key0.pubkeyHex,
          secretKeyHex: key0.secretKeyHex,
          hdIndex: 0,
          isChange: false,
        },
      ],
      frozenOutpoints: [],
      labels: {},
      pendingTxs: [],
    };
    const wallet = new OnChainWallet(state, options);
    await wallet.save();
    return wallet;
  }

  /** Load an existing `OnChainWallet` from its `StorageAdapter` (returns `null` if not found). */
  static async load(options: OnChainWalletOptions): Promise<OnChainWallet | null> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const storageKey = options.storageKey ?? `onchain:${options.network}`;
    const raw = await storage.get(storageKey);
    if (!raw) return null;
    const state = JSON.parse(raw) as PersistedOnChainState;
    return new OnChainWallet(state, options);
  }

  /**
   * Import a `scruple` desktop or Android `WalletFileEnvelope` v1 JSON (encrypted or plaintext).
   */
  static async fromEnvelope(
    envelopeJson: string,
    passphrase: string | undefined,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const plainJson = await decryptWalletEnvelope(envelopeJson, passphrase ?? '');
    const desktop = JSON.parse(plainJson) as ScrupleDesktopWalletJson;
    if (!desktop.master_seed_hex) {
      throw new ScrupleError(
        'UNSUPPORTED_WALLET',
        'Imported wallet.json does not contain a master_seed_hex (legacy non-HD wallet)',
      );
    }

    const keys: KeyRecord[] = [];
    for (const k of desktop.keys ?? []) {
      const parsed = await parseAddress(k.address);
      keys.push({
        address: parsed.legacyAddress,
        addrHashHex: parsed.addrHashHex,
        pubkeyHex: k.pubkey_hex,
        secretKeyHex: k.secret_key_hex,
        hdIndex: k.hd_index,
        isChange: k.hd_index !== undefined ? k.hd_index % 2 === 1 : undefined,
        label: k.label,
      });
    }

    const state: PersistedOnChainState = {
      version: 1,
      network: options.network,
      masterSeedHex: desktop.master_seed_hex,
      mnemonicEntropyHex: desktop.mnemonic_entropy_hex,
      nextReceiveIndex: desktop.next_receive_index || 2,
      nextChangeIndex: desktop.next_change_index || 1,
      keys,
      frozenOutpoints: desktop.frozen_outpoints ?? [],
      labels: desktop.labels ?? {},
      pendingTxs: [],
    };
    const wallet = new OnChainWallet(state, options);
    await wallet.save();
    return wallet;
  }

  /** Attach or swap the `ChainProvider` at runtime. */
  setProvider(provider: ChainProvider): void {
    this.provider = provider;
  }

  private requireProvider(): ChainProvider {
    if (!this.provider) {
      throw new ScrupleError(
        'NO_PROVIDER',
        'OnChainWallet requires a ChainProvider (ScrupleElectrumClient or ScrupleRpcClient) for network operations',
      );
    }
    return this.provider;
  }

  /** Return the 64-byte master seed hex (shared with SIP-0002 eCash wallets). */
  getMasterSeedHex(): string {
    return this.masterSeedHex;
  }

  /** Recover the 24-word BIP-39 mnemonic phrase (if entropy was stored). */
  async getMnemonic(): Promise<string | null> {
    if (!this.mnemonicEntropyHex) return null;
    return entropyToMnemonic(this.mnemonicEntropyHex);
  }

  /**
   * Export the wallet as a desktop & Android compatible `WalletFileEnvelope` v1 JSON string.
   * When `passphrase` is provided, encrypts using Argon2id + ChaCha20-Poly1305.
   */
  async exportEnvelope(passphrase?: string): Promise<string> {
    const desktopPayload: ScrupleDesktopWalletJson = {
      master_seed_hex: this.masterSeedHex,
      mnemonic_entropy_hex: this.mnemonicEntropyHex,
      next_index: Math.max(this.nextReceiveIndex, this.nextChangeIndex),
      next_receive_index: this.nextReceiveIndex,
      next_change_index: this.nextChangeIndex,
      keys: this.keys.map((k) => ({
        address: k.address,
        pubkey_hex: k.pubkeyHex,
        secret_key_hex: k.secretKeyHex,
        hd_index: k.hdIndex,
        label: k.label,
      })),
      frozen_outpoints: [...this.frozenOutpoints],
      labels: { ...this.labels },
    };

    if (passphrase) {
      return encryptWalletEnvelope(desktopPayload, passphrase);
    }
    return JSON.stringify(
      {
        version: 1,
        encrypted: false,
        wallet: desktopPayload,
      },
      null,
      2,
    );
  }

  /** Return all derived key records currently tracked by this wallet. */
  listKeys(): KeyRecord[] {
    return [...this.keys];
  }

  /** Get the primary (index 0) Bech32m receiving address for the current network. */
  async getPrimaryAddress(): Promise<string> {
    const key = await this.ensureKeyAtIndex(0);
    return formatAddressBech32m(this.network, ADDR_VERSION_SQISIGN_L1, key.addrHashHex);
  }

  /** Derive and allocate a fresh receiving (even HD index) Bech32m address. */
  async getNewReceiveAddress(label?: string): Promise<{ address: string; hdIndex: number; addrHashHex: string }> {
    return this.mutex.run(async () => {
      const idx = this.nextReceiveIndex;
      this.nextReceiveIndex += 2;
      const key = await this.ensureKeyAtIndex(idx);
      if (label) {
        key.label = label;
        this.labels[key.addrHashHex] = label;
      }
      await this.save();
      const address = await formatAddressBech32m(
        this.network,
        ADDR_VERSION_SQISIGN_L1,
        key.addrHashHex,
      );
      return { address, hdIndex: idx, addrHashHex: key.addrHashHex };
    });
  }

  /** Derive and allocate a fresh internal change (odd HD index) key record. */
  private async allocateChangeKey(): Promise<KeyRecord> {
    const idx = this.nextChangeIndex;
    this.nextChangeIndex += 2;
    return this.ensureKeyAtIndex(idx);
  }

  private async ensureKeyAtIndex(index: number): Promise<KeyRecord> {
    const existing = this.keysByIndex.get(index);
    if (existing) return existing;
    const derived = await deriveHdKey(this.masterSeedHex, index);
    const rec: KeyRecord = {
      address: derived.legacyAddress,
      addrHashHex: derived.addrHashHex,
      pubkeyHex: derived.pubkeyHex,
      secretKeyHex: derived.secretKeyHex,
      hdIndex: index,
      isChange: index % 2 === 1,
    };
    this.keys.push(rec);
    this.keysByHash.set(rec.addrHashHex.toLowerCase(), rec);
    this.keysByIndex.set(index, rec);
    return rec;
  }

  /**
   * Scan both external (even: 0, 2, 4, ...) and internal change (odd: 1, 3, 5, ...) HD chains
   * up to `gapLimit` consecutive unseen addresses so a restored 24-word seed recovers all funds.
   */
  async discoverAddresses(gapLimit = this.gapLimit): Promise<number> {
    return this.mutex.run(async () => {
      const provider = this.requireProvider();
      let discovered = 0;

      for (const parity of [0, 1] as const) {
        let consecutiveEmpty = 0;
        let idx = parity;
        while (consecutiveEmpty < gapLimit) {
          const batchIndices: number[] = [];
          const batchSize = Math.min(gapLimit - consecutiveEmpty, 8);
          for (let j = 0; j < batchSize; j++) {
            batchIndices.push(idx);
            idx += 2;
          }
          const batchKeys: KeyRecord[] = [];
          for (const i of batchIndices) {
            batchKeys.push(await this.ensureKeyAtIndex(i));
          }
          const seenList = await provider.getSeenAddresses(batchKeys.map((k) => k.addrHashHex));
          const seenSet = new Set(seenList.map((h) => h.toLowerCase()));

          for (const key of batchKeys) {
            if (seenSet.has(key.addrHashHex.toLowerCase())) {
              consecutiveEmpty = 0;
              discovered++;
              if (parity === 0 && (key.hdIndex ?? 0) + 2 > this.nextReceiveIndex) {
                this.nextReceiveIndex = (key.hdIndex ?? 0) + 2;
              } else if (parity === 1 && (key.hdIndex ?? 1) + 2 > this.nextChangeIndex) {
                this.nextChangeIndex = (key.hdIndex ?? 1) + 2;
              }
            } else {
              consecutiveEmpty++;
            }
          }
        }
      }

      await this.save();
      return discovered;
    });
  }

  /**
   * Synchronize UTXOs, tip height, and pending outgoing transaction statuses from the `ChainProvider`.
   */
  async sync(options?: { discover?: boolean }): Promise<{
    height: number;
    balance: OnChainBalance;
    utxos: SpendableUtxo[];
  }> {
    if (options?.discover) {
      await this.discoverAddresses();
    }
    return this.mutex.run(async () => {
      const provider = this.requireProvider();
      const [info, utxos] = await Promise.all([
        provider.getChainInfo(),
        provider.getUtxos(this.keys.map((k) => k.addrHashHex)),
      ]);
      this.cachedHeight = info.height;
      this.cachedUtxos = utxos;

      // Reconcile pending outgoing transactions: if none of their spent outpoints exist anymore
      // in the confirmed UTXO set, they confirmed (or were replaced).
      const liveOutpoints = new Set(utxos.map((u) => outpointKey(u.outpoint)));
      for (const [txid, pending] of [...this.pendingTxs.entries()]) {
        const stillLive = pending.spentOutpoints.some((op) => liveOutpoints.has(outpointKey(op)));
        if (!stillLive) {
          this.pendingTxs.delete(txid);
        }
      }

      await this.save();
      const balance = this.computeBalance();
      this.emit('sync', { height: this.cachedHeight, balance, utxoCount: this.cachedUtxos.length });
      return { height: this.cachedHeight, balance, utxos: [...this.cachedUtxos] };
    });
  }

  /** Return cached UTXOs (call `sync()` first to refresh from network). */
  listUtxos(): SpendableUtxo[] {
    return [...this.cachedUtxos];
  }

  /** Freeze or unfreeze a specific UTXO so coin selection skips it. */
  async setUtxoFrozen(op: { height: bigint; txIndex: number; outIndex: number }, frozen: boolean): Promise<void> {
    await this.mutex.run(async () => {
      const key = outpointKey(op);
      if (frozen) this.frozenOutpoints.add(key);
      else this.frozenOutpoints.delete(key);
      await this.save();
    });
  }

  /** Compute current on-chain balance from cached UTXOs and pending outgoing txs. */
  getBalance(): OnChainBalance {
    return this.computeBalance();
  }

  private computeBalance(): OnChainBalance {
    const pendingSpent = this.getPendingSpentOutpoints();
    let confirmedMature = 0n;
    let confirmedImmature = 0n;
    let spendable = 0n;
    let unconfirmed = 0n;

    for (const u of this.cachedUtxos) {
      if (u.mature) confirmedMature += u.amount;
      else confirmedImmature += u.amount;

      const key = outpointKey(u.outpoint);
      const isPendingLocal = pendingSpent.has(key);
      const isMempoolSpent = Boolean(u.spentInMempool);
      const isFrozen = this.frozenOutpoints.has(key);

      if (u.mature && !isPendingLocal && !isMempoolSpent && !isFrozen) {
        spendable += u.amount;
      }
      if (isPendingLocal || isMempoolSpent) {
        unconfirmed -= u.amount;
      }
    }

    // Credit pending change outputs belonging to this wallet back into unconfirmed delta.
    for (const p of this.pendingTxs.values()) {
      if (p.replacedByTxid) continue;
      for (const out of p.outputs) {
        if (this.keysByHash.has(out.addrHashHex.toLowerCase())) {
          unconfirmed += out.amount;
        }
      }
    }

    return {
      confirmed: confirmedMature + confirmedImmature,
      confirmedMature,
      confirmedImmature,
      unconfirmed,
      spendable,
    };
  }

  private getPendingSpentOutpoints(): Set<string> {
    const set = new Set<string>();
    for (const p of this.pendingTxs.values()) {
      if (p.replacedByTxid) continue;
      for (const op of p.spentOutpoints) {
        set.add(outpointKey(op));
      }
    }
    return set;
  }

  /** Fetch paginated transaction history across all wallet addresses from the provider. */
  async getHistory(options?: { limit?: number; offset?: number }): Promise<AddressHistoryEntry[]> {
    const provider = this.requireProvider();
    return provider.getAddressHistory(
      this.keys.map((k) => k.addrHashHex),
      options,
    );
  }

  /** List unconfirmed locally broadcast outgoing transactions eligible for FSS-RBF fee bumping. */
  listPendingTransactions(): PendingOutgoingTx[] {
    return [...this.pendingTxs.values()].filter((p) => !p.replacedByTxid);
  }

  /**
   * Build, sign, and broadcast a Scruple L1 transaction to one or more recipients.
   * Accepts a single `{ address, amount }` or an array of recipients.
   */
  async send(
    recipientOrList: SendOnChainRecipient | SendOnChainRecipient[],
    options?: SendOnChainOptions,
  ): Promise<SignedTransactionResult> {
    const recipients = Array.isArray(recipientOrList) ? recipientOrList : [recipientOrList];
    return this.mutex.run(async () => {
      const provider = options?.dryRun ? this.provider : this.requireProvider();

      // Validate and parse all recipient addresses against wallet network.
      const parsedRecipients: TxOutput[] = [];
      for (const r of recipients) {
        const parsed = await parseAddress(r.address, this.network);
        parsedRecipients.push({
          addrVersion: parsed.version,
          addrHashHex: parsed.addrHashHex,
          amount: r.amount,
        });
      }

      const feeRate =
        options?.feeRatePerByte ??
        (provider ? await provider.estimateFeeRate(1) : MIN_RELAY_FEE_PER_BYTE);

      const pendingSpent = this.getPendingSpentOutpoints();
      const availableUtxos = this.cachedUtxos.filter(
        (u) =>
          u.mature &&
          !u.spentInMempool &&
          !this.frozenOutpoints.has(outpointKey(u.outpoint)) &&
          !pendingSpent.has(outpointKey(u.outpoint)),
      );

      const selection = selectCoins({
        utxos: availableUtxos,
        recipients: parsedRecipients,
        feeRatePerByte: feeRate,
      });

      const outputs: TxOutput[] = [...parsedRecipients];
      let changeAddrHashHex: string | undefined;

      if (selection.changeGrains >= DUST_FLOOR_GRAINS) {
        if (options?.changeAddress) {
          const parsedChange = await parseAddress(options.changeAddress, this.network);
          changeAddrHashHex = parsedChange.addrHashHex;
          outputs.push({
            addrVersion: parsedChange.version,
            addrHashHex: parsedChange.addrHashHex,
            amount: selection.changeGrains,
          });
        } else {
          const changeKey = await this.allocateChangeKey();
          changeAddrHashHex = changeKey.addrHashHex;
          outputs.push({
            addrVersion: ADDR_VERSION_SQISIGN_L1,
            addrHashHex: changeKey.addrHashHex,
            amount: selection.changeGrains,
          });
        }
      }

      const inputsToSign = this.mapUtxosToSignInputs(selection.selected);
      const signed = await buildAndSignTx(inputsToSign, outputs);

      if (!options?.dryRun && provider) {
        await provider.broadcastTransaction(signed.txHex, { fastFluff: options?.fastFluff });
        this.pendingTxs.set(signed.txid, {
          txid: signed.txid,
          txHex: signed.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          feeGrains: signed.feeGrains,
          sizeBytes: signed.sizeBytes,
          spentOutpoints: signed.inputs,
          spentUtxos: selection.selected,
          outputs: signed.outputs,
          changeAddrHashHex,
        });
        await this.save();
        this.emit('tx:sent', signed);
      }

      return signed;
    });
  }

  /**
   * Sweep all spendable (mature, unfrozen, unspent) UTXOs to `toAddress`, deducting exact fee.
   */
  async sendMax(
    toAddress: string,
    options?: Omit<SendOnChainOptions, 'changeAddress'>,
  ): Promise<SignedTransactionResult> {
    return this.mutex.run(async () => {
      const provider = options?.dryRun ? this.provider : this.requireProvider();
      const parsedDest = await parseAddress(toAddress, this.network);
      const feeRate =
        options?.feeRatePerByte ??
        (provider ? await provider.estimateFeeRate(1) : MIN_RELAY_FEE_PER_BYTE);

      const pendingSpent = this.getPendingSpentOutpoints();
      const available = this.cachedUtxos.filter(
        (u) =>
          u.mature &&
          !u.spentInMempool &&
          u.addrVersion === 1 &&
          !this.frozenOutpoints.has(outpointKey(u.outpoint)) &&
          !pendingSpent.has(outpointKey(u.outpoint)),
      );
      if (available.length === 0) {
        throw new InsufficientFundsError(0n, DUST_FLOOR_GRAINS, 'No spendable UTXOs available');
      }

      const totalIn = available.reduce((acc, u) => acc + u.amount, 0n);
      const estBytes = estimateSingleSigTxBytes(available, [{ amount: totalIn }]);
      const fee = BigInt(estBytes) * feeRate;
      const sendAmount = totalIn - fee;
      if (sendAmount < DUST_FLOOR_GRAINS) {
        throw new InsufficientFundsError(totalIn, DUST_FLOOR_GRAINS + fee);
      }

      // Recompute exact byte length with final sendAmount.
      const finalBytes = estimateSingleSigTxBytes(available, [{ amount: sendAmount }]);
      const finalFee = BigInt(finalBytes) * feeRate;
      const finalAmount = totalIn - finalFee;
      if (finalAmount < DUST_FLOOR_GRAINS) {
        throw new InsufficientFundsError(totalIn, DUST_FLOOR_GRAINS + finalFee);
      }

      const inputsToSign = this.mapUtxosToSignInputs(available);
      const signed = await buildAndSignTx(inputsToSign, [
        {
          addrVersion: parsedDest.version,
          addrHashHex: parsedDest.addrHashHex,
          amount: finalAmount,
        },
      ]);

      if (!options?.dryRun && provider) {
        await provider.broadcastTransaction(signed.txHex, { fastFluff: options?.fastFluff });
        this.pendingTxs.set(signed.txid, {
          txid: signed.txid,
          txHex: signed.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          feeGrains: signed.feeGrains,
          sizeBytes: signed.sizeBytes,
          spentOutpoints: signed.inputs,
          spentUtxos: available,
          outputs: signed.outputs,
        });
        await this.save();
        this.emit('tx:sent', signed);
      }

      return signed;
    });
  }

  /**
   * Ownership-Proven FSS-RBF fee bump (`bump_tx`) for an unconfirmed outgoing transaction.
   *
   * Automatically preserves all recipient outputs `>=` original amounts and funds the fee increase by:
   * 1. Shrinking (or removing if below dust) the wallet's own change output and signing a
   *    cryptographic `RbfShrinkProof` with the change key; and/or
   * 2. Adding extra confirmed UTXOs if the change output alone cannot cover the fee increase.
   */
  async bumpFee(txid: string, options: BumpFeeOptions): Promise<SignedRbfBumpResult> {
    return this.mutex.run(async () => {
      const provider = options.dryRun ? this.provider : this.requireProvider();
      const orig = this.pendingTxs.get(txid.toLowerCase());
      if (!orig) {
        throw new ScrupleError(
          'TX_NOT_FOUND',
          `Pending outgoing transaction ${txid} not found in wallet`,
        );
      }
      if (orig.replacedByTxid) {
        throw new ScrupleError(
          'TX_ALREADY_REPLACED',
          `Transaction ${txid} was already replaced by ${orig.replacedByTxid}`,
        );
      }

      const targetFee =
        options.newFeeGrains ??
        (options.newFeeRatePerByte !== undefined
          ? BigInt(orig.sizeBytes) * options.newFeeRatePerByte
          : orig.feeGrains + BigInt(orig.sizeBytes));

      if (targetFee <= orig.feeGrains) {
        throw new ScrupleError(
          'INVALID_RBF_FEE',
          `New fee (${targetFee} grains) must strictly exceed original fee (${orig.feeGrains} grains)`,
        );
      }

      const feeDelta = targetFee - orig.feeGrains;
      const newOutputs: TxOutput[] = orig.outputs.map((o) => ({ ...o }));
      const shrinkSigners: ShrinkProofSigner[] = [];
      let remainingDelta = feeDelta;

      // Try to fund the fee bump by shrinking our own change output first (signing RbfShrinkProof).
      if (orig.changeAddrHashHex) {
        const changeIdx = newOutputs.findIndex(
          (o) => o.addrHashHex.toLowerCase() === orig.changeAddrHashHex!.toLowerCase(),
        );
        if (changeIdx !== -1) {
          const changeOut = newOutputs[changeIdx]!;
          const changeKey = this.keysByHash.get(orig.changeAddrHashHex.toLowerCase());
          if (!changeKey) {
            throw new ScrupleError(
              'MISSING_KEY',
              `Cannot sign RBF shrink proof: missing key for change address ${orig.changeAddrHashHex}`,
            );
          }

          if (changeOut.amount > remainingDelta + DUST_FLOOR_GRAINS) {
            changeOut.amount -= remainingDelta;
            remainingDelta = 0n;
          } else if (changeOut.amount >= remainingDelta) {
            // Remove change output completely (remainder below dust goes to fee).
            newOutputs.splice(changeIdx, 1);
            remainingDelta = 0n;
          } else {
            // Remove change output and cover the rest with additional UTXOs.
            remainingDelta -= changeOut.amount;
            newOutputs.splice(changeIdx, 1);
          }

          shrinkSigners.push({
            oldTxidHex: orig.txid,
            pubkeyHex: changeKey.pubkeyHex,
            secretKeyHex: changeKey.secretKeyHex,
          });
        }
      }

      const selectedUtxos: SpendableUtxo[] = [...orig.spentUtxos];
      let newChangeAddrHashHex = orig.changeAddrHashHex;

      // If still short, add additional spendable UTXOs.
      if (remainingDelta > 0n) {
        const alreadyUsed = new Set(selectedUtxos.map((u) => outpointKey(u.outpoint)));
        const otherPending = this.getPendingSpentOutpoints();
        for (const op of orig.spentOutpoints) otherPending.delete(outpointKey(op));

        const extras = this.cachedUtxos
          .filter(
            (u) =>
              u.mature &&
              !u.spentInMempool &&
              u.addrVersion === 1 &&
              !alreadyUsed.has(outpointKey(u.outpoint)) &&
              !otherPending.has(outpointKey(u.outpoint)) &&
              !this.frozenOutpoints.has(outpointKey(u.outpoint)),
          )
          .sort((a, b) => (a.amount > b.amount ? -1 : 1));

        let added = 0n;
        for (const extra of extras) {
          selectedUtxos.push(extra);
          added += extra.amount;
          const newSize = estimateSingleSigTxBytes(selectedUtxos, newOutputs);
          const minRequiredFee =
            options.newFeeGrains ??
            BigInt(newSize) * (options.newFeeRatePerByte ?? MIN_RELAY_FEE_PER_BYTE + 1n);
          const totalOut = newOutputs.reduce((acc, o) => acc + o.amount, 0n);
          const totalIn = selectedUtxos.reduce((acc, u) => acc + u.amount, 0n);
          if (totalIn >= totalOut + minRequiredFee) {
            const excess = totalIn - totalOut - minRequiredFee;
            if (excess >= DUST_FLOOR_GRAINS) {
              const changeKey = await this.allocateChangeKey();
              newChangeAddrHashHex = changeKey.addrHashHex;
              newOutputs.push({
                addrVersion: ADDR_VERSION_SQISIGN_L1,
                addrHashHex: changeKey.addrHashHex,
                amount: excess,
              });
            }
            remainingDelta = 0n;
            break;
          }
        }

        if (remainingDelta > 0n) {
          throw new InsufficientFundsError(added, remainingDelta, 'Insufficient funds to cover RBF fee bump');
        }
      }

      const inputsToSign = this.mapUtxosToSignInputs(selectedUtxos);
      const bump = await buildAndSignRbfBump(inputsToSign, newOutputs, shrinkSigners);

      if (!options.dryRun && provider) {
        await provider.bumpTransaction(bump.bumpHex);
        orig.replacedByTxid = bump.txid;
        this.pendingTxs.set(bump.txid, {
          txid: bump.txid,
          txHex: bump.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          feeGrains: bump.feeGrains,
          sizeBytes: bump.sizeBytes,
          spentOutpoints: selectedUtxos.map((u) => u.outpoint),
          spentUtxos: selectedUtxos,
          outputs: newOutputs,
          changeAddrHashHex: newChangeAddrHashHex,
        });
        await this.save();
        this.emit('tx:bumped', { oldTxid: orig.txid, bump });
      }

      return bump;
    });
  }

  private mapUtxosToSignInputs(utxos: SpendableUtxo[]): BuildSingleSigTxInput[] {
    return utxos.map((u) => {
      const key = this.keysByHash.get(u.addrHashHex.toLowerCase());
      if (!key) {
        throw new ScrupleError(
          'MISSING_KEY',
          `Wallet does not hold private key for address hash ${u.addrHashHex}`,
        );
      }
      return {
        outpoint: u.outpoint,
        txidHex: u.txid,
        amount: u.amount,
        addrVersion: u.addrVersion,
        addrHashHex: u.addrHashHex,
        isCoinbase: u.isCoinbase,
        pubkeyHex: key.pubkeyHex,
        secretKeyHex: key.secretKeyHex,
      };
    });
  }

  private async save(): Promise<void> {
    const state: PersistedOnChainState = {
      version: 1,
      network: this.network,
      masterSeedHex: this.masterSeedHex,
      mnemonicEntropyHex: this.mnemonicEntropyHex,
      nextReceiveIndex: this.nextReceiveIndex,
      nextChangeIndex: this.nextChangeIndex,
      keys: this.keys,
      frozenOutpoints: [...this.frozenOutpoints],
      labels: this.labels,
      pendingTxs: [...this.pendingTxs.values()].map((p) => ({
        txid: p.txid,
        txHex: p.txHex,
        createdAtUnix: p.createdAtUnix,
        feeGrains: p.feeGrains.toString(),
        sizeBytes: p.sizeBytes,
        spentOutpoints: p.spentOutpoints.map((op) => ({
          height: op.height.toString(),
          txIndex: op.txIndex,
          outIndex: op.outIndex,
        })),
        spentUtxos: p.spentUtxos.map((u) => ({
          outpoint: {
            height: u.outpoint.height.toString(),
            txIndex: u.outpoint.txIndex,
            outIndex: u.outpoint.outIndex,
          },
          txid: u.txid,
          addrVersion: u.addrVersion,
          addrHashHex: u.addrHashHex,
          amount: u.amount.toString(),
          isCoinbase: u.isCoinbase,
          mature: u.mature,
        })),
        outputs: p.outputs.map((o) => ({
          addrVersion: o.addrVersion,
          addrHashHex: o.addrHashHex,
          amount: o.amount.toString(),
        })),
        changeAddrHashHex: p.changeAddrHashHex,
        replacedByTxid: p.replacedByTxid,
      })),
    };
    await this.storage.set(this.storageKey, JSON.stringify(state));
  }
}
