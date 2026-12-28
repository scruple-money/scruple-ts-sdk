/**
 * High-level Scruple L1 Post-Quantum HD Wallet (`OnChainWallet`).
 *
 * Security-hardened per audit findings H2, M2, M6:
 * - Strict schema, version, network, and key-consistency validation on load/import
 * - Anti-downgrade encrypted `WalletFileEnvelope` v1 import (`fromEnvelope` requires passphrase;
 *   plaintext import requires explicit `fromPlaintextEnvelope`)
 * - Provider network verification & configurable `maxFeeRatePerByte` cap before signing
 * - Write-ahead durability: HD index allocation & pending tx state persisted BEFORE broadcast
 * - Height-aware pending tx reconciliation (never prematurely drops pending txs on stale providers)
 * - Ownership-Proven FSS-RBF (`bumpFee`) verifies decoded original tx outputs & signer ownership
 */

import {
  MAX_SUBSEED_INDEX,
  addressHashFromPubkey,
  buildAndSignRbfBump,
  buildAndSignTx,
  decodeTransaction,
  decryptWalletEnvelope,
  deriveHdKey,
  deriveSubSeedToken,
  encryptWalletEnvelope,
  entropyToMnemonic,
  formatAddressBech32m,
  generateMnemonic,
  mnemonicToSeed,
  parseAddress,
  parseLegacyAddress,
  parsePlaintextWalletEnvelope,
  type BuildSingleSigTxInput,
  type ShrinkProofSigner,
  type SubSeedInput,
} from '../crypto/index.js';
import { resolveSubSeedInput } from '../crypto/subseed-input.js';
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
import { estimateSingleSigTxBytes, outpointKey, selectCoins } from './coin-selection.js';

export const DEFAULT_MAX_ONCHAIN_FEE_RATE = 10_000n;

export interface OnChainWalletOptions {
  network: NetworkId;
  provider?: ChainProvider;
  storage?: StorageAdapter;
  storageKey?: string;
  gapLimit?: number;
  /** Upper safety ceiling on fee rate in grains/byte (default: 10,000). */
  maxFeeRatePerByte?: bigint;
}

export interface OnChainWalletEvents extends Record<string, unknown> {
  sync: { height: number; balance: OnChainBalance; utxoCount: number };
  'tx:sent': SignedTransactionResult;
  'tx:bumped': { oldTxid: string; bump: SignedRbfBumpResult };
}

interface InternalPendingTx extends PendingOutgoingTx {
  broadcastHeight: number;
}

interface PersistedOnChainState {
  version: 1;
  network: NetworkId;
  masterSeedHex: string;
  mnemonicEntropyHex?: string;
  /** SIP-0003: Present (>= 1) ONLY when this wallet was initialized from a one-way sub-seed. */
  subseedIndex?: number;
  nextReceiveIndex: number;
  nextChangeIndex: number;
  keys: KeyRecord[];
  frozenOutpoints: string[];
  labels: Record<string, string>;
  pendingTxs: Array<{
    txid: string;
    txHex: string;
    createdAtUnix: number;
    broadcastHeight?: number;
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

function validatePersistedState(raw: unknown, expectedNetwork: NetworkId): PersistedOnChainState {
  if (!raw || typeof raw !== 'object') {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Stored on-chain wallet state is not an object');
  }
  const s = raw as Record<string, unknown>;
  if (s.version !== 1) {
    throw new ScrupleError(
      'INVALID_WALLET_STATE',
      `Unsupported on-chain wallet state version: ${String(s.version)}`,
    );
  }
  if (s.network !== expectedNetwork) {
    throw new ScrupleError(
      'NETWORK_MISMATCH',
      `Stored wallet network "${String(s.network)}" does not match expected "${expectedNetwork}"`,
    );
  }
  if (typeof s.masterSeedHex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(s.masterSeedHex)) {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Invalid or missing masterSeedHex');
  }
  if (s.subseedIndex !== undefined) {
    if (
      typeof s.subseedIndex !== 'number' ||
      !Number.isInteger(s.subseedIndex) ||
      s.subseedIndex < 1 ||
      s.subseedIndex > MAX_SUBSEED_INDEX
    ) {
      throw new ScrupleError(
        'INVALID_WALLET_STATE',
        'Invalid subseedIndex (must be integer in 1..4294967295)',
      );
    }
    if (s.mnemonicEntropyHex !== undefined) {
      throw new ScrupleError(
        'INVALID_WALLET_STATE',
        'Sub-seed wallet state must never persist mnemonicEntropyHex',
      );
    }
    if (/^0{128}$/.test(s.masterSeedHex)) {
      throw new ScrupleError('INVALID_WALLET_STATE', 'Sub-seed wallet cannot use an all-zero seed');
    }
  }
  if (
    typeof s.nextReceiveIndex !== 'number' ||
    !Number.isInteger(s.nextReceiveIndex) ||
    s.nextReceiveIndex < 0 ||
    s.nextReceiveIndex % 2 !== 0
  ) {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Invalid nextReceiveIndex (must be even >= 0)');
  }
  if (
    typeof s.nextChangeIndex !== 'number' ||
    !Number.isInteger(s.nextChangeIndex) ||
    s.nextChangeIndex < 1 ||
    s.nextChangeIndex % 2 !== 1
  ) {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Invalid nextChangeIndex (must be odd >= 1)');
  }
  if (!Array.isArray(s.keys)) {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Missing keys array in stored wallet state');
  }
  return s as unknown as PersistedOnChainState;
}

export class OnChainWallet extends TypedEventEmitter<OnChainWalletEvents> {
  readonly network: NetworkId;

  private provider?: ChainProvider;
  private readonly storage: StorageAdapter;
  private readonly storageKey: string;
  private readonly gapLimit: number;
  private readonly maxFeeRatePerByte: bigint;
  private readonly mutex = new AsyncMutex();

  private masterSeedHex: string;
  private mnemonicEntropyHex?: string;
  private readonly subseedIndex?: number;
  private nextReceiveIndex: number;
  private nextChangeIndex: number;
  private keys: KeyRecord[];
  private keysByHash = new Map<string, KeyRecord>();
  private keysByIndex = new Map<number, KeyRecord>();
  private frozenOutpoints = new Set<string>();
  private labels: Record<string, string>;
  private pendingTxs = new Map<string, InternalPendingTx>();
  private cachedUtxos: SpendableUtxo[] = [];
  private cachedHeight = 0;

  private constructor(state: PersistedOnChainState, options: OnChainWalletOptions) {
    super();
    this.network = options.network;
    this.provider = options.provider;
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.storageKey = options.storageKey ?? `onchain:${options.network}`;
    this.gapLimit = options.gapLimit ?? DEFAULT_GAP_LIMIT;
    this.maxFeeRatePerByte = options.maxFeeRatePerByte ?? DEFAULT_MAX_ONCHAIN_FEE_RATE;

    this.masterSeedHex = state.masterSeedHex.toLowerCase();
    this.mnemonicEntropyHex = state.mnemonicEntropyHex?.toLowerCase();
    this.subseedIndex = state.subseedIndex;
    this.nextReceiveIndex = state.nextReceiveIndex;
    this.nextChangeIndex = state.nextChangeIndex;
    this.keys = state.keys;
    for (const k of this.keys) {
      this.keysByHash.set(k.addrHashHex.toLowerCase(), k);
      if (k.hdIndex !== undefined) this.keysByIndex.set(k.hdIndex, k);
    }
    this.frozenOutpoints = new Set(state.frozenOutpoints ?? []);
    this.labels = { ...(state.labels ?? {}) };

    for (const p of state.pendingTxs ?? []) {
      this.pendingTxs.set(p.txid.toLowerCase(), {
        txid: p.txid.toLowerCase(),
        txHex: p.txHex,
        createdAtUnix: p.createdAtUnix,
        broadcastHeight: p.broadcastHeight ?? 0,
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

  /**
   * Create or restore an isolated SIP-0003 sub-wallet from a checksummed `xslsubA...` envelope
   * (or a verified `DecodedSubSeed`).
   *
   * All L1 `scruple-hd-v1` receive/change derivations use `sub_seed_64` starting at index `0`.
   * Sub-seed wallets never persist a master mnemonic and refuse deriving nested sub-seeds.
   */
  static async fromSubSeed(
    subSeed: SubSeedInput,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const decoded = await resolveSubSeedInput(subSeed);
    const key0 = await deriveHdKey(decoded.subSeedHex, 0);
    const state: PersistedOnChainState = {
      version: 1,
      network: options.network,
      masterSeedHex: decoded.subSeedHex,
      subseedIndex: decoded.subseedIndex,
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

  /** Load an existing `OnChainWallet` from its `StorageAdapter` (strictly validates schema & network). */
  static async load(options: OnChainWalletOptions): Promise<OnChainWallet | null> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const storageKey = options.storageKey ?? `onchain:${options.network}`;
    const raw = await storage.get(storageKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as unknown;
    const state = validatePersistedState(parsed, options.network);
    return new OnChainWallet(state, options);
  }

  /**
   * Import an ENCRYPTED `scruple` desktop or Android `WalletFileEnvelope` v1 JSON.
   * Strictly rejects plaintext (`encrypted: false`) envelopes (H2); use `fromPlaintextEnvelope()`
   * explicitly when migrating an unencrypted desktop `wallet.json`.
   */
  static async fromEnvelope(
    envelopeJson: string,
    passphrase: string,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const plainJson = await decryptWalletEnvelope(envelopeJson, passphrase);
    return OnChainWallet.buildFromDesktopJson(plainJson, options);
  }

  /** Explicitly import an unencrypted (`encrypted: false`) desktop `WalletFileEnvelope` v1 JSON. */
  static async fromPlaintextEnvelope(
    envelopeJson: string,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const plainJson = await parsePlaintextWalletEnvelope(envelopeJson);
    return OnChainWallet.buildFromDesktopJson(plainJson, options);
  }

  private static async buildFromDesktopJson(
    plainJson: string,
    options: OnChainWalletOptions,
  ): Promise<OnChainWallet> {
    const desktop = JSON.parse(plainJson) as ScrupleDesktopWalletJson;
    if (!desktop.master_seed_hex || !/^[0-9a-fA-F]{128}$/.test(desktop.master_seed_hex)) {
      throw new ScrupleError(
        'UNSUPPORTED_WALLET',
        'Imported wallet.json does not contain a valid 64-byte master_seed_hex',
      );
    }
    const normalizedSubseedIndex = desktop.subseed_index ?? undefined;
    const normalizedMnemonicEntropy = desktop.mnemonic_entropy_hex ?? undefined;
    if (normalizedSubseedIndex !== undefined) {
      if (
        typeof normalizedSubseedIndex !== 'number' ||
        !Number.isInteger(normalizedSubseedIndex) ||
        normalizedSubseedIndex < 1 ||
        normalizedSubseedIndex > MAX_SUBSEED_INDEX
      ) {
        throw new ScrupleError(
          'INVALID_WALLET_STATE',
          'Imported wallet.json has invalid subseed_index (must be integer in 1..4294967295)',
        );
      }
      if (normalizedMnemonicEntropy !== undefined) {
        throw new ScrupleError(
          'INVALID_WALLET_STATE',
          'Imported sub-seed wallet.json must not contain mnemonic_entropy_hex',
        );
      }
      if (/^0{128}$/.test(desktop.master_seed_hex)) {
        throw new ScrupleError(
          'INVALID_WALLET_STATE',
          'Imported sub-seed wallet.json cannot use an all-zero seed',
        );
      }
    }

    const keys: KeyRecord[] = [];
    let maxReceive = 0;
    let maxChange = -1;
    for (const k of desktop.keys ?? []) {
      const parsed = k.address.includes(':')
        ? await parseLegacyAddress(k.address)
        : await parseAddress(k.address, options.network);
      // M6: Cross-check that pubkey hashes to declared address hash!
      const computedHash = await addressHashFromPubkey(k.pubkey_hex);
      if (computedHash.toLowerCase() !== parsed.addrHashHex.toLowerCase()) {
        throw new ScrupleError(
          'INVALID_WALLET_STATE',
          `Imported key pubkey hash (${computedHash}) does not match declared address (${k.address})`,
        );
      }
      if (k.hd_index !== undefined) {
        if (k.hd_index % 2 === 0 && k.hd_index >= maxReceive) maxReceive = k.hd_index;
        if (k.hd_index % 2 === 1 && k.hd_index > maxChange) maxChange = k.hd_index;
      }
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

    const nextReceive = Math.max(
      desktop.next_receive_index && desktop.next_receive_index % 2 === 0
        ? desktop.next_receive_index
        : 2,
      maxReceive + 2,
    );
    const nextChange = Math.max(
      desktop.next_change_index && desktop.next_change_index % 2 === 1
        ? desktop.next_change_index
        : 1,
      maxChange >= 1 ? maxChange + 2 : 1,
    );

    const state: PersistedOnChainState = {
      version: 1,
      network: options.network,
      masterSeedHex: desktop.master_seed_hex,
      mnemonicEntropyHex: normalizedMnemonicEntropy,
      subseedIndex: normalizedSubseedIndex,
      nextReceiveIndex: nextReceive,
      nextChangeIndex: nextChange,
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

  /** M6: Verify that the attached provider serves this wallet's exact network. */
  private async verifyProviderNetwork(provider: ChainProvider) {
    const info = await provider.getChainInfo();
    if (info.network !== this.network) {
      throw new ScrupleError(
        'NETWORK_MISMATCH',
        `Provider network "${info.network}" does not match wallet network "${this.network}"`,
      );
    }
    return info;
  }

  private assertSafeFeeRate(feeRate: bigint): void {
    if (feeRate < MIN_RELAY_FEE_PER_BYTE) {
      throw new ScrupleError(
        'INVALID_FEE_RATE',
        `Fee rate (${feeRate} grains/B) is below MIN_RELAY_FEE_PER_BYTE (${MIN_RELAY_FEE_PER_BYTE})`,
      );
    }
    if (feeRate > this.maxFeeRatePerByte) {
      throw new ScrupleError(
        'FEE_RATE_EXCEEDS_CAP',
        `Fee rate (${feeRate} grains/B) exceeds wallet maxFeeRatePerByte safety cap (${this.maxFeeRatePerByte} grains/B)`,
      );
    }
  }

  /**
   * Return the active 64-byte HD seed hex (on a SIP-0003 sub-seed wallet, this is `sub_seed_64`,
   * never the parent master seed).
   */
  getMasterSeedHex(): string {
    return this.masterSeedHex;
  }

  /** Return `true` if this wallet was initialized from a SIP-0003 one-way sub-seed. */
  isSubSeedWallet(): boolean {
    return this.subseedIndex !== undefined;
  }

  /** Return the SIP-0003 `subseedIndex` (`>= 1`) for sub-seed wallets, or `null` for primary wallets. */
  getSubSeedIndex(): number | null {
    return this.subseedIndex ?? null;
  }

  /**
   * Derive a SIP-0003 `xslsubA...` portable sub-seed envelope for slot `subseedIndex >= 1`.
   *
   * Strictly permitted ONLY on primary mnemonic-backed wallets; sub-seed wallets refuse nested
   * sub-seed derivation (`SUBSEED_DERIVATION_FORBIDDEN`).
   */
  async deriveSubSeedToken(subseedIndex: number): Promise<string> {
    if (this.subseedIndex !== undefined || !this.mnemonicEntropyHex) {
      throw new ScrupleError(
        'SUBSEED_DERIVATION_FORBIDDEN',
        'Sub-seed derivation is only allowed on primary mnemonic-backed wallets',
      );
    }
    return deriveSubSeedToken(this.masterSeedHex, subseedIndex);
  }

  async getMnemonic(): Promise<string | null> {
    if (!this.mnemonicEntropyHex) return null;
    return entropyToMnemonic(this.mnemonicEntropyHex);
  }

  async exportEnvelope(passphrase?: string): Promise<string> {
    const desktopPayload: ScrupleDesktopWalletJson = {
      master_seed_hex: this.masterSeedHex,
      ...(this.mnemonicEntropyHex !== undefined
        ? { mnemonic_entropy_hex: this.mnemonicEntropyHex }
        : {}),
      ...(this.subseedIndex !== undefined ? { subseed_index: this.subseedIndex } : {}),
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
    return JSON.stringify({ version: 1, encrypted: false, wallet: desktopPayload }, null, 2);
  }

  listKeys(): KeyRecord[] {
    return [...this.keys];
  }

  async getPrimaryAddress(): Promise<string> {
    const key = await this.ensureKeyAtIndex(0);
    return formatAddressBech32m(this.network, ADDR_VERSION_SQISIGN_L1, key.addrHashHex);
  }

  async getNewReceiveAddress(
    label?: string,
  ): Promise<{ address: string; hdIndex: number; addrHashHex: string }> {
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

  private async allocateChangeKey(): Promise<KeyRecord> {
    const idx = this.nextChangeIndex;
    this.nextChangeIndex += 2;
    const key = await this.ensureKeyAtIndex(idx);
    await this.save(); // M2: Persist monotonic change index immediately on allocation
    return key;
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

  async discoverAddresses(gapLimit = this.gapLimit): Promise<number> {
    return this.mutex.run(async () => {
      const provider = this.requireProvider();
      await this.verifyProviderNetwork(provider);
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
      const info = await this.verifyProviderNetwork(provider);
      const utxos = await provider.getUtxos(this.keys.map((k) => k.addrHashHex));
      this.cachedHeight = info.height;
      this.cachedUtxos = utxos;

      // M6: Only retire a pending outgoing tx when chain height has advanced beyond its
      // broadcastHeight AND none of its spent outpoints remain in the UTXO set (preventing
      // premature deletion when querying a lagging/behind node or Electrum server).
      const liveOutpoints = new Set(utxos.map((u) => outpointKey(u.outpoint)));
      for (const [txid, pending] of [...this.pendingTxs.entries()]) {
        const stillLive = pending.spentOutpoints.some((op) => liveOutpoints.has(outpointKey(op)));
        if (!stillLive && info.height > pending.broadcastHeight) {
          this.pendingTxs.delete(txid);
        }
      }

      await this.save();
      const balance = this.computeBalance();
      this.emit('sync', { height: this.cachedHeight, balance, utxoCount: this.cachedUtxos.length });
      return { height: this.cachedHeight, balance, utxos: [...this.cachedUtxos] };
    });
  }

  listUtxos(): SpendableUtxo[] {
    return [...this.cachedUtxos];
  }

  async setUtxoFrozen(
    op: { height: bigint; txIndex: number; outIndex: number },
    frozen: boolean,
  ): Promise<void> {
    await this.mutex.run(async () => {
      const key = outpointKey(op);
      if (frozen) this.frozenOutpoints.add(key);
      else this.frozenOutpoints.delete(key);
      await this.save();
    });
  }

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

  async getHistory(options?: { limit?: number; offset?: number }): Promise<AddressHistoryEntry[]> {
    const provider = this.requireProvider();
    await this.verifyProviderNetwork(provider);
    return provider.getAddressHistory(
      this.keys.map((k) => k.addrHashHex),
      options,
    );
  }

  listPendingTransactions(): PendingOutgoingTx[] {
    return [...this.pendingTxs.values()].filter((p) => !p.replacedByTxid);
  }

  async send(
    recipientOrList: SendOnChainRecipient | SendOnChainRecipient[],
    options?: SendOnChainOptions,
  ): Promise<SignedTransactionResult> {
    const recipients = Array.isArray(recipientOrList) ? recipientOrList : [recipientOrList];
    return this.mutex.run(async () => {
      const provider = options?.dryRun ? this.provider : this.requireProvider();
      let tipHeight = this.cachedHeight;
      if (provider && !options?.dryRun) {
        const info = await this.verifyProviderNetwork(provider);
        tipHeight = info.height;
      }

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
      this.assertSafeFeeRate(feeRate);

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
        // M2: WAL persist-before-broadcast!
        const pendingEntry: InternalPendingTx = {
          txid: signed.txid,
          txHex: signed.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          broadcastHeight: tipHeight,
          feeGrains: signed.feeGrains,
          sizeBytes: signed.sizeBytes,
          spentOutpoints: signed.inputs,
          spentUtxos: selection.selected,
          outputs: signed.outputs,
          changeAddrHashHex,
        };
        this.pendingTxs.set(signed.txid, pendingEntry);
        await this.save();

        try {
          await provider.broadcastTransaction(signed.txHex, { fastFluff: options?.fastFluff });
        } catch (err) {
          // Roll back unpublished pending entry (keep allocated change index monotonic).
          this.pendingTxs.delete(signed.txid);
          await this.save();
          throw err;
        }
        this.emit('tx:sent', signed);
      }

      return signed;
    });
  }

  async sendMax(
    toAddress: string,
    options?: Omit<SendOnChainOptions, 'changeAddress'>,
  ): Promise<SignedTransactionResult> {
    return this.mutex.run(async () => {
      const provider = options?.dryRun ? this.provider : this.requireProvider();
      let tipHeight = this.cachedHeight;
      if (provider && !options?.dryRun) {
        const info = await this.verifyProviderNetwork(provider);
        tipHeight = info.height;
      }

      const parsedDest = await parseAddress(toAddress, this.network);
      const feeRate =
        options?.feeRatePerByte ??
        (provider ? await provider.estimateFeeRate(1) : MIN_RELAY_FEE_PER_BYTE);
      this.assertSafeFeeRate(feeRate);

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
        // M2: WAL persist-before-broadcast!
        this.pendingTxs.set(signed.txid, {
          txid: signed.txid,
          txHex: signed.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          broadcastHeight: tipHeight,
          feeGrains: signed.feeGrains,
          sizeBytes: signed.sizeBytes,
          spentOutpoints: signed.inputs,
          spentUtxos: available,
          outputs: signed.outputs,
        });
        await this.save();

        try {
          await provider.broadcastTransaction(signed.txHex, { fastFluff: options?.fastFluff });
        } catch (err) {
          this.pendingTxs.delete(signed.txid);
          await this.save();
          throw err;
        }
        this.emit('tx:sent', signed);
      }

      return signed;
    });
  }

  async bumpFee(txid: string, options: BumpFeeOptions): Promise<SignedRbfBumpResult> {
    return this.mutex.run(async () => {
      const provider = options.dryRun ? this.provider : this.requireProvider();
      let tipHeight = this.cachedHeight;
      if (provider && !options.dryRun) {
        const info = await this.verifyProviderNetwork(provider);
        tipHeight = info.height;
      }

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

      if (options.newFeeRatePerByte !== undefined) {
        this.assertSafeFeeRate(options.newFeeRatePerByte);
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
      const impliedRate = targetFee / BigInt(Math.max(1, orig.sizeBytes));
      if (impliedRate > this.maxFeeRatePerByte) {
        throw new ScrupleError(
          'FEE_RATE_EXCEEDS_CAP',
          `RBF implied fee rate (${impliedRate} grains/B) exceeds safety cap (${this.maxFeeRatePerByte})`,
        );
      }

      // M6: Decode original tx to verify shrunk output actually belongs to old tx!
      const decodedOrig = await decodeTransaction(orig.txHex);
      if (decodedOrig.txid.toLowerCase() !== orig.txid.toLowerCase()) {
        throw new ScrupleError('INVALID_WALLET_STATE', 'Stored pending tx hex does not match txid');
      }

      const feeDelta = targetFee - orig.feeGrains;
      const newOutputs: TxOutput[] = orig.outputs.map((o) => ({ ...o }));
      const shrinkSigners: ShrinkProofSigner[] = [];
      let remainingDelta = feeDelta;

      if (orig.changeAddrHashHex) {
        const changeHashLower = orig.changeAddrHashHex.toLowerCase();
        const changeIdx = newOutputs.findIndex(
          (o) => o.addrHashHex.toLowerCase() === changeHashLower,
        );
        const origHasChangeOutput = decodedOrig.outputs.some(
          (o) => o.addrHashHex.toLowerCase() === changeHashLower && o.addrVersion === 1,
        );
        if (changeIdx !== -1 && origHasChangeOutput) {
          const changeOut = newOutputs[changeIdx]!;
          const changeKey = this.keysByHash.get(changeHashLower);
          if (!changeKey) {
            throw new ScrupleError(
              'MISSING_KEY',
              `Cannot sign RBF shrink proof: missing key for change address ${orig.changeAddrHashHex}`,
            );
          }
          // M6: Verify change key's pubkey genuinely hashes to the shrunk output!
          const derivedHash = await addressHashFromPubkey(changeKey.pubkeyHex);
          if (derivedHash.toLowerCase() !== changeHashLower) {
            throw new ScrupleError(
              'INVALID_WALLET_STATE',
              'RBF shrink signer pubkey does not match original change output addrHashHex',
            );
          }

          if (changeOut.amount > remainingDelta + DUST_FLOOR_GRAINS) {
            changeOut.amount -= remainingDelta;
            remainingDelta = 0n;
          } else if (changeOut.amount >= remainingDelta) {
            newOutputs.splice(changeIdx, 1);
            remainingDelta = 0n;
          } else {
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
          throw new InsufficientFundsError(
            added,
            remainingDelta,
            'Insufficient funds to cover RBF fee bump',
          );
        }
      }

      const inputsToSign = this.mapUtxosToSignInputs(selectedUtxos);
      const bump = await buildAndSignRbfBump(inputsToSign, newOutputs, shrinkSigners);

      if (!options.dryRun && provider) {
        // M2: WAL persist-before-broadcast!
        orig.replacedByTxid = bump.txid;
        this.pendingTxs.set(bump.txid, {
          txid: bump.txid,
          txHex: bump.txHex,
          createdAtUnix: Math.floor(Date.now() / 1000),
          broadcastHeight: tipHeight,
          feeGrains: bump.feeGrains,
          sizeBytes: bump.sizeBytes,
          spentOutpoints: selectedUtxos.map((u) => u.outpoint),
          spentUtxos: selectedUtxos,
          outputs: newOutputs,
          changeAddrHashHex: newChangeAddrHashHex,
        });
        await this.save();

        try {
          await provider.bumpTransaction(bump.bumpHex);
        } catch (err) {
          orig.replacedByTxid = undefined;
          this.pendingTxs.delete(bump.txid);
          await this.save();
          throw err;
        }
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
      subseedIndex: this.subseedIndex,
      nextReceiveIndex: this.nextReceiveIndex,
      nextChangeIndex: this.nextChangeIndex,
      keys: this.keys,
      frozenOutpoints: [...this.frozenOutpoints],
      labels: this.labels,
      pendingTxs: [...this.pendingTxs.values()].map((p) => ({
        txid: p.txid,
        txHex: p.txHex,
        createdAtUnix: p.createdAtUnix,
        broadcastHeight: p.broadcastHeight,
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
