/**
 * Multi-Federation SIP-0002 v1.1 Post-Quantum eCash Wallet (`EcashWallet`).
 *
 * Security-hardened per audit findings C1, C2, H1, H3, H4, M1–M8:
 * - C1: Mandatory depth-28 BLAKE3 Merkle inclusion verification against ML-DSA-65 quorum-attested
 *   roots for EVERY output leaf (mint, swap, receive, melt change/refund, and seed restore)
 * - C2: Multi-guardian `N - M + 1` quorum melt settlement, strict quote-field binding against
 *   `PendingMeltRecord`, strict Path A vs Path B state machine (zero fallthrough), and verified
 *   inclusion of change/refund leaves
 * - H1 / M7: Multi-guardian quorum reads on `/v1/checkstate`, `/v1/melt/quote`, and `/v1/restore`
 * - H4: Monotonic `attestedEpochId` & `attestedEpochTimestamp` tracking per federation
 * - M1: Melt fee parity (`MeltRequest.fee = 0`, selection = `payout + feeReserve`)
 * - M2: WAL persist-before-broadcast for HD counters, mint quotes, and pending melts
 * - M3: Lock-aware note selection (bearer notes only for bearer sends/melts/consolidations)
 * - M4: HTLC parity (root-attested timestamp, positive/non-overflow locktime, persisted preimages,
 *   `verifyIncomingHtlc` using `verifyHtlcLocktimeMargin`)
 * - M6: Strict schema/version/network validation on `load()` & multi-input root agreement enforcement
 * - M8: Federation pinning (`expectedFederationId`, immutable guardian key pinning on sync,
 *   and `autoJoinFederation` defaults to `false` on `receive()`)
 */

import {
  MAX_SUBSEED_INDEX,
  computeContextSecret,
  computeHtlcDigest,
  computeHtlcSha256Digest,
  computeNotePrimitives,
  decodeEcashToken,
  decryptRecoveryHint,
  deriveEcashNoteSecret,
  deriveMintClaimKeypair,
  deriveSubSeedToken,
  deriveUserLockKeypair,
  encodeEcashToken,
  encodeLockDescriptor,
  encryptRecoveryHint,
  generateMnemonic,
  mnemonicToSeed,
  parseAddress,
  prepareAndProveMelt,
  prepareAndProveSwap,
  signMintClaim,
  verifyAndExtractSubtreePath,
  verifyFederationInfo,
  verifyMerklePath,
  verifyMerkleRootAttestation,
  verifyMintQuoteAttestation,
  verifyMintResponseAttestation,
  verifySwapResponseAttestation,
  type InputLockAuthInput,
  type ProveInputNote,
  type ProveOutputNote,
  type SubSeedInput,
} from '../crypto/index.js';
import { resolveSubSeedInput } from '../crypto/subseed-input.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/index.js';
import {
  AsyncMutex,
  DUST_FLOOR_GRAINS,
  TypedEventEmitter,
  randomBytes,
  randomHex,
  type NetworkId,
} from '../types/common.js';
import {
  DEFAULT_SOFT_BALANCE_CAP_GRAINS,
  LOCK_TAG_HTLC,
  LOCK_TAG_HTLC_SHA256,
  MAX_PREPARED_RECEIVE_SECRETS,
  federationSupportsLockTag,
  getSupportedLockTags,
  lockDescriptorTag,
  type DecodedToken,
  type EcashFederationBalance,
  type EcashNote,
  type FederationInfo,
  type HtlcHashType,
  type HtlcInvoice,
  type HtlcSecretRecord,
  type ImportPreparedReceiveOptions,
  type ImportPreparedReceiveResult,
  type LockDescriptor,
  type MeltQuote,
  type MeltResponse,
  type MeltSpeed,
  type MintOutputSpec,
  type MintQuote,
  type PendingMeltRecord,
  type PendingMintQuoteRecord,
  type PreparedFederationSnapshot,
  type PreparedReceiveBundle,
  type PreparedReceiveReceipt,
  type PreparedReceiveSecret,
  type ReceiveEcashResult,
  type SendEcashResult,
} from '../types/ecash.js';
import {
  AttestationError,
  InsufficientFundsError,
  MintApiError,
  NetworkError,
  ScrupleError,
} from '../types/errors.js';
import { ScrupleMintClient } from './mint-client.js';
import { deriveReceiveRequestId } from './prepared-receive.js';

export const BEARER_LOCK_HASH_HEX = '0'.repeat(64);
export const SUBTREE_BUCKET_SIZE = 1024;
export const MAX_SWAP_INPUTS = 4;
export const MAX_SWAP_OUTPUTS = 4;
export const CHECKSTATE_PADDING_MULTIPLE = 32;
export const RESTORE_PADDING_MULTIPLE = 64;
export const RESTORE_SAFETY_MARGIN = 16;
export const DEFAULT_RESTORE_GAP_LIMIT = 200;
export const MAX_REASONABLE_SWAP_FEE_GRAINS = 100_000n;
export const MIN_HTLC_LOCKTIME_MARGIN_SECS = 300n;
const MAX_NOTE_AMOUNT_EXCLUSIVE = 1n << 62n;
const SUBTREE_SYNC_MAX_ATTEMPTS = 4;
const MULTI_INPUT_ROOT_MAX_ATTEMPTS = 3;
const HEX_32_RE = /^[0-9a-fA-F]{64}$/;
const MAX_U32 = 0xffff_ffff;

/** Uniform Fisher-Yates shuffle using CSPRNG bytes for SIP-0002 §8.5 query privacy. */
function shuffleInPlace<T>(items: T[]): void {
  for (let i = items.length - 1; i > 0; i--) {
    const rand = randomBytes(4);
    const r = new DataView(rand.buffer, rand.byteOffset, 4).getUint32(0, false);
    const j = r % (i + 1);
    const tmp = items[i]!;
    items[i] = items[j]!;
    items[j] = tmp;
  }
}

export interface EcashWalletOptions {
  network: NetworkId;
  storage?: StorageAdapter;
  storageKey?: string;
  fetch?: typeof globalThis.fetch;
  timeoutMs?: number;
}

export interface EcashWalletEvents extends Record<string, unknown> {
  'federation:joined': FederationInfo;
  'mint:claimed': { federationId: string; quoteId: string; amountGrains: bigint };
  'ecash:sent': SendEcashResult;
  'ecash:received': ReceiveEcashResult;
  'melt:submitted': { federationId: string; quoteId: string; response: MeltResponse };
  'melt:settled': { federationId: string; quoteId: string; state: 'CONFIRMED' | 'REFUNDED' };
}

interface StoredFederationRecord {
  info: FederationInfo;
  gatewayUrls: string[];
  lastSyncedUnix: number;
  /** Strictly ML-DSA-65 root-attested monotonic epoch ID & timestamp (never raw `/v1/info`!). */
  attestedEpochId: number;
  attestedEpochTimestamp: number;
  /** Optional persisted per-federation soft balance cap in grains (defaults to DEFAULT_SOFT_BALANCE_CAP_GRAINS). */
  softBalanceCapGrains?: string;
}

interface PersistedEcashState {
  version: 1;
  network: NetworkId;
  masterSeedHex: string;
  /** SIP-0003: Present (>= 1) ONLY when this wallet was initialized from a one-way sub-seed. */
  subseedIndex?: number;
  federations: Record<string, StoredFederationRecord>;
  noteCounters: Record<string, number>;
  /**
   * SIP-0002 §3.6 bounded refillable prepared-receive counter reservations keyed by
   * `${federationId}:${treeId}` (at most `MAX_PREPARED_RECEIVE_SECRETS = 32` entries per key).
   */
  preparedReservations?: Record<string, number[]>;
  mintClaimCounters: Record<string, number>;
  notes: Array<Omit<EcashNote, 'amount'> & { amount: string }>;
  pendingMintQuotes: Array<Omit<PendingMintQuoteRecord, 'amountGrains'> & { amountGrains: string }>;
  pendingMelts: Array<{
    federationId: string;
    requestId: string;
    quoteId: string;
    address: string;
    payoutGrains: string;
    feeReserveGrains: string;
    feeGrains: string;
    refundMode: 'pathA' | 'pathB';
    inTreeId: number;
    outTreeId: number;
    inputNullifiers: string[];
    state: PendingMeltRecord['state'];
    changeNotes: Array<{
      amount: string;
      secretHex: string;
      noteIdHex: string;
      lockHashHex: string;
      hdCounter: number;
    }>;
    refundNote?: {
      amount: string;
      secretHex: string;
      noteIdHex: string;
      lockHashHex: string;
      hdCounter: number;
    };
    l1Txid?: string;
    createdAtUnix: number;
  }>;
  htlcSecrets?: Array<Omit<HtlcSecretRecord, 'amountGrains'> & { amountGrains: string }>;
}

/** Verify SIP-0002 §7.1 cross-federation HTLC locktime safety margin. */
export function verifyHtlcLocktimeMargin(
  aliceLocktime: bigint,
  fedAEpochTimestamp: bigint,
  fedBLocktimeSecs: bigint,
  minMarginSecs: bigint = MIN_HTLC_LOCKTIME_MARGIN_SECS,
): void {
  const requiredOffset =
    fedBLocktimeSecs + minMarginSecs > minMarginSecs
      ? fedBLocktimeSecs + minMarginSecs
      : minMarginSecs;
  const minLocktime = fedAEpochTimestamp + requiredOffset;
  if (aliceLocktime < minLocktime) {
    throw new ScrupleError(
      'HTLC_LOCKTIME_MARGIN',
      `HTLC locktime ${aliceLocktime} is too tight relative to epoch_timestamp ${fedAEpochTimestamp} (require >= ${minLocktime})`,
    );
  }
}

function validatePersistedEcashState(
  raw: unknown,
  expectedNetwork: NetworkId,
): PersistedEcashState {
  if (!raw || typeof raw !== 'object') {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Stored eCash wallet state is not an object');
  }
  const s = raw as Record<string, unknown>;
  if (s.version !== 1) {
    throw new ScrupleError(
      'INVALID_WALLET_STATE',
      `Unsupported eCash wallet state version: ${String(s.version)}`,
    );
  }
  if (s.network !== expectedNetwork) {
    throw new ScrupleError(
      'NETWORK_MISMATCH',
      `Stored eCash wallet network "${String(s.network)}" does not match expected "${expectedNetwork}"`,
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
    if (/^0{128}$/.test(s.masterSeedHex)) {
      throw new ScrupleError('INVALID_WALLET_STATE', 'Sub-seed wallet cannot use an all-zero seed');
    }
  }
  if (!s.federations || typeof s.federations !== 'object' || !Array.isArray(s.notes)) {
    throw new ScrupleError('INVALID_WALLET_STATE', 'Malformed stored eCash wallet structure');
  }
  if (s.preparedReservations !== undefined) {
    if (!s.preparedReservations || typeof s.preparedReservations !== 'object') {
      throw new ScrupleError('INVALID_WALLET_STATE', 'Malformed preparedReservations map');
    }
    for (const counters of Object.values(s.preparedReservations as Record<string, unknown>)) {
      if (
        !Array.isArray(counters) ||
        counters.length > MAX_PREPARED_RECEIVE_SECRETS ||
        !counters.every(
          (c) => typeof c === 'number' && Number.isInteger(c) && c >= 0 && c <= 0xffff_ffff,
        )
      ) {
        throw new ScrupleError(
          'INVALID_WALLET_STATE',
          'Invalid preparedReservations entry in stored eCash wallet state',
        );
      }
    }
  }
  return s as unknown as PersistedEcashState;
}

/** Honest-intersection quorum size `N - M + 1` (at least 1 honest guardian in any BFT set). */
function readQuorumSize(info: FederationInfo): number {
  return Math.max(1, info.custody.guardians_total - info.custody.threshold + 1);
}

export class EcashWallet extends TypedEventEmitter<EcashWalletEvents> {
  readonly network: NetworkId;

  private readonly storage: StorageAdapter;
  private readonly storageKey: string;
  private readonly fetchImpl?: typeof globalThis.fetch;
  private readonly timeoutMs?: number;
  private readonly mutex = new AsyncMutex();

  private readonly masterSeedHex: string;
  private readonly subseedIndex?: number;
  private federations = new Map<string, StoredFederationRecord>();
  private noteCounters = new Map<string, number>();
  private preparedReservations = new Map<string, number[]>();
  private mintClaimCounters = new Map<string, number>();
  private notes: EcashNote[] = [];
  private pendingMintQuotes = new Map<string, PendingMintQuoteRecord>();
  private pendingMelts = new Map<string, PendingMeltRecord>();
  private htlcSecrets = new Map<string, HtlcSecretRecord>();
  private cachedUserLockKeypair: { pubkeyHex: string; secretKeyHex: string } | null = null;

  private constructor(state: PersistedEcashState, options: EcashWalletOptions) {
    super();
    this.network = options.network;
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.storageKey = options.storageKey ?? `ecash:${options.network}`;
    this.fetchImpl = options.fetch;
    this.timeoutMs = options.timeoutMs;
    this.masterSeedHex = state.masterSeedHex.toLowerCase();
    this.subseedIndex = state.subseedIndex;

    for (const [fedId, rec] of Object.entries(state.federations)) {
      this.federations.set(fedId.toLowerCase(), {
        ...rec,
        attestedEpochId: rec.attestedEpochId ?? 0,
        attestedEpochTimestamp: rec.attestedEpochTimestamp ?? 0,
      });
    }
    for (const [k, v] of Object.entries(state.noteCounters ?? {})) {
      this.noteCounters.set(k, v);
    }
    for (const [k, v] of Object.entries(state.preparedReservations ?? {})) {
      this.preparedReservations.set(
        k.toLowerCase(),
        [...new Set(v)].sort((a, b) => a - b),
      );
    }
    for (const [k, v] of Object.entries(state.mintClaimCounters ?? {})) {
      this.mintClaimCounters.set(k, v);
    }
    this.notes = (state.notes ?? []).map((n) => ({ ...n, amount: BigInt(n.amount) }));
    for (const q of state.pendingMintQuotes ?? []) {
      this.pendingMintQuotes.set(q.quoteId, { ...q, amountGrains: BigInt(q.amountGrains) });
    }
    for (const m of state.pendingMelts ?? []) {
      this.pendingMelts.set(m.quoteId, {
        ...m,
        refundMode: m.refundMode ?? (m.refundNote ? 'pathB' : 'pathA'),
        payoutGrains: BigInt(m.payoutGrains),
        feeReserveGrains: BigInt(m.feeReserveGrains),
        feeGrains: BigInt(m.feeGrains),
        changeNotes: m.changeNotes.map((c) => ({ ...c, amount: BigInt(c.amount) })),
        refundNote: m.refundNote
          ? { ...m.refundNote, amount: BigInt(m.refundNote.amount) }
          : undefined,
      });
    }
    for (const h of state.htlcSecrets ?? []) {
      this.htlcSecrets.set(h.htlcDigestHex.toLowerCase(), {
        ...h,
        amountGrains: BigInt(h.amountGrains),
      });
    }
  }

  static async create(
    options: EcashWalletOptions,
  ): Promise<{ wallet: EcashWallet; mnemonic: string }> {
    const mnemonic = await generateMnemonic();
    const wallet = await EcashWallet.fromMnemonic(mnemonic, options);
    return { wallet, mnemonic };
  }

  static async fromMnemonic(mnemonic: string, options: EcashWalletOptions): Promise<EcashWallet> {
    const { masterSeedHex } = await mnemonicToSeed(mnemonic);
    return EcashWallet.fromMasterSeed(masterSeedHex, options);
  }

  static async fromMasterSeed(
    masterSeedHex: string,
    options: EcashWalletOptions,
  ): Promise<EcashWallet> {
    if (typeof masterSeedHex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(masterSeedHex)) {
      throw new ScrupleError(
        'INVALID_SEED',
        'Invalid masterSeedHex: expected 64-byte hex string (128 hex chars)',
      );
    }
    const state: PersistedEcashState = {
      version: 1,
      network: options.network,
      masterSeedHex,
      federations: {},
      noteCounters: {},
      mintClaimCounters: {},
      notes: [],
      pendingMintQuotes: [],
      pendingMelts: [],
      htlcSecrets: [],
    };
    const wallet = new EcashWallet(state, options);
    await wallet.save();
    return wallet;
  }

  /**
   * Create or restore an isolated SIP-0003 eCash sub-wallet from a checksummed `xslsubA...`
   * envelope (or a verified `DecodedSubSeed`).
   *
   * All SIP-0002 derivations (`scruple-ecash-secret-v1`, `scruple-ecash-mint-claim-hd-v1`, and
   * lock keys) use `sub_seed_64` starting at counter `0`. Sub-seed wallets never persist a master
   * mnemonic and refuse deriving nested sub-seeds.
   */
  static async fromSubSeed(
    subSeed: SubSeedInput,
    options: EcashWalletOptions,
  ): Promise<EcashWallet> {
    const decoded = await resolveSubSeedInput(subSeed);
    const state: PersistedEcashState = {
      version: 1,
      network: options.network,
      masterSeedHex: decoded.subSeedHex,
      subseedIndex: decoded.subseedIndex,
      federations: {},
      noteCounters: {},
      mintClaimCounters: {},
      notes: [],
      pendingMintQuotes: [],
      pendingMelts: [],
      htlcSecrets: [],
    };
    const wallet = new EcashWallet(state, options);
    await wallet.save();
    return wallet;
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
   * Strictly refused on sub-seed wallets (`SUBSEED_DERIVATION_FORBIDDEN`) to prevent nested
   * sub-seed chains.
   */
  async deriveSubSeedToken(subseedIndex: number): Promise<string> {
    if (this.subseedIndex !== undefined) {
      throw new ScrupleError(
        'SUBSEED_DERIVATION_FORBIDDEN',
        'Cannot derive nested sub-seeds from a sub-seed wallet',
      );
    }
    return deriveSubSeedToken(this.masterSeedHex, subseedIndex);
  }

  static async load(options: EcashWalletOptions): Promise<EcashWallet | null> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const storageKey = options.storageKey ?? `ecash:${options.network}`;
    const raw = await storage.get(storageKey);
    if (!raw) return null;
    const state = validatePersistedEcashState(JSON.parse(raw) as unknown, options.network);
    return new EcashWallet(state, options);
  }

  async getLockPubkeyHex(): Promise<string> {
    const kp = await this.getUserLockKeypair();
    return kp.pubkeyHex;
  }

  private async getUserLockKeypair(): Promise<{ pubkeyHex: string; secretKeyHex: string }> {
    if (!this.cachedUserLockKeypair) {
      const derived = await deriveUserLockKeypair(this.masterSeedHex);
      this.cachedUserLockKeypair = {
        pubkeyHex: derived.pubkeyHex,
        secretKeyHex: derived.secretKeyHex,
      };
    }
    return this.cachedUserLockKeypair;
  }

  private makeClient(urls: string[]): ScrupleMintClient {
    return new ScrupleMintClient({
      urls,
      fetch: this.fetchImpl,
      timeoutMs: this.timeoutMs,
    });
  }

  private requireFederation(federationId: string): StoredFederationRecord {
    const rec = this.federations.get(federationId.toLowerCase());
    if (!rec) {
      throw new ScrupleError(
        'FEDERATION_NOT_JOINED',
        `Federation ${federationId} has not been joined. Call joinFederation(gatewayUrl) first.`,
      );
    }
    return rec;
  }

  private getClientForFederation(federationId: string): ScrupleMintClient {
    const rec = this.requireFederation(federationId);
    return this.makeClient(rec.gatewayUrls);
  }

  private advanceAttestedEpoch(
    rec: StoredFederationRecord,
    epochId: number,
    epochTimestamp: number,
  ): void {
    if (epochId > rec.attestedEpochId) rec.attestedEpochId = epochId;
    if (epochTimestamp > rec.attestedEpochTimestamp) rec.attestedEpochTimestamp = epochTimestamp;
  }

  // ---- Federation Management (M8 Pinning + Root-Attested Join) ----

  /**
   * Join a SIP-0002 federation by gateway URL.
   *
   * Security guarantees:
   * - Verifies `3M > 2N` quorum safety, deterministic `federation_id`, network match, ML-DSA-65
   *   guardian keys, and swap fee ceiling.
   * - M8: Supports optional `expectedFederationId` pinning (recommended for production wallets).
   * - Fetches and cryptographically verifies the active Merkle root's ML-DSA-65 quorum attestation
   *   before accepting the federation (establishing a root-attested `attestedEpochTimestamp`).
   */
  async joinFederation(
    gatewayUrl: string,
    options?: { expectedFederationId?: string; softBalanceCapGrains?: bigint },
  ): Promise<FederationInfo> {
    return this.mutex.run(async () => {
      if (options?.softBalanceCapGrains !== undefined && options.softBalanceCapGrains < 0n) {
        throw new ScrupleError('INVALID_AMOUNT', 'softBalanceCapGrains must be >= 0');
      }
      const client = this.makeClient([gatewayUrl]);
      const info = await client.getInfo();
      if (
        options?.expectedFederationId &&
        info.federation_id.toLowerCase() !== options.expectedFederationId.toLowerCase()
      ) {
        throw new AttestationError(
          `Federation ID mismatch: expected pinned ${options.expectedFederationId}, gateway advertised ${info.federation_id}`,
        );
      }

      await this.validateAndStoreFederation(info, gatewayUrl, options?.softBalanceCapGrains);
      const fedId = info.federation_id.toLowerCase();
      const rec = this.requireFederation(fedId);

      // Verify active Merkle root attestation immediately so we never trust unverified /v1/info timestamps!
      const fedClient = this.makeClient(rec.gatewayUrls);
      const effectiveInfo =
        rec.gatewayUrls.length > 1
          ? await fedClient.getInfoQuorum(readQuorumSize(info))
          : info;
      if (effectiveInfo !== info) {
        if (effectiveInfo.federation_id.toLowerCase() !== fedId) {
          throw new AttestationError(
            `Quorum /v1/info returned mismatched federation_id ${effectiveInfo.federation_id} (expected ${fedId})`,
          );
        }
        await this.validateAndStoreFederation(effectiveInfo, gatewayUrl);
      }
      const verifiedRec = this.requireFederation(fedId);
      const rootResp = await fedClient.getMerkleRoot(effectiveInfo.trees.active_tree_id);
      await verifyMerkleRootAttestation(effectiveInfo, rootResp, {
        minEpochId: verifiedRec.attestedEpochId,
        minEpochTimestamp: verifiedRec.attestedEpochTimestamp,
      });
      this.advanceAttestedEpoch(verifiedRec, rootResp.epoch_id, rootResp.epoch_timestamp);

      await this.save();
      this.emit('federation:joined', effectiveInfo);
      return effectiveInfo;
    });
  }

  /** Refresh federation metadata (via multi-guardian quorum when available) and verify its active Merkle root ML-DSA-65 attestation. */
  async syncFederation(federationId: string): Promise<FederationInfo> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const info = await client.getInfoQuorum(readQuorumSize(rec.info));
      if (info.federation_id.toLowerCase() !== federationId.toLowerCase()) {
        throw new AttestationError(
          `Gateway returned mismatched federation_id ${info.federation_id} (expected ${federationId})`,
        );
      }
      await this.validateAndStoreFederation(info, rec.gatewayUrls[0]!);
      const updated = this.requireFederation(federationId);
      const rootResp = await client.getMerkleRoot(info.trees.active_tree_id);
      await verifyMerkleRootAttestation(info, rootResp, {
        minEpochId: updated.attestedEpochId,
        minEpochTimestamp: updated.attestedEpochTimestamp,
      });
      this.advanceAttestedEpoch(updated, rootResp.epoch_id, rootResp.epoch_timestamp);
      await this.save();
      return info;
    });
  }

  /**
   * Return whether the joined federation advertises support for conditional lock wire `tag`
   * (`LOCK_TAG_P2PK = 0x01`, `LOCK_TAG_HTLC = 0x02`, `LOCK_TAG_HTLC_SHA256 = 0x03`).
   */
  supportsLockTag(federationId: string, tag: number): boolean {
    const rec = this.requireFederation(federationId);
    return federationSupportsLockTag(rec.info, tag);
  }

  private assertFederationSupportsLockTag(
    federationId: string,
    info: FederationInfo,
    tag: number,
    action: string = 'refusing to lock funds',
  ): void {
    if (!federationSupportsLockTag(info, tag)) {
      const supported = getSupportedLockTags(info);
      throw new ScrupleError(
        'UNSUPPORTED_LOCK_TAG',
        `Federation ${federationId} does not advertise support for lock tag 0x${tag.toString(16).padStart(2, '0')} (supported: [${supported.join(', ')}]); ${action}`,
      );
    }
  }

  /** Get the configured per-federation soft balance cap in grains (default: 100 XSL). */
  getSoftBalanceCap(federationId: string): bigint {
    const rec = this.requireFederation(federationId);
    return rec.softBalanceCapGrains !== undefined
      ? BigInt(rec.softBalanceCapGrains)
      : DEFAULT_SOFT_BALANCE_CAP_GRAINS;
  }

  /** Set the per-federation soft balance cap in grains and persist atomically. */
  async setSoftBalanceCap(federationId: string, capGrains: bigint): Promise<void> {
    if (capGrains < 0n) {
      throw new ScrupleError('INVALID_AMOUNT', 'softBalanceCapGrains must be >= 0');
    }
    await this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      rec.softBalanceCapGrains = capGrains.toString();
      await this.save();
    });
  }

  private async validateAndStoreFederation(
    info: FederationInfo,
    seedUrl: string,
    softBalanceCapGrains?: bigint,
  ): Promise<void> {
    if (info.network !== this.network) {
      throw new AttestationError(
        `Federation network "${info.network}" does not match wallet network "${this.network}"`,
      );
    }
    if (BigInt(info.fees.swap_fee_grains) > MAX_REASONABLE_SWAP_FEE_GRAINS) {
      throw new AttestationError(
        `Federation swap_fee_grains (${info.fees.swap_fee_grains}) exceeds safety ceiling (${MAX_REASONABLE_SWAP_FEE_GRAINS})`,
      );
    }
    await verifyFederationInfo(info);

    const fedId = info.federation_id.toLowerCase();
    const existing = this.federations.get(fedId);

    // M8: Pin immutable federation custody/guardian keys once joined!
    if (existing) {
      if (
        existing.info.custody.threshold !== info.custody.threshold ||
        existing.info.custody.guardians_total !== info.custody.guardians_total ||
        existing.info.suite_id !== info.suite_id
      ) {
        throw new AttestationError('Pinned federation quorum parameters changed unexpectedly');
      }
      const oldKeys = existing.info.custody.guardians
        .map((g) => `${g.guardian_id}:${g.mldsa65_pk}:${g.cold_master_pk}:${g.hot_master_pk}`)
        .sort()
        .join('|');
      const newKeys = info.custody.guardians
        .map((g) => `${g.guardian_id}:${g.mldsa65_pk}:${g.cold_master_pk}:${g.hot_master_pk}`)
        .sort()
        .join('|');
      if (oldKeys !== newKeys) {
        throw new AttestationError('Pinned federation guardian key set changed unexpectedly');
      }
    }

    const guardianUrls = info.custody.guardians
      .map((g) => g.url)
      .filter((u) => typeof u === 'string' && u.length > 0);
    const urls = [
      ...new Set([
        seedUrl.replace(/\/+$/, ''),
        ...guardianUrls.map((u) => u.replace(/\/+$/, '')),
      ]),
    ];

    this.federations.set(fedId, {
      info,
      gatewayUrls: urls,
      lastSyncedUnix: Math.floor(Date.now() / 1000),
      // M4: NEVER seed attestedEpochTimestamp from unverified `/v1/info`!
      attestedEpochId: existing?.attestedEpochId ?? 0,
      attestedEpochTimestamp: existing?.attestedEpochTimestamp ?? 0,
      softBalanceCapGrains:
        softBalanceCapGrains !== undefined
          ? softBalanceCapGrains.toString()
          : existing?.softBalanceCapGrains,
    });
  }

  listFederations(): FederationInfo[] {
    return [...this.federations.values()].map((r) => r.info);
  }

  listNotes(federationId?: string): EcashNote[] {
    if (!federationId) return [...this.notes];
    const key = federationId.toLowerCase();
    return this.notes.filter((n) => n.federationId.toLowerCase() === key);
  }

  getBalances(): EcashFederationBalance[] {
    const out: EcashFederationBalance[] = [];
    for (const [fedId, rec] of this.federations.entries()) {
      let unspentGrains = 0n;
      let pendingSendGrains = 0n;
      let pendingMeltGrains = 0n;
      let unspentNoteCount = 0;
      let retiredTreeGrains = 0n;
      let retiredTreeNoteCount = 0;

      for (const n of this.notes) {
        if (n.federationId.toLowerCase() !== fedId) continue;
        if (n.state === 'UNSPENT') {
          unspentGrains += n.amount;
          unspentNoteCount++;
          if (n.treeId !== rec.info.trees.active_tree_id) {
            retiredTreeGrains += n.amount;
            retiredTreeNoteCount++;
          }
        } else if (n.state === 'PENDING_SEND') {
          pendingSendGrains += n.amount;
        } else if (n.state === 'PENDING_MELT') {
          pendingMeltGrains += n.amount;
        }
      }

      out.push({
        federationId: fedId,
        network: rec.info.network,
        gatewayUrls: [...rec.gatewayUrls],
        unspentGrains,
        pendingSendGrains,
        pendingMeltGrains,
        unspentNoteCount,
        retiredTreeGrains,
        retiredTreeNoteCount,
      });
    }
    return out;
  }

  getBalance(federationId?: string): bigint {
    const target = federationId?.toLowerCase();
    let total = 0n;
    for (const n of this.notes) {
      if (n.state !== 'UNSPENT') continue;
      if (target && n.federationId.toLowerCase() !== target) continue;
      total += n.amount;
    }
    return total;
  }

  // ---- Privacy-Preserving Subtree Sync & Mandatory Output Inclusion Verification (C1, H3, M6) ----

  private async fetchVerifiedPath(
    federationId: string,
    treeId: number,
    leafIndex: number,
    commitmentHex: string,
  ): Promise<{
    anchorRootHex: string;
    siblingsHex: string[];
    epochId: number;
    epochTimestamp: number;
  }> {
    const rec = this.requireFederation(federationId);
    const client = this.makeClient(rec.gatewayUrls);
    const bucketIndex = Math.floor(leafIndex / SUBTREE_BUCKET_SIZE);

    for (let attempt = 0; attempt < SUBTREE_SYNC_MAX_ATTEMPTS; attempt++) {
      const rootResp = await client.getMerkleRoot(treeId);
      await verifyMerkleRootAttestation(rec.info, rootResp, {
        minEpochId: rec.attestedEpochId,
        minEpochTimestamp: rec.attestedEpochTimestamp,
      });

      try {
        const subtree = await client.getMerkleSubtree(treeId, bucketIndex);
        if (subtree.anchor_root !== rootResp.anchor_root) {
          continue;
        }
        const siblingsHex = await verifyAndExtractSubtreePath(
          rec.info,
          subtree,
          rootResp,
          leafIndex,
          commitmentHex,
          {
            minEpochId: rec.attestedEpochId,
            minEpochTimestamp: rec.attestedEpochTimestamp,
          },
        );
        this.advanceAttestedEpoch(rec, rootResp.epoch_id, rootResp.epoch_timestamp);
        return {
          anchorRootHex: rootResp.anchor_root,
          siblingsHex,
          epochId: rootResp.epoch_id,
          epochTimestamp: rootResp.epoch_timestamp,
        };
      } catch (err) {
        if (attempt === SUBTREE_SYNC_MAX_ATTEMPTS - 1) {
          const pathResp = await client.getMerklePath(treeId, leafIndex);
          if (pathResp.anchor_root !== rootResp.anchor_root) {
            throw err;
          }
          const valid = await verifyMerklePath(
            pathResp.siblings,
            commitmentHex,
            leafIndex,
            rootResp.anchor_root,
          );
          if (!valid) {
            throw new AttestationError('Merkle path fallback failed inclusion check');
          }
          this.advanceAttestedEpoch(rec, rootResp.epoch_id, rootResp.epoch_timestamp);
          return {
            anchorRootHex: rootResp.anchor_root,
            siblingsHex: pathResp.siblings,
            epochId: rootResp.epoch_id,
            epochTimestamp: rootResp.epoch_timestamp,
          };
        }
      }
    }

    throw new AttestationError(
      `Failed to synchronize verified Merkle subtree for tree ${treeId} leaf ${leafIndex}`,
    );
  }

  /**
   * M6: Fetch verified Merkle paths for multiple inputs and guarantee ALL inputs share the
   * EXACT SAME ML-DSA-65 attested `anchorRootHex` before STARK proving!
   */
  private async fetchConsistentInputPaths(
    federationId: string,
    treeId: number,
    inputs: Array<{ leafIndex: number; commitmentHex: string }>,
  ): Promise<{ anchorRootHex: string; siblingsList: string[][] }> {
    for (let attempt = 0; attempt < MULTI_INPUT_ROOT_MAX_ATTEMPTS; attempt++) {
      const paths = await Promise.all(
        inputs.map((inp) =>
          this.fetchVerifiedPath(federationId, treeId, inp.leafIndex, inp.commitmentHex),
        ),
      );
      const anchorRootHex = paths[0]!.anchorRootHex;
      if (paths.every((p) => p.anchorRootHex === anchorRootHex)) {
        return {
          anchorRootHex,
          siblingsList: paths.map((p) => p.siblingsHex),
        };
      }
    }
    throw new AttestationError(
      `Input Merkle paths failed to converge to a single attested anchor_root after ${MULTI_INPUT_ROOT_MAX_ATTEMPTS} attempts`,
    );
  }

  /**
   * C1: Cryptographically verify that EVERY newly created output leaf is actually committed
   * in the federation's Merkle tree at its claimed `leafIndex` under an ML-DSA-65 quorum-attested
   * root before accepting or persisting the note!
   */
  private async verifyOutputLeafInclusions(
    federationId: string,
    treeId: number,
    outputs: Array<{ leafIndex: number; commitmentHex: string }>,
  ): Promise<void> {
    for (const out of outputs) {
      await this.fetchVerifiedPath(federationId, treeId, out.leafIndex, out.commitmentHex);
    }
  }

  // ---- Durable Counter Helpers (M2) ----

  private async allocateNoteCounter(federationId: string, treeId: number): Promise<number> {
    const key = `${federationId.toLowerCase()}:${treeId}`;
    const reserved = new Set(this.preparedReservations.get(key) ?? []);
    let cur = this.noteCounters.get(key) ?? 0;
    while (reserved.has(cur)) {
      cur++;
    }
    this.noteCounters.set(key, cur + 1);
    await this.save(); // M2: Durably reserve HD counter BEFORE network broadcast!
    return cur;
  }

  // ---- SIP-0002 §3.6 Prepared Receive Secrets (Seedless Bearer Swap-on-Receipt) ----

  /** Return the currently reserved unused prepared-receive counters for `(federationId, treeId)`. */
  listPreparedReservations(federationId: string, treeId?: number): number[] {
    const rec = this.requireFederation(federationId);
    const targetTree = treeId ?? rec.info.trees.active_tree_id;
    const key = `${federationId.toLowerCase()}:${targetTree}`;
    return [...(this.preparedReservations.get(key) ?? [])];
  }

  /**
   * Prepare or refill a bounded pool (`1 <= targetCount <= MAX_PREPARED_RECEIVE_SECRETS = 32`) of
   * single-use receive secrets for `(federationId, active_tree_id)` along with a pinned verified
   * federation trust snapshot (SIP-0002 §3.6).
   *
   * **Refill-without-gap-explosion guarantee:** Existing unused reservations for
   * `(federationId, active_tree_id)` are retained and returned across lock/unlock cycles, allocating
   * ONLY `max(0, targetCount - existing.length)` fresh counters so repeated unlocks never create
   * counter gaps that break `/v1/restore` (`DEFAULT_RESTORE_GAP_LIMIT = 200`).
   *
   * **Threat-model disclosure (SIP-0002 §3.6 / §8.6):** Compromising the returned bundle never
   * exposes `master_seed_64`, other HD counters, P2PK/HTLC SQIsign keys, or mint-claim keys,
   * **but each prepared `secretHex` remains the full bearer spend secret of any note received into
   * it even after verified import into this wallet** until that note is later spent or rotated.
   */
  async prepareReceiveSecrets(
    federationId: string,
    targetCount: number,
    options?: { softBalanceCapGrains?: bigint },
  ): Promise<PreparedReceiveBundle> {
    return this.mutex.run(async () => {
      if (
        typeof targetCount !== 'number' ||
        !Number.isInteger(targetCount) ||
        targetCount < 1 ||
        targetCount > MAX_PREPARED_RECEIVE_SECRETS
      ) {
        throw new ScrupleError(
          'INVALID_PREPARED_COUNT',
          `targetCount must be an integer in 1..${MAX_PREPARED_RECEIVE_SECRETS}`,
        );
      }
      if (options?.softBalanceCapGrains !== undefined && options.softBalanceCapGrains < 0n) {
        throw new ScrupleError('INVALID_AMOUNT', 'softBalanceCapGrains must be >= 0');
      }

      const rec = this.requireFederation(federationId);
      const fedId = federationId.toLowerCase();
      const treeId = rec.info.trees.active_tree_id;
      const key = `${fedId}:${treeId}`;

      const reserved = [...(this.preparedReservations.get(key) ?? [])].sort((a, b) => a - b);
      let mutated = false;
      if (reserved.length < targetCount) {
        const reservedSet = new Set(reserved);
        let nextCounter = this.noteCounters.get(key) ?? 0;
        while (reserved.length < targetCount) {
          while (reservedSet.has(nextCounter)) {
            nextCounter++;
          }
          if (nextCounter > 0xffff_ffff) {
            throw new ScrupleError('COUNTER_OVERFLOW', 'eCash HD note counter u32 overflow');
          }
          reserved.push(nextCounter);
          reservedSet.add(nextCounter);
          nextCounter++;
        }
        reserved.sort((a, b) => a - b);
        this.noteCounters.set(key, nextCounter);
        this.preparedReservations.set(key, reserved);
        mutated = true;
      }

      if (mutated) {
        await this.save();
      }

      const selectedCounters = reserved.slice(0, targetCount);
      const secrets: PreparedReceiveSecret[] = [];
      for (const counter of selectedCounters) {
        const derived = await deriveEcashNoteSecret(this.masterSeedHex, fedId, treeId, counter);
        secrets.push({
          federationId: fedId,
          treeId,
          counter,
          secretHex: derived.secretHex,
        });
      }

      const softBalanceCapGrains =
        options?.softBalanceCapGrains !== undefined
          ? options.softBalanceCapGrains
          : this.getSoftBalanceCap(fedId);
      const federation: PreparedFederationSnapshot = {
        info: structuredClone(rec.info),
        guardianUrls: [...rec.gatewayUrls],
        lastAttestedEpochId: rec.attestedEpochId,
        lastAttestedEpochTimestamp: rec.attestedEpochTimestamp,
        softBalanceCapGrains,
        currentUnspentGrains: this.getBalance(fedId),
      };

      return {
        version: 1,
        federation,
        secrets,
      };
    });
  }

  /**
   * Cryptographically verify and import a `PreparedReceiveReceipt` produced while this wallet was
   * locked (SIP-0002 §3.6 #6).
   *
   * Verification steps enforced atomically before mutating state:
   * 1. Re-derive expected `secret` from `this.masterSeedHex` via `deriveEcashNoteSecret(fedId, treeId, counter)`
   *    and strictly reject any mismatch.
   * 2. Re-compute and verify `noteId`, `commitment`, and `nullifier` from the verified secret.
   * 3. Verify M-of-N ML-DSA-65 attestations on BOTH `receipt.swapResponse` (bound to deterministic
   *    `deriveReceiveRequestId(nf0, noteId)`) AND `receipt.attestedRoot`, and verify the depth-28
   *    BLAKE3 Merkle inclusion path against `receipt.attestedRoot.anchor_root` (optionally also
   *    cross-checking live guardians when `options.verifyOnline === true`).
   * 4. Monotonically advance `noteCounters[fedId:treeId] >= counter + 1`, retire `counter` from the
   *    prepared reservation pool, advance attested epochs strictly from verified ML-DSA-65 responses,
   *    reconcile any matching local non-spent input nullifiers ONLY after quorum-agreed padded
   *    `/v1/checkstate` confirms `SPENT` or `PRUNED` (never trusting unauthenticated
   *    `receipt.inputNullifiers`, skipping local spent mutation entirely when
   *    `options.verifyOnline === false`, and tolerating offline/unreachable guardians during this
   *    auxiliary check by still crediting the verified received note while leaving matching local
   *    notes untouched for later `EcashWallet.recoverPending()` reconciliation), and deduplicate
   *    cleanly.
   *
   * **Threat-model disclosure (SIP-0002 §3.6 / §8.6):** The imported note's `secretHex` originated
   * in the prepared-receive store and remains its full bearer spend secret until the note is later
   * spent or rotated to a fresh unlocked counter.
   */
  async importPreparedReceive(
    receipt: PreparedReceiveReceipt,
    options?: ImportPreparedReceiveOptions,
  ): Promise<ImportPreparedReceiveResult> {
    return this.mutex.run(async () => {
      if (!receipt || typeof receipt !== 'object' || receipt.version !== 1) {
        throw new ScrupleError(
          'INVALID_PREPARED_RECEIPT',
          'PreparedReceiveReceipt must be a version 1 object',
        );
      }
      if (
        !Number.isInteger(receipt.counter) ||
        receipt.counter < 0 ||
        receipt.counter > MAX_U32
      ) {
        throw new ScrupleError('INVALID_PREPARED_RECEIPT', 'Invalid receipt counter');
      }
      if (
        !Number.isInteger(receipt.inTreeId) ||
        receipt.inTreeId < 0 ||
        receipt.inTreeId > MAX_U32
      ) {
        throw new ScrupleError('INVALID_PREPARED_RECEIPT', 'Invalid receipt inTreeId');
      }
      if (
        !Array.isArray(receipt.inputNullifiers) ||
        receipt.inputNullifiers.length === 0 ||
        !receipt.inputNullifiers.every((nf) => typeof nf === 'string' && HEX_32_RE.test(nf))
      ) {
        throw new ScrupleError(
          'INVALID_PREPARED_RECEIPT',
          'PreparedReceiveReceipt missing valid 32-byte hex inputNullifiers',
        );
      }

      const fedId = receipt.federationId.toLowerCase();
      const rec = this.requireFederation(fedId);
      const rNote = receipt.note;
      if (
        !rNote ||
        rNote.federationId.toLowerCase() !== fedId ||
        rNote.lockHashHex.toLowerCase() !== BEARER_LOCK_HASH_HEX ||
        typeof rNote.amount !== 'bigint' ||
        rNote.amount <= 0n ||
        rNote.amount >= MAX_NOTE_AMOUNT_EXCLUSIVE ||
        (rNote.hdCounter !== undefined && rNote.hdCounter !== receipt.counter)
      ) {
        throw new ScrupleError(
          'INVALID_PREPARED_RECEIPT',
          'PreparedReceiveReceipt note metadata does not match receipt federation/counter/bearer lock',
        );
      }

      // 1. Re-derive expected secret from wallet seed and strictly reject any mismatch!
      const expected = await deriveEcashNoteSecret(
        this.masterSeedHex,
        fedId,
        rNote.treeId,
        receipt.counter,
      );
      if (
        expected.secretHex.toLowerCase() !== rNote.secretHex.toLowerCase() ||
        expected.noteIdHex.toLowerCase() !== rNote.noteIdHex.toLowerCase()
      ) {
        throw new AttestationError(
          'Prepared receive receipt secret does not match wallet HD derivation for (federationId, treeId, counter)',
        );
      }

      // 2. Re-compute and verify note primitives (noteId, commitment, nullifier).
      const prim = await computeNotePrimitives({
        federationId: fedId,
        treeId: rNote.treeId,
        amountGrains: rNote.amount,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        secretHex: expected.secretHex,
      });
      if (
        prim.noteIdHex.toLowerCase() !== rNote.noteIdHex.toLowerCase() ||
        prim.commitmentHex.toLowerCase() !== rNote.commitmentHex.toLowerCase() ||
        prim.nullifierHex.toLowerCase() !== rNote.nullifierHex.toLowerCase()
      ) {
        throw new AttestationError(
          'Prepared receive receipt note primitives failed cryptographic verification',
        );
      }

      // 3. Verify M-of-N ML-DSA-65 swap response + attested root + depth-28 Merkle inclusion proof!
      const expectedRequestId = await deriveReceiveRequestId(
        receipt.inputNullifiers[0]!,
        prim.noteIdHex,
      );
      if (receipt.swapResponse.request_id !== expectedRequestId) {
        throw new AttestationError(
          'Prepared receive receipt swapResponse.request_id does not match deterministic receive request_id',
        );
      }
      if (receipt.swapResponse.leaf_indices[0] !== rNote.leafIndex) {
        throw new AttestationError(
          'Prepared receive receipt note leafIndex does not match SwapResponse leaf_indices[0]',
        );
      }
      await verifySwapResponseAttestation(
        rec.info,
        receipt.swapResponse,
        1,
        expectedRequestId,
        rNote.treeId,
      );

      if (
        !receipt.attestedRoot ||
        receipt.attestedRoot.tree_id !== rNote.treeId ||
        receipt.attestedRoot.leaf_count <= rNote.leafIndex ||
        receipt.attestedRoot.anchor_root.toLowerCase() !== receipt.anchorRootHex.toLowerCase()
      ) {
        throw new AttestationError(
          'Prepared receive receipt attestedRoot does not match receipt anchorRootHex/treeId',
        );
      }
      await verifyMerkleRootAttestation(rec.info, receipt.attestedRoot);

      const merkleValid = await verifyMerklePath(
        receipt.merkleSiblingsHex,
        prim.commitmentHex,
        rNote.leafIndex,
        receipt.attestedRoot.anchor_root,
      );
      if (!merkleValid) {
        throw new AttestationError(
          'Prepared receive receipt Merkle inclusion proof failed verification against attestedRoot',
        );
      }

      if (options?.verifyOnline === true) {
        await this.verifyOutputLeafInclusions(fedId, rNote.treeId, [
          { leafIndex: rNote.leafIndex, commitmentHex: prim.commitmentHex },
        ]);
      }

      // 4. Verify any local notes matching unauthenticated `receipt.inputNullifiers` BEFORE mutating
      //    wallet state! Guardian ML-DSA-65 signatures do NOT cover `inputNullifiers` or
      //    `swapResponse.request_id`, so we NEVER mark a local note SPENT without quorum-agreed
      //    padded `/v1/checkstate` confirming `SPENT` or `PRUNED` (0 network calls when no local
      //    note matches, and no mutation at all when `options?.verifyOnline === false`). If the
      //    federation is offline/unreachable during this auxiliary check (matching Rust
      //    `scruple-mint`), still credit the ML-DSA-65 + Merkle-verified received note cleanly and
      //    leave matching local notes untouched (`UNSPENT`) for later `EcashWallet.recoverPending()`
      //    reconciliation.
      const claimedInputNfs = new Set(receipt.inputNullifiers.map((nf) => nf.toLowerCase()));
      const outNfLower = prim.nullifierHex.toLowerCase();
      const matchingLocalNotes = this.notes.filter((n) => {
        if (n.federationId.toLowerCase() !== fedId) return false;
        if (n.treeId !== receipt.inTreeId) return false;
        if (n.state === 'SPENT') return false;
        const nfLower = n.nullifierHex.toLowerCase();
        return claimedInputNfs.has(nfLower) && nfLower !== outNfLower;
      });

      const confirmedSpentNfs = new Set<string>();
      if (matchingLocalNotes.length > 0 && options?.verifyOnline !== false) {
        const uniqueMatchingNfs = [
          ...new Set(matchingLocalNotes.map((n) => n.nullifierHex.toLowerCase())),
        ];
        const taggedNfs: Array<{ nf: string; real: boolean }> = uniqueMatchingNfs.map((nf) => ({
          nf,
          real: true,
        }));
        while (taggedNfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
          taggedNfs.push({ nf: randomHex(32), real: false });
        }
        shuffleInPlace(taggedNfs);
        try {
          const client = this.makeClient(rec.gatewayUrls);
          const check = await client.checkStateQuorum(
            receipt.inTreeId,
            taggedNfs.map((t) => t.nf),
            readQuorumSize(rec.info),
          );
          if (Array.isArray(check?.states) && check.states.length === taggedNfs.length) {
            for (let i = 0; i < taggedNfs.length; i++) {
              if (!taggedNfs[i]!.real) continue;
              const st = check.states[i];
              if (st === 'SPENT' || st === 'PRUNED') {
                confirmedSpentNfs.add(taggedNfs[i]!.nf);
              }
            }
          }
        } catch (err) {
          // Only tolerate offline/unreachable/quorum-unavailable errors on the auxiliary local-note
          // `/v1/checkstate` check; the received note itself was already cryptographically verified
          // above (HD secret, primitives, request_id, ML-DSA-65 swap + root, Merkle inclusion).
          if (
            !(
              err instanceof NetworkError ||
              err instanceof AttestationError ||
              err instanceof MintApiError
            )
          ) {
            throw err;
          }
        }
      }

      // 5. Advance attested epoch monotonically ONLY from ML-DSA-65 verified responses.
      this.advanceAttestedEpoch(rec, receipt.swapResponse.epoch_id, receipt.swapResponse.epoch_timestamp);
      this.advanceAttestedEpoch(rec, receipt.attestedRoot.epoch_id, receipt.attestedRoot.epoch_timestamp);

      // 6. Advance monotonic counter to >= counter + 1 and consume counter from reservation pool.
      const key = `${fedId}:${rNote.treeId}`;
      const existingNext = this.noteCounters.get(key) ?? 0;
      if (receipt.counter + 1 > existingNext) {
        this.noteCounters.set(key, receipt.counter + 1);
      }
      const curReserved = this.preparedReservations.get(key);
      if (curReserved) {
        const nextReserved = curReserved.filter((c) => c !== receipt.counter);
        if (nextReserved.length > 0) this.preparedReservations.set(key, nextReserved);
        else this.preparedReservations.delete(key);
      }

      // 7. Mark matching local notes SPENT ONLY when confirmed SPENT/PRUNED by guardian quorum.
      if (confirmedSpentNfs.size > 0) {
        for (const n of matchingLocalNotes) {
          if (confirmedSpentNfs.has(n.nullifierHex.toLowerCase())) {
            n.state = 'SPENT';
          }
        }
      }

      // 8. Deduplicate cleanly (idempotent if imported twice).
      const existingNote = this.notes.find(
        (n) => n.nullifierHex.toLowerCase() === outNfLower,
      );
      if (existingNote) {
        await this.save();
        return { note: existingNote, alreadyImported: true };
      }

      const verifiedNote: EcashNote = {
        federationId: fedId,
        treeId: rNote.treeId,
        leafIndex: rNote.leafIndex,
        amount: rNote.amount,
        secretHex: expected.secretHex,
        noteIdHex: prim.noteIdHex,
        commitmentHex: prim.commitmentHex,
        nullifierHex: prim.nullifierHex,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        state: 'UNSPENT',
        hdCounter: receipt.counter,
      };
      this.notes.push(verifiedNote);
      await this.save();
      this.emit('ecash:received', {
        federationId: fedId,
        receivedGrains: verifiedNote.amount,
        feeGrains: 0n,
        notes: [verifiedNote],
      });
      return { note: verifiedNote, alreadyImported: false };
    });
  }

  private async allocateMintClaimCounter(federationId: string): Promise<number> {
    const key = federationId.toLowerCase();
    const cur = this.mintClaimCounters.get(key) ?? 0;
    this.mintClaimCounters.set(key, cur + 1);
    await this.save(); // M2: Durably reserve claim key index BEFORE requesting quote!
    return cur;
  }

  // ---- Minting (L1 XSL -> eCash) ----

  async requestMintQuote(federationId: string, amountGrains: bigint): Promise<MintQuote> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      if (amountGrains < BigInt(rec.info.limits.min_mint_grains)) {
        throw new ScrupleError(
          'AMOUNT_TOO_SMALL',
          `Mint amount ${amountGrains} < federation minimum ${rec.info.limits.min_mint_grains}`,
        );
      }
      if (amountGrains > BigInt(rec.info.limits.max_mint_grains)) {
        throw new ScrupleError(
          'AMOUNT_TOO_LARGE',
          `Mint amount ${amountGrains} > federation maximum ${rec.info.limits.max_mint_grains}`,
        );
      }

      const claimIdx = await this.allocateMintClaimCounter(federationId);
      const claimKp = await deriveMintClaimKeypair(this.masterSeedHex, federationId, claimIdx);
      const client = this.makeClient(rec.gatewayUrls);
      const quote = await client.createMintQuote(amountGrains, claimKp.pubkeyHex);

      if (
        quote.claim_pubkey &&
        quote.claim_pubkey.toLowerCase() !== claimKp.pubkeyHex.toLowerCase()
      ) {
        throw new AttestationError('MintQuote claim_pubkey does not match wallet claim key');
      }
      await verifyMintQuoteAttestation(rec.info, quote);
      await parseAddress(quote.address, this.network);

      this.pendingMintQuotes.set(quote.quote_id, {
        federationId: federationId.toLowerCase(),
        quoteId: quote.quote_id,
        address: quote.address,
        amountGrains: BigInt(quote.amount_grains),
        claimKeyIndex: claimIdx,
        claimPubkeyHex: claimKp.pubkeyHex,
        state: quote.state,
        expiryUnix: quote.expiry_unix,
        createdAtUnix: Math.floor(Date.now() / 1000),
      });
      await this.save();
      return quote;
    });
  }

  async pollMintQuote(federationId: string, quoteId: string): Promise<MintQuote> {
    const rec = this.requireFederation(federationId);
    const client = this.makeClient(rec.gatewayUrls);
    const quote = await client.getMintQuote(quoteId);
    const pending = this.pendingMintQuotes.get(quoteId);
    if (pending) {
      if (quote.quote_id !== pending.quoteId || quote.address !== pending.address) {
        throw new AttestationError('MintQuote response fields do not match local pending quote');
      }
      pending.state = quote.state;
      await this.save();
    }
    return quote;
  }

  async claimMintQuote(federationId: string, quoteId: string): Promise<EcashNote[]> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const quote = await client.getMintQuote(quoteId);
      if (quote.state !== 'PAID') {
        throw new ScrupleError(
          'MINT_QUOTE_NOT_PAID',
          `Mint quote ${quoteId} is in state ${quote.state} (expected PAID)`,
        );
      }
      const credited = BigInt(quote.credited_grains || quote.amount_grains);
      const pending = this.pendingMintQuotes.get(quoteId);
      if (!pending) {
        throw new ScrupleError(
          'MINT_QUOTE_UNKNOWN',
          `Wallet has no local claim key record for mint quote ${quoteId}`,
        );
      }

      const claimKp = await deriveMintClaimKeypair(
        this.masterSeedHex,
        federationId,
        pending.claimKeyIndex,
      );
      const treeId = rec.info.trees.active_tree_id;
      const counter = await this.allocateNoteCounter(federationId, treeId);
      const derived = await deriveEcashNoteSecret(this.masterSeedHex, federationId, treeId, counter);
      const hint = await encryptRecoveryHint(derived.secretHex, credited, BEARER_LOCK_HASH_HEX);

      const outputs: MintOutputSpec[] = [
        {
          amount: Number(credited),
          lock_hash: BEARER_LOCK_HASH_HEX,
          note_id: derived.noteIdHex,
          recovery_hint: hint,
        },
      ];

      const claimSig = await signMintClaim({
        secretKeyHex: claimKp.secretKeyHex,
        federationId,
        quoteId,
        treeId,
        creditedGrains: credited,
        outputs,
      });

      const resp = await client.submitMint({
        quote_id: quoteId,
        tree_id: treeId,
        outputs,
        claim_sig: claimSig,
      });
      await verifyMintResponseAttestation(rec.info, resp, outputs.length, {
        expectedQuoteId: quoteId,
        expectedTreeId: treeId,
        minEpochId: rec.attestedEpochId,
        minEpochTimestamp: rec.attestedEpochTimestamp,
      });
      this.advanceAttestedEpoch(rec, resp.epoch_id, resp.epoch_timestamp);

      const prim = await computeNotePrimitives({
        federationId,
        treeId,
        amountGrains: credited,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        secretHex: derived.secretHex,
      });

      // C1: Mandatory Merkle inclusion verification of the newly minted leaf under an attested root!
      await this.verifyOutputLeafInclusions(federationId, treeId, [
        { leafIndex: resp.leaf_indices[0]!, commitmentHex: prim.commitmentHex },
      ]);

      const note: EcashNote = {
        federationId: federationId.toLowerCase(),
        treeId,
        leafIndex: resp.leaf_indices[0]!,
        amount: credited,
        secretHex: derived.secretHex,
        noteIdHex: prim.noteIdHex,
        commitmentHex: prim.commitmentHex,
        nullifierHex: prim.nullifierHex,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        state: 'UNSPENT',
        hdCounter: counter,
      };

      this.notes.push(note);
      this.pendingMintQuotes.delete(quoteId);
      await this.save();
      this.emit('mint:claimed', { federationId, quoteId, amountGrains: credited });
      return [note];
    });
  }

  async watchMintQuote(
    federationId: string,
    quoteId: string,
    options?: {
      pollIntervalMs?: number;
      timeoutMs?: number;
      autoClaim?: boolean;
      onUpdate?: (quote: MintQuote) => void;
    },
  ): Promise<{ quote: MintQuote; notes?: EcashNote[] }> {
    const interval = options?.pollIntervalMs ?? 3_000;
    const deadline = Date.now() + (options?.timeoutMs ?? 600_000);
    while (Date.now() < deadline) {
      const quote = await this.pollMintQuote(federationId, quoteId);
      options?.onUpdate?.(quote);
      if (quote.state === 'PAID') {
        const notes =
          options?.autoClaim !== false
            ? await this.claimMintQuote(federationId, quoteId)
            : undefined;
        return { quote, notes };
      }
      if (
        quote.state === 'ISSUED' ||
        quote.state === 'EXPIRED' ||
        quote.state === 'DOUBLE_SPEND_DETECTED'
      ) {
        return { quote };
      }
      await new Promise((r) => setTimeout(r, interval));
    }
    throw new ScrupleError('WATCH_TIMEOUT', `Timed out waiting for mint quote ${quoteId}`);
  }

  // ---- Lock-Aware Note Selection & Consolidation (M3) ----

  /** M3: Strictly selects UNSPENT **bearer** notes (`lockHashHex === BEARER_LOCK_HASH_HEX`). */
  private selectUnspentBearerNotes(
    federationId: string,
    requiredGrains: bigint,
  ): { treeId: number; selected: EcashNote[] } {
    const fedId = federationId.toLowerCase();
    const unspentBearer = this.notes.filter(
      (n) =>
        n.federationId.toLowerCase() === fedId &&
        n.state === 'UNSPENT' &&
        n.lockHashHex.toLowerCase() === BEARER_LOCK_HASH_HEX,
    );
    const totalAvailable = unspentBearer.reduce((acc, n) => acc + n.amount, 0n);
    if (totalAvailable < requiredGrains) {
      throw new InsufficientFundsError(totalAvailable, requiredGrains);
    }

    const byTree = new Map<number, EcashNote[]>();
    for (const n of unspentBearer) {
      const arr = byTree.get(n.treeId) ?? [];
      arr.push(n);
      byTree.set(n.treeId, arr);
    }

    for (const [treeId, treeNotes] of byTree.entries()) {
      const sorted = [...treeNotes].sort((a, b) => (a.amount > b.amount ? -1 : 1));
      const chosen: EcashNote[] = [];
      let sum = 0n;
      for (const n of sorted) {
        if (chosen.length >= MAX_SWAP_INPUTS) break;
        chosen.push(n);
        sum += n.amount;
        if (sum >= requiredGrains) {
          return { treeId, selected: chosen };
        }
      }
    }

    throw new ScrupleError(
      'CONSOLIDATION_REQUIRED',
      `Available bearer balance (${totalAvailable}) is fragmented across > ${MAX_SWAP_INPUTS} notes or multiple trees; call consolidateNotes() first.`,
    );
  }

  async consolidateNotes(federationId: string, treeId?: number): Promise<EcashNote | null> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const fedId = federationId.toLowerCase();
      const targetTree = treeId ?? rec.info.trees.active_tree_id;
      // M3: Only consolidate bearer notes so locked P2PK/HTLC notes are never passed with bearer auth.
      const candidates = this.notes
        .filter(
          (n) =>
            n.federationId.toLowerCase() === fedId &&
            n.state === 'UNSPENT' &&
            n.treeId === targetTree &&
            n.lockHashHex.toLowerCase() === BEARER_LOCK_HASH_HEX,
        )
        .sort((a, b) => (a.amount < b.amount ? -1 : 1))
        .slice(0, MAX_SWAP_INPUTS);

      if (candidates.length < 2 && targetTree === rec.info.trees.active_tree_id) {
        return null;
      }
      if (candidates.length === 0) return null;

      const fee = BigInt(rec.info.fees.swap_fee_grains);
      const sum = candidates.reduce((acc, n) => acc + n.amount, 0n);
      if (sum <= fee) {
        throw new InsufficientFundsError(sum, fee + 1n);
      }

      const outAmount = sum - fee;
      const outTreeId = rec.info.trees.active_tree_id;
      const [newNote] = await this.executeInternalSwap(
        federationId,
        targetTree,
        outTreeId,
        candidates,
        [{ amount: outAmount, lockHashHex: BEARER_LOCK_HASH_HEX, saveToWallet: true }],
        fee,
      );
      return newNote ?? null;
    });
  }

  private async executeInternalSwap(
    federationId: string,
    inTreeId: number,
    outTreeId: number,
    inputNotes: EcashNote[],
    outputSpecs: Array<{
      amount: bigint;
      lockHashHex: string;
      lockDescHex?: string;
      secretHex?: string;
      saveToWallet: boolean;
    }>,
    feeGrains: bigint,
  ): Promise<EcashNote[]> {
    const rec = this.requireFederation(federationId);
    const client = this.makeClient(rec.gatewayUrls);

    // M6: Guarantee ALL input Merkle paths share the EXACT SAME attested anchor_root!
    const { anchorRootHex, siblingsList } = await this.fetchConsistentInputPaths(
      federationId,
      inTreeId,
      inputNotes.map((n) => ({ leafIndex: n.leafIndex, commitmentHex: n.commitmentHex })),
    );

    const proveInputs: ProveInputNote[] = inputNotes.map((n, idx) => ({
      amount: n.amount,
      lockHashHex: n.lockHashHex,
      secretHex: n.secretHex,
      leafIndex: n.leafIndex,
      merkleSiblingsHex: siblingsList[idx]!,
      lockAuth: { mode: 'bearer' },
    }));

    const preparedOutputs: Array<{
      amount: bigint;
      lockHashHex: string;
      lockDescHex?: string;
      secretHex: string;
      noteIdHex: string;
      hdCounter?: number;
      saveToWallet: boolean;
      proveOut: ProveOutputNote;
    }> = [];

    for (const spec of outputSpecs) {
      let secretHex: string;
      let noteIdHex: string;
      let hdCounter: number | undefined;
      let recoveryHint = undefined;

      if (spec.saveToWallet) {
        hdCounter = await this.allocateNoteCounter(federationId, outTreeId);
        const derived = await deriveEcashNoteSecret(
          this.masterSeedHex,
          federationId,
          outTreeId,
          hdCounter,
        );
        secretHex = derived.secretHex;
        noteIdHex = derived.noteIdHex;
        recoveryHint = await encryptRecoveryHint(secretHex, spec.amount, spec.lockHashHex);
      } else {
        secretHex = spec.secretHex ?? randomHex(32);
        const prim = await computeNotePrimitives({
          federationId,
          treeId: outTreeId,
          amountGrains: spec.amount,
          lockHashHex: spec.lockHashHex,
          secretHex,
        });
        noteIdHex = prim.noteIdHex;
      }

      preparedOutputs.push({
        amount: spec.amount,
        lockHashHex: spec.lockHashHex,
        lockDescHex: spec.lockDescHex,
        secretHex,
        noteIdHex,
        hdCounter,
        saveToWallet: spec.saveToWallet,
        proveOut: {
          amount: spec.amount,
          lockHashHex: spec.lockHashHex,
          noteIdHex,
          recoveryHint,
        },
      });
    }

    // M2: Mark inputs PENDING_SEND and persist WAL BEFORE proving & network broadcast!
    const inputNfs = new Set(inputNotes.map((n) => n.nullifierHex));
    for (const n of this.notes) {
      if (inputNfs.has(n.nullifierHex)) n.state = 'PENDING_SEND';
    }
    await this.save();

    const requestId = `swap_${randomHex(16)}`;
    let resp;
    try {
      const swapReq = await prepareAndProveSwap({
        federationId,
        requestId,
        inTreeId,
        outTreeId,
        anchorRootHex,
        feeGrains,
        inputs: proveInputs,
        outputs: preparedOutputs.map((o) => o.proveOut),
      });
      resp = await client.submitSwap(swapReq);
    } catch (err) {
      // Restore inputs only if swap did not settle (caller can run recoverPending if unsure).
      for (const n of this.notes) {
        if (inputNfs.has(n.nullifierHex)) n.state = 'UNSPENT';
      }
      await this.save();
      throw err;
    }

    await verifySwapResponseAttestation(
      rec.info,
      resp,
      preparedOutputs.length,
      requestId,
      outTreeId,
      {
        minEpochId: rec.attestedEpochId,
        minEpochTimestamp: rec.attestedEpochTimestamp,
      },
    );
    this.advanceAttestedEpoch(rec, resp.epoch_id, resp.epoch_timestamp);

    const outputPrims = await Promise.all(
      preparedOutputs.map((o) =>
        computeNotePrimitives({
          federationId,
          treeId: outTreeId,
          amountGrains: o.amount,
          lockHashHex: o.lockHashHex,
          secretHex: o.secretHex,
        }),
      ),
    );

    // C1: Mandatory Merkle inclusion verification for EVERY output leaf before persisting!
    await this.verifyOutputLeafInclusions(
      federationId,
      outTreeId,
      preparedOutputs.map((_, i) => ({
        leafIndex: resp.leaf_indices[i]!,
        commitmentHex: outputPrims[i]!.commitmentHex,
      })),
    );

    for (const n of this.notes) {
      if (inputNfs.has(n.nullifierHex)) n.state = 'SPENT';
    }

    const createdNotes: EcashNote[] = [];
    for (let i = 0; i < preparedOutputs.length; i++) {
      const o = preparedOutputs[i]!;
      const prim = outputPrims[i]!;
      const note: EcashNote = {
        federationId: federationId.toLowerCase(),
        treeId: outTreeId,
        leafIndex: resp.leaf_indices[i]!,
        amount: o.amount,
        secretHex: o.secretHex,
        noteIdHex: prim.noteIdHex,
        commitmentHex: prim.commitmentHex,
        nullifierHex: prim.nullifierHex,
        lockHashHex: o.lockHashHex,
        lockDescHex: o.lockDescHex,
        state: o.saveToWallet ? 'UNSPENT' : 'PENDING_SEND',
        hdCounter: o.hdCounter,
      };
      if (o.saveToWallet) {
        this.notes.push(note);
      }
      createdNotes.push(note);
    }

    await this.save();
    return createdNotes;
  }

  // ---- Sending (Bearer, P2PK, Context-Bound P2PK) ----

  async send(
    federationId: string,
    amountGrains: bigint,
    options?: { memo?: string },
  ): Promise<SendEcashResult> {
    return this.sendLockedInternal(federationId, amountGrains, {
      lockHashHex: BEARER_LOCK_HASH_HEX,
      memo: options?.memo,
    });
  }

  async sendP2pk(
    federationId: string,
    amountGrains: bigint,
    receiverPkHex: string,
    options?: {
      locktime?: bigint;
      refundPkHex?: string;
      memo?: string;
      contextHashHex?: string;
      contextSaltHex?: string;
    },
  ): Promise<SendEcashResult> {
    const userKp = await this.getUserLockKeypair();
    const lock: LockDescriptor = {
      kind: 'p2pk',
      receiverPkHex,
      locktime: options?.locktime ?? 0n,
      refundPkHex: options?.refundPkHex ?? userKp.pubkeyHex,
    };
    const encoded = await encodeLockDescriptor(lock);
    let secretHex: string | undefined;
    if (options?.contextHashHex) {
      secretHex = await computeContextSecret(
        options.contextHashHex,
        0,
        options.contextSaltHex ?? randomHex(32),
      );
    }
    return this.sendLockedInternal(federationId, amountGrains, {
      lockHashHex: encoded.lockHashHex,
      lockDescHex: encoded.lockDescHex,
      secretHex,
      memo: options?.memo,
    });
  }

  private async sendLockedInternal(
    federationId: string,
    amountGrains: bigint,
    params: {
      lockHashHex: string;
      lockDescHex?: string;
      secretHex?: string;
      memo?: string;
    },
  ): Promise<SendEcashResult> {
    return this.mutex.run(async () => {
      if (amountGrains <= 0n || amountGrains >= MAX_NOTE_AMOUNT_EXCLUSIVE) {
        throw new ScrupleError('INVALID_AMOUNT', 'Send amount must be in 1..2^62-1 grains');
      }
      const rec = this.requireFederation(federationId);
      const trimmedLockDesc = params.lockDescHex?.trim();
      if (trimmedLockDesc && trimmedLockDesc.length >= 2) {
        const tag = Number.parseInt(trimmedLockDesc.slice(0, 2), 16);
        if (!Number.isNaN(tag)) {
          this.assertFederationSupportsLockTag(federationId, rec.info, tag);
        }
      }
      const fee = BigInt(rec.info.fees.swap_fee_grains);
      const { treeId, selected } = this.selectUnspentBearerNotes(federationId, amountGrains + fee);
      const totalIn = selected.reduce((acc, n) => acc + n.amount, 0n);
      const changeGrains = totalIn - amountGrains - fee;

      const outputSpecs: Array<{
        amount: bigint;
        lockHashHex: string;
        lockDescHex?: string;
        secretHex?: string;
        saveToWallet: boolean;
      }> = [
        {
          amount: amountGrains,
          lockHashHex: params.lockHashHex,
          lockDescHex: params.lockDescHex,
          secretHex: params.secretHex,
          saveToWallet: false,
        },
      ];
      if (changeGrains > 0n) {
        outputSpecs.push({
          amount: changeGrains,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          saveToWallet: true,
        });
      }

      const created = await this.executeInternalSwap(
        federationId,
        treeId,
        rec.info.trees.active_tree_id,
        selected,
        outputSpecs,
        fee,
      );

      const sendNote = created[0]!;
      const tokenStr = await encodeEcashToken({
        federationId: rec.info.federation_id,
        gatewayUrl: rec.gatewayUrls[0]!,
        memo: params.memo ?? '',
        notes: [
          {
            treeId: sendNote.treeId,
            leafIndex: sendNote.leafIndex,
            amount: sendNote.amount,
            secretHex: sendNote.secretHex,
            lockDescHex: sendNote.lockDescHex,
          },
        ],
      });

      const result: SendEcashResult = {
        token: tokenStr,
        amountGrains,
        feeGrains: fee,
        federationId: rec.info.federation_id,
        notes: [
          {
            treeId: sendNote.treeId,
            leafIndex: sendNote.leafIndex,
            amount: sendNote.amount,
            secretHex: sendNote.secretHex,
            lockDescHex: sendNote.lockDescHex,
            lockHashHex: sendNote.lockHashHex,
          },
        ],
      };
      this.emit('ecash:sent', result);
      return result;
    });
  }

  // ---- Receiving (Mandatory Swap-On-Receipt + No Silent TOFU Join) ----

  async inspectToken(tokenStr: string): Promise<DecodedToken> {
    return decodeEcashToken(tokenStr);
  }

  /**
   * Receive a `scashA...` token via SIP-0002's mandatory swap-on-receipt into fresh HD-recoverable
   * notes, verifying Merkle inclusion of every received output leaf (C1).
   *
   * M8: `autoJoinFederation` defaults to **`false`** — unjoined federations are rejected unless
   * the caller explicitly opts in with `{ autoJoinFederation: true }` (which still pins
   * `expectedFederationId: decoded.federationId`).
   */
  async receive(
    tokenStr: string,
    options?: {
      autoJoinFederation?: boolean;
      htlcPreimageHex?: string;
      refund?: boolean;
    },
  ): Promise<ReceiveEcashResult> {
    const decoded = await decodeEcashToken(tokenStr);
    const fedId = decoded.federationId.toLowerCase();
    const hasLockedNotes = decoded.notes.some(
      (n) => Boolean(n.lock) || Boolean(n.lockDescHex && n.lockDescHex.trim().length >= 2),
    );

    if (!this.federations.has(fedId)) {
      if (options?.autoJoinFederation !== true) {
        throw new ScrupleError(
          'FEDERATION_NOT_JOINED',
          `Token belongs to unjoined federation ${fedId}. Join explicitly via joinFederation(url, { expectedFederationId }) or pass { autoJoinFederation: true }.`,
        );
      }
      await this.joinFederation(decoded.gatewayUrl, { expectedFederationId: fedId });
    } else if (hasLockedNotes) {
      await this.syncFederation(fedId);
    }

    return this.mutex.run(async () => {
      const rec = this.requireFederation(fedId);
      for (const n of decoded.notes) {
        if (n.lock) {
          this.assertFederationSupportsLockTag(
            fedId,
            rec.info,
            lockDescriptorTag(n.lock),
            'refusing to receive/spend locked token',
          );
        } else if (n.lockDescHex && n.lockDescHex.trim().length >= 2) {
          const tag = Number.parseInt(n.lockDescHex.trim().slice(0, 2), 16);
          if (!Number.isNaN(tag)) {
            this.assertFederationSupportsLockTag(
              fedId,
              rec.info,
              tag,
              'refusing to receive/spend locked token',
            );
          }
        }
      }
      const client = this.makeClient(rec.gatewayUrls);
      const fee = BigInt(rec.info.fees.swap_fee_grains);
      const userKp = await this.getUserLockKeypair();

      const byTree = new Map<number, typeof decoded.notes>();
      for (const n of decoded.notes) {
        const arr = byTree.get(n.treeId) ?? [];
        arr.push(n);
        byTree.set(n.treeId, arr);
      }

      const receivedNotes: EcashNote[] = [];
      let totalReceived = 0n;
      let totalFee = 0n;

      for (const [inTreeId, treeNotes] of byTree.entries()) {
        for (let i = 0; i < treeNotes.length; i += MAX_SWAP_INPUTS) {
          const chunk = treeNotes.slice(i, i + MAX_SWAP_INPUTS);
          const chunkTotal = chunk.reduce((acc, n) => acc + n.amount, 0n);
          if (chunkTotal <= fee) {
            throw new InsufficientFundsError(
              chunkTotal,
              fee + 1n,
              'Token value does not cover federation swap fee',
            );
          }

          const prims = await Promise.all(
            chunk.map((n) =>
              computeNotePrimitives({
                federationId: fedId,
                treeId: inTreeId,
                amountGrains: n.amount,
                lockHashHex: n.lockHashHex,
                secretHex: n.secretHex,
              }),
            ),
          );

          // M6: Enforce identical attested anchor_root across all inputs in the batch!
          const { anchorRootHex, siblingsList } = await this.fetchConsistentInputPaths(
            fedId,
            inTreeId,
            chunk.map((n, idx) => ({
              leafIndex: n.leafIndex,
              commitmentHex: prims[idx]!.commitmentHex,
            })),
          );

          const proveInputs: ProveInputNote[] = chunk.map((n, idx) => {
            let lockAuth: InputLockAuthInput = { mode: 'bearer' };
            if (n.lock && n.lockDescHex) {
              if (n.lock.kind === 'p2pk') {
                lockAuth = options?.refund
                  ? {
                      mode: 'p2pkrefund',
                      lockDescHex: n.lockDescHex,
                      signerSecretKeyHex: userKp.secretKeyHex,
                    }
                  : {
                      mode: 'p2pkclaim',
                      lockDescHex: n.lockDescHex,
                      signerSecretKeyHex: userKp.secretKeyHex,
                    };
              } else if (n.lock.kind === 'htlc' || n.lock.kind === 'htlc_sha256') {
                const isSha256 = n.lock.kind === 'htlc_sha256';
                if (options?.refund) {
                  lockAuth = {
                    mode: isSha256 ? 'htlcsha256refund' : 'htlcrefund',
                    lockDescHex: n.lockDescHex,
                    signerSecretKeyHex: userKp.secretKeyHex,
                  };
                } else {
                  const preimageHex =
                    options?.htlcPreimageHex ??
                    this.htlcSecrets.get(n.lock.htlcDigestHex.toLowerCase())?.preimageHex;
                  if (!preimageHex) {
                    throw new ScrupleError(
                      'MISSING_HTLC_PREIMAGE',
                      'HTLC-locked token requires htlcPreimageHex (or refund: true after locktime)',
                    );
                  }
                  lockAuth = {
                    mode: isSha256 ? 'htlcsha256claim' : 'htlcclaim',
                    lockDescHex: n.lockDescHex,
                    preimageHex,
                    signerSecretKeyHex: userKp.secretKeyHex,
                  };
                }
              }
            }

            return {
              amount: n.amount,
              lockHashHex: n.lockHashHex,
              secretHex: n.secretHex,
              leafIndex: n.leafIndex,
              merkleSiblingsHex: siblingsList[idx]!,
              lockAuth,
            };
          });

          const outTreeId = rec.info.trees.active_tree_id;
          const outAmount = chunkTotal - fee;
          const counter = await this.allocateNoteCounter(fedId, outTreeId);
          const derived = await deriveEcashNoteSecret(this.masterSeedHex, fedId, outTreeId, counter);
          const hint = await encryptRecoveryHint(derived.secretHex, outAmount, BEARER_LOCK_HASH_HEX);

          const requestId = `recv_${randomHex(16)}`;
          const swapReq = await prepareAndProveSwap({
            federationId: fedId,
            requestId,
            inTreeId,
            outTreeId,
            anchorRootHex,
            feeGrains: fee,
            inputs: proveInputs,
            outputs: [
              {
                amount: outAmount,
                lockHashHex: BEARER_LOCK_HASH_HEX,
                noteIdHex: derived.noteIdHex,
                recoveryHint: hint,
              },
            ],
          });

          const resp = await client.submitSwap(swapReq);
          await verifySwapResponseAttestation(rec.info, resp, 1, requestId, outTreeId, {
            minEpochId: rec.attestedEpochId,
            minEpochTimestamp: rec.attestedEpochTimestamp,
          });
          this.advanceAttestedEpoch(rec, resp.epoch_id, resp.epoch_timestamp);

          const outPrim = await computeNotePrimitives({
            federationId: fedId,
            treeId: outTreeId,
            amountGrains: outAmount,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            secretHex: derived.secretHex,
          });

          // C1: Mandatory Merkle inclusion verification of the newly received leaf!
          await this.verifyOutputLeafInclusions(fedId, outTreeId, [
            { leafIndex: resp.leaf_indices[0]!, commitmentHex: outPrim.commitmentHex },
          ]);

          const freshNote: EcashNote = {
            federationId: fedId,
            treeId: outTreeId,
            leafIndex: resp.leaf_indices[0]!,
            amount: outAmount,
            secretHex: derived.secretHex,
            noteIdHex: outPrim.noteIdHex,
            commitmentHex: outPrim.commitmentHex,
            nullifierHex: outPrim.nullifierHex,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            state: 'UNSPENT',
            hdCounter: counter,
          };

          this.notes.push(freshNote);
          receivedNotes.push(freshNote);
          totalReceived += outAmount;
          totalFee += fee;
        }
      }

      await this.save();
      const result: ReceiveEcashResult = {
        federationId: fedId,
        receivedGrains: totalReceived,
        feeGrains: totalFee,
        notes: receivedNotes,
      };
      this.emit('ecash:received', result);
      return result;
    });
  }

  // ---- Melting (eCash -> L1 XSL, C1 + C2 + M1 + M2 Hardened) ----

  async requestMeltQuote(
    federationId: string,
    toAddress: string,
    amountGrains: bigint,
    speed: MeltSpeed = 'batched',
  ): Promise<MeltQuote> {
    const rec = this.requireFederation(federationId);
    await parseAddress(toAddress, this.network);
    if (amountGrains < DUST_FLOOR_GRAINS || amountGrains < BigInt(rec.info.limits.min_melt_grains)) {
      throw new ScrupleError(
        'AMOUNT_TOO_SMALL',
        `Melt amount ${amountGrains} below minimum (${rec.info.limits.min_melt_grains})`,
      );
    }
    const client = this.makeClient(rec.gatewayUrls);
    const quote = await client.createMeltQuote(toAddress, amountGrains, speed);
    if (quote.address !== toAddress || BigInt(quote.amount_grains) !== amountGrains) {
      throw new AttestationError('MeltQuote response does not match requested address/amount');
    }
    return quote;
  }

  /**
   * Submit a STARK-proven melt against `quote`.
   *
   * - M1: Charges ONLY `payout + fee_reserve` (`MeltRequest.fee = 0`, matching upstream `scruple-cash-wallet`)!
   * - M2: Durably persists HD counters, `PENDING_MELT` input state, and `PendingMeltRecord` WAL BEFORE broadcast!
   * - C1 & C2: Verifies quorum settlement and Merkle inclusion proofs for all change/refund outputs!
   */
  async melt(
    federationId: string,
    quote: MeltQuote,
    options?: { refundMode?: 'pathA' | 'pathB' },
  ): Promise<MeltResponse> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const parsedDest = await parseAddress(quote.address, this.network);

      const payoutGrains = BigInt(quote.amount_grains);
      const feeReserveGrains = BigInt(quote.fee_reserve_grains);
      // M1: Upstream `MeltRequest.fee = 0`; total required is strictly `payout + fee_reserve`.
      const meltFee = 0n;
      const totalRequired = payoutGrains + feeReserveGrains;
      const refundMode: 'pathA' | 'pathB' = options?.refundMode ?? 'pathA';

      const { treeId: inTreeId, selected } = this.selectUnspentBearerNotes(
        federationId,
        totalRequired,
      );
      const totalIn = selected.reduce((acc, n) => acc + n.amount, 0n);
      const changeGrains = totalIn - totalRequired;
      const outTreeId = rec.info.trees.active_tree_id;

      // M6: Guarantee ALL input Merkle paths share the EXACT SAME attested anchor_root!
      const { anchorRootHex, siblingsList } = await this.fetchConsistentInputPaths(
        federationId,
        inTreeId,
        selected.map((n) => ({ leafIndex: n.leafIndex, commitmentHex: n.commitmentHex })),
      );

      const changeOutputs: ProveOutputNote[] = [];
      const pendingChangeNotes: PendingMeltRecord['changeNotes'] = [];
      if (changeGrains > 0n) {
        const counter = await this.allocateNoteCounter(federationId, outTreeId);
        const derived = await deriveEcashNoteSecret(
          this.masterSeedHex,
          federationId,
          outTreeId,
          counter,
        );
        const hint = await encryptRecoveryHint(derived.secretHex, changeGrains, BEARER_LOCK_HASH_HEX);
        changeOutputs.push({
          amount: changeGrains,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          noteIdHex: derived.noteIdHex,
          recoveryHint: hint,
        });
        pendingChangeNotes.push({
          amount: changeGrains,
          secretHex: derived.secretHex,
          noteIdHex: derived.noteIdHex,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          hdCounter: counter,
        });
      }

      let refundNoteIdHex: string | undefined;
      let refundLockHashHex: string | undefined;
      let refundRecoveryHint = undefined;
      let pendingRefundNote: PendingMeltRecord['refundNote'] = undefined;

      if (refundMode === 'pathB') {
        const meltAmount = payoutGrains + feeReserveGrains;
        const rCounter = await this.allocateNoteCounter(federationId, outTreeId);
        const rDerived = await deriveEcashNoteSecret(
          this.masterSeedHex,
          federationId,
          outTreeId,
          rCounter,
        );
        refundNoteIdHex = rDerived.noteIdHex;
        refundLockHashHex = BEARER_LOCK_HASH_HEX;
        refundRecoveryHint = await encryptRecoveryHint(
          rDerived.secretHex,
          meltAmount,
          BEARER_LOCK_HASH_HEX,
        );
        pendingRefundNote = {
          amount: meltAmount,
          secretHex: rDerived.secretHex,
          noteIdHex: rDerived.noteIdHex,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          hdCounter: rCounter,
        };
      }

      const requestId = `melt_${randomHex(16)}`;
      const pendingRecord: PendingMeltRecord = {
        federationId: federationId.toLowerCase(),
        requestId,
        quoteId: quote.quote_id,
        address: quote.address,
        payoutGrains,
        feeReserveGrains,
        feeGrains: meltFee,
        refundMode,
        inTreeId,
        outTreeId,
        inputNullifiers: selected.map((n) => n.nullifierHex),
        state: 'PENDING',
        changeNotes: pendingChangeNotes,
        refundNote: pendingRefundNote,
        createdAtUnix: Math.floor(Date.now() / 1000),
      };

      // M2: WAL persist-before-broadcast — lock notes PENDING_MELT and persist PendingMeltRecord
      // BEFORE proving or calling POST /v1/melt/xsl!
      const lockedNfs = new Set(pendingRecord.inputNullifiers);
      for (const n of this.notes) {
        if (lockedNfs.has(n.nullifierHex)) n.state = 'PENDING_MELT';
      }
      this.pendingMelts.set(quote.quote_id, pendingRecord);
      await this.save();

      const meltReq = await prepareAndProveMelt({
        federationId,
        requestId,
        quoteId: quote.quote_id,
        inTreeId,
        outTreeId,
        anchorRootHex,
        targetAddrVersion: parsedDest.version,
        targetAddrHashHex: parsedDest.addrHashHex,
        payoutGrains,
        feeReserveGrains,
        feeGrains: meltFee,
        inputs: selected.map((n, idx) => ({
          amount: n.amount,
          lockHashHex: n.lockHashHex,
          secretHex: n.secretHex,
          leafIndex: n.leafIndex,
          merkleSiblingsHex: siblingsList[idx]!,
          lockAuth: { mode: 'bearer' },
        })),
        changeOutputs,
        refundNoteIdHex,
        refundLockHashHex,
        refundRecoveryHint,
      });

      const resp = await client.submitMelt(meltReq);
      if (resp.quote_id !== quote.quote_id || resp.request_id !== requestId) {
        throw new AttestationError('MeltResponse quote_id/request_id mismatch');
      }

      pendingRecord.state = resp.state;
      if (resp.l1_txid) pendingRecord.l1Txid = resp.l1_txid;

      // C2: Even if immediate response says CONFIRMED/REFUNDED, cross-check via multi-guardian
      // quorum & Merkle inclusion verification before finalizing settlement!
      if (resp.state === 'CONFIRMED' || resp.state === 'REFUNDED') {
        await this.verifyAndSettlePendingMelt(
          pendingRecord,
          resp.state,
          resp.change_leaf_indices,
          resp.refund_leaf_index ?? undefined,
          /* requireQuorumCrossCheck */ rec.gatewayUrls.length > 1,
        );
      }

      await this.save();
      this.emit('melt:submitted', { federationId, quoteId: quote.quote_id, response: resp });
      return resp;
    });
  }

  /**
   * Poll a melt quote across `N - M + 1` guardians (C2), verify quote binding against the local
   * `PendingMeltRecord`, and verify Merkle inclusion proofs for all change/refund leaves (C1).
   */
  async pollMeltQuote(federationId: string, quoteId: string): Promise<MeltQuote> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const quote = await client.getMeltQuoteQuorum(quoteId, readQuorumSize(rec.info));

      const pending = this.pendingMelts.get(quoteId);
      if (pending) {
        // C2: Strictly bind quote fields to the outstanding melt request!
        if (
          quote.quote_id !== pending.quoteId ||
          quote.address !== pending.address ||
          BigInt(quote.amount_grains) !== pending.payoutGrains ||
          BigInt(quote.fee_reserve_grains) !== pending.feeReserveGrains
        ) {
          throw new AttestationError(
            `MeltQuote ${quoteId} settlement fields do not match local PendingMeltRecord`,
          );
        }

        pending.state = quote.state;
        if (quote.l1_txid) pending.l1Txid = quote.l1_txid;
        if (quote.state === 'CONFIRMED' || quote.state === 'REFUNDED') {
          await this.verifyAndSettlePendingMelt(
            pending,
            quote.state,
            quote.change_leaf_indices,
            quote.refund_leaf_index ?? undefined,
            /* requireQuorumCrossCheck */ false, // already quorum-verified above
          );
        }
        await this.save();
      }
      return quote;
    });
  }

  async watchMeltQuote(
    federationId: string,
    quoteId: string,
    options?: {
      pollIntervalMs?: number;
      timeoutMs?: number;
      onUpdate?: (quote: MeltQuote) => void;
    },
  ): Promise<MeltQuote> {
    const interval = options?.pollIntervalMs ?? 5_000;
    const deadline = Date.now() + (options?.timeoutMs ?? 600_000);
    while (Date.now() < deadline) {
      const quote = await this.pollMeltQuote(federationId, quoteId);
      options?.onUpdate?.(quote);
      if (quote.state === 'CONFIRMED' || quote.state === 'REFUNDED' || quote.state === 'EXPIRED') {
        return quote;
      }
      await new Promise((r) => setTimeout(r, interval));
    }
    throw new ScrupleError('WATCH_TIMEOUT', `Timed out waiting for melt quote ${quoteId}`);
  }

  private async verifyAndSettlePendingMelt(
    pending: PendingMeltRecord,
    finalState: 'CONFIRMED' | 'REFUNDED',
    changeLeafIndices: number[],
    refundLeafIndex: number | undefined,
    requireQuorumCrossCheck: boolean,
  ): Promise<void> {
    const rec = this.requireFederation(pending.federationId);
    const client = this.makeClient(rec.gatewayUrls);
    const quorum = readQuorumSize(rec.info);

    if (requireQuorumCrossCheck) {
      const q = await client.getMeltQuoteQuorum(pending.quoteId, quorum);
      if (
        q.state !== finalState ||
        q.quote_id !== pending.quoteId ||
        q.address !== pending.address ||
        BigInt(q.amount_grains) !== pending.payoutGrains ||
        BigInt(q.fee_reserve_grains) !== pending.feeReserveGrains
      ) {
        throw new AttestationError(
          `Melt settlement quorum cross-check failed for quote ${pending.quoteId}`,
        );
      }
    }

    const lockedNfs = new Set(pending.inputNullifiers);

    if (finalState === 'CONFIRMED') {
      if (changeLeafIndices.length !== pending.changeNotes.length) {
        throw new AttestationError(
          `CONFIRMED melt returned ${changeLeafIndices.length} change_leaf_indices, expected ${pending.changeNotes.length}`,
        );
      }
      // C1: Verify Merkle inclusion proof of EVERY change leaf under an attested root BEFORE committing!
      const verifiedChanges: Array<{ leafIndex: number; spec: PendingMeltRecord['changeNotes'][number] }> = [];
      for (let i = 0; i < pending.changeNotes.length; i++) {
        const c = pending.changeNotes[i]!;
        const leafIndex = changeLeafIndices[i]!;
        const prim = await computeNotePrimitives({
          federationId: pending.federationId,
          treeId: pending.outTreeId,
          amountGrains: c.amount,
          lockHashHex: c.lockHashHex,
          secretHex: c.secretHex,
        });
        await this.verifyOutputLeafInclusions(pending.federationId, pending.outTreeId, [
          { leafIndex, commitmentHex: prim.commitmentHex },
        ]);
        verifiedChanges.push({ leafIndex, spec: c });
      }

      for (const n of this.notes) {
        if (lockedNfs.has(n.nullifierHex)) n.state = 'SPENT';
      }
      for (const vc of verifiedChanges) {
        await this.addNoteIfMissing(pending.federationId, pending.outTreeId, vc.leafIndex, vc.spec);
      }
    } else if (finalState === 'REFUNDED') {
      // C2: Strict Path A vs Path B enforcement — NEVER fall through from Path B to Path A!
      if (pending.refundMode === 'pathB') {
        if (!pending.refundNote || refundLeafIndex === undefined || refundLeafIndex === null) {
          throw new AttestationError(
            `Path B REFUNDED melt ${pending.quoteId} is missing refund_leaf_index; refusing unsafe fallback`,
          );
        }
        if (changeLeafIndices.length !== pending.changeNotes.length) {
          throw new AttestationError(
            `Path B REFUNDED melt returned ${changeLeafIndices.length} change_leaf_indices, expected ${pending.changeNotes.length}`,
          );
        }

        // C1: Verify Merkle inclusion proofs of refund leaf AND all change leaves!
        const rPrim = await computeNotePrimitives({
          federationId: pending.federationId,
          treeId: pending.outTreeId,
          amountGrains: pending.refundNote.amount,
          lockHashHex: pending.refundNote.lockHashHex,
          secretHex: pending.refundNote.secretHex,
        });
        await this.verifyOutputLeafInclusions(pending.federationId, pending.outTreeId, [
          { leafIndex: refundLeafIndex, commitmentHex: rPrim.commitmentHex },
        ]);

        for (let i = 0; i < pending.changeNotes.length; i++) {
          const c = pending.changeNotes[i]!;
          const leafIndex = changeLeafIndices[i]!;
          const cPrim = await computeNotePrimitives({
            federationId: pending.federationId,
            treeId: pending.outTreeId,
            amountGrains: c.amount,
            lockHashHex: c.lockHashHex,
            secretHex: c.secretHex,
          });
          await this.verifyOutputLeafInclusions(pending.federationId, pending.outTreeId, [
            { leafIndex, commitmentHex: cPrim.commitmentHex },
          ]);
        }

        for (const n of this.notes) {
          if (lockedNfs.has(n.nullifierHex)) n.state = 'SPENT';
        }
        await this.addNoteIfMissing(
          pending.federationId,
          pending.outTreeId,
          refundLeafIndex,
          pending.refundNote,
        );
        for (let i = 0; i < pending.changeNotes.length; i++) {
          await this.addNoteIfMissing(
            pending.federationId,
            pending.outTreeId,
            changeLeafIndices[i]!,
            pending.changeNotes[i]!,
          );
        }
      } else {
        // Path A: verify via quorum /v1/checkstate that all input nullifiers were released to UNSPENT!
        const nfs = [...pending.inputNullifiers];
        while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
          nfs.push(randomHex(32));
        }
        const check = await client.checkStateQuorum(pending.inTreeId, nfs, quorum);
        for (let i = 0; i < pending.inputNullifiers.length; i++) {
          if (check.states[i] !== 'UNSPENT') {
            throw new AttestationError(
              `Path A REFUNDED melt ${pending.quoteId}: nullifier ${i} state is ${check.states[i]} (expected UNSPENT)`,
            );
          }
        }
        for (const n of this.notes) {
          if (lockedNfs.has(n.nullifierHex)) n.state = 'UNSPENT';
        }
      }
    }

    this.pendingMelts.delete(pending.quoteId);
    this.emit('melt:settled', {
      federationId: pending.federationId,
      quoteId: pending.quoteId,
      state: finalState,
    });
  }

  private async addNoteIfMissing(
    federationId: string,
    treeId: number,
    leafIndex: number,
    spec: {
      amount: bigint;
      secretHex: string;
      noteIdHex: string;
      lockHashHex: string;
      hdCounter: number;
    },
  ): Promise<void> {
    const prim = await computeNotePrimitives({
      federationId,
      treeId,
      amountGrains: spec.amount,
      lockHashHex: spec.lockHashHex,
      secretHex: spec.secretHex,
    });
    if (this.notes.some((n) => n.nullifierHex === prim.nullifierHex)) return;
    this.notes.push({
      federationId: federationId.toLowerCase(),
      treeId,
      leafIndex,
      amount: spec.amount,
      secretHex: spec.secretHex,
      noteIdHex: prim.noteIdHex,
      commitmentHex: prim.commitmentHex,
      nullifierHex: prim.nullifierHex,
      lockHashHex: spec.lockHashHex,
      state: 'UNSPENT',
      hdCounter: spec.hdCounter,
    });
  }

  // ---- Post-Quantum BLAKE3 (0x02) & Lightning SHA-256 (0x03) HTLCs (M4 Hardened) ----

  /**
   * Create an HTLC invoice and atomically persist the secret preimage keyed by `htlcDigestHex` (M4).
   * Pass `{ hashType: 'sha256' }` (or use `createHtlcSha256Invoice`) for a Lightning-compatible
   * SHA-256 HTLC (`0x03`, plain `SHA256(preimage_32)`).
   *
   * Rejects immediately if the federation's known capabilities do not advertise support for the
   * required lock tag (absent/empty `supported_lock_tags` => `[1, 2]` only).
   */
  async createHtlcInvoice(
    federationId: string,
    amountGrains: bigint,
    options?: { hashType?: HtlcHashType },
  ): Promise<{ invoice: HtlcInvoice; preimageHex: string }> {
    return this.mutex.run(async () => {
      if (amountGrains <= 0n || amountGrains >= MAX_NOTE_AMOUNT_EXCLUSIVE) {
        throw new ScrupleError('INVALID_AMOUNT', 'HTLC invoice amount must be in 1..2^62-1 grains');
      }
      const rec = this.requireFederation(federationId);
      const hashType: HtlcHashType = options?.hashType ?? 'blake3';
      const requiredTag = hashType === 'sha256' ? LOCK_TAG_HTLC_SHA256 : LOCK_TAG_HTLC;
      this.assertFederationSupportsLockTag(
        federationId,
        rec.info,
        requiredTag,
        'refusing to create HTLC invoice',
      );
      const preimageHex = randomHex(32);
      const htlcDigestHex =
        hashType === 'sha256'
          ? await computeHtlcSha256Digest(preimageHex)
          : await computeHtlcDigest(preimageHex);
      const receiverPkHex = await this.getLockPubkeyHex();

      this.htlcSecrets.set(htlcDigestHex.toLowerCase(), {
        federationId: federationId.toLowerCase(),
        htlcDigestHex: htlcDigestHex.toLowerCase(),
        preimageHex,
        amountGrains,
        createdAtUnix: Math.floor(Date.now() / 1000),
        hashType,
      });
      await this.save();

      return {
        invoice: {
          federationId: federationId.toLowerCase(),
          amountGrains,
          htlcDigestHex,
          receiverPkHex,
          hashType,
        },
        preimageHex,
      };
    });
  }

  /** Create a Lightning-compatible SHA-256 HTLC invoice (`0x03`) and persist its 32-byte preimage. */
  async createHtlcSha256Invoice(
    federationId: string,
    amountGrains: bigint,
  ): Promise<{ invoice: HtlcInvoice; preimageHex: string }> {
    return this.createHtlcInvoice(federationId, amountGrains, { hashType: 'sha256' });
  }

  /** Retrieve a previously persisted HTLC preimage by its `htlcDigestHex`. */
  getHtlcPreimage(htlcDigestHex: string): string | null {
    return this.htlcSecrets.get(htlcDigestHex.toLowerCase())?.preimageHex ?? null;
  }

  /**
   * Create an HTLC-locked note (`0x02` BLAKE3 by default, or `0x03` SHA-256 when `options.hashType === 'sha256'`)
   * using a strictly ML-DSA-65 root-attested `epoch_timestamp` (M4).
   *
   * Refuses to lock funds if the federation's fresh `/v1/info` does not advertise support for the
   * required lock tag (absent/empty `supported_lock_tags` => `[1, 2]` only).
   */
  async createHtlcNote(
    federationId: string,
    amountGrains: bigint,
    htlcDigestHex: string,
    receiverPkHex: string,
    locktimeSecsFromNow: bigint,
    options?: { memo?: string; hashType?: HtlcHashType },
  ): Promise<{ send: SendEcashResult; locktime: bigint; lockHashHex: string }> {
    if (amountGrains <= 0n || amountGrains >= MAX_NOTE_AMOUNT_EXCLUSIVE) {
      throw new ScrupleError('INVALID_AMOUNT', 'HTLC note amount must be in 1..2^62-1 grains');
    }
    if (locktimeSecsFromNow <= 0n) {
      throw new ScrupleError('INVALID_LOCKTIME', 'HTLC locktimeSecsFromNow must be > 0');
    }

    const hashType: HtlcHashType = options?.hashType ?? 'blake3';
    const requiredTag = hashType === 'sha256' ? LOCK_TAG_HTLC_SHA256 : LOCK_TAG_HTLC;

    // M4: Refresh quorum /v1/info & root-attested epoch timestamp before checking capabilities or computing locktime!
    await this.syncFederation(federationId);
    const rec = this.requireFederation(federationId);
    this.assertFederationSupportsLockTag(federationId, rec.info, requiredTag);
    if (rec.attestedEpochTimestamp <= 0) {
      throw new AttestationError(
        `Federation ${federationId} has no ML-DSA-65 root-attested epoch_timestamp`,
      );
    }

    const baseTs = BigInt(rec.attestedEpochTimestamp);
    const locktime = baseTs + locktimeSecsFromNow;
    if (locktime > 0xffff_ffff_ffff_ffffn || locktime <= baseTs) {
      throw new ScrupleError('INVALID_LOCKTIME', 'HTLC locktime u64 overflow');
    }

    const userKp = await this.getUserLockKeypair();
    const lock: LockDescriptor =
      hashType === 'sha256'
        ? {
            kind: 'htlc_sha256',
            htlcDigestHex,
            receiverPkHex,
            locktime,
            refundPkHex: userKp.pubkeyHex,
          }
        : {
            kind: 'htlc',
            htlcDigestHex,
            receiverPkHex,
            locktime,
            refundPkHex: userKp.pubkeyHex,
          };
    const encoded = await encodeLockDescriptor(lock);
    const send = await this.sendLockedInternal(federationId, amountGrains, {
      lockHashHex: encoded.lockHashHex,
      lockDescHex: encoded.lockDescHex,
      memo: options?.memo,
    });
    return { send, locktime, lockHashHex: encoded.lockHashHex };
  }

  /**
   * Create a Lightning-compatible SHA-256 HTLC note (`0x03`, `htlc_sha256`) locked to
   * `paymentHashHex = SHA256(preimage_32)`.
   *
   * Refuses to lock funds if the federation's fresh `/v1/info` does not advertise lock tag `3`.
   */
  async createHtlcSha256Note(
    federationId: string,
    amountGrains: bigint,
    paymentHashHex: string,
    receiverPkHex: string,
    locktimeSecsFromNow: bigint,
    options?: { memo?: string },
  ): Promise<{ send: SendEcashResult; locktime: bigint; lockHashHex: string }> {
    return this.createHtlcNote(
      federationId,
      amountGrains,
      paymentHashHex,
      receiverPkHex,
      locktimeSecsFromNow,
      { ...options, hashType: 'sha256' },
    );
  }

  /**
   * Verify an incoming HTLC token (`0x02` BLAKE3 or `0x03` SHA-256) lock terms, federation
   * lock-tag capability support, ML-DSA-65 attested locktime safety margin (M4), Merkle inclusion
   * proof, and quorum `UNSPENT` state before forwarding a cross-federation or Lightning swap leg.
   *
   * When `params.expectedHashType` is omitted, it strictly defaults to `'blake3'` (`0x02`) so
   * callers expecting BLAKE3 HTLCs never silently accept an unclaimable `0x03` (`htlc_sha256`)
   * token. Callers expecting a SHA-256 HTLC MUST explicitly pass `expectedHashType: 'sha256'`.
   */
  async verifyIncomingHtlc(
    tokenStr: string,
    params: {
      expectedFederationId: string;
      expectedHtlcDigestHex: string;
      minAmountGrains: bigint;
      outgoingLocktimeSecs: bigint;
      minMarginSecs?: bigint;
      expectedHashType?: HtlcHashType;
    },
  ): Promise<DecodedToken> {
    const decoded = await decodeEcashToken(tokenStr);
    const fedId = decoded.federationId.toLowerCase();
    if (fedId !== params.expectedFederationId.toLowerCase() || decoded.notes.length !== 1) {
      throw new ScrupleError('INVALID_HTLC', 'HTLC token federation or note count mismatch');
    }
    const note = decoded.notes[0]!;
    if (note.amount < params.minAmountGrains) {
      throw new ScrupleError('INVALID_HTLC', 'HTLC note amount below expected minimum');
    }
    const myPk = await this.getLockPubkeyHex();
    const expectedHashType: HtlcHashType = params.expectedHashType ?? 'blake3';
    const expectedKind = expectedHashType === 'sha256' ? 'htlc_sha256' : 'htlc';
    if (
      !note.lock ||
      (note.lock.kind !== 'htlc' && note.lock.kind !== 'htlc_sha256') ||
      note.lock.kind !== expectedKind ||
      note.lock.htlcDigestHex.toLowerCase() !== params.expectedHtlcDigestHex.toLowerCase() ||
      note.lock.receiverPkHex.toLowerCase() !== myPk.toLowerCase()
    ) {
      throw new ScrupleError('INVALID_HTLC', 'HTLC lock descriptor does not match expected terms');
    }

    const info = await this.syncFederation(fedId);
    const rec = this.requireFederation(fedId);
    this.assertFederationSupportsLockTag(
      fedId,
      info,
      lockDescriptorTag(note.lock),
      'incoming HTLC cannot be claimed',
    );
    verifyHtlcLocktimeMargin(
      note.lock.locktime,
      BigInt(rec.attestedEpochTimestamp),
      params.outgoingLocktimeSecs,
      params.minMarginSecs ?? MIN_HTLC_LOCKTIME_MARGIN_SECS,
    );

    const prim = await computeNotePrimitives({
      federationId: fedId,
      treeId: note.treeId,
      amountGrains: note.amount,
      lockHashHex: note.lockHashHex,
      secretHex: note.secretHex,
    });
    await this.verifyOutputLeafInclusions(fedId, note.treeId, [
      { leafIndex: note.leafIndex, commitmentHex: prim.commitmentHex },
    ]);

    const client = this.makeClient(rec.gatewayUrls);
    const nfs = [prim.nullifierHex];
    while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) nfs.push(randomHex(32));
    const check = await client.checkStateQuorum(note.treeId, nfs, readQuorumSize(rec.info));
    if (check.states[0] !== 'UNSPENT') {
      throw new ScrupleError('INVALID_HTLC', `Incoming HTLC note state is ${check.states[0]}`);
    }
    return decoded;
  }

  async claimHtlc(tokenStr: string, preimageHex: string): Promise<ReceiveEcashResult> {
    return this.receive(tokenStr, { htlcPreimageHex: preimageHex });
  }

  async refundHtlc(tokenStr: string): Promise<ReceiveEcashResult> {
    return this.receive(tokenStr, { refund: true });
  }

  // ---- Quorum Seed Restore, Crash Recovery & Tree Migration (C1, H1, M7) ----

  /**
   * Privacy-preserving BIP-39 deterministic seed recovery (`POST /v1/restore` + quorum `/v1/checkstate`
   * + MANDATORY Merkle inclusion verification against ML-DSA-65 attested roots) (C1, H1, M7).
   */
  async restoreFromSeed(
    federationId: string,
    options?: { gapLimit?: number },
  ): Promise<{ recoveredNotes: EcashNote[]; recoveredGrains: bigint }> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const quorum = readQuorumSize(rec.info);
      const fedId = federationId.toLowerCase();
      const gapLimit = options?.gapLimit ?? DEFAULT_RESTORE_GAP_LIMIT;

      const treeIds = [
        rec.info.trees.active_tree_id,
        ...rec.info.trees.retired_trees.map((t) => t.tree_id),
      ];

      const recoveredNotes: EcashNote[] = [];
      let recoveredGrains = 0n;

      for (const treeId of treeIds) {
        let counter = 0;
        let consecutiveEmpty = 0;
        let maxFoundCounter = -1;

        while (consecutiveEmpty < gapLimit) {
          const batchSize = Math.min(gapLimit - consecutiveEmpty, RESTORE_PADDING_MULTIPLE);
          const derivedBatch: Array<{ counter: number; secretHex: string; hintTagHex: string }> =
            [];
          for (let i = 0; i < batchSize; i++) {
            const d = await deriveEcashNoteSecret(this.masterSeedHex, fedId, treeId, counter);
            derivedBatch.push({ counter, secretHex: d.secretHex, hintTagHex: d.hintTagHex });
            counter++;
          }

          const tags = derivedBatch.map((d) => d.hintTagHex);
          while (tags.length % RESTORE_PADDING_MULTIPLE !== 0) {
            tags.push(randomHex(16));
          }

          // H1 / M7: Query multiple guardians for recovery hints!
          const resp = await client.restoreHintsMultiGuardian(tags, quorum);
          const byTag = new Map(derivedBatch.map((d) => [d.hintTagHex.toLowerCase(), d]));
          const matchedCandidates: Array<{
            counter: number;
            leafIndex: number;
            amountGrains: bigint;
            lockHashHex: string;
            secretHex: string;
            noteIdHex: string;
            commitmentHex: string;
            nullifierHex: string;
          }> = [];

          for (const entry of resp.hints) {
            if (entry.tree_id !== treeId) continue;
            const match = byTag.get(entry.tag.toLowerCase());
            if (!match) continue;
            try {
              const pt = await decryptRecoveryHint(match.secretHex, entry.ciphertext);
              const prim = await computeNotePrimitives({
                federationId: fedId,
                treeId,
                amountGrains: pt.amountGrains,
                lockHashHex: pt.lockHashHex,
                secretHex: match.secretHex,
              });
              matchedCandidates.push({
                counter: match.counter,
                leafIndex: entry.leaf_index,
                amountGrains: pt.amountGrains,
                lockHashHex: pt.lockHashHex,
                secretHex: match.secretHex,
                noteIdHex: prim.noteIdHex,
                commitmentHex: prim.commitmentHex,
                nullifierHex: prim.nullifierHex,
              });
              if (match.counter > maxFoundCounter) maxFoundCounter = match.counter;
            } catch {
              // Ignore undecryptable tag collision
            }
          }

          if (matchedCandidates.length === 0) {
            consecutiveEmpty += batchSize;
            continue;
          }
          consecutiveEmpty = 0;

          // H1 / M7: Multi-guardian quorum `/v1/checkstate`!
          const nfs = matchedCandidates.map((c) => c.nullifierHex);
          while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
            nfs.push(randomHex(32));
          }
          const check = await client.checkStateQuorum(treeId, nfs, quorum);

          for (let i = 0; i < matchedCandidates.length; i++) {
            if (check.states[i] !== 'UNSPENT') continue;
            const c = matchedCandidates[i]!;
            if (this.notes.some((n) => n.nullifierHex === c.nullifierHex)) continue;

            // C1 / M7: Cryptographically verify Merkle inclusion of EVERY restored leaf
            // against an ML-DSA-65 quorum-attested root! Reject forged hints!
            await this.verifyOutputLeafInclusions(fedId, treeId, [
              { leafIndex: c.leafIndex, commitmentHex: c.commitmentHex },
            ]);

            const note: EcashNote = {
              federationId: fedId,
              treeId,
              leafIndex: c.leafIndex,
              amount: c.amountGrains,
              secretHex: c.secretHex,
              noteIdHex: c.noteIdHex,
              commitmentHex: c.commitmentHex,
              nullifierHex: c.nullifierHex,
              lockHashHex: c.lockHashHex,
              state: 'UNSPENT',
              hdCounter: c.counter,
            };
            this.notes.push(note);
            recoveredNotes.push(note);
            recoveredGrains += c.amountGrains;
          }
        }

        const key = `${fedId}:${treeId}`;
        const minSafeNext = maxFoundCounter >= 0 ? maxFoundCounter + 1 + RESTORE_SAFETY_MARGIN : 0;
        const existing = this.noteCounters.get(key) ?? 0;
        if (minSafeNext > existing) {
          this.noteCounters.set(key, minSafeNext);
        }
        // Retire any prepared reservations that were already discovered on-chain/federation.
        if (maxFoundCounter >= 0) {
          const curRes = this.preparedReservations.get(key);
          if (curRes) {
            const remaining = curRes.filter((c) => c > maxFoundCounter);
            if (remaining.length > 0) this.preparedReservations.set(key, remaining);
            else this.preparedReservations.delete(key);
          }
        }
      }

      await this.save();
      return { recoveredNotes, recoveredGrains };
    });
  }

  /** Reconcile pending melts & verify note nullifier states via multi-guardian quorum (H1). */
  async recoverPending(
    federationId?: string,
  ): Promise<{ settledMelts: number; reconciledNotes: number }> {
    let settledMelts = 0;
    const meltQuotes = [...this.pendingMelts.values()].filter(
      (m) => !federationId || m.federationId.toLowerCase() === federationId.toLowerCase(),
    );
    for (const m of meltQuotes) {
      const q = await this.pollMeltQuote(m.federationId, m.quoteId);
      if (q.state === 'CONFIRMED' || q.state === 'REFUNDED') settledMelts++;
    }

    let reconciledNotes = 0;
    await this.mutex.run(async () => {
      const byFedTree = new Map<string, EcashNote[]>();
      for (const n of this.notes) {
        if (n.state !== 'UNSPENT' && n.state !== 'PENDING_SEND') continue;
        if (federationId && n.federationId.toLowerCase() !== federationId.toLowerCase()) continue;
        const key = `${n.federationId}:${n.treeId}`;
        const arr = byFedTree.get(key) ?? [];
        arr.push(n);
        byFedTree.set(key, arr);
      }

      for (const [key, group] of byFedTree.entries()) {
        const [fedId, treeIdStr] = key.split(':');
        const treeId = Number(treeIdStr);
        const rec = this.requireFederation(fedId!);
        const client = this.getClientForFederation(fedId!);
        const nfs = group.map((n) => n.nullifierHex);
        while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
          nfs.push(randomHex(32));
        }
        const check = await client.checkStateQuorum(treeId, nfs, readQuorumSize(rec.info));
        for (let i = 0; i < group.length; i++) {
          if (check.states[i] === 'SPENT' || check.states[i] === 'PRUNED') {
            group[i]!.state = 'SPENT';
            reconciledNotes++;
          } else if (check.states[i] === 'UNSPENT' && group[i]!.state === 'PENDING_SEND') {
            group[i]!.state = 'UNSPENT';
            reconciledNotes++;
          }
        }
      }
      await this.save();
    });

    return { settledMelts, reconciledNotes };
  }

  async migrateRetiredTrees(federationId: string): Promise<EcashNote[]> {
    const rec = this.requireFederation(federationId);
    const activeTreeId = rec.info.trees.active_tree_id;
    const retiredTreeIds = [
      ...new Set(
        this.notes
          .filter(
            (n) =>
              n.federationId.toLowerCase() === federationId.toLowerCase() &&
              n.state === 'UNSPENT' &&
              n.treeId !== activeTreeId &&
              n.lockHashHex.toLowerCase() === BEARER_LOCK_HASH_HEX,
          )
          .map((n) => n.treeId),
      ),
    ];

    const migrated: EcashNote[] = [];
    for (const oldTreeId of retiredTreeIds) {
      while (true) {
        const note = await this.consolidateNotes(federationId, oldTreeId);
        if (!note) break;
        migrated.push(note);
      }
    }
    return migrated;
  }

  private async save(): Promise<void> {
    const state: PersistedEcashState = {
      version: 1,
      network: this.network,
      masterSeedHex: this.masterSeedHex,
      subseedIndex: this.subseedIndex,
      federations: Object.fromEntries(this.federations.entries()),
      noteCounters: Object.fromEntries(this.noteCounters.entries()),
      ...(this.preparedReservations.size > 0
        ? { preparedReservations: Object.fromEntries(this.preparedReservations.entries()) }
        : {}),
      mintClaimCounters: Object.fromEntries(this.mintClaimCounters.entries()),
      notes: this.notes.map((n) => ({ ...n, amount: n.amount.toString() })),
      pendingMintQuotes: [...this.pendingMintQuotes.values()].map((q) => ({
        ...q,
        amountGrains: q.amountGrains.toString(),
      })),
      pendingMelts: [...this.pendingMelts.values()].map((m) => ({
        ...m,
        payoutGrains: m.payoutGrains.toString(),
        feeReserveGrains: m.feeReserveGrains.toString(),
        feeGrains: m.feeGrains.toString(),
        changeNotes: m.changeNotes.map((c) => ({ ...c, amount: c.amount.toString() })),
        refundNote: m.refundNote
          ? { ...m.refundNote, amount: m.refundNote.amount.toString() }
          : undefined,
      })),
      htlcSecrets: [...this.htlcSecrets.values()].map((h) => ({
        ...h,
        amountGrains: h.amountGrains.toString(),
      })),
    };
    await this.storage.set(this.storageKey, JSON.stringify(state));
  }
}
