/**
 * Multi-Federation SIP-0002 v1.1 Post-Quantum eCash Wallet (`EcashWallet`).
 *
 * Implements:
 * - Strict federation verification (`3M > 2N` BFT quorum, deterministic `federation_id`,
 *   NIST FIPS-204 ML-DSA-65 quorum attestations on every quote/root/mint/swap response)
 * - Privacy-preserving 1,024-leaf Merkle subtree sync (`GET /v1/merkle/subtree/{tree}/{bucket}`)
 * - Owner-authenticated minting (SQIsign claim keypair + ChaCha20-Poly1305 recovery hints)
 * - Winterfell FRI STARK swaps, sends (`scashA...` bearer, P2PK, context-bound P2PK),
 *   and mandatory swap-on-receipt (`receive`)
 * - Confirmation-atomic melting (Path A clean un-spend & Path B BFT refund-note mint)
 * - Post-quantum BLAKE3 + SQIsign HTLCs (`createHtlcInvoice`, `createHtlcNote`, `claimHtlc`, `refundHtlc`)
 * - Privacy-padded BIP-39 deterministic seed recovery (`restoreFromSeed`), crash recovery (`recoverPending`),
 *   and retired-tree migration (`migrateRetiredTrees`)
 */

import {
  computeContextSecret,
  computeHtlcDigest,
  computeNotePrimitives,
  decodeEcashToken,
  decryptRecoveryHint,
  deriveEcashNoteSecret,
  deriveMintClaimKeypair,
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
} from '../crypto/index.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../storage/index.js';
import {
  AsyncMutex,
  DUST_FLOOR_GRAINS,
  TypedEventEmitter,
  randomHex,
  type NetworkId,
} from '../types/common.js';
import type {
  DecodedToken,
  EcashFederationBalance,
  EcashNote,
  FederationInfo,
  HtlcInvoice,
  LockDescriptor,
  MeltQuote,
  MeltResponse,
  MeltSpeed,
  MintOutputSpec,
  MintQuote,
  PendingMeltRecord,
  PendingMintQuoteRecord,
  ReceiveEcashResult,
  SendEcashResult,
} from '../types/ecash.js';
import { AttestationError, InsufficientFundsError, ScrupleError } from '../types/errors.js';
import { ScrupleMintClient } from './mint-client.js';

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
const SUBTREE_SYNC_MAX_ATTEMPTS = 4;

export interface EcashWalletOptions {
  network: NetworkId;
  storage?: StorageAdapter;
  storageKey?: string;
  /** Custom `fetch` implementation passed to `ScrupleMintClient` instances. */
  fetch?: typeof globalThis.fetch;
  /** Default HTTP timeout in ms for mint requests (default: 20,000). */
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
  attestedEpochTimestamp: number;
}

interface PersistedEcashState {
  version: 1;
  network: NetworkId;
  masterSeedHex: string;
  federations: Record<string, StoredFederationRecord>;
  /** Monotonic HD note secret counter per `${federationId}:${treeId}`. NEVER resets on restore. */
  noteCounters: Record<string, number>;
  /** Monotonic mint-claim SQIsign key counter per `${federationId}`. */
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

export class EcashWallet extends TypedEventEmitter<EcashWalletEvents> {
  readonly network: NetworkId;

  private readonly storage: StorageAdapter;
  private readonly storageKey: string;
  private readonly fetchImpl?: typeof globalThis.fetch;
  private readonly timeoutMs?: number;
  private readonly mutex = new AsyncMutex();

  private readonly masterSeedHex: string;
  private federations = new Map<string, StoredFederationRecord>();
  private noteCounters = new Map<string, number>();
  private mintClaimCounters = new Map<string, number>();
  private notes: EcashNote[] = [];
  private pendingMintQuotes = new Map<string, PendingMintQuoteRecord>();
  private pendingMelts = new Map<string, PendingMeltRecord>();
  private cachedUserLockKeypair: { pubkeyHex: string; secretKeyHex: string } | null = null;

  private constructor(state: PersistedEcashState, options: EcashWalletOptions) {
    super();
    this.network = options.network;
    this.storage = options.storage ?? new MemoryStorageAdapter();
    this.storageKey = options.storageKey ?? `ecash:${options.network}`;
    this.fetchImpl = options.fetch;
    this.timeoutMs = options.timeoutMs;
    this.masterSeedHex = state.masterSeedHex;

    for (const [fedId, rec] of Object.entries(state.federations)) {
      this.federations.set(fedId.toLowerCase(), rec);
    }
    for (const [k, v] of Object.entries(state.noteCounters)) {
      this.noteCounters.set(k, v);
    }
    for (const [k, v] of Object.entries(state.mintClaimCounters)) {
      this.mintClaimCounters.set(k, v);
    }
    this.notes = state.notes.map((n) => ({ ...n, amount: BigInt(n.amount) }));
    for (const q of state.pendingMintQuotes) {
      this.pendingMintQuotes.set(q.quoteId, { ...q, amountGrains: BigInt(q.amountGrains) });
    }
    for (const m of state.pendingMelts) {
      this.pendingMelts.set(m.quoteId, {
        ...m,
        payoutGrains: BigInt(m.payoutGrains),
        feeReserveGrains: BigInt(m.feeReserveGrains),
        feeGrains: BigInt(m.feeGrains),
        changeNotes: m.changeNotes.map((c) => ({ ...c, amount: BigInt(c.amount) })),
        refundNote: m.refundNote ? { ...m.refundNote, amount: BigInt(m.refundNote.amount) } : undefined,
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
    };
    const wallet = new EcashWallet(state, options);
    await wallet.save();
    return wallet;
  }

  static async load(options: EcashWalletOptions): Promise<EcashWallet | null> {
    const storage = options.storage ?? new MemoryStorageAdapter();
    const storageKey = options.storageKey ?? `ecash:${options.network}`;
    const raw = await storage.get(storageKey);
    if (!raw) return null;
    return new EcashWallet(JSON.parse(raw) as PersistedEcashState, options);
  }

  /** Return this wallet's deterministic 83-byte SQIsign pubkey hex used for P2PK/HTLC locks. */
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

  // ---- Federation Management ----

  /**
   * Join a SIP-0002 federation by gateway URL.
   * Cryptographically verifies `3M > 2N` quorum safety, deterministic `federation_id`,
   * network match, ML-DSA-65 pubkey lengths, and sanity-checks `swap_fee_grains`.
   */
  async joinFederation(gatewayUrl: string): Promise<FederationInfo> {
    return this.mutex.run(async () => {
      const client = this.makeClient([gatewayUrl]);
      const info = await client.getInfo();
      await this.validateAndStoreFederation(info, gatewayUrl);
      await this.save();
      this.emit('federation:joined', info);
      return info;
    });
  }

  /** Refresh federation info and verify its active Merkle root ML-DSA-65 attestation. */
  async syncFederation(federationId: string): Promise<FederationInfo> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
      const info = await client.getInfo();
      if (info.federation_id.toLowerCase() !== federationId.toLowerCase()) {
        throw new AttestationError(
          `Gateway returned mismatched federation_id ${info.federation_id} (expected ${federationId})`,
        );
      }
      await this.validateAndStoreFederation(info, rec.gatewayUrls[0]!);
      const rootResp = await client.getMerkleRoot(info.trees.active_tree_id);
      await verifyMerkleRootAttestation(info, rootResp);
      const updated = this.requireFederation(federationId);
      updated.attestedEpochTimestamp = Math.max(
        updated.attestedEpochTimestamp,
        rootResp.epoch_timestamp,
      );
      await this.save();
      return info;
    });
  }

  private async validateAndStoreFederation(info: FederationInfo, seedUrl: string): Promise<void> {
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

    const guardianUrls = info.custody.guardians
      .map((g) => g.url)
      .filter((u) => typeof u === 'string' && u.length > 0);
    const urls = [...new Set([seedUrl.replace(/\/+$/, ''), ...guardianUrls.map((u) => u.replace(/\/+$/, ''))])];
    const fedId = info.federation_id.toLowerCase();
    const existing = this.federations.get(fedId);

    this.federations.set(fedId, {
      info,
      gatewayUrls: urls,
      lastSyncedUnix: Math.floor(Date.now() / 1000),
      attestedEpochTimestamp: Math.max(existing?.attestedEpochTimestamp ?? 0, info.epoch_timestamp),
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

  /** Return detailed balances for every joined federation. */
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

  /** Return total spendable eCash balance (across all federations, or for one `federationId`). */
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

  // ---- Privacy-Preserving Subtree Sync ----

  private async fetchVerifiedPath(
    federationId: string,
    treeId: number,
    leafIndex: number,
    commitmentHex: string,
  ): Promise<{ anchorRootHex: string; siblingsHex: string[]; epochTimestamp: number }> {
    const rec = this.requireFederation(federationId);
    const client = this.makeClient(rec.gatewayUrls);
    const bucketIndex = Math.floor(leafIndex / SUBTREE_BUCKET_SIZE);

    for (let attempt = 0; attempt < SUBTREE_SYNC_MAX_ATTEMPTS; attempt++) {
      const rootResp = await client.getMerkleRoot(treeId);
      await verifyMerkleRootAttestation(rec.info, rootResp);

      try {
        const subtree = await client.getMerkleSubtree(treeId, bucketIndex);
        if (subtree.anchor_root !== rootResp.anchor_root) {
          // Concurrent append advanced the tree between root & subtree fetches — retry.
          continue;
        }
        const siblingsHex = await verifyAndExtractSubtreePath(
          rec.info,
          subtree,
          leafIndex,
          commitmentHex,
          rootResp,
        );
        return {
          anchorRootHex: rootResp.anchor_root,
          siblingsHex,
          epochTimestamp: rootResp.epoch_timestamp,
        };
      } catch (err) {
        if (attempt === SUBTREE_SYNC_MAX_ATTEMPTS - 1) {
          // Fallback to `/v1/merkle/path/{treeId}/{leafIndex}` while still strictly verifying
          // the ML-DSA-65 attested anchor_root and depth-28 BLAKE3 Merkle inclusion!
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
          return {
            anchorRootHex: rootResp.anchor_root,
            siblingsHex: pathResp.siblings,
            epochTimestamp: rootResp.epoch_timestamp,
          };
        }
      }
    }

    throw new AttestationError(
      `Failed to synchronize verified Merkle subtree for tree ${treeId} leaf ${leafIndex}`,
    );
  }

  // ---- Counter Helpers ----

  private nextNoteCounter(federationId: string, treeId: number): number {
    const key = `${federationId.toLowerCase()}:${treeId}`;
    const cur = this.noteCounters.get(key) ?? 0;
    this.noteCounters.set(key, cur + 1);
    return cur;
  }

  private nextMintClaimCounter(federationId: string): number {
    const key = federationId.toLowerCase();
    const cur = this.mintClaimCounters.get(key) ?? 0;
    this.mintClaimCounters.set(key, cur + 1);
    return cur;
  }

  // ---- Minting (L1 XSL -> eCash) ----

  /**
   * Request a deposit quote to mint eCash from Scruple L1.
   * Derives a fresh per-quote SQIsign `claim_pubkey` and verifies `>= M` ML-DSA-65 guardian sigs.
   */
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

      const claimIdx = this.nextMintClaimCounter(federationId);
      const claimKp = await deriveMintClaimKeypair(this.masterSeedHex, federationId, claimIdx);
      const client = this.makeClient(rec.gatewayUrls);
      const quote = await client.createMintQuote(amountGrains, claimKp.pubkeyHex);

      // Verify owner binding + ML-DSA-65 quorum attestation before ever presenting deposit address!
      if (quote.claim_pubkey && quote.claim_pubkey.toLowerCase() !== claimKp.pubkeyHex.toLowerCase()) {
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

  /** Poll current L1 deposit status of a mint quote. */
  async pollMintQuote(federationId: string, quoteId: string): Promise<MintQuote> {
    const client = this.getClientForFederation(federationId);
    const quote = await client.getMintQuote(quoteId);
    const pending = this.pendingMintQuotes.get(quoteId);
    if (pending) {
      pending.state = quote.state;
      await this.save();
    }
    return quote;
  }

  /**
   * Claim a `PAID` mint quote, signing with the quote's bound SQIsign claim key, attaching a
   * ChaCha20-Poly1305 recovery hint, and verifying the `MintResponse` ML-DSA-65 attestation.
   */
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
      const counter = this.nextNoteCounter(federationId, treeId);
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
      await verifyMintResponseAttestation(rec.info, resp, outputs.length);

      const prim = await computeNotePrimitives({
        federationId,
        treeId,
        amountGrains: credited,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        secretHex: derived.secretHex,
      });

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

  /** Poll a mint quote until `PAID` (optionally auto-claiming when paid). */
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
        const notes = options?.autoClaim !== false ? await this.claimMintQuote(federationId, quoteId) : undefined;
        return { quote, notes };
      }
      if (quote.state === 'ISSUED' || quote.state === 'EXPIRED' || quote.state === 'DOUBLE_SPEND_DETECTED') {
        return { quote };
      }
      await new Promise((r) => setTimeout(r, interval));
    }
    throw new ScrupleError('WATCH_TIMEOUT', `Timed out waiting for mint quote ${quoteId}`);
  }

  // ---- Internal Note Selection & Consolidation ----

  private selectNotesForAmount(
    federationId: string,
    requiredGrains: bigint,
  ): { treeId: number; selected: EcashNote[] } {
    const fedId = federationId.toLowerCase();
    const unspent = this.notes.filter(
      (n) => n.federationId.toLowerCase() === fedId && n.state === 'UNSPENT',
    );
    const totalAvailable = unspent.reduce((acc, n) => acc + n.amount, 0n);
    if (totalAvailable < requiredGrains) {
      throw new InsufficientFundsError(totalAvailable, requiredGrains);
    }

    // Group by treeId (SIP-0002 swap/melt inputs must share a single `in_tree_id`).
    const byTree = new Map<number, EcashNote[]>();
    for (const n of unspent) {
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
      `Available balance (${totalAvailable}) is fragmented across > ${MAX_SWAP_INPUTS} notes or multiple trees; call consolidateNotes() first.`,
    );
  }

  /** Consolidate up to 4 small notes in a tree into 1 fresh note in `active_tree_id`. */
  async consolidateNotes(federationId: string, treeId?: number): Promise<EcashNote | null> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const fedId = federationId.toLowerCase();
      const targetTree = treeId ?? rec.info.trees.active_tree_id;
      const candidates = this.notes
        .filter(
          (n) =>
            n.federationId.toLowerCase() === fedId &&
            n.state === 'UNSPENT' &&
            n.treeId === targetTree,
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

    // Fetch verified Merkle paths for all inputs against a consistent anchor root.
    const paths = await Promise.all(
      inputNotes.map((n) => this.fetchVerifiedPath(federationId, inTreeId, n.leafIndex, n.commitmentHex)),
    );
    const anchorRootHex = paths[0]!.anchorRootHex;
    // If concurrent appends caused paths to have different anchor roots, re-sync all inputs once.
    const finalPaths = paths.every((p) => p.anchorRootHex === anchorRootHex)
      ? paths
      : await Promise.all(
          inputNotes.map((n) =>
            this.fetchVerifiedPath(federationId, inTreeId, n.leafIndex, n.commitmentHex),
          ),
        );

    const proveInputs: ProveInputNote[] = inputNotes.map((n, idx) => ({
      amount: n.amount,
      lockHashHex: n.lockHashHex,
      secretHex: n.secretHex,
      leafIndex: n.leafIndex,
      merkleSiblingsHex: finalPaths[idx]!.siblingsHex,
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
        hdCounter = this.nextNoteCounter(federationId, outTreeId);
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

    const requestId = `swap_${randomHex(16)}`;
    const swapReq = await prepareAndProveSwap({
      federationId,
      requestId,
      inTreeId,
      outTreeId,
      anchorRootHex: finalPaths[0]!.anchorRootHex,
      feeGrains,
      inputs: proveInputs,
      outputs: preparedOutputs.map((o) => o.proveOut),
    });

    const resp = await client.submitSwap(swapReq);
    await verifySwapResponseAttestation(rec.info, resp, preparedOutputs.length, requestId, outTreeId);

    // Mark spent inputs as SPENT.
    const spentNfs = new Set(inputNotes.map((n) => n.nullifierHex));
    for (const n of this.notes) {
      if (spentNfs.has(n.nullifierHex)) {
        n.state = 'SPENT';
      }
    }

    const createdNotes: EcashNote[] = [];
    for (let i = 0; i < preparedOutputs.length; i++) {
      const o = preparedOutputs[i]!;
      const leafIndex = resp.leaf_indices[i]!;
      const prim = await computeNotePrimitives({
        federationId,
        treeId: outTreeId,
        amountGrains: o.amount,
        lockHashHex: o.lockHashHex,
        secretHex: o.secretHex,
      });
      const note: EcashNote = {
        federationId: federationId.toLowerCase(),
        treeId: outTreeId,
        leafIndex,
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

    rec.attestedEpochTimestamp = Math.max(rec.attestedEpochTimestamp, resp.epoch_timestamp);
    await this.save();
    return createdNotes;
  }

  // ---- Sending (Bearer, P2PK, Context-Bound P2PK) ----

  /**
   * Send a portable `scashA...` bearer eCash token via Winterfell FRI STARK `/v1/swap`.
   */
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

  /**
   * Send a post-quantum SQIsign P2PK-locked `scashA...` eCash token (optionally context-bound
   * per SIP-0002 §3.7 for Nostr tips or payment requests).
   */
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
      if (amountGrains <= 0n) {
        throw new ScrupleError('INVALID_AMOUNT', 'Send amount must be > 0 grains');
      }
      const rec = this.requireFederation(federationId);
      const fee = BigInt(rec.info.fees.swap_fee_grains);
      const { treeId, selected } = this.selectNotesForAmount(federationId, amountGrains + fee);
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

  // ---- Receiving (Mandatory Swap-On-Receipt) ----

  /** Decode and inspect a `scashA...` token offline without touching the network. */
  async inspectToken(tokenStr: string): Promise<DecodedToken> {
    return decodeEcashToken(tokenStr);
  }

  /**
   * Receive a `scashA...` token by performing SIP-0002's mandatory swap-on-receipt into fresh
   * HD-recoverable wallet notes via Winterfell FRI STARK `/v1/swap`.
   *
   * Supports bearer tokens, P2PK claims/refunds, and HTLC claims/refunds.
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

    if (!this.federations.has(fedId)) {
      if (options?.autoJoinFederation === false) {
        throw new ScrupleError(
          'FEDERATION_NOT_JOINED',
          `Token belongs to unknown federation ${fedId}`,
        );
      }
      await this.joinFederation(decoded.gatewayUrl);
    }

    return this.mutex.run(async () => {
      const rec = this.requireFederation(fedId);
      const client = this.makeClient(rec.gatewayUrls);
      const fee = BigInt(rec.info.fees.swap_fee_grains);
      const userKp = await this.getUserLockKeypair();

      // Group token notes by treeId and process in batches of <= MAX_SWAP_INPUTS (4).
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

          const paths = await Promise.all(
            chunk.map((n, idx) =>
              this.fetchVerifiedPath(fedId, inTreeId, n.leafIndex, prims[idx]!.commitmentHex),
            ),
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
              } else {
                if (options?.refund) {
                  lockAuth = {
                    mode: 'htlcrefund',
                    lockDescHex: n.lockDescHex,
                    signerSecretKeyHex: userKp.secretKeyHex,
                  };
                } else {
                  if (!options?.htlcPreimageHex) {
                    throw new ScrupleError(
                      'MISSING_HTLC_PREIMAGE',
                      'HTLC-locked token requires htlcPreimageHex (or refund: true after locktime)',
                    );
                  }
                  lockAuth = {
                    mode: 'htlcclaim',
                    lockDescHex: n.lockDescHex,
                    preimageHex: options.htlcPreimageHex,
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
              merkleSiblingsHex: paths[idx]!.siblingsHex,
              lockAuth,
            };
          });

          const outTreeId = rec.info.trees.active_tree_id;
          const outAmount = chunkTotal - fee;
          const counter = this.nextNoteCounter(fedId, outTreeId);
          const derived = await deriveEcashNoteSecret(this.masterSeedHex, fedId, outTreeId, counter);
          const hint = await encryptRecoveryHint(derived.secretHex, outAmount, BEARER_LOCK_HASH_HEX);

          const requestId = `recv_${randomHex(16)}`;
          const swapReq = await prepareAndProveSwap({
            federationId: fedId,
            requestId,
            inTreeId,
            outTreeId,
            anchorRootHex: paths[0]!.anchorRootHex,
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
          await verifySwapResponseAttestation(rec.info, resp, 1, requestId, outTreeId);

          const outPrim = await computeNotePrimitives({
            federationId: fedId,
            treeId: outTreeId,
            amountGrains: outAmount,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            secretHex: derived.secretHex,
          });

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

  // ---- Melting (eCash -> L1 XSL, Confirmation-Atomic Path A & Path B) ----

  /** Request a melt quote to withdraw eCash to a Scruple L1 address. */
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
    return client.createMeltQuote(toAddress, amountGrains, speed);
  }

  /**
   * Submit a STARK-proven melt against `quote`.
   *
   * - `refundMode: 'pathA'` (default): Clean un-spend on timeout (zero refund note needed; restores 100% of inputs).
   * - `refundMode: 'pathB'`: Commits a deterministic HD refund note + `refund_recovery_hint` minted on timeout.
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
      const swapFee = BigInt(rec.info.fees.swap_fee_grains);
      const totalRequired = payoutGrains + feeReserveGrains + swapFee;

      const { treeId: inTreeId, selected } = this.selectNotesForAmount(federationId, totalRequired);
      const totalIn = selected.reduce((acc, n) => acc + n.amount, 0n);
      const changeGrains = totalIn - totalRequired;
      const outTreeId = rec.info.trees.active_tree_id;

      const paths = await Promise.all(
        selected.map((n) => this.fetchVerifiedPath(federationId, inTreeId, n.leafIndex, n.commitmentHex)),
      );

      const changeOutputs: ProveOutputNote[] = [];
      const pendingChangeNotes: PendingMeltRecord['changeNotes'] = [];
      if (changeGrains > 0n) {
        const counter = this.nextNoteCounter(federationId, outTreeId);
        const derived = await deriveEcashNoteSecret(this.masterSeedHex, federationId, outTreeId, counter);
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

      if (options?.refundMode === 'pathB') {
        const meltAmount = payoutGrains + feeReserveGrains;
        const rCounter = this.nextNoteCounter(federationId, outTreeId);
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
      const meltReq = await prepareAndProveMelt({
        federationId,
        requestId,
        quoteId: quote.quote_id,
        inTreeId,
        outTreeId,
        anchorRootHex: paths[0]!.anchorRootHex,
        targetAddrVersion: parsedDest.version,
        targetAddrHashHex: parsedDest.addrHashHex,
        payoutGrains,
        feeReserveGrains,
        feeGrains: swapFee,
        inputs: selected.map((n, idx) => ({
          amount: n.amount,
          lockHashHex: n.lockHashHex,
          secretHex: n.secretHex,
          leafIndex: n.leafIndex,
          merkleSiblingsHex: paths[idx]!.siblingsHex,
          lockAuth: { mode: 'bearer' },
        })),
        changeOutputs,
        refundNoteIdHex,
        refundLockHashHex,
        refundRecoveryHint,
      });

      const resp = await client.submitMelt(meltReq);

      const pendingRecord: PendingMeltRecord = {
        federationId: federationId.toLowerCase(),
        requestId,
        quoteId: quote.quote_id,
        address: quote.address,
        payoutGrains,
        feeReserveGrains,
        feeGrains: swapFee,
        inTreeId,
        outTreeId,
        inputNullifiers: selected.map((n) => n.nullifierHex),
        state: resp.state,
        changeNotes: pendingChangeNotes,
        refundNote: pendingRefundNote,
        l1Txid: resp.l1_txid ?? undefined,
        createdAtUnix: Math.floor(Date.now() / 1000),
      };

      const lockedNfs = new Set(pendingRecord.inputNullifiers);
      for (const n of this.notes) {
        if (lockedNfs.has(n.nullifierHex)) {
          n.state = 'PENDING_MELT';
        }
      }
      this.pendingMelts.set(quote.quote_id, pendingRecord);

      if (resp.state === 'CONFIRMED' || resp.state === 'REFUNDED') {
        await this.settlePendingMelt(pendingRecord, resp.state, resp.change_leaf_indices, resp.refund_leaf_index ?? undefined);
      }

      await this.save();
      this.emit('melt:submitted', { federationId, quoteId: quote.quote_id, response: resp });
      return resp;
    });
  }

  /** Poll a melt quote and automatically finalize change/refund notes when `CONFIRMED` or `REFUNDED`. */
  async pollMeltQuote(federationId: string, quoteId: string): Promise<MeltQuote> {
    return this.mutex.run(async () => {
      const client = this.getClientForFederation(federationId);
      const quote = await client.getMeltQuote(quoteId);
      const pending = this.pendingMelts.get(quoteId);
      if (pending) {
        pending.state = quote.state;
        if (quote.l1_txid) pending.l1Txid = quote.l1_txid;
        if (quote.state === 'CONFIRMED' || quote.state === 'REFUNDED') {
          await this.settlePendingMelt(
            pending,
            quote.state,
            quote.change_leaf_indices,
            quote.refund_leaf_index ?? undefined,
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

  private async settlePendingMelt(
    pending: PendingMeltRecord,
    finalState: 'CONFIRMED' | 'REFUNDED',
    changeLeafIndices: number[],
    refundLeafIndex?: number,
  ): Promise<void> {
    const lockedNfs = new Set(pending.inputNullifiers);

    if (finalState === 'CONFIRMED') {
      for (const n of this.notes) {
        if (lockedNfs.has(n.nullifierHex)) n.state = 'SPENT';
      }
      for (let i = 0; i < pending.changeNotes.length; i++) {
        const leafIndex = changeLeafIndices[i];
        if (leafIndex === undefined) continue;
        const c = pending.changeNotes[i]!;
        await this.addNoteIfMissing(pending.federationId, pending.outTreeId, leafIndex, c);
      }
    } else if (finalState === 'REFUNDED') {
      if (pending.refundNote && refundLeafIndex !== undefined) {
        // Path B: inputs SPENT, refund note + any change notes credited!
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
          const leafIndex = changeLeafIndices[i];
          if (leafIndex === undefined) continue;
          await this.addNoteIfMissing(
            pending.federationId,
            pending.outTreeId,
            leafIndex,
            pending.changeNotes[i]!,
          );
        }
      } else {
        // Path A: clean un-spend -> original notes restored to UNSPENT!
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

  // ---- Post-Quantum BLAKE3 + SQIsign HTLCs ----

  async createHtlcInvoice(
    federationId: string,
    amountGrains: bigint,
  ): Promise<{ invoice: HtlcInvoice; preimageHex: string }> {
    const preimageHex = randomHex(32);
    const htlcDigestHex = await computeHtlcDigest(preimageHex);
    const receiverPkHex = await this.getLockPubkeyHex();
    return {
      invoice: {
        federationId: federationId.toLowerCase(),
        amountGrains,
        htlcDigestHex,
        receiverPkHex,
      },
      preimageHex,
    };
  }

  async createHtlcNote(
    federationId: string,
    amountGrains: bigint,
    htlcDigestHex: string,
    receiverPkHex: string,
    locktimeSecsFromNow: bigint,
    options?: { memo?: string },
  ): Promise<{ send: SendEcashResult; locktime: bigint; lockHashHex: string }> {
    const rec = this.requireFederation(federationId);
    const userKp = await this.getUserLockKeypair();
    const baseTs = BigInt(rec.attestedEpochTimestamp || Math.floor(Date.now() / 1000));
    const locktime = baseTs + locktimeSecsFromNow;
    const lock: LockDescriptor = {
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

  async claimHtlc(tokenStr: string, preimageHex: string): Promise<ReceiveEcashResult> {
    return this.receive(tokenStr, { htlcPreimageHex: preimageHex });
  }

  async refundHtlc(tokenStr: string): Promise<ReceiveEcashResult> {
    return this.receive(tokenStr, { refund: true });
  }

  // ---- Deterministic BIP-39 Seed Restore, Crash Recovery & Tree Migration ----

  /**
   * Privacy-preserving BIP-39 deterministic seed recovery (`POST /v1/restore` + `/v1/checkstate`).
   * Pads batches to SIP-0002 §8.5 multiples (64 for restore, 32 for checkstate) and advances
   * monotonic counters past the highest recovered index + `RESTORE_SAFETY_MARGIN (16)`.
   */
  async restoreFromSeed(
    federationId: string,
    options?: { gapLimit?: number },
  ): Promise<{ recoveredNotes: EcashNote[]; recoveredGrains: bigint }> {
    return this.mutex.run(async () => {
      const rec = this.requireFederation(federationId);
      const client = this.makeClient(rec.gatewayUrls);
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
          const derivedBatch: Array<{ counter: number; secretHex: string; hintTagHex: string }> = [];
          for (let i = 0; i < batchSize; i++) {
            const d = await deriveEcashNoteSecret(this.masterSeedHex, fedId, treeId, counter);
            derivedBatch.push({ counter, secretHex: d.secretHex, hintTagHex: d.hintTagHex });
            counter++;
          }

          // Pad hint tags to multiple of 64 with random unlinkable dummy tags per SIP-0002 §8.5.
          const tags = derivedBatch.map((d) => d.hintTagHex);
          while (tags.length % RESTORE_PADDING_MULTIPLE !== 0) {
            tags.push(randomHex(16));
          }

          const resp = await client.restoreHints(tags);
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

          // Privacy-padded /v1/checkstate to filter out already-spent notes.
          const nfs = matchedCandidates.map((c) => c.nullifierHex);
          while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
            nfs.push(randomHex(32));
          }
          const check = await client.checkState(treeId, nfs);

          for (let i = 0; i < matchedCandidates.length; i++) {
            const st = check.states[i];
            if (st !== 'UNSPENT') continue;
            const c = matchedCandidates[i]!;
            if (this.notes.some((n) => n.nullifierHex === c.nullifierHex)) continue;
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

        // Advance monotonic counter past highest discovered index + safety margin (never rewind!).
        const key = `${fedId}:${treeId}`;
        const minSafeNext = maxFoundCounter >= 0 ? maxFoundCounter + 1 + RESTORE_SAFETY_MARGIN : 0;
        const existing = this.noteCounters.get(key) ?? 0;
        if (minSafeNext > existing) {
          this.noteCounters.set(key, minSafeNext);
        }
      }

      await this.save();
      return { recoveredNotes, recoveredGrains };
    });
  }

  /** Reconcile all pending melts and check spent states for local notes. */
  async recoverPending(federationId?: string): Promise<{ settledMelts: number; reconciledNotes: number }> {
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
        if (n.state !== 'UNSPENT') continue;
        if (federationId && n.federationId.toLowerCase() !== federationId.toLowerCase()) continue;
        const key = `${n.federationId}:${n.treeId}`;
        const arr = byFedTree.get(key) ?? [];
        arr.push(n);
        byFedTree.set(key, arr);
      }

      for (const [key, group] of byFedTree.entries()) {
        const [fedId, treeIdStr] = key.split(':');
        const treeId = Number(treeIdStr);
        const client = this.getClientForFederation(fedId!);
        const nfs = group.map((n) => n.nullifierHex);
        while (nfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
          nfs.push(randomHex(32));
        }
        const check = await client.checkState(treeId, nfs);
        for (let i = 0; i < group.length; i++) {
          if (check.states[i] === 'SPENT') {
            group[i]!.state = 'SPENT';
            reconciledNotes++;
          }
        }
      }
      await this.save();
    });

    return { settledMelts, reconciledNotes };
  }

  /** Migrate any notes sitting in retired Merkle trees to the federation's active tree. */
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
              n.treeId !== activeTreeId,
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
      federations: Object.fromEntries(this.federations.entries()),
      noteCounters: Object.fromEntries(this.noteCounters.entries()),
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
    };
    await this.storage.set(this.storageKey, JSON.stringify(state));
  }
}
