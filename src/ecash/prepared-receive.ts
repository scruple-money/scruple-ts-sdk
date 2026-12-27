/**
 * SIP-0002 §3.6 Optional Prepared Receive Secrets (Seedless Bearer Swap-on-Receipt).
 *
 * Allows locked wallets (e.g., biometric/Keystore-gated mobile apps, locked browser extensions,
 * or receive-only services) to execute mandatory swap-on-receipt (`POST /v1/swap`) for incoming
 * plain bearer `scashA...` tokens with ZERO access to `master_seed_64` or the BIP-39 mnemonic,
 * while preserving full 24-word `/v1/restore` recoverability.
 *
 * Enforces all six SIP-0002 §3.6 normative invariants:
 * 1. Plain bearer `scashA...` tokens only (rejects P2PK `0x01`, BLAKE3 HTLC `0x02`, SHA-256 HTLC `0x03`).
 * 2. Explicit `(federationId, treeId, counter, secretHex)` binding & active-tree rotation rejection.
 * 3. Bounded reservation pool (`<= MAX_PREPARED_RECEIVE_SECRETS = 32` < `DEFAULT_RESTORE_GAP_LIMIT = 200`).
 * 4. Pinned verified `FederationInfo` trust snapshot (never auto-joins untrusted `token.gateway_url`),
 *    M-of-N ML-DSA-65 root attestations, monotonic epochs, soft balance cap, and §8.5 query privacy.
 * 5. Atomic single-use secret consumption + pre-swap WAL keyed on `(fed_id, in_tree_id, nf0)`
 *    persisted BEFORE proving/submitting `POST /v1/swap` for idempotent crash recovery.
 * 6. Full receipt payload (`note`, `swapResponse`, `counter`, `attestedRoot`, `merkleSiblingsHex`,
 *    `inputNullifiers`, updated epochs) for verified unlock import via `EcashWallet.importPreparedReceive`.
 *
 * **Threat-model disclosure (SIP-0002 §3.6 / §8.6):**
 * Compromising the prepared-secret store never exposes `master_seed_64`, other HD counters,
 * P2PK/HTLC SQIsign keys, or mint-claim keys. However, each prepared `secretHex` **remains the
 * full bearer spend secret of any note received into it even after verified import into the full
 * wallet** until that note is later spent or rotated to a fresh unlocked counter.
 */

import {
  blake3DomainHash,
  blake3Hash,
  computeNotePrimitives,
  decodeEcashToken,
  encryptRecoveryHint,
  prepareAndProveSwap,
  verifyAndExtractSubtreePath,
  verifyFederationInfo,
  verifyMerklePath,
  verifyMerkleRootAttestation,
  verifySwapResponseAttestation,
  type ProveInputNote,
} from '../crypto/index.js';
import type { StorageAdapter } from '../storage/index.js';
import { AsyncMutex, bytesToHex, randomBytes, randomHex } from '../types/common.js';
import {
  MAX_PREPARED_RECEIVE_SECRETS,
  type EcashNote,
  type FederationInfo,
  type MerkleRootResponse,
  type PendingPreparedReceiveWal,
  type PreparedFederationSnapshot,
  type PreparedReceiveBundle,
  type PreparedReceiveReceipt,
  type PreparedReceiveSecret,
  type RecoveryHintEnvelope,
} from '../types/ecash.js';
import { AttestationError, InsufficientFundsError, ScrupleError } from '../types/errors.js';
import { ScrupleMintClient } from './mint-client.js';

const BEARER_LOCK_HASH_HEX = '0'.repeat(64);
const SUBTREE_BUCKET_SIZE = 1024;
const MAX_SWAP_INPUTS = 4;
const CHECKSTATE_PADDING_MULTIPLE = 32;
const MAX_REASONABLE_SWAP_FEE_GRAINS = 100_000n;
const MAX_NOTE_AMOUNT_EXCLUSIVE = 1n << 62n;
const SUBTREE_SYNC_MAX_ATTEMPTS = 4;
const MULTI_INPUT_ROOT_MAX_ATTEMPTS = 3;

const DOMAIN_RECEIVE_REQUEST_ID = 'scruple-wallet-receive-req-v1';
const DOMAIN_BIND = 'scruple-ecash-bind-v1';
const BIND_CONTEXT_SWAP_HEX = '01';
const HEX_32_RE = /^[0-9a-fA-F]{64}$/;
const HEX_16_RE = /^[0-9a-fA-F]{32}$/;
const MAX_U32 = 0xffff_ffff;

export interface PreparedReceiveOptions {
  /** Optional durable storage adapter for persisting consumed secrets & pre-swap WAL entries. */
  storage?: StorageAdapter;
  /** Storage key when `storage` is provided (default: `prepared-receive:${federationId}`). */
  storageKey?: string;
  /** Custom `fetch` implementation for mint HTTP requests. */
  fetch?: typeof globalThis.fetch;
  /** Per-request HTTP timeout in milliseconds. */
  timeoutMs?: number;
}

export interface PreparedReceiveVaultOptions extends PreparedReceiveOptions {
  /** Required when using `PreparedReceiveVault.load()`. */
  storageKey?: string;
}

function u32LeHex(value: number): string {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, value >>> 0, true);
  return bytesToHex(buf);
}

function utf8ToHex(text: string): string {
  return bytesToHex(new TextEncoder().encode(text));
}

function readQuorumSize(info: FederationInfo): number {
  return Math.max(1, info.custody.guardians_total - info.custody.threshold + 1);
}

function isValidU32(n: unknown): n is number {
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= MAX_U32;
}

function canonicalGuardianKeySet(info: FederationInfo): string {
  return info.custody.guardians
    .map((g) => `${g.guardian_id}:${g.mldsa65_pk}:${g.cold_master_pk}:${g.hot_master_pk}`)
    .sort()
    .join('|');
}

/**
 * Deterministically derive the SIP-0002 receive `request_id` purely from `(nf0Hex, noteIdHex)`:
 *
 * `rx_<hex(BLAKE3("scruple-wallet-receive-req-v1" || nf0_32 || note_id_32)[0..12])>`
 *
 * Bit-for-bit identical to `scruple-cash-wallet`'s `derive_receive_request_id`, enabling
 * seedless idempotent retries against the mint's §6.3 `(in_tree_id, nf0)` idempotency cache.
 */
export async function deriveReceiveRequestId(nf0Hex: string, noteIdHex: string): Promise<string> {
  if (!HEX_32_RE.test(nf0Hex) || !HEX_32_RE.test(noteIdHex)) {
    throw new ScrupleError(
      'INVALID_ARGUMENT',
      'deriveReceiveRequestId requires 32-byte hex nf0Hex and noteIdHex',
    );
  }
  const digest = await blake3DomainHash(
    DOMAIN_RECEIVE_REQUEST_ID,
    nf0Hex.toLowerCase() + noteIdHex.toLowerCase(),
  );
  return `rx_${digest.slice(0, 24)}`;
}

/**
 * Compute the canonical SIP-0002 `POST /v1/swap` `bind_digest` matching
 * `scruple_cash_core::compute_swap_bind_digest` bit-for-bit:
 *
 * - `hints_hash = [0u8; 32]` if empty, else `BLAKE3(u32_le(len) || for each hint: tag_16 || u32_le(ct.len) || ct)`
 * - `bind_digest = BLAKE3("scruple-ecash-bind-v1" || 0x01 || u32_le(request_id.len) || request_id || hints_hash)`
 */
export async function computeSwapBindDigest(
  requestId: string,
  recoveryHints: RecoveryHintEnvelope[],
): Promise<string> {
  let hintsHashHex: string;
  if (recoveryHints.length === 0) {
    hintsHashHex = '00'.repeat(32);
  } else {
    let payloadHex = u32LeHex(recoveryHints.length);
    for (const hint of recoveryHints) {
      const tag = hint.tag.trim().toLowerCase();
      const ct = hint.ciphertext.trim().toLowerCase();
      if (!HEX_16_RE.test(tag) || ct.length % 2 !== 0 || !/^[0-9a-f]*$/.test(ct)) {
        throw new ScrupleError('INVALID_ARGUMENT', 'Malformed recovery hint envelope');
      }
      payloadHex += tag + u32LeHex(ct.length / 2) + ct;
    }
    hintsHashHex = await blake3Hash(payloadHex);
  }

  const reqHex = utf8ToHex(requestId);
  const reqByteLen = reqHex.length / 2;
  return blake3DomainHash(
    DOMAIN_BIND,
    BIND_CONTEXT_SWAP_HEX + u32LeHex(reqByteLen) + reqHex + hintsHashHex,
  );
}

/** Validate a `PreparedReceiveBundle` structurally (without ever echoing secret material). */
export function validatePreparedReceiveBundle(bundle: PreparedReceiveBundle): void {
  if (!bundle || typeof bundle !== 'object' || bundle.version !== 1) {
    throw new ScrupleError(
      'INVALID_PREPARED_BUNDLE',
      'PreparedReceiveBundle must be a version 1 object',
    );
  }
  const fed = bundle.federation;
  if (
    !fed ||
    typeof fed !== 'object' ||
    !fed.info ||
    !HEX_32_RE.test(fed.info.federation_id) ||
    !Array.isArray(fed.guardianUrls) ||
    fed.guardianUrls.length === 0
  ) {
    throw new ScrupleError(
      'INVALID_PREPARED_BUNDLE',
      'PreparedReceiveBundle missing valid pinned federation snapshot or guardianUrls',
    );
  }
  if (
    typeof fed.lastAttestedEpochId !== 'number' ||
    !Number.isInteger(fed.lastAttestedEpochId) ||
    fed.lastAttestedEpochId < 0 ||
    typeof fed.lastAttestedEpochTimestamp !== 'number' ||
    !Number.isInteger(fed.lastAttestedEpochTimestamp) ||
    fed.lastAttestedEpochTimestamp < 0
  ) {
    throw new ScrupleError(
      'INVALID_PREPARED_BUNDLE',
      'PreparedReceiveBundle has invalid attested epoch metadata',
    );
  }
  if (
    typeof fed.softBalanceCapGrains !== 'bigint' ||
    fed.softBalanceCapGrains < 0n ||
    typeof fed.currentUnspentGrains !== 'bigint' ||
    fed.currentUnspentGrains < 0n
  ) {
    throw new ScrupleError(
      'INVALID_PREPARED_BUNDLE',
      'PreparedReceiveBundle has invalid balance cap or balance snapshot',
    );
  }
  if (!Array.isArray(bundle.secrets)) {
    throw new ScrupleError('INVALID_PREPARED_BUNDLE', 'PreparedReceiveBundle missing secrets array');
  }
  if (bundle.secrets.length > MAX_PREPARED_RECEIVE_SECRETS) {
    throw new ScrupleError(
      'PREPARED_CAP_EXCEEDED',
      `PreparedReceiveBundle exceeds hard cap of ${MAX_PREPARED_RECEIVE_SECRETS} prepared secrets`,
    );
  }

  const pinnedFedId = fed.info.federation_id.toLowerCase();
  const seen = new Set<string>();
  for (const s of bundle.secrets) {
    if (
      !s ||
      typeof s !== 'object' ||
      typeof s.federationId !== 'string' ||
      s.federationId.toLowerCase() !== pinnedFedId ||
      !isValidU32(s.treeId) ||
      !isValidU32(s.counter) ||
      typeof s.secretHex !== 'string' ||
      !HEX_32_RE.test(s.secretHex) ||
      /^0{64}$/.test(s.secretHex)
    ) {
      throw new ScrupleError(
        'INVALID_PREPARED_BUNDLE',
        'PreparedReceiveBundle contains an invalid or mismatched prepared receive secret entry',
      );
    }
    const slotKey = `${s.treeId}:${s.counter}`;
    if (seen.has(slotKey)) {
      throw new ScrupleError(
        'INVALID_PREPARED_BUNDLE',
        `PreparedReceiveBundle contains duplicate prepared slot (treeId=${s.treeId}, counter=${s.counter})`,
      );
    }
    seen.add(slotKey);
  }

  if (bundle.pendingWal !== undefined) {
    if (!bundle.pendingWal || typeof bundle.pendingWal !== 'object') {
      throw new ScrupleError('INVALID_PREPARED_BUNDLE', 'PreparedReceiveBundle has malformed pendingWal');
    }
    for (const wal of Object.values(bundle.pendingWal)) {
      if (
        !wal ||
        typeof wal !== 'object' ||
        wal.federationId.toLowerCase() !== pinnedFedId ||
        !isValidU32(wal.inTreeId) ||
        !isValidU32(wal.outTreeId) ||
        !isValidU32(wal.counter) ||
        !HEX_32_RE.test(wal.nf0Hex) ||
        !HEX_32_RE.test(wal.secretHex) ||
        typeof wal.requestId !== 'string' ||
        wal.requestId.length === 0 ||
        typeof wal.feeGrains !== 'bigint' ||
        wal.feeGrains < 0n ||
        typeof wal.outAmountGrains !== 'bigint' ||
        wal.outAmountGrains <= 0n ||
        !Array.isArray(wal.outCommitmentsHex) ||
        wal.outCommitmentsHex.length === 0 ||
        !HEX_32_RE.test(wal.bindDigestHex) ||
        !Array.isArray(wal.recoveryHints) ||
        !Array.isArray(wal.inputNullifiersHex) ||
        wal.inputNullifiersHex.length === 0
      ) {
        throw new ScrupleError(
          'INVALID_PREPARED_BUNDLE',
          'PreparedReceiveBundle contains a malformed pendingWal entry',
        );
      }
      if (seen.has(`${wal.outTreeId}:${wal.counter}`)) {
        throw new ScrupleError(
          'INVALID_PREPARED_BUNDLE',
          `PreparedReceiveBundle has slot (treeId=${wal.outTreeId}, counter=${wal.counter}) both unused and in pendingWal`,
        );
      }
    }
  }

  if (bundle.consumedSlots !== undefined) {
    if (
      !Array.isArray(bundle.consumedSlots) ||
      !bundle.consumedSlots.every((slot) => typeof slot === 'string' && /^\d+:\d+$/.test(slot))
    ) {
      throw new ScrupleError(
        'INVALID_PREPARED_BUNDLE',
        'PreparedReceiveBundle has malformed consumedSlots array',
      );
    }
    for (const slot of bundle.consumedSlots) {
      if (seen.has(slot)) {
        throw new ScrupleError(
          'INVALID_PREPARED_BUNDLE',
          `PreparedReceiveBundle contains already-consumed slot (${slot}) in unused secrets`,
        );
      }
    }
  }
}

interface SerializedPreparedReceiveBundle {
  version: 1;
  federation: {
    info: FederationInfo;
    guardianUrls: string[];
    lastAttestedEpochId: number;
    lastAttestedEpochTimestamp: number;
    softBalanceCapGrains: string;
    currentUnspentGrains: string;
  };
  secrets: PreparedReceiveSecret[];
  pendingWal?: Record<
    string,
    Omit<PendingPreparedReceiveWal, 'feeGrains' | 'outAmountGrains'> & {
      feeGrains: string;
      outAmountGrains: string;
    }
  >;
  consumedSlots?: string[];
}

/** Serialize a `PreparedReceiveBundle` to lossless JSON (converting `bigint` fields to decimal strings). */
export function serializePreparedReceiveBundle(bundle: PreparedReceiveBundle): string {
  validatePreparedReceiveBundle(bundle);
  const wire: SerializedPreparedReceiveBundle = {
    version: 1,
    federation: {
      info: bundle.federation.info,
      guardianUrls: [...bundle.federation.guardianUrls],
      lastAttestedEpochId: bundle.federation.lastAttestedEpochId,
      lastAttestedEpochTimestamp: bundle.federation.lastAttestedEpochTimestamp,
      softBalanceCapGrains: bundle.federation.softBalanceCapGrains.toString(),
      currentUnspentGrains: bundle.federation.currentUnspentGrains.toString(),
    },
    secrets: bundle.secrets.map((s) => ({
      federationId: s.federationId.toLowerCase(),
      treeId: s.treeId,
      counter: s.counter,
      secretHex: s.secretHex.toLowerCase(),
    })),
    ...(bundle.pendingWal && Object.keys(bundle.pendingWal).length > 0
      ? {
          pendingWal: Object.fromEntries(
            Object.entries(bundle.pendingWal).map(([k, v]) => [
              k,
              {
                ...v,
                feeGrains: v.feeGrains.toString(),
                outAmountGrains: v.outAmountGrains.toString(),
              },
            ]),
          ),
        }
      : {}),
    ...(bundle.consumedSlots && bundle.consumedSlots.length > 0
      ? { consumedSlots: [...new Set(bundle.consumedSlots)].sort() }
      : {}),
  };
  return JSON.stringify(wire);
}

/** Deserialize and strictly validate a JSON-serialized `PreparedReceiveBundle`. */
export function deserializePreparedReceiveBundle(raw: string): PreparedReceiveBundle {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ScrupleError('INVALID_PREPARED_BUNDLE', 'PreparedReceiveBundle JSON is malformed');
  }
  if (!parsed || typeof parsed !== 'object') {
    throw new ScrupleError('INVALID_PREPARED_BUNDLE', 'PreparedReceiveBundle must be a JSON object');
  }
  const obj = parsed as Partial<SerializedPreparedReceiveBundle>;
  if (obj.version !== 1 || !obj.federation || typeof obj.federation !== 'object') {
    throw new ScrupleError(
      'INVALID_PREPARED_BUNDLE',
      'PreparedReceiveBundle has unsupported version or missing federation snapshot',
    );
  }
  const parseBigIntField = (v: unknown, label: string): bigint => {
    if (typeof v !== 'string' || !/^\d+$/.test(v)) {
      throw new ScrupleError('INVALID_PREPARED_BUNDLE', `Invalid ${label} in PreparedReceiveBundle`);
    }
    return BigInt(v);
  };

  const pendingWal: Record<string, PendingPreparedReceiveWal> = {};
  if (obj.pendingWal && typeof obj.pendingWal === 'object') {
    for (const [k, w] of Object.entries(obj.pendingWal)) {
      if (!w || typeof w !== 'object') {
        throw new ScrupleError('INVALID_PREPARED_BUNDLE', 'Malformed pendingWal entry');
      }
      pendingWal[k] = {
        ...w,
        federationId: typeof w.federationId === 'string' ? w.federationId.toLowerCase() : '',
        nf0Hex: typeof w.nf0Hex === 'string' ? w.nf0Hex.toLowerCase() : '',
        secretHex: typeof w.secretHex === 'string' ? w.secretHex.toLowerCase() : '',
        bindDigestHex: typeof w.bindDigestHex === 'string' ? w.bindDigestHex.toLowerCase() : '',
        feeGrains: parseBigIntField(w.feeGrains, 'pendingWal.feeGrains'),
        outAmountGrains: parseBigIntField(w.outAmountGrains, 'pendingWal.outAmountGrains'),
      };
    }
  }

  const bundle: PreparedReceiveBundle = {
    version: 1,
    federation: {
      info: obj.federation.info,
      guardianUrls: obj.federation.guardianUrls,
      lastAttestedEpochId: obj.federation.lastAttestedEpochId,
      lastAttestedEpochTimestamp: obj.federation.lastAttestedEpochTimestamp,
      softBalanceCapGrains: parseBigIntField(
        obj.federation.softBalanceCapGrains,
        'softBalanceCapGrains',
      ),
      currentUnspentGrains: parseBigIntField(
        obj.federation.currentUnspentGrains,
        'currentUnspentGrains',
      ),
    },
    secrets: Array.isArray(obj.secrets)
      ? obj.secrets.map((s) => ({
          federationId: typeof s?.federationId === 'string' ? s.federationId.toLowerCase() : '',
          treeId: s?.treeId,
          counter: s?.counter,
          secretHex: typeof s?.secretHex === 'string' ? s.secretHex.toLowerCase() : '',
        }))
      : [],
    ...(Object.keys(pendingWal).length > 0 ? { pendingWal } : {}),
    ...(Array.isArray(obj.consumedSlots) && obj.consumedSlots.length > 0
      ? { consumedSlots: obj.consumedSlots }
      : {}),
  };

  validatePreparedReceiveBundle(bundle);
  return bundle;
}

function cloneBundle(bundle: PreparedReceiveBundle): PreparedReceiveBundle {
  return deserializePreparedReceiveBundle(serializePreparedReceiveBundle(bundle));
}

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

interface VerifiedPathResult {
  anchorRootHex: string;
  siblingsHex: string[];
  attestedRoot: MerkleRootResponse;
  epochId: number;
  epochTimestamp: number;
}

async function fetchVerifiedPathWithSnapshot(
  info: FederationInfo,
  client: ScrupleMintClient,
  treeId: number,
  leafIndex: number,
  commitmentHex: string,
  epochFloor: { epochId: number; epochTimestamp: number },
): Promise<VerifiedPathResult> {
  const bucketIndex = Math.floor(leafIndex / SUBTREE_BUCKET_SIZE);

  for (let attempt = 0; attempt < SUBTREE_SYNC_MAX_ATTEMPTS; attempt++) {
    const rootResp = await client.getMerkleRoot(treeId);
    await verifyMerkleRootAttestation(info, rootResp, {
      minEpochId: epochFloor.epochId,
      minEpochTimestamp: epochFloor.epochTimestamp,
    });

    try {
      const subtree = await client.getMerkleSubtree(treeId, bucketIndex);
      if (subtree.anchor_root !== rootResp.anchor_root) {
        continue;
      }
      const siblingsHex = await verifyAndExtractSubtreePath(
        info,
        subtree,
        rootResp,
        leafIndex,
        commitmentHex,
        {
          minEpochId: epochFloor.epochId,
          minEpochTimestamp: epochFloor.epochTimestamp,
        },
      );
      if (rootResp.epoch_id > epochFloor.epochId) epochFloor.epochId = rootResp.epoch_id;
      if (rootResp.epoch_timestamp > epochFloor.epochTimestamp) {
        epochFloor.epochTimestamp = rootResp.epoch_timestamp;
      }
      return {
        anchorRootHex: rootResp.anchor_root,
        siblingsHex,
        attestedRoot: rootResp,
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
        if (rootResp.epoch_id > epochFloor.epochId) epochFloor.epochId = rootResp.epoch_id;
        if (rootResp.epoch_timestamp > epochFloor.epochTimestamp) {
          epochFloor.epochTimestamp = rootResp.epoch_timestamp;
        }
        return {
          anchorRootHex: rootResp.anchor_root,
          siblingsHex: pathResp.siblings,
          attestedRoot: rootResp,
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

async function fetchConsistentInputPathsWithSnapshot(
  info: FederationInfo,
  client: ScrupleMintClient,
  treeId: number,
  inputs: Array<{ leafIndex: number; commitmentHex: string }>,
  epochFloor: { epochId: number; epochTimestamp: number },
): Promise<{ anchorRootHex: string; siblingsList: string[][] }> {
  for (let attempt = 0; attempt < MULTI_INPUT_ROOT_MAX_ATTEMPTS; attempt++) {
    const paths = await Promise.all(
      inputs.map((inp) =>
        fetchVerifiedPathWithSnapshot(
          info,
          client,
          treeId,
          inp.leafIndex,
          inp.commitmentHex,
          epochFloor,
        ),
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

/** Verify pinned federation immutability against a refreshed `/v1/info` response (SIP-0002 §6.1 / M8). */
async function verifyRefreshedPinnedFederation(
  pinned: FederationInfo,
  refreshed: FederationInfo,
): Promise<void> {
  const pinnedFedId = pinned.federation_id.toLowerCase();
  if (refreshed.federation_id.toLowerCase() !== pinnedFedId) {
    throw new AttestationError(
      `Pinned federation_id mismatch: expected ${pinnedFedId}, gateway advertised ${refreshed.federation_id}`,
    );
  }
  if (refreshed.network !== pinned.network) {
    throw new AttestationError(
      `Federation network "${refreshed.network}" does not match pinned "${pinned.network}"`,
    );
  }
  if (BigInt(refreshed.fees.swap_fee_grains) > MAX_REASONABLE_SWAP_FEE_GRAINS) {
    throw new AttestationError(
      `Federation swap_fee_grains (${refreshed.fees.swap_fee_grains}) exceeds safety ceiling (${MAX_REASONABLE_SWAP_FEE_GRAINS})`,
    );
  }
  await verifyFederationInfo(refreshed);
  if (
    refreshed.custody.threshold !== pinned.custody.threshold ||
    refreshed.custody.guardians_total !== pinned.custody.guardians_total ||
    refreshed.suite_id !== pinned.suite_id ||
    canonicalGuardianKeySet(refreshed) !== canonicalGuardianKeySet(pinned)
  ) {
    throw new AttestationError('Pinned federation quorum parameters or guardian keys changed unexpectedly');
  }
}

/**
 * Stateful, mutex-serialized seedless receiver for SIP-0002 §3.6 prepared receive secrets.
 *
 * Designed to live outside biometric/passphrase unlock boundaries (e.g., Android background
 * receiver, locked Chrome MV3 extension, or receive-only worker) backed by an optional
 * `StorageAdapter`. Ensures concurrent receives never reuse a prepared secret and persists
 * pre-swap WAL records BEFORE calling `POST /v1/swap`.
 *
 * **Threat-model disclosure (SIP-0002 §3.6 / §8.6):** Every stored `secretHex` remains the full
 * bearer spend secret of any note received into it even after verified import into the full
 * wallet until that note is later spent or rotated.
 */
export class PreparedReceiveVault {
  private readonly mutex = new AsyncMutex();
  private readonly storage?: StorageAdapter;
  private readonly storageKey: string;
  private readonly fetchImpl?: typeof globalThis.fetch;
  private readonly timeoutMs?: number;
  private bundle: PreparedReceiveBundle;

  constructor(bundle: PreparedReceiveBundle, options?: PreparedReceiveVaultOptions) {
    validatePreparedReceiveBundle(bundle);
    this.bundle = cloneBundle(bundle);
    this.storage = options?.storage;
    this.storageKey =
      options?.storageKey ?? `prepared-receive:${this.bundle.federation.info.federation_id.toLowerCase()}`;
    this.fetchImpl = options?.fetch;
    this.timeoutMs = options?.timeoutMs;
  }

  /** Create a `PreparedReceiveVault` and persist the bundle immediately if `storage` is configured. */
  static async fromBundle(
    bundle: PreparedReceiveBundle,
    options?: PreparedReceiveVaultOptions,
  ): Promise<PreparedReceiveVault> {
    const vault = new PreparedReceiveVault(bundle, options);
    await vault.persist();
    return vault;
  }

  /** Load an existing persisted `PreparedReceiveVault` from `storage` (returns `null` if absent). */
  static async load(
    options: PreparedReceiveVaultOptions & { storage: StorageAdapter; storageKey: string },
  ): Promise<PreparedReceiveVault | null> {
    const raw = await options.storage.get(options.storageKey);
    if (!raw) return null;
    const bundle = deserializePreparedReceiveBundle(raw);
    return new PreparedReceiveVault(bundle, options);
  }

  /** Return a defensive snapshot of the current `PreparedReceiveBundle`. */
  getBundle(): PreparedReceiveBundle {
    return cloneBundle(this.bundle);
  }

  /** Return the pinned federation ID served by this vault. */
  getFederationId(): string {
    return this.bundle.federation.info.federation_id.toLowerCase();
  }

  /** Count remaining unused prepared receive secrets (optionally filtered to `treeId`). */
  remainingCount(treeId?: number): number {
    if (treeId === undefined) return this.bundle.secrets.length;
    return this.bundle.secrets.filter((s) => s.treeId === treeId).length;
  }

  /** List active in-flight pre-swap WAL entries (for diagnostics or crash-retry inspection). */
  listPendingWal(): PendingPreparedReceiveWal[] {
    return Object.values(this.bundle.pendingWal ?? {});
  }

  /** Redacted string summary (never exposes prepared secret bytes). */
  toString(): string {
    return `PreparedReceiveVault(federationId=${this.getFederationId()}, remaining=${this.remainingCount()}, pendingWal=${this.listPendingWal().length})`;
  }

  /**
   * Replace/refresh the vault's bundle after an unlocked wallet refills `prepareReceiveSecrets()`,
   * preserving any in-flight `pendingWal` entries and never dropping an already-inflight counter back
   * into the unused pool.
   */
  async updateBundle(nextBundle: PreparedReceiveBundle): Promise<void> {
    await this.mutex.run(async () => {
      validatePreparedReceiveBundle(nextBundle);
      const nextFedId = nextBundle.federation.info.federation_id.toLowerCase();
      if (nextFedId !== this.getFederationId()) {
        throw new ScrupleError(
          'FEDERATION_MISMATCH',
          `Cannot update PreparedReceiveVault for ${this.getFederationId()} with bundle for ${nextFedId}`,
        );
      }
      const existingWal = this.bundle.pendingWal ?? {};
      const mergedWal: Record<string, PendingPreparedReceiveWal> = {
        ...existingWal,
        ...(nextBundle.pendingWal ?? {}),
      };
      const inFlightSlots = new Set(
        Object.values(mergedWal).map((w) => `${w.outTreeId}:${w.counter}`),
      );
      const mergedConsumedSlots = new Set<string>([
        ...(this.bundle.consumedSlots ?? []),
        ...(nextBundle.consumedSlots ?? []),
        ...inFlightSlots,
      ]);
      const filteredSecrets = nextBundle.secrets.filter(
        (s) => !mergedConsumedSlots.has(`${s.treeId}:${s.counter}`),
      );
      const staleOverlap = filteredSecrets.length < nextBundle.secrets.length;
      const effectiveUnspentGrains =
        staleOverlap &&
        this.bundle.federation.currentUnspentGrains > nextBundle.federation.currentUnspentGrains
          ? this.bundle.federation.currentUnspentGrains
          : nextBundle.federation.currentUnspentGrains;
      const mergedEpochId = Math.max(
        this.bundle.federation.lastAttestedEpochId,
        nextBundle.federation.lastAttestedEpochId,
      );
      const mergedEpochTs = Math.max(
        this.bundle.federation.lastAttestedEpochTimestamp,
        nextBundle.federation.lastAttestedEpochTimestamp,
      );

      this.bundle = cloneBundle({
        version: 1,
        federation: {
          ...nextBundle.federation,
          lastAttestedEpochId: mergedEpochId,
          lastAttestedEpochTimestamp: mergedEpochTs,
          currentUnspentGrains: effectiveUnspentGrains,
        },
        secrets: filteredSecrets,
        ...(Object.keys(mergedWal).length > 0 ? { pendingWal: mergedWal } : {}),
        ...(mergedConsumedSlots.size > 0
          ? { consumedSlots: [...mergedConsumedSlots].sort() }
          : {}),
      });
      await this.persist();
    });
  }

  private async persist(): Promise<void> {
    if (!this.storage) return;
    await this.storage.set(this.storageKey, serializePreparedReceiveBundle(this.bundle));
  }

  /**
   * Execute seedless mandatory swap-on-receipt (`POST /v1/swap`) for an incoming plain bearer
   * `scashA...` token using the vault's pinned federation snapshot and next unused prepared secret.
   *
   * Enforces ALL six SIP-0002 §3.6 invariants, including single-use consumption + pre-swap WAL
   * persistence before `POST /v1/swap` so crashes/dropped HTTP responses retry idempotently.
   */
  async receive(tokenStr: string): Promise<PreparedReceiveReceipt> {
    return this.mutex.run(async () => {
      const { receipt, nextBundle } = await executePreparedReceiveCore(
        tokenStr,
        this.bundle,
        async (updated) => {
          this.bundle = updated;
          await this.persist();
        },
        { fetch: this.fetchImpl, timeoutMs: this.timeoutMs },
      );
      this.bundle = nextBundle;
      await this.persist();
      return receipt;
    });
  }
}

async function executePreparedReceiveCore(
  tokenStr: string,
  initialBundle: PreparedReceiveBundle,
  persistCheckpoint: (bundle: PreparedReceiveBundle) => Promise<void>,
  networkOpts: { fetch?: typeof globalThis.fetch; timeoutMs?: number },
): Promise<{ receipt: PreparedReceiveReceipt; nextBundle: PreparedReceiveBundle }> {
  validatePreparedReceiveBundle(initialBundle);
  let bundle = cloneBundle(initialBundle);

  // Invariant #1: Decode scashA... token and strictly require plain bearer inputs ONLY.
  const decoded = await decodeEcashToken(tokenStr);
  if (decoded.notes.length === 0) {
    throw new ScrupleError('INVALID_TOKEN', 'Incoming eCash token contains no notes');
  }
  for (const note of decoded.notes) {
    if (
      note.lock !== undefined ||
      (note.lockDescHex !== undefined && note.lockDescHex.trim().length > 0) ||
      note.lockHashHex.toLowerCase() !== BEARER_LOCK_HASH_HEX
    ) {
      throw new ScrupleError(
        'UNLOCK_REQUIRED',
        'Seedless prepared receive supports plain bearer scashA tokens only; unlock the full wallet to claim P2PK or HTLC locked tokens',
      );
    }
  }
  if (decoded.notes.length > MAX_SWAP_INPUTS) {
    throw new ScrupleError(
      'UNLOCK_REQUIRED',
      `Seedless prepared receive supports at most ${MAX_SWAP_INPUTS} bearer notes per swap; unlock the full wallet for multi-batch tokens`,
    );
  }
  const inTreeId = decoded.notes[0]!.treeId;
  if (!decoded.notes.every((n) => n.treeId === inTreeId)) {
    throw new ScrupleError(
      'UNLOCK_REQUIRED',
      'Seedless prepared receive requires all notes in a token to share a single treeId; unlock the full wallet for multi-tree tokens',
    );
  }

  // Invariant #4 (C8): Strictly verify pinned federation snapshot; NEVER trust or auto-join token.gatewayUrl!
  const pinnedFed = bundle.federation;
  const pinnedFedId = pinnedFed.info.federation_id.toLowerCase();
  if (decoded.federationId.toLowerCase() !== pinnedFedId) {
    throw new ScrupleError(
      'FEDERATION_NOT_JOINED',
      `Token belongs to unpinned federation ${decoded.federationId}; seedless receive refuses auto-joining untrusted gateway URLs (unlock the full wallet to join explicitly)`,
    );
  }
  await verifyFederationInfo(pinnedFed.info);

  const client = new ScrupleMintClient({
    urls: pinnedFed.guardianUrls,
    fetch: networkOpts.fetch,
    timeoutMs: networkOpts.timeoutMs,
  });

  // Refresh federation metadata strictly from pinned guardian URLs and verify immutable custody keys.
  const quorum = readQuorumSize(pinnedFed.info);
  const syncedInfo =
    pinnedFed.guardianUrls.length > 1 ? await client.getInfoQuorum(quorum) : await client.getInfo();
  await verifyRefreshedPinnedFederation(pinnedFed.info, syncedInfo);

  const fee = BigInt(syncedInfo.fees.swap_fee_grains);
  const totalIn = decoded.notes.reduce((acc, n) => acc + n.amount, 0n);
  if (totalIn <= fee) {
    throw new InsufficientFundsError(
      totalIn,
      fee + 1n,
      'Token value does not cover federation swap fee',
    );
  }
  const outAmount = totalIn - fee;
  if (outAmount <= 0n || outAmount >= MAX_NOTE_AMOUNT_EXCLUSIVE) {
    throw new ScrupleError('INVALID_AMOUNT', 'Swap output amount out of valid SIP-0002 range');
  }

  const inputPrims = await Promise.all(
    decoded.notes.map((n) =>
      computeNotePrimitives({
        federationId: pinnedFedId,
        treeId: inTreeId,
        amountGrains: n.amount,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        secretHex: n.secretHex,
      }),
    ),
  );
  const inputNullifiers = inputPrims.map((p) => p.nullifierHex.toLowerCase());
  const nf0Hex = inputNullifiers[0]!;
  const walKey = `${pinnedFedId}:${inTreeId}:${nf0Hex}`;
  const activeTreeId = syncedInfo.trees.active_tree_id;

  const epochFloor = {
    epochId: pinnedFed.lastAttestedEpochId,
    epochTimestamp: pinnedFed.lastAttestedEpochTimestamp,
  };

  // Fetch consistent ML-DSA-65 attested input Merkle paths via 1,024-leaf privacy subtrees.
  const { anchorRootHex, siblingsList } = await fetchConsistentInputPathsWithSnapshot(
    syncedInfo,
    client,
    inTreeId,
    decoded.notes.map((n, idx) => ({
      leafIndex: n.leafIndex,
      commitmentHex: inputPrims[idx]!.commitmentHex,
    })),
    epochFloor,
  );

  // Invariant #5: Reuse existing pre-swap WAL entry on crash/network retry without burning a new slot.
  const existingWal = bundle.pendingWal?.[walKey];
  let walEntry: PendingPreparedReceiveWal;
  let outNoteIdHex: string;

  if (existingWal) {
    if (existingWal.outTreeId !== activeTreeId) {
      throw new ScrupleError(
        'ACTIVE_TREE_ROTATED',
        `Federation active_tree_id rotated to ${activeTreeId} while retrying pending prepared receive for tree ${existingWal.outTreeId}; unlock the full wallet to reconcile`,
      );
    }
    if (
      existingWal.inputNullifiersHex.length !== inputNullifiers.length ||
      existingWal.inputNullifiersHex.some((nf, i) => nf.toLowerCase() !== inputNullifiers[i])
    ) {
      throw new ScrupleError(
        'INVALID_WAL_STATE',
        'Existing prepared receive WAL input nullifiers do not match incoming token',
      );
    }
    const existingPrim = await computeNotePrimitives({
      federationId: pinnedFedId,
      treeId: existingWal.outTreeId,
      amountGrains: existingWal.outAmountGrains,
      lockHashHex: BEARER_LOCK_HASH_HEX,
      secretHex: existingWal.secretHex,
    });
    outNoteIdHex = existingPrim.noteIdHex;
    walEntry = existingWal;
  } else {
    // Enforce per-federation soft balance cap BEFORE consuming a prepared slot (Invariant #4).
    if (pinnedFed.currentUnspentGrains + outAmount > pinnedFed.softBalanceCapGrains) {
      throw new ScrupleError(
        'SOFT_BALANCE_CAP_EXCEEDED',
        `Receiving ${outAmount} grains would exceed pinned soft balance cap (${pinnedFed.softBalanceCapGrains} grains; current snapshot ${pinnedFed.currentUnspentGrains} grains)`,
      );
    }

    // Invariant #2: Select lowest unused counter explicitly bound to (pinnedFedId, activeTreeId).
    const matchingSecrets = bundle.secrets
      .filter((s) => s.federationId.toLowerCase() === pinnedFedId && s.treeId === activeTreeId)
      .sort((a, b) => a.counter - b.counter);

    if (matchingSecrets.length === 0) {
      const hasOtherTreeSecrets = bundle.secrets.some(
        (s) => s.federationId.toLowerCase() === pinnedFedId && s.treeId !== activeTreeId,
      );
      if (hasOtherTreeSecrets) {
        throw new ScrupleError(
          'ACTIVE_TREE_ROTATED',
          `Federation active_tree_id rotated to ${activeTreeId} while locked; unlock the full wallet and re-prepare receive secrets for tree ${activeTreeId}`,
        );
      }
      throw new ScrupleError(
        'NO_PREPARED_SECRETS',
        `No unused prepared receive secrets remain for federation ${pinnedFedId} tree ${activeTreeId}; unlock the full wallet to replenish`,
      );
    }

    // SIP-0002 §8.5: Padded, uniformly shuffled quorum /v1/checkstate BEFORE consuming a secret
    // so an already-spent token never burns a prepared counter slot.
    const taggedNfs: Array<{ nf: string; inputIdx?: number }> = inputNullifiers.map((nf, i) => ({
      nf,
      inputIdx: i,
    }));
    while (taggedNfs.length % CHECKSTATE_PADDING_MULTIPLE !== 0) {
      taggedNfs.push({ nf: randomHex(32) });
    }
    shuffleInPlace(taggedNfs);
    const check = await client.checkStateQuorum(
      inTreeId,
      taggedNfs.map((t) => t.nf),
      quorum,
    );
    for (let i = 0; i < taggedNfs.length; i++) {
      if (taggedNfs[i]!.inputIdx !== undefined && check.states[i] !== 'UNSPENT') {
        throw new ScrupleError(
          'TOKEN_ALREADY_SPENT',
          `Incoming bearer note state is ${check.states[i]} (expected UNSPENT)`,
        );
      }
    }

    const selected = matchingSecrets[0]!;
    const outPrim = await computeNotePrimitives({
      federationId: pinnedFedId,
      treeId: activeTreeId,
      amountGrains: outAmount,
      lockHashHex: BEARER_LOCK_HASH_HEX,
      secretHex: selected.secretHex,
    });
    const recoveryHint = await encryptRecoveryHint(
      selected.secretHex,
      outAmount,
      BEARER_LOCK_HASH_HEX,
    );
    const requestId = await deriveReceiveRequestId(nf0Hex, outPrim.noteIdHex);
    const bindDigestHex = await computeSwapBindDigest(requestId, [recoveryHint]);

    outNoteIdHex = outPrim.noteIdHex;
    walEntry = {
      federationId: pinnedFedId,
      inTreeId,
      nf0Hex,
      outTreeId: activeTreeId,
      counter: selected.counter,
      secretHex: selected.secretHex,
      requestId,
      feeGrains: fee,
      outAmountGrains: outAmount,
      outCommitmentsHex: [outPrim.commitmentHex],
      bindDigestHex,
      recoveryHints: [recoveryHint],
      inputNullifiersHex: inputNullifiers,
      createdAtUnix: Math.floor(Date.now() / 1000),
    };

    // Invariant #5: Atomically consume selected secret AND persist WAL BEFORE proving or POST /v1/swap!
    const consumedSlotKey = `${selected.treeId}:${selected.counter}`;
    const remainingSecrets = bundle.secrets.filter(
      (s) => !(s.treeId === selected.treeId && s.counter === selected.counter),
    );
    const nextPendingWal: Record<string, PendingPreparedReceiveWal> = {
      ...(bundle.pendingWal ?? {}),
      [walKey]: walEntry,
    };
    const nextConsumedSlots = [...new Set([...(bundle.consumedSlots ?? []), consumedSlotKey])].sort();
    bundle = {
      version: 1,
      federation: {
        ...bundle.federation,
        lastAttestedEpochId: epochFloor.epochId,
        lastAttestedEpochTimestamp: epochFloor.epochTimestamp,
      },
      secrets: remainingSecrets,
      pendingWal: nextPendingWal,
      consumedSlots: nextConsumedSlots,
    };
    await persistCheckpoint(bundle);
  }

  // Prove Winterfell FRI STARK swap purely from preparedSecret.secretHex (zero seed!).
  const proveInputs: ProveInputNote[] = decoded.notes.map((n, idx) => ({
    amount: n.amount,
    lockHashHex: BEARER_LOCK_HASH_HEX,
    secretHex: n.secretHex,
    leafIndex: n.leafIndex,
    merkleSiblingsHex: siblingsList[idx]!,
    lockAuth: { mode: 'bearer' },
  }));

  const swapReq = await prepareAndProveSwap({
    federationId: pinnedFedId,
    requestId: walEntry.requestId,
    inTreeId,
    outTreeId: walEntry.outTreeId,
    anchorRootHex,
    feeGrains: walEntry.feeGrains,
    inputs: proveInputs,
    outputs: [
      {
        amount: walEntry.outAmountGrains,
        lockHashHex: BEARER_LOCK_HASH_HEX,
        noteIdHex: outNoteIdHex,
        recoveryHint: walEntry.recoveryHints[0],
      },
    ],
  });

  if (
    swapReq.bind_digest.toLowerCase() !== walEntry.bindDigestHex.toLowerCase() ||
    swapReq.out_commitments[0]?.toLowerCase() !== walEntry.outCommitmentsHex[0]?.toLowerCase()
  ) {
    throw new ScrupleError(
      'INVALID_WAL_STATE',
      'Prepared receive STARK swap request diverged from persisted WAL commitment or bind_digest',
    );
  }

  const swapResp = await client.submitSwap(swapReq);
  await verifySwapResponseAttestation(
    syncedInfo,
    swapResp,
    1,
    walEntry.requestId,
    walEntry.outTreeId,
    {
      minEpochId: epochFloor.epochId,
      minEpochTimestamp: epochFloor.epochTimestamp,
    },
  );
  if (swapResp.epoch_id > epochFloor.epochId) epochFloor.epochId = swapResp.epoch_id;
  if (swapResp.epoch_timestamp > epochFloor.epochTimestamp) {
    epochFloor.epochTimestamp = swapResp.epoch_timestamp;
  }

  const outPrim = await computeNotePrimitives({
    federationId: pinnedFedId,
    treeId: walEntry.outTreeId,
    amountGrains: walEntry.outAmountGrains,
    lockHashHex: BEARER_LOCK_HASH_HEX,
    secretHex: walEntry.secretHex,
  });

  // C1 / Invariant #5: Verify 1,024-leaf subtree Merkle inclusion proof of the received output leaf!
  const outLeafIndex = swapResp.leaf_indices[0]!;
  const outPath = await fetchVerifiedPathWithSnapshot(
    syncedInfo,
    client,
    walEntry.outTreeId,
    outLeafIndex,
    outPrim.commitmentHex,
    epochFloor,
  );

  // Clear WAL entry & advance pinned federation snapshot atomically.
  const remainingWal = { ...(bundle.pendingWal ?? {}) };
  delete remainingWal[walKey];
  const nextBundle: PreparedReceiveBundle = {
    version: 1,
    federation: {
      info: syncedInfo,
      guardianUrls: [...pinnedFed.guardianUrls],
      lastAttestedEpochId: epochFloor.epochId,
      lastAttestedEpochTimestamp: epochFloor.epochTimestamp,
      softBalanceCapGrains: pinnedFed.softBalanceCapGrains,
      currentUnspentGrains: pinnedFed.currentUnspentGrains + walEntry.outAmountGrains,
    },
    secrets: bundle.secrets,
    ...(Object.keys(remainingWal).length > 0 ? { pendingWal: remainingWal } : {}),
    ...(bundle.consumedSlots && bundle.consumedSlots.length > 0
      ? { consumedSlots: bundle.consumedSlots }
      : {}),
  };

  const note: EcashNote = {
    federationId: pinnedFedId,
    treeId: walEntry.outTreeId,
    leafIndex: outLeafIndex,
    amount: walEntry.outAmountGrains,
    secretHex: walEntry.secretHex,
    noteIdHex: outPrim.noteIdHex,
    commitmentHex: outPrim.commitmentHex,
    nullifierHex: outPrim.nullifierHex,
    lockHashHex: BEARER_LOCK_HASH_HEX,
    state: 'UNSPENT',
    hdCounter: walEntry.counter,
  };

  const receipt: PreparedReceiveReceipt = {
    version: 1,
    federationId: pinnedFedId,
    inTreeId,
    inputNullifiers,
    note,
    swapResponse: swapResp,
    counter: walEntry.counter,
    anchorRootHex: outPath.anchorRootHex,
    merkleSiblingsHex: outPath.siblingsHex,
    attestedRoot: outPath.attestedRoot,
    updatedAttestedEpochId: epochFloor.epochId,
    updatedAttestedEpochTimestamp: epochFloor.epochTimestamp,
  };

  return { receipt, nextBundle };
}

/**
 * Standalone seedless bearer receive helper implementing SIP-0002 §3.6.
 *
 * Accepts either a `PreparedReceiveVault` (recommended for concurrent receives + durable WAL)
 * or a `PreparedReceiveBundle` (with optional `options.storage` for durable pre-swap WAL).
 * Works with ZERO access to `master_seed_64` or the BIP-39 mnemonic, and works identically for
 * both mnemonic-backed primary wallets and SIP-0003 sub-seed wallets.
 *
 * **Threat-model disclosure (SIP-0002 §3.6 / §8.6):** The received note's `secretHex` was
 * pre-derived from the prepared receive store and remains its full bearer spend secret even
 * after verified import into the full wallet until that note is later spent or rotated.
 */
export async function receiveWithPrepared(
  tokenStr: string,
  bundleOrVault: PreparedReceiveBundle | PreparedReceiveVault,
  options?: PreparedReceiveOptions,
): Promise<{ receipt: PreparedReceiveReceipt; updatedBundle: PreparedReceiveBundle }> {
  if (bundleOrVault instanceof PreparedReceiveVault) {
    const receipt = await bundleOrVault.receive(tokenStr);
    return { receipt, updatedBundle: bundleOrVault.getBundle() };
  }

  validatePreparedReceiveBundle(bundleOrVault);
  const storageKey =
    options?.storageKey ??
    `prepared-receive:${bundleOrVault.federation.info.federation_id.toLowerCase()}`;

  // If durable storage already holds a persisted state for this federation, merge `bundleOrVault`
  // via `updateBundle()` so BOTH crash-retries with a stale bundle (preserving `pendingWal`,
  // `consumedSlots`, and monotonic epochs/caps) AND newly refilled bundles from
  // `prepareReceiveSecrets()` work seamlessly.
  let vault: PreparedReceiveVault;
  if (options?.storage) {
    const persisted = await options.storage.get(storageKey);
    if (persisted) {
      const loaded = deserializePreparedReceiveBundle(persisted);
      if (
        loaded.federation.info.federation_id.toLowerCase() ===
        bundleOrVault.federation.info.federation_id.toLowerCase()
      ) {
        vault = new PreparedReceiveVault(loaded, { ...options, storageKey });
        await vault.updateBundle(bundleOrVault);
      } else {
        vault = new PreparedReceiveVault(bundleOrVault, { ...options, storageKey });
      }
    } else {
      vault = new PreparedReceiveVault(bundleOrVault, { ...options, storageKey });
    }
  } else {
    vault = new PreparedReceiveVault(bundleOrVault, { ...options, storageKey });
  }

  const receipt = await vault.receive(tokenStr);
  return { receipt, updatedBundle: vault.getBundle() };
}
