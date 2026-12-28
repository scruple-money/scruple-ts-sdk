import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  blake3DomainHash,
  computeEpochAttestationDigest,
  computeFederationId,
  computeHtlcDigest,
  computeHtlcSha256Digest,
  computeMintQuoteAttestationDigest,
  computeNotePrimitives,
  deriveEcashNoteSecret,
  deriveHdKey,
  encodeEcashToken,
  encodeLockDescriptor,
  encryptRecoveryHint,
  generateMnemonic,
  mldsa65Keygen,
  mldsa65SignBft,
  mnemonicToSeed,
  verifyStarkProof,
} from '../../src/crypto/index.js';
import {
  PreparedReceiveVault,
  computeSwapBindDigest,
  deriveReceiveRequestId,
  deserializePreparedReceiveBundle,
  preparedWalKey,
  receiveWithPrepared,
  serializePreparedReceiveBundle,
} from '../../src/ecash/prepared-receive.js';
import { BEARER_LOCK_HASH_HEX, EcashWallet } from '../../src/ecash/wallet.js';
import { MemoryStorageAdapter, type StorageAdapter } from '../../src/storage/index.js';
import {
  DEFAULT_SOFT_BALANCE_CAP_GRAINS,
  LOCK_TAG_HTLC,
  LOCK_TAG_HTLC_SHA256,
  LOCK_TAG_P2PK,
  MAX_PREPARED_RECEIVE_SECRETS,
  type FederationInfo,
  type MintQuote,
  type MintRequest,
  type RecoveryHintEnvelope,
  type SwapRequest,
  type SwapResponse,
} from '../../src/types/ecash.js';
import { ScrupleWallet } from '../../src/wallet/scruple-wallet.js';

/**
 * Cryptographic mock SIP-0002 federation supporting:
 * - Real 3-of-4 NIST FIPS-204 ML-DSA-65 guardian signatures
 * - Real depth-28 BLAKE3 Merkle trees per tree_id (including active tree rotation!)
 * - Real Winterfell FRI STARK proof verification on /v1/swap
 * - SIP-0002 §6.3 `(in_tree_id, nf0)` idempotency cache + injectable drop-after-commit crash hook
 * - Privacy-padded `/v1/checkstate` & `/v1/restore`
 */
async function startPreparedMockMint() {
  const guardians = [];
  const guardianSks: string[] = [];
  const dummySeed = '88'.repeat(64);
  for (let i = 0; i < 4; i++) {
    const mldsa = await mldsa65Keygen();
    const cold = await deriveHdKey(dummySeed, 200 + i * 2);
    const hot = await deriveHdKey(dummySeed, 201 + i * 2);
    guardianSks.push(mldsa.secretKeyHex);
    guardians.push({
      guardian_id: i,
      name: `g${i}`,
      url: '',
      mldsa65_pk: mldsa.pubkeyHex,
      cold_master_pk: cold.pubkeyHex,
      hot_master_pk: hot.pubkeyHex,
    });
  }

  const vaultKey = await deriveHdKey(dummySeed, 300);
  const depositAddress = vaultKey.testnetAddress;

  const emptyRoots: string[] = ['0'.repeat(64)];
  for (let h = 1; h <= 28; h++) {
    emptyRoots.push(
      await blake3DomainHash('scruple-ecash-mnode-v1', emptyRoots[h - 1]! + emptyRoots[h - 1]!),
    );
  }

  let epochId = 1;
  let epochTimestamp = 1_800_000_000;
  let activeTreeId = 0;
  const commitmentsByTree = new Map<number, string[]>([[0, []]]);
  const spentNullifiersByTree = new Map<number, Set<string>>([[0, new Set()]]);
  const idempotencyCache = new Map<
    string,
    { requestId: string; outCommitments: string[]; bindDigest: string; response: SwapResponse }
  >();
  const hintsStore: Array<{ tag: string; tree_id: number; leaf_index: number; ciphertext: string }> =
    [];
  const mintQuotes = new Map<string, MintQuote>();
  const checkstateBatchSizes: number[] = [];
  const restoreBatchSizes: number[] = [];
  const receivedSwapRequests: SwapRequest[] = [];
  let nextQuoteSeq = 1;

  // Test hooks:
  // - dropNextSwapAfterCommit: process /v1/swap durably (spending nf0 & caching response) then return 503
  // - dropNextSwapBeforeCommit: fail /v1/swap with 503 BEFORE committing any mint state
  let dropNextSwapAfterCommit = false;
  let dropNextSwapBeforeCommit = false;

  function ensureTree(treeId: number): string[] {
    let arr = commitmentsByTree.get(treeId);
    if (!arr) {
      arr = [];
      commitmentsByTree.set(treeId, arr);
    }
    if (!spentNullifiersByTree.has(treeId)) {
      spentNullifiersByTree.set(treeId, new Set());
    }
    return arr;
  }

  async function computeTreeSnapshot(treeId: number) {
    const commitments = ensureTree(treeId);
    const bucketLeaves: string[] = [];
    for (let i = 0; i < 1024; i++) {
      if (i < commitments.length) {
        bucketLeaves.push(await blake3DomainHash('scruple-ecash-mleaf-v1', commitments[i]!));
      } else {
        bucketLeaves.push(emptyRoots[0]!);
      }
    }
    let level = [...bucketLeaves];
    for (let h = 0; h < 10; h++) {
      const next: string[] = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(await blake3DomainHash('scruple-ecash-mnode-v1', level[i]! + level[i + 1]!));
      }
      level = next;
    }
    const upperSiblings: string[] = [];
    let cur = level[0]!;
    for (let h = 10; h < 28; h++) {
      upperSiblings.push(emptyRoots[h]!);
      cur = await blake3DomainHash('scruple-ecash-mnode-v1', cur + emptyRoots[h]!);
    }
    return { anchorRoot: cur, bucketLeaves, upperSiblings, leafCount: commitments.length };
  }

  let fedInfo!: FederationInfo;

  async function signEpoch(treeId: number, anchorRoot: string, leafCount: number) {
    const digest = await computeEpochAttestationDigest({
      federationId: fedInfo.federation_id,
      epochId,
      epochTimestamp,
      treeId,
      leafCount,
      anchorRootHex: anchorRoot,
    });
    const sigs = [];
    for (let i = 0; i < 3; i++) {
      sigs.push({ guardian_id: i, signature: await mldsa65SignBft(guardianSks[i]!, digest) });
    }
    return sigs;
  }

  /** Directly append a bearer or locked note commitment to `treeId` (helper for fast negative tests). */
  async function injectNoteLeaf(params: {
    treeId: number;
    amountGrains: bigint;
    secretHex: string;
    lockHashHex: string;
  }): Promise<{ leafIndex: number; commitmentHex: string; nullifierHex: string }> {
    const prim = await computeNotePrimitives({
      federationId: fedInfo.federation_id,
      treeId: params.treeId,
      amountGrains: params.amountGrains,
      lockHashHex: params.lockHashHex,
      secretHex: params.secretHex,
    });
    const arr = ensureTree(params.treeId);
    const leafIndex = arr.length;
    arr.push(prim.commitmentHex);
    epochId++;
    epochTimestamp += 5;
    return { leafIndex, commitmentHex: prim.commitmentHex, nullifierHex: prim.nullifierHex };
  }

  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', async () => {
      try {
        const url = req.url ?? '/';
        const sendJson = (status: number, data: unknown) => {
          res.writeHead(status, { 'Content-Type': 'application/json', Connection: 'close' });
          res.end(JSON.stringify(data));
        };

        if (req.method === 'GET' && url === '/v1/info') {
          const retired = [];
          for (const [tid, cms] of commitmentsByTree.entries()) {
            if (tid !== activeTreeId) {
              const snap = await computeTreeSnapshot(tid);
              retired.push({
                tree_id: tid,
                final_root: snap.anchorRoot,
                leaf_count: cms.length,
                retired_at_epoch: epochId,
                sunset_unix: epochTimestamp + 86_400,
              });
            }
          }
          return sendJson(200, {
            ...fedInfo,
            trees: { active_tree_id: activeTreeId, retired_trees: retired },
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
          });
        }

        if (req.method === 'GET' && url.startsWith('/v1/merkle/root/')) {
          const treeId = Number(url.split('/').pop());
          const snap = await computeTreeSnapshot(treeId);
          const sigs = await signEpoch(treeId, snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            tree_id: treeId,
            state: treeId === activeTreeId ? 'ACTIVE' : 'RETIRED',
            leaf_count: snap.leafCount,
            anchor_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'GET' && url.startsWith('/v1/merkle/subtree/')) {
          const parts = url.split('/');
          const treeId = Number(parts[parts.length - 2]);
          const snap = await computeTreeSnapshot(treeId);
          const sigs = await signEpoch(treeId, snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            tree_id: treeId,
            bucket_index: 0,
            bucket_height: 10,
            leaves: snap.bucketLeaves,
            upper_siblings: snap.upperSiblings,
            anchor_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'POST' && url === '/v1/mint/quote/xsl') {
          const parsed = JSON.parse(body) as { amount_grains: number; claim_pubkey: string };
          const quoteId = `mq_${nextQuoteSeq++}`;
          const expiry = epochTimestamp + 3600;
          const digest = await computeMintQuoteAttestationDigest({
            federationId: fedInfo.federation_id,
            quoteId,
            address: depositAddress,
            amountGrains: BigInt(parsed.amount_grains),
            expiryUnix: BigInt(expiry),
            claimPubkeyHex: parsed.claim_pubkey,
          });
          const sigs = [];
          for (let i = 0; i < 3; i++) {
            sigs.push({ guardian_id: i, signature: await mldsa65SignBft(guardianSks[i]!, digest) });
          }
          const quote: MintQuote = {
            quote_id: quoteId,
            address: depositAddress,
            amount_grains: parsed.amount_grains,
            credited_grains: parsed.amount_grains,
            confirmations: 6,
            required_confirmations: 6,
            state: 'PAID',
            expiry_unix: expiry,
            monitor_until_unix: expiry + 86400,
            claim_pubkey: parsed.claim_pubkey,
            guardian_sigs: sigs,
          };
          mintQuotes.set(quoteId, quote);
          return sendJson(200, quote);
        }

        if (req.method === 'GET' && url.startsWith('/v1/mint/quote/xsl/')) {
          const qid = decodeURIComponent(url.split('/').pop()!);
          const q = mintQuotes.get(qid);
          return q ? sendJson(200, q) : sendJson(404, { code: 3001, detail: 'not found' });
        }

        if (req.method === 'POST' && url === '/v1/mint/xsl') {
          const mreq = JSON.parse(body) as MintRequest;
          const q = mintQuotes.get(mreq.quote_id);
          if (!q) return sendJson(404, { code: 3001, detail: 'quote not found' });
          const arr = ensureTree(mreq.tree_id);
          const leafIndices: number[] = [];
          for (const out of mreq.outputs) {
            const buf = new Uint8Array(32 + 4 + 8 + 32 + 32);
            const dv = new DataView(buf.buffer);
            const hexToU8 = (h: string) => Uint8Array.from(Buffer.from(h, 'hex'));
            buf.set(hexToU8(fedInfo.federation_id), 0);
            dv.setUint32(32, mreq.tree_id, true);
            dv.setBigUint64(36, BigInt(out.amount), true);
            buf.set(hexToU8(out.lock_hash), 44);
            buf.set(hexToU8(out.note_id), 76);
            const cm = await blake3DomainHash(
              'scruple-ecash-cm-v1',
              Buffer.from(buf).toString('hex'),
            );
            const leafIdx = arr.length;
            arr.push(cm);
            leafIndices.push(leafIdx);
            if (out.recovery_hint) {
              hintsStore.push({
                tag: out.recovery_hint.tag,
                tree_id: mreq.tree_id,
                leaf_index: leafIdx,
                ciphertext: out.recovery_hint.ciphertext,
              });
            }
          }
          q.state = 'ISSUED';
          epochId++;
          epochTimestamp += 5;
          const snap = await computeTreeSnapshot(mreq.tree_id);
          const sigs = await signEpoch(mreq.tree_id, snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            quote_id: mreq.quote_id,
            tree_id: mreq.tree_id,
            leaf_indices: leafIndices,
            new_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'POST' && url === '/v1/swap') {
          const sreq = JSON.parse(body) as SwapRequest;
          receivedSwapRequests.push(sreq);

          if (dropNextSwapBeforeCommit) {
            dropNextSwapBeforeCommit = false;
            return sendJson(503, { code: 5002, detail: 'simulated crash before BFT commit' });
          }

          // SIP-0002 §6.3 idempotency cache keyed on (in_tree_id, nf0)
          const idemKey = `${sreq.in_tree_id}:${sreq.nullifiers[0]!.toLowerCase()}`;
          const cached = idempotencyCache.get(idemKey);
          if (cached) {
            if (
              cached.requestId === sreq.request_id &&
              cached.bindDigest === sreq.bind_digest &&
              JSON.stringify(cached.outCommitments) === JSON.stringify(sreq.out_commitments)
            ) {
              return sendJson(200, cached.response);
            }
            return sendJson(409, { code: 4002, detail: 'nullifier already spent' });
          }

          if (sreq.out_tree_id !== activeTreeId) {
            return sendJson(400, { code: 1000, detail: 'out_tree_id is not active_tree_id' });
          }

          // Real Winterfell FRI STARK verification!
          const valid = await verifyStarkProof(
            {
              federationId: fedInfo.federation_id,
              inTreeId: sreq.in_tree_id,
              outTreeId: sreq.out_tree_id,
              anchorRootHex: sreq.anchor_root,
              nullifiersHex: sreq.nullifiers,
              outCommitmentsHex: sreq.out_commitments,
              inLockHashesHex: sreq.in_lock_hashes,
              meltAmountGrains: 0n,
              feeGrains: BigInt(sreq.fee),
              bindDigestHex: sreq.bind_digest,
            },
            sreq.stark_proof_b64,
          );
          if (!valid) {
            return sendJson(400, { code: 1001, detail: 'STARK verification failed' });
          }

          const spent = spentNullifiersByTree.get(sreq.in_tree_id) ?? new Set();
          spentNullifiersByTree.set(sreq.in_tree_id, spent);
          for (const nf of sreq.nullifiers) {
            if (spent.has(nf.toLowerCase())) {
              return sendJson(409, { code: 4002, detail: 'nullifier already spent' });
            }
          }
          for (const nf of sreq.nullifiers) {
            spent.add(nf.toLowerCase());
          }

          const outArr = ensureTree(sreq.out_tree_id);
          const leafIndices: number[] = [];
          for (const cm of sreq.out_commitments) {
            const leafIdx = outArr.length;
            outArr.push(cm);
            leafIndices.push(leafIdx);
          }
          for (let i = 0; i < sreq.recovery_hints.length; i++) {
            const h: RecoveryHintEnvelope = sreq.recovery_hints[i]!;
            const leafIdx =
              sreq.recovery_hints.length === sreq.out_commitments.length
                ? leafIndices[i]!
                : leafIndices[leafIndices.length - sreq.recovery_hints.length + i]!;
            hintsStore.push({
              tag: h.tag,
              tree_id: sreq.out_tree_id,
              leaf_index: leafIdx,
              ciphertext: h.ciphertext,
            });
          }

          epochId++;
          epochTimestamp += 5;
          const snap = await computeTreeSnapshot(sreq.out_tree_id);
          const sigs = await signEpoch(sreq.out_tree_id, snap.anchorRoot, snap.leafCount);
          const swapResponse: SwapResponse = {
            request_id: sreq.request_id,
            out_tree_id: sreq.out_tree_id,
            leaf_indices: leafIndices,
            new_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          };
          idempotencyCache.set(idemKey, {
            requestId: sreq.request_id,
            outCommitments: sreq.out_commitments,
            bindDigest: sreq.bind_digest,
            response: swapResponse,
          });

          if (dropNextSwapAfterCommit) {
            dropNextSwapAfterCommit = false;
            return sendJson(503, { code: 5001, detail: 'simulated crash right after BFT commit' });
          }
          return sendJson(200, swapResponse);
        }

        if (req.method === 'POST' && url === '/v1/checkstate') {
          const parsed = JSON.parse(body) as { tree_id: number; nullifiers: string[] };
          checkstateBatchSizes.push(parsed.nullifiers.length);
          const spent = spentNullifiersByTree.get(parsed.tree_id) ?? new Set();
          return sendJson(200, {
            tree_id: parsed.tree_id,
            states: parsed.nullifiers.map((nf) => (spent.has(nf.toLowerCase()) ? 'SPENT' : 'UNSPENT')),
          });
        }

        if (req.method === 'POST' && url === '/v1/restore') {
          const parsed = JSON.parse(body) as { hint_tags: string[] };
          restoreBatchSizes.push(parsed.hint_tags.length);
          const tagSet = new Set(parsed.hint_tags.map((t) => t.toLowerCase()));
          return sendJson(200, {
            hints: hintsStore.filter((h) => tagSet.has(h.tag.toLowerCase())),
          });
        }

        return sendJson(404, { code: 3001, detail: `unhandled ${req.method} ${url}` });
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 5000, detail: String(err) }));
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as { port: number };
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  for (const g of guardians) g.url = baseUrl;

  const baseInfo: FederationInfo = {
    federation_id: '0'.repeat(64),
    network: 'testnet',
    suite_id: 1,
    status: 'ACTIVE',
    custody: {
      mode: 'federated_xsl2_tiered',
      threshold: 3,
      guardians_total: 4,
      guardians,
      cold_vault_addrs: [depositAddress],
      hot_pool_addrs: [depositAddress],
      hot_pool_cap_grains: 50_000_000_000,
      hot_hourly_rate_limit_grains: 5_000_000_000,
      hot_daily_rate_limit_grains: 25_000_000_000,
      hot_refill_threshold_grains: 10_000_000_000,
    },
    trees: { active_tree_id: 0, retired_trees: [] },
    fees: { swap_fee_grains: 1, min_melt_fee_reserve_grains: 500 },
    limits: {
      min_mint_grains: 5_000,
      max_mint_grains: 100_000_000_000,
      min_melt_grains: 5_000,
      max_melt_grains: 50_000_000_000,
      max_stark_proof_bytes: 65_536,
    },
    l1_policy: {
      standard_confirmations: 6,
      fast_confirmations: 2,
      fast_mint_max_grains: 100_000_000,
      melt_batch_interval_secs: 120,
      melt_timeout_secs: 86_400,
      late_deposit_monitor_secs: 2_592_000,
    },
    epoch_id: 1,
    epoch_timestamp: epochTimestamp,
    supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256],
  };
  const fedId = await computeFederationId(baseInfo);
  fedInfo = { ...baseInfo, federation_id: fedId };

  return {
    baseUrl,
    fedInfo,
    injectNoteLeaf,
    markSpent(treeId: number, nfHex: string) {
      const s = spentNullifiersByTree.get(treeId) ?? new Set();
      s.add(nfHex.toLowerCase());
      spentNullifiersByTree.set(treeId, s);
    },
    rotateActiveTree(nextTreeId: number) {
      activeTreeId = nextTreeId;
      ensureTree(nextTreeId);
      epochId++;
      epochTimestamp += 5;
    },
    setDropNextSwapAfterCommit(flag: boolean) {
      dropNextSwapAfterCommit = flag;
    },
    setDropNextSwapBeforeCommit(flag: boolean) {
      dropNextSwapBeforeCommit = flag;
    },
    getActiveTreeId: () => activeTreeId,
    getCheckstateBatchSizes: () => [...checkstateBatchSizes],
    getRestoreBatchSizes: () => [...restoreBatchSizes],
    getSwapRequests: () => [...receivedSwapRequests],
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe('SIP-0002 Prepared Receive Secrets (Seedless Bearer Swap-on-Receipt, Issue #24)', () => {
  let mint: Awaited<ReturnType<typeof startPreparedMockMint>>;

  beforeAll(async () => {
    mint = await startPreparedMockMint();
  });

  afterAll(async () => {
    await mint.close();
  });

  it('enforces bounded refillable pool (cap <= 32, no counter gap explosion), serialization, and deterministic request_id / bind_digest', async () => {
    const storage = new MemoryStorageAdapter();
    const { wallet } = await EcashWallet.create({ network: 'testnet', storage });
    await wallet.joinFederation(mint.baseUrl);
    const fedId = mint.fedInfo.federation_id;

    expect(MAX_PREPARED_RECEIVE_SECRETS).toBe(32);
    expect(wallet.getSoftBalanceCap(fedId)).toBe(DEFAULT_SOFT_BALANCE_CAP_GRAINS);
    await wallet.setSoftBalanceCap(fedId, 5_000_000n);
    expect(wallet.getSoftBalanceCap(fedId)).toBe(5_000_000n);

    // Reject invalid targetCount (0, negative, float, > 32)
    for (const bad of [0, -1, 1.5, 33, 200, Number.NaN]) {
      await expect(wallet.prepareReceiveSecrets(fedId, bad)).rejects.toMatchObject({
        code: 'INVALID_PREPARED_COUNT',
      });
    }

    // First prepare allocates counters [0, 1, 2, 3]
    const b1 = await wallet.prepareReceiveSecrets(fedId, 4);
    expect(b1.version).toBe(1);
    expect(b1.federation.info.federation_id).toBe(fedId);
    expect(b1.federation.softBalanceCapGrains).toBe(5_000_000n);
    expect(b1.secrets.map((s) => s.counter)).toEqual([0, 1, 2, 3]);
    expect(wallet.listPreparedReservations(fedId)).toEqual([0, 1, 2, 3]);

    // Repeated lock/unlock refill with same targetCount MUST retain [0, 1, 2, 3] and NOT bump counters!
    const reloaded = await EcashWallet.load({ network: 'testnet', storage });
    expect(reloaded).not.toBeNull();
    expect(reloaded!.listPreparedReservations(fedId)).toEqual([0, 1, 2, 3]);
    const b2 = await reloaded!.prepareReceiveSecrets(fedId, 4);
    expect(b2.secrets).toEqual(b1.secrets);

    // Increasing targetCount to 6 allocates ONLY 2 fresh counters [4, 5] (no gap explosion!)
    const b3 = await reloaded!.prepareReceiveSecrets(fedId, 6);
    expect(b3.secrets.map((s) => s.counter)).toEqual([0, 1, 2, 3, 4, 5]);

    // Max boundary 32 succeeds cleanly
    const b32 = await reloaded!.prepareReceiveSecrets(fedId, 32);
    expect(b32.secrets).toHaveLength(32);
    expect(b32.secrets.map((s) => s.counter)).toEqual(Array.from({ length: 32 }, (_, i) => i));

    // Minting while unlocked allocates counter 32 (never collides with reserved [0..31]!)
    const quote = await reloaded!.requestMintQuote(fedId, 50_000n);
    const minted = await reloaded!.claimMintQuote(fedId, quote.quote_id);
    expect(minted[0]!.hdCounter).toBe(32);
    expect(reloaded!.listPreparedReservations(fedId)).toHaveLength(32);

    // Bundle JSON serialization & validation round-trip + cap/secret-redaction guards
    const serialized = serializePreparedReceiveBundle(b1);
    const deserialized = deserializePreparedReceiveBundle(serialized);
    expect(deserialized).toEqual(b1);

    // Vault toString redacts secrets
    const vault = new PreparedReceiveVault(b1);
    expect(vault.toString()).not.toContain(b1.secrets[0]!.secretHex);
    expect(vault.remainingCount(0)).toBe(4);

    // Oversized bundle (> 32 secrets) rejected
    const oversized = {
      ...b32,
      secrets: [...b32.secrets, { federationId: fedId, treeId: 0, counter: 32, secretHex: 'aa'.repeat(32) }],
    };
    expect(() => serializePreparedReceiveBundle(oversized)).toThrow(/hard cap of 32/i);

    // Deterministic deriveReceiveRequestId matches Rust scruple-cash-wallet vector
    const nf0 = '11'.repeat(32);
    const noteId = '22'.repeat(32);
    const reqId = await deriveReceiveRequestId(nf0, noteId);
    const expectedDigest = await blake3DomainHash('scruple-wallet-receive-req-v1', nf0 + noteId);
    expect(reqId).toBe(`rx_${expectedDigest.slice(0, 24)}`);

    // Deterministic computeSwapBindDigest
    const hint = await encryptRecoveryHint(b1.secrets[0]!.secretHex, 49_999n, BEARER_LOCK_HASH_HEX);
    const bindDigest = await computeSwapBindDigest(reqId, [hint]);
    expect(bindDigest).toMatch(/^[0-9a-f]{64}$/);
  });

  it('rejects locked tokens (P2PK/HTLC/SHA256-HTLC), unknown federations (C8), balance cap overflow, spent tokens, and active-tree rotation without burning secrets', async () => {
    const { wallet } = await EcashWallet.create({ network: 'testnet' });
    await wallet.joinFederation(mint.baseUrl, { softBalanceCapGrains: 100_000n });
    const fedId = mint.fedInfo.federation_id;
    const bundle = await wallet.prepareReceiveSecrets(fedId, 4);
    const vault = new PreparedReceiveVault(bundle);

    // 1. Invariant #1: P2PK, BLAKE3 HTLC, and SHA-256 HTLC locked tokens MUST be rejected with UNLOCK_REQUIRED
    const receiverPk = await wallet.getLockPubkeyHex();
    const p2pkLock = await encodeLockDescriptor({
      kind: 'p2pk',
      receiverPkHex: receiverPk,
      locktime: 0n,
      refundPkHex: receiverPk,
    });
    const htlcLock = await encodeLockDescriptor({
      kind: 'htlc',
      htlcDigestHex: await computeHtlcDigest('33'.repeat(32)),
      receiverPkHex: receiverPk,
      locktime: 1_800_005_000n,
      refundPkHex: receiverPk,
    });
    const htlcShaLock = await encodeLockDescriptor({
      kind: 'htlc_sha256',
      htlcDigestHex: await computeHtlcSha256Digest('44'.repeat(32)),
      receiverPkHex: receiverPk,
      locktime: 1_800_005_000n,
      refundPkHex: receiverPk,
    });

    for (const lockDescHex of [p2pkLock.lockDescHex, htlcLock.lockDescHex, htlcShaLock.lockDescHex]) {
      const tok = await encodeEcashToken({
        federationId: fedId,
        gatewayUrl: mint.baseUrl,
        notes: [
          {
            treeId: 0,
            leafIndex: 0,
            amount: 20_000n,
            secretHex: '55'.repeat(32),
            lockDescHex,
          },
        ],
      });
      await expect(vault.receive(tok)).rejects.toMatchObject({ code: 'UNLOCK_REQUIRED' });
    }
    expect(vault.remainingCount(0)).toBe(4);

    // 2. Invariant #4 (C8): Unknown federation MUST be rejected and untrusted gateway_url NEVER contacted!
    let evilServerContacted = false;
    const evilServer = http.createServer((_req, res) => {
      evilServerContacted = true;
      res.writeHead(200);
      res.end('{}');
    });
    await new Promise<void>((resolve) => evilServer.listen(0, '127.0.0.1', resolve));
    const evilPort = (evilServer.address() as { port: number }).port;
    try {
      const unknownFedToken = await encodeEcashToken({
        federationId: 'ff'.repeat(32),
        gatewayUrl: `http://127.0.0.1:${evilPort}`,
        notes: [{ treeId: 0, leafIndex: 0, amount: 20_000n, secretHex: '66'.repeat(32) }],
      });
      await expect(vault.receive(unknownFedToken)).rejects.toMatchObject({
        code: 'FEDERATION_NOT_JOINED',
      });
      expect(evilServerContacted).toBe(false);
    } finally {
      await new Promise<void>((resolve) => evilServer.close(() => resolve()));
    }
    expect(vault.remainingCount(0)).toBe(4);

    // 3. Invariant #4: Soft balance cap enforcement BEFORE consuming a prepared secret
    const bigSecret = '71'.repeat(32);
    const bigLeaf = await mint.injectNoteLeaf({
      treeId: 0,
      amountGrains: 150_000n,
      secretHex: bigSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const bigToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId: 0, leafIndex: bigLeaf.leafIndex, amount: 150_000n, secretHex: bigSecret }],
    });
    await expect(vault.receive(bigToken)).rejects.toMatchObject({
      code: 'SOFT_BALANCE_CAP_EXCEEDED',
    });
    expect(vault.remainingCount(0)).toBe(4);

    // 4. Invariant #5 + §8.5: Already-spent token rejected via padded /v1/checkstate BEFORE consuming secret
    const spentSecret = '72'.repeat(32);
    const spentLeaf = await mint.injectNoteLeaf({
      treeId: 0,
      amountGrains: 25_000n,
      secretHex: spentSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    mint.markSpent(0, spentLeaf.nullifierHex);
    const spentToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        { treeId: 0, leafIndex: spentLeaf.leafIndex, amount: 25_000n, secretHex: spentSecret },
      ],
    });
    await expect(vault.receive(spentToken)).rejects.toMatchObject({
      code: 'TOKEN_ALREADY_SPENT',
    });
    expect(vault.remainingCount(0)).toBe(4);
    // Verify /v1/checkstate batch was padded to a multiple of 32 (SIP-0002 §8.5)
    const sizes = mint.getCheckstateBatchSizes();
    expect(sizes.length).toBeGreaterThan(0);
    expect(sizes.every((s) => s > 0 && s % 32 === 0)).toBe(true);

    // 5. Invariant #2: Exhausted pool fails cleanly with NO_PREPARED_SECRETS
    const emptyVault = new PreparedReceiveVault({ ...bundle, secrets: [] });
    const okSecret = '73'.repeat(32);
    const okLeaf = await mint.injectNoteLeaf({
      treeId: 0,
      amountGrains: 25_000n,
      secretHex: okSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const okToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId: 0, leafIndex: okLeaf.leafIndex, amount: 25_000n, secretHex: okSecret }],
    });
    await expect(emptyVault.receive(okToken)).rejects.toMatchObject({
      code: 'NO_PREPARED_SECRETS',
    });
  });

  it('completes end-to-end seedless receive with WAL crash-retry idempotency, verified unlock import, wrong-secret rejection, and tree-rotation detection', async () => {
    const fedId = mint.fedInfo.federation_id;

    // Receiver wallet (mnemonic-backed) joins federation and prepares 3 receive secrets
    const receiverStorage = new MemoryStorageAdapter();
    const { wallet: receiver, mnemonic: receiverMnemonic } = await ScrupleWallet.create({
      network: 'testnet',
      storage: receiverStorage,
    });
    await receiver.ecash.joinFederation(mint.baseUrl, { softBalanceCapGrains: 500_000n });

    const bundle = await receiver.prepareReceiveSecrets(fedId, 3);
    expect(bundle.secrets.map((s) => s.counter)).toEqual([0, 1, 2]);

    // Store prepared bundle in a separate locked/seedless storage vault (ZERO seed!)
    const vaultStorage = new MemoryStorageAdapter();
    const vaultKey = `vault:${fedId}`;
    const vault = await PreparedReceiveVault.fromBundle(bundle, {
      storage: vaultStorage,
      storageKey: vaultKey,
    });

    // Inject an unspent bearer note on the mock mint (simulating a third-party sender token)
    const incomingSecret = '91'.repeat(32);
    const incomingLeaf = await mint.injectNoteLeaf({
      treeId: 0,
      amountGrains: 100_000n,
      secretHex: incomingSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const incomingToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: 'https://untrusted-gateway.invalid', // MUST be ignored (C8!)
      memo: 'Seedless coffee tip',
      notes: [
        {
          treeId: 0,
          leafIndex: incomingLeaf.leafIndex,
          amount: 100_000n,
          secretHex: incomingSecret,
        },
      ],
    });

    // Simulate a crash / dropped HTTP response RIGHT AFTER the mint commits POST /v1/swap!
    mint.setDropNextSwapAfterCommit(true);
    await expect(vault.receive(incomingToken)).rejects.toThrow();

    // Verify Invariant #5: counter 0 was consumed & WAL was durably persisted BEFORE POST /v1/swap!
    const reloadedVault = await PreparedReceiveVault.load({
      storage: vaultStorage,
      storageKey: vaultKey,
    });
    expect(reloadedVault).not.toBeNull();
    expect(reloadedVault!.remainingCount(0)).toBe(2); // counters [1, 2] untouched!
    expect(reloadedVault!.listPendingWal()).toHaveLength(1);
    const wal = reloadedVault!.listPendingWal()[0]!;
    expect(wal.counter).toBe(0);
    expect(wal.nf0Hex).toBe(incomingLeaf.nullifierHex);

    // Retry with the same token: MUST reuse WAL (same counter 0, same request_id) and NOT burn counter 1!
    const receipt = await reloadedVault!.receive(incomingToken);
    expect(receipt.counter).toBe(0);
    expect(receipt.note.amount).toBe(99_999n); // 100,000 - 1 swap fee
    expect(receipt.note.hdCounter).toBe(0);
    expect(receipt.inputNullifiers).toEqual([incomingLeaf.nullifierHex]);
    expect(reloadedVault!.remainingCount(0)).toBe(2); // counter 1 STILL unused!
    expect(reloadedVault!.listPendingWal()).toHaveLength(0);
    expect(reloadedVault!.getBundle().federation.currentUnspentGrains).toBe(99_999n);
    expect(reloadedVault!.getBundle().consumedSlots).toEqual(['0:0']);

    // Stale bundle refresh MUST NEVER resurrect already-consumed counter 0!
    await reloadedVault!.updateBundle(bundle);
    expect(reloadedVault!.getBundle().secrets.map((s) => s.counter)).toEqual([1, 2]);

    // Verify the two swap attempts used identical request_id, bind_digest, and out_commitments
    const swaps = mint.getSwapRequests();
    expect(swaps.length).toBeGreaterThanOrEqual(2);
    const attempt1 = swaps[swaps.length - 2]!;
    const attempt2 = swaps[swaps.length - 1]!;
    expect(attempt2.request_id).toBe(attempt1.request_id);
    expect(attempt2.bind_digest).toBe(attempt1.bind_digest);
    expect(attempt2.out_commitments).toEqual(attempt1.out_commitments);
    expect(attempt1.bind_digest).toBe(
      await computeSwapBindDigest(attempt1.request_id, attempt1.recovery_hints),
    );

    // Negative import checks: wrong wallet / tampered secret / tampered Merkle proof MUST fail!
    const { wallet: wrongWallet } = await EcashWallet.create({ network: 'testnet' });
    await wrongWallet.joinFederation(mint.baseUrl);
    await expect(wrongWallet.importPreparedReceive(receipt)).rejects.toThrow(/HD derivation/i);

    const tamperedSecretReceipt = {
      ...receipt,
      note: { ...receipt.note, secretHex: 'aa'.repeat(32) },
    };
    await expect(receiver.importPreparedReceive(tamperedSecretReceipt)).rejects.toThrow(
      /HD derivation/i,
    );

    const tamperedMerkleReceipt = {
      ...receipt,
      merkleSiblingsHex: ['ff'.repeat(32), ...receipt.merkleSiblingsHex.slice(1)],
    };
    await expect(receiver.importPreparedReceive(tamperedMerkleReceipt)).rejects.toThrow(
      /Merkle inclusion/i,
    );

    // Verified unlock import into receiver wallet succeeds!
    const imported = await receiver.importPreparedReceive(receipt);
    expect(imported.alreadyImported).toBe(false);
    expect(imported.note.amount).toBe(99_999n);
    expect(imported.note.hdCounter).toBe(0);
    expect(receiver.ecash.getBalance(fedId)).toBe(99_999n);
    // Counter 0 retired from reservation pool; [1, 2] retained!
    expect(receiver.ecash.listPreparedReservations(fedId)).toEqual([1, 2]);

    // Importing the exact same receipt a second time is idempotent (deduplicated)
    const dup = await receiver.importPreparedReceive(receipt);
    expect(dup.alreadyImported).toBe(true);
    expect(receiver.ecash.getBalance(fedId)).toBe(99_999n);

    // Refilling to 3 allocates ONLY 1 fresh counter (3) -> [1, 2, 3]!
    const refilled = await receiver.prepareReceiveSecrets(fedId, 3);
    expect(refilled.secrets.map((s) => s.counter)).toEqual([1, 2, 3]);

    // Full 24-word BIP-39 /v1/restore on a fresh wallet discovers the seedlessly received note!
    const restored = await EcashWallet.fromMnemonic(receiverMnemonic, { network: 'testnet' });
    await restored.joinFederation(mint.baseUrl);
    const res = await restored.restoreFromSeed(fedId, { gapLimit: 16 });
    expect(res.recoveredGrains).toBe(99_999n);
    expect(res.recoveredNotes).toHaveLength(1);
    expect(res.recoveredNotes[0]!.hdCounter).toBe(0);

    // Invariant #2: Rotate federation active_tree_id (0 -> 1); old tree-0 bundle MUST fail cleanly!
    mint.rotateActiveTree(1);
    const tree0NoteSecret = '92'.repeat(32);
    const tree0NoteLeaf = await mint.injectNoteLeaf({
      treeId: 0,
      amountGrains: 20_000n,
      secretHex: tree0NoteSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tree0Token = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        {
          treeId: 0,
          leafIndex: tree0NoteLeaf.leafIndex,
          amount: 20_000n,
          secretHex: tree0NoteSecret,
        },
      ],
    });
    await expect(reloadedVault!.receive(tree0Token)).rejects.toMatchObject({
      code: 'ACTIVE_TREE_ROTATED',
    });
    expect(reloadedVault!.remainingCount(0)).toBe(2);
  });

  it('works identically with SIP-0003 sub-seed wallets (ScrupleWallet.fromSubSeed + standalone receiveWithPrepared)', async () => {
    const fedId = mint.fedInfo.federation_id;
    const mnemonic = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(mnemonic);
    const primary = await ScrupleWallet.fromMnemonic(mnemonic, { network: 'testnet' });
    const subToken1 = await primary.deriveSubSeedToken(1);

    // Create isolated SIP-0003 sub-seed wallet (active_tree_id is now 1 after previous test)
    const subWallet = await ScrupleWallet.fromSubSeed(subToken1, { network: 'testnet' });
    expect(subWallet.isSubSeedWallet()).toBe(true);
    await subWallet.ecash.joinFederation(mint.baseUrl);
    await subWallet.ecash.syncFederation(fedId);

    const subBundle = await subWallet.prepareReceiveSecrets(fedId, 2);
    expect(subBundle.secrets).toHaveLength(2);
    expect(subBundle.secrets[0]!.treeId).toBe(1);
    expect(subBundle.secrets[0]!.counter).toBe(0);

    // Prepared secret matches sub-seed derivation (and differs from primary master seed derivation)
    const primarySecret0 = await deriveEcashNoteSecret(masterSeedHex, fedId, 1, 0);
    expect(subBundle.secrets[0]!.secretHex).not.toBe(primarySecret0.secretHex);

    // Inject bearer note on tree 1 and claim via standalone seedless receiveWithPrepared()
    const inSecret = '93'.repeat(32);
    const inLeaf = await mint.injectNoteLeaf({
      treeId: 1,
      amountGrains: 40_000n,
      secretHex: inSecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const inToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId: 1, leafIndex: inLeaf.leafIndex, amount: 40_000n, secretHex: inSecret }],
    });

    const walStore = new MemoryStorageAdapter();
    const { receipt, updatedBundle } = await receiveWithPrepared(inToken, subBundle, {
      storage: walStore,
    });
    expect(receipt.counter).toBe(0);
    expect(receipt.note.treeId).toBe(1);
    expect(receipt.note.amount).toBe(39_999n);
    expect(updatedBundle.secrets.map((s) => s.counter)).toEqual([1]);

    // Primary wallet CANNOT import sub-seed wallet's receipt (disjoint key spaces!)
    await primary.ecash.joinFederation(mint.baseUrl);
    await expect(primary.importPreparedReceive(receipt)).rejects.toThrow(/HD derivation/i);

    // Sub-seed wallet verifies & imports cleanly!
    const imported = await subWallet.importPreparedReceive(receipt, { verifyOnline: true });
    expect(imported.alreadyImported).toBe(false);
    expect(subWallet.ecash.getBalance(fedId)).toBe(39_999n);
    expect(subWallet.ecash.listPreparedReservations(fedId, 1)).toEqual([1]);

    // Refill sub-wallet back to 2 secrets ([1, 2]) and pass refilledBundle into standalone
    // `receiveWithPrepared` reusing the SAME `walStore`: must merge newly refilled counter 2
    // rather than discarding `refilledBundle`, AND never resurrect consumed counter 0!
    const refilledSubBundle = await subWallet.prepareReceiveSecrets(fedId, 2);
    expect(refilledSubBundle.secrets.map((s) => s.counter)).toEqual([1, 2]);

    // First verify stale `subBundle` (containing already-consumed counter 0) via `walStore`
    // rejects spent token BEFORE touching secrets while keeping counter 0 excluded.
    await expect(
      receiveWithPrepared(inToken, subBundle, { storage: walStore }),
    ).rejects.toMatchObject({ code: 'TOKEN_ALREADY_SPENT' });
    const afterStale = deserializePreparedReceiveBundle(
      (await walStore.get(`prepared-receive:${fedId}`))!,
    );
    expect(afterStale.secrets.map((s) => s.counter)).toEqual([1]);
    expect(afterStale.consumedSlots).toEqual(['1:0']);

    // Now pass `refilledSubBundle` ([1, 2]) with the SAME `walStore`: new counter 2 MUST merge in!
    await expect(
      receiveWithPrepared(inToken, refilledSubBundle, { storage: walStore }),
    ).rejects.toMatchObject({ code: 'TOKEN_ALREADY_SPENT' });
    const afterRefill = deserializePreparedReceiveBundle(
      (await walStore.get(`prepared-receive:${fedId}`))!,
    );
    expect(afterRefill.secrets.map((s) => s.counter)).toEqual([1, 2]);
    expect(afterRefill.consumedSlots).toEqual(['1:0']);
  });

  it('prevents forged receipt.inputNullifiers from marking unrelated spendable notes SPENT (online & offline), while reconciling genuine quorum-confirmed self-spends', async () => {
    const fedId = mint.fedInfo.federation_id;
    const treeId = mint.getActiveTreeId();

    const { wallet } = await EcashWallet.create({ network: 'testnet' });
    await wallet.joinFederation(mint.baseUrl, { softBalanceCapGrains: 1_000_000n });

    // 1. Mint an unrelated spendable local note (200,000 grains) that MUST NOT be touched by forged receipts!
    const q1 = await wallet.requestMintQuote(fedId, 200_000n);
    const [unrelatedNote] = await wallet.claimMintQuote(fedId, q1.quote_id);
    expect(unrelatedNote!.state).toBe('UNSPENT');
    expect(wallet.getBalance(fedId)).toBe(200_000n);

    // 2. Prepare 3 receive secrets and legitimately receive a third-party 50,000-grain token into counter 0.
    const bundle = await wallet.prepareReceiveSecrets(fedId, 3);
    const vault = new PreparedReceiveVault(bundle);

    const thirdPartySecret = 'a1'.repeat(32);
    const thirdPartyLeaf = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 50_000n,
      secretHex: thirdPartySecret,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const thirdPartyToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        {
          treeId,
          leafIndex: thirdPartyLeaf.leafIndex,
          amount: 50_000n,
          secretHex: thirdPartySecret,
        },
      ],
    });
    const genuineReceipt = await vault.receive(thirdPartyToken);

    // Sanity checks: empty inputNullifiers and mismatched swapResponse.request_id MUST be rejected.
    await expect(
      wallet.importPreparedReceive({ ...genuineReceipt, inputNullifiers: [] }),
    ).rejects.toMatchObject({ code: 'INVALID_PREPARED_RECEIPT' });

    await expect(
      wallet.importPreparedReceive({
        ...genuineReceipt,
        inputNullifiers: [unrelatedNote!.nullifierHex],
        // Did NOT update swapResponse.request_id -> fails request_id check!
      }),
    ).rejects.toThrow(/request_id/i);

    // 3. Full compromised-vault attack: forge inputNullifiers pointing to `unrelatedNote` AND
    //    recompute unsigned `swapResponse.request_id` so ML-DSA-65 + Merkle + request_id all pass!
    const forgedRequestId = await deriveReceiveRequestId(
      unrelatedNote!.nullifierHex,
      genuineReceipt.note.noteIdHex,
    );
    const forgedReceipt = {
      ...genuineReceipt,
      inTreeId: unrelatedNote!.treeId,
      inputNullifiers: [unrelatedNote!.nullifierHex],
      swapResponse: {
        ...genuineReceipt.swapResponse,
        request_id: forgedRequestId,
      },
    };

    // 3a. Explicitly offline import (`verifyOnline: false`): 0 checkstate calls, unrelated note stays UNSPENT!
    const checkstateBeforeOffline = mint.getCheckstateBatchSizes().length;
    const offlineImported = await wallet.importPreparedReceive(forgedReceipt, {
      verifyOnline: false,
    });
    expect(offlineImported.alreadyImported).toBe(false);
    expect(mint.getCheckstateBatchSizes().length).toBe(checkstateBeforeOffline);
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === unrelatedNote!.nullifierHex)?.state,
    ).toBe('UNSPENT');
    expect(wallet.getBalance(fedId)).toBe(249_999n); // 200,000 + 49,999

    // 3b. Online import (default `verifyOnline: undefined` AND `verifyOnline: true`): queries padded
    //     quorum `/v1/checkstate`, sees unrelatedNote is UNSPENT, and MUST leave it UNSPENT!
    const checkstateBeforeOnline = mint.getCheckstateBatchSizes().length;
    const onlineImported = await wallet.importPreparedReceive(forgedReceipt);
    expect(onlineImported.alreadyImported).toBe(true);
    const checkstateAfterOnline = mint.getCheckstateBatchSizes();
    expect(checkstateAfterOnline.length).toBe(checkstateBeforeOnline + 1);
    expect(checkstateAfterOnline[checkstateAfterOnline.length - 1]! % 32).toBe(0);
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === unrelatedNote!.nullifierHex)?.state,
    ).toBe('UNSPENT');
    expect(wallet.getBalance(fedId)).toBe(249_999n);

    // 3c. Third-party receipt matching NO local note makes ZERO `/v1/checkstate` calls by default!
    const thirdPartySecret2 = 'a2'.repeat(32);
    const thirdPartyLeaf2 = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 10_000n,
      secretHex: thirdPartySecret2,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const thirdPartyToken2 = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        {
          treeId,
          leafIndex: thirdPartyLeaf2.leafIndex,
          amount: 10_000n,
          secretHex: thirdPartySecret2,
        },
      ],
    });
    const receipt2 = await vault.receive(thirdPartyToken2);
    const checkstateBeforeNonMatching = mint.getCheckstateBatchSizes().length;
    await wallet.importPreparedReceive(receipt2);
    expect(mint.getCheckstateBatchSizes().length).toBe(checkstateBeforeNonMatching);
    expect(wallet.getBalance(fedId)).toBe(259_998n);

    // 4. Genuine self-spend / reclaim: spend our own local `unrelatedNote` directly into our locked
    //    prepared vault (so the mint marks `unrelatedNote.nullifierHex` SPENT!).
    const selfSpendToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        {
          treeId: unrelatedNote!.treeId,
          leafIndex: unrelatedNote!.leafIndex,
          amount: unrelatedNote!.amount,
          secretHex: unrelatedNote!.secretHex,
        },
      ],
    });
    const selfReceipt = await vault.receive(selfSpendToken);
    expect(selfReceipt.inputNullifiers).toEqual([unrelatedNote!.nullifierHex]);

    // Importing with default online reconciliation queries quorum `/v1/checkstate`, confirms SPENT,
    // marks `unrelatedNote` SPENT, and credits the 199,999-grain swapped output cleanly!
    const checkstateBeforeSelf = mint.getCheckstateBatchSizes().length;
    const selfImported = await wallet.importPreparedReceive(selfReceipt);
    expect(selfImported.alreadyImported).toBe(false);
    expect(mint.getCheckstateBatchSizes().length).toBe(checkstateBeforeSelf + 1);
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === unrelatedNote!.nullifierHex)?.state,
    ).toBe('SPENT');
    expect(wallet.getBalance(fedId)).toBe(259_997n); // 49,999 + 9,999 + 199,999 (no double-count!)
  });

  it('imports verified receipt cleanly when offline even if inputNullifiers matches a local note, leaving local note UNSPENT until EcashWallet.recoverPending()', async () => {
    const fedId = mint.fedInfo.federation_id;

    let offline = false;
    let offlineCheckstateAttempts = 0;
    const toggleableFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (offline) {
        if (url.endsWith('/v1/checkstate')) {
          offlineCheckstateAttempts++;
        }
        throw new TypeError('fetch failed: simulated offline federation');
      }
      return globalThis.fetch(input, init);
    };

    const { wallet } = await EcashWallet.create({
      network: 'testnet',
      fetch: toggleableFetch,
    });
    await wallet.joinFederation(mint.baseUrl, { softBalanceCapGrains: 1_000_000n });

    // Mint a local spendable note and self-spend it into the wallet's own locked prepared vault
    // while the vault is online, producing a genuine receipt whose `inputNullifiers` matches the
    // local `UNSPENT` note.
    const q1 = await wallet.requestMintQuote(fedId, 120_000n);
    const [localNote] = await wallet.claimMintQuote(fedId, q1.quote_id);
    expect(localNote!.state).toBe('UNSPENT');

    const bundle = await wallet.prepareReceiveSecrets(fedId, 2);
    const vault = new PreparedReceiveVault(bundle);
    const selfToken = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [
        {
          treeId: localNote!.treeId,
          leafIndex: localNote!.leafIndex,
          amount: localNote!.amount,
          secretHex: localNote!.secretHex,
        },
      ],
    });
    const selfReceipt = await vault.receive(selfToken);
    expect(selfReceipt.inputNullifiers).toEqual([localNote!.nullifierHex]);

    // Take the wallet completely offline before importing!
    offline = true;

    // 1. Cryptographic verification failures MUST still fail hard while offline!
    await expect(
      wallet.importPreparedReceive({
        ...selfReceipt,
        merkleSiblingsHex: ['00'.repeat(32), ...selfReceipt.merkleSiblingsHex.slice(1)],
      }),
    ).rejects.toThrow(/Merkle inclusion proof/i);
    await expect(
      wallet.importPreparedReceive({
        ...selfReceipt,
        swapResponse: { ...selfReceipt.swapResponse, request_id: 'ff'.repeat(32) },
      }),
    ).rejects.toThrow(/request_id/i);
    await expect(
      wallet.importPreparedReceive({
        ...selfReceipt,
        note: { ...selfReceipt.note, secretHex: 'aa'.repeat(32) },
      }),
    ).rejects.toThrow(/HD derivation/i);

    // 2. Explicit `verifyOnline: true` MUST still fail when offline (output inclusion check)!
    await expect(
      wallet.importPreparedReceive(selfReceipt, { verifyOnline: true }),
    ).rejects.toThrow();

    // 3. Default `importPreparedReceive(selfReceipt)` (without `verifyOnline: false`) attempts
    //    the auxiliary `/v1/checkstate` check, tolerates the offline network error, credits the
    //    ML-DSA-65 + Merkle-verified received note cleanly WITHOUT throwing, and leaves the
    //    matching local note untouched (`UNSPENT`)!
    offlineCheckstateAttempts = 0;
    const imported = await wallet.importPreparedReceive(selfReceipt);
    expect(offlineCheckstateAttempts).toBeGreaterThan(0);
    expect(imported.alreadyImported).toBe(false);
    expect(imported.note.amount).toBe(119_999n);
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === localNote!.nullifierHex)?.state,
    ).toBe('UNSPENT');
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === selfReceipt.note.nullifierHex)?.state,
    ).toBe('UNSPENT');

    // 4. Once back online, `EcashWallet.recoverPending(fedId)` reconciles the spent local note!
    offline = false;
    const recSummary = await wallet.recoverPending(fedId);
    expect(recSummary.reconciledNotes).toBe(1);
    expect(
      wallet.listNotes(fedId).find((n) => n.nullifierHex === localNote!.nullifierHex)?.state,
    ).toBe('SPENT');
    expect(wallet.getBalance(fedId)).toBe(119_999n);
  });

  it('self-recovers pending WAL entries after restart without caller holding tokenStr (recoverPending) and supports safe abandonment (abandonPending)', async () => {
    const fedId = mint.fedInfo.federation_id;
    const treeId = mint.getActiveTreeId();

    const { wallet } = await EcashWallet.create({ network: 'testnet' });
    await wallet.joinFederation(mint.baseUrl, { softBalanceCapGrains: 1_000_000n });
    const bundle = await wallet.prepareReceiveSecrets(fedId, 5);

    const vaultStorage = new MemoryStorageAdapter();
    const vaultKey = `recovery-vault:${fedId}`;
    const vault = await PreparedReceiveVault.fromBundle(bundle, {
      storage: vaultStorage,
      storageKey: vaultKey,
    });

    // --- Scenario A: Crash RIGHT AFTER pre-swap WAL checkpoint BEFORE mint commits ---
    const secretA = 'b1'.repeat(32);
    const leafA = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 30_000n,
      secretHex: secretA,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenA = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafA.leafIndex, amount: 30_000n, secretHex: secretA }],
    });

    mint.setDropNextSwapBeforeCommit(true);
    await expect(vault.receive(tokenA)).rejects.toThrow();

    // Verify WAL durably persisted `tokenStr`, and `toString()` redacts both secretHex and tokenStr!
    expect(vault.listPendingWal()).toHaveLength(1);
    expect(vault.listPendingWal()[0]!.tokenStr).toBe(tokenA);
    expect(vault.toString()).not.toContain(tokenA);
    expect(vault.toString()).not.toContain(vault.listPendingWal()[0]!.secretHex);

    // Simulate full process restart: brand-new PreparedReceiveVault loaded from StorageAdapter WITHOUT `tokenA`!
    const restartedA = await PreparedReceiveVault.load({
      storage: vaultStorage,
      storageKey: vaultKey,
    });
    expect(restartedA).not.toBeNull();
    const recoveredA = await restartedA!.recoverPending();
    expect(recoveredA).toHaveLength(1);
    expect(recoveredA[0]!.counter).toBe(0);
    expect(recoveredA[0]!.note.amount).toBe(29_999n);
    expect(restartedA!.listPendingWal()).toHaveLength(0);
    expect(restartedA!.remainingCount(treeId)).toBe(4);

    // Recovered receipt imports cleanly into EcashWallet!
    const impA = await wallet.importPreparedReceive(recoveredA[0]!);
    expect(impA.alreadyImported).toBe(false);
    expect(wallet.getBalance(fedId)).toBe(29_999n);

    // --- Scenario B: Crash RIGHT AFTER BFT commit -> abandonPending refuses without force, recoverPending succeeds ---
    const secretB = 'b2'.repeat(32);
    const leafB = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 40_000n,
      secretHex: secretB,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenB = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafB.leafIndex, amount: 40_000n, secretHex: secretB }],
    });

    mint.setDropNextSwapAfterCommit(true);
    await expect(restartedA!.receive(tokenB)).rejects.toThrow();

    const restartedB = await PreparedReceiveVault.load({
      storage: vaultStorage,
      storageKey: vaultKey,
    });
    expect(restartedB!.listPendingWal()).toHaveLength(1);
    const walKeyB = preparedWalKey(fedId, treeId, leafB.nullifierHex);

    // abandonPending MUST refuse to drop an already-committed swap without `{ force: true }`!
    await expect(restartedB!.abandonPending(walKeyB)).rejects.toMatchObject({
      code: 'WAL_SWAP_ALREADY_COMMITTED',
    });
    expect(restartedB!.listPendingWal()).toHaveLength(1);

    // recoverPending() replays the idempotent swap WITHOUT passing `tokenB`, clears WAL, returns receipt!
    const recoveredB = await restartedB!.recoverPending();
    expect(recoveredB).toHaveLength(1);
    expect(recoveredB[0]!.counter).toBe(1);
    expect(recoveredB[0]!.note.amount).toBe(39_999n);
    expect(restartedB!.listPendingWal()).toHaveLength(0);
    await wallet.importPreparedReceive(recoveredB[0]!);
    expect(wallet.getBalance(fedId)).toBe(69_998n);

    // --- Scenario C: Crash before commit + ANOTHER party spends input first -> recoverPending clears dead WAL ---
    const secretC = 'b3'.repeat(32);
    const leafC = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 25_000n,
      secretHex: secretC,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenC = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafC.leafIndex, amount: 25_000n, secretHex: secretC }],
    });

    mint.setDropNextSwapBeforeCommit(true);
    await expect(restartedB!.receive(tokenC)).rejects.toThrow();
    expect(restartedB!.listPendingWal()).toHaveLength(1);

    // Another party spends leafC before our recovery runs!
    mint.markSpent(treeId, leafC.nullifierHex);

    const restartedC = await PreparedReceiveVault.load({
      storage: vaultStorage,
      storageKey: vaultKey,
    });
    const restoreBeforeC = mint.getRestoreBatchSizes().length;
    const recoveredC = await restartedC!.recoverPending();
    expect(recoveredC).toEqual([]);
    expect(restartedC!.listPendingWal()).toHaveLength(0);
    // Verify padded /v1/restore was queried (multiple of 64) and slot 2 remains in consumedSlots!
    const restoreSizes = mint.getRestoreBatchSizes();
    expect(restoreSizes.length).toBeGreaterThan(restoreBeforeC);
    expect(restoreSizes[restoreSizes.length - 1]! % 64).toBe(0);
    expect(restartedC!.getBundle().consumedSlots).toContain(`${treeId}:2`);

    // --- Scenario D: Legacy WAL fixture without `tokenStr` + explicit `abandonPending()` ---
    const secretD = 'b4'.repeat(32);
    const leafD = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 20_000n,
      secretHex: secretD,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenD = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafD.leafIndex, amount: 20_000n, secretHex: secretD }],
    });

    mint.setDropNextSwapBeforeCommit(true);
    await expect(restartedC!.receive(tokenD)).rejects.toThrow();
    const walKeyD = preparedWalKey(fedId, treeId, leafD.nullifierHex);

    // Strip `tokenStr` directly from persisted JSON to simulate a legacy pre-tokenStr WAL record
    const rawJson = JSON.parse((await vaultStorage.get(vaultKey))!) as {
      pendingWal: Record<string, Record<string, unknown>>;
    };
    delete rawJson.pendingWal[walKeyD]!.tokenStr;
    await vaultStorage.set(vaultKey, JSON.stringify(rawJson));

    // Legacy bundle deserializes cleanly without `tokenStr`; `recoverPending()` skips it cleanly
    const restartedD = await PreparedReceiveVault.load({
      storage: vaultStorage,
      storageKey: vaultKey,
    });
    expect(restartedD!.listPendingWal()).toHaveLength(1);
    expect(restartedD!.listPendingWal()[0]!.tokenStr).toBeUndefined();
    expect(await restartedD!.recoverPending()).toEqual([]);
    expect(restartedD!.listPendingWal()).toHaveLength(1);

    // Unknown pendingKey returns false
    expect(await restartedD!.abandonPending(preparedWalKey(fedId, treeId, '00'.repeat(32)))).toBe(
      false,
    );

    // Input is still UNSPENT on mint -> abandonPending() verifies via quorum /v1/checkstate and clears WAL!
    expect(await restartedD!.abandonPending(walKeyD)).toBe(true);
    expect(restartedD!.listPendingWal()).toHaveLength(0);
    expect(restartedD!.getBundle().consumedSlots).toContain(`${treeId}:3`);

    // Refreshing with the original bundle MUST NEVER resurrect abandoned counter 3!
    await restartedD!.updateBundle(bundle);
    expect(restartedD!.getBundle().secrets.map((s) => s.counter)).toEqual([4]);

    // --- Scenario E: `abandonPending(key, { force: true })` overrides committed check while keeping slot consumed ---
    const secretE = 'b5'.repeat(32);
    const leafE = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 15_000n,
      secretHex: secretE,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenE = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafE.leafIndex, amount: 15_000n, secretHex: secretE }],
    });
    mint.setDropNextSwapAfterCommit(true);
    await expect(restartedD!.receive(tokenE)).rejects.toThrow();
    const walKeyE = preparedWalKey(fedId, treeId, leafE.nullifierHex);
    expect(await restartedD!.abandonPending(walKeyE, { force: true })).toBe(true);
    expect(restartedD!.listPendingWal()).toHaveLength(0);
    expect(restartedD!.getBundle().consumedSlots).toContain(`${treeId}:4`);

    // --- Scenario F: Multi-entry partial failure in recoverPending() MUST NOT drop succeeded receipts ---
    const bundleF = await wallet.prepareReceiveSecrets(fedId, 2);
    const storageF = new MemoryStorageAdapter();
    const keyF = `partial-recovery:${fedId}`;
    const vaultF = await PreparedReceiveVault.fromBundle(bundleF, {
      storage: storageF,
      storageKey: keyF,
    });

    const secretF1 = 'b6'.repeat(32);
    const leafF1 = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 12_000n,
      secretHex: secretF1,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenF1 = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafF1.leafIndex, amount: 12_000n, secretHex: secretF1 }],
    });

    const secretF2 = 'b7'.repeat(32);
    const leafF2 = await mint.injectNoteLeaf({
      treeId,
      amountGrains: 18_000n,
      secretHex: secretF2,
      lockHashHex: BEARER_LOCK_HASH_HEX,
    });
    const tokenF2 = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: mint.baseUrl,
      notes: [{ treeId, leafIndex: leafF2.leafIndex, amount: 18_000n, secretHex: secretF2 }],
    });

    // Crash both receives before commit so 2 pending WAL entries are persisted simultaneously.
    mint.setDropNextSwapBeforeCommit(true);
    await expect(vaultF.receive(tokenF1)).rejects.toThrow();
    mint.setDropNextSwapBeforeCommit(true);
    await expect(vaultF.receive(tokenF2)).rejects.toThrow();
    expect(vaultF.listPendingWal()).toHaveLength(2);

    // Custom fetch: let the 1st POST /v1/swap succeed, fail the 2nd POST /v1/swap with HTTP 503!
    let swapCalls = 0;
    const failSecondSwapFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/v1/swap') && init?.method === 'POST') {
        swapCalls++;
        if (swapCalls === 2) {
          return new Response(JSON.stringify({ code: 5001, detail: 'transient 2nd entry error' }), {
            status: 503,
            headers: { 'Content-Type': 'application/json' },
          });
        }
      }
      return globalThis.fetch(input, init);
    };

    const partialVault = await PreparedReceiveVault.load({
      storage: storageF,
      storageKey: keyF,
      fetch: failSecondSwapFetch,
    });
    const partialReceipts = await partialVault!.recoverPending();
    // Entry 1's receipt MUST be returned (NOT lost!), while entry 2 stays in pendingWal for retry!
    expect(partialReceipts).toHaveLength(1);
    expect(partialReceipts[0]!.note.amount).toBe(11_999n);
    expect(partialVault!.listPendingWal()).toHaveLength(1);
    expect(partialVault!.listPendingWal()[0]!.nf0Hex).toBe(leafF2.nullifierHex);

    // When ALL remaining entries fail (0 recovered), recoverPending() MUST rethrow the error and keep WAL intact!
    const failRemainingSwapFetch: typeof globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/v1/swap') && init?.method === 'POST') {
        return new Response(JSON.stringify({ code: 5001, detail: 'still failing' }), {
          status: 503,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return globalThis.fetch(input, init);
    };
    const failingVault = await PreparedReceiveVault.load({
      storage: storageF,
      storageKey: keyF,
      fetch: failRemainingSwapFetch,
    });
    await expect(failingVault!.recoverPending()).rejects.toThrow();
    expect(failingVault!.listPendingWal()).toHaveLength(1);

    // Retry with healthy network recovers entry 2 cleanly and both receipts import into EcashWallet!
    const finalVault = await PreparedReceiveVault.load({
      storage: storageF,
      storageKey: keyF,
    });
    const remainingReceipts = await finalVault!.recoverPending();
    expect(remainingReceipts).toHaveLength(1);
    expect(remainingReceipts[0]!.note.amount).toBe(17_999n);
    expect(finalVault!.listPendingWal()).toHaveLength(0);

    for (const rcpt of [...partialReceipts, ...remainingReceipts]) {
      const imp = await wallet.importPreparedReceive(rcpt);
      expect(imp.alreadyImported).toBe(false);
    }
    expect(wallet.getBalance(fedId)).toBe(99_996n); // 69,998 + 11,999 + 17,999
  });

  it('serializes concurrent in-process receiveWithPrepared calls sharing a StorageAdapter with zero counter collision', async () => {
    const fedId = mint.fedInfo.federation_id;
    const treeId = mint.getActiveTreeId();

    const { wallet } = await EcashWallet.create({ network: 'testnet' });
    await wallet.joinFederation(mint.baseUrl, { softBalanceCapGrains: 1_000_000n });
    const bundle = await wallet.prepareReceiveSecrets(fedId, 4);

    // Wrap MemoryStorageAdapter with an explicit async delay to widen any race window!
    const innerStorage = new MemoryStorageAdapter();
    const delayedStorage: StorageAdapter = {
      async get(key: string) {
        await new Promise((r) => setTimeout(r, 15));
        return innerStorage.get(key);
      },
      async set(key: string, value: string) {
        await new Promise((r) => setTimeout(r, 15));
        return innerStorage.set(key, value);
      },
      async delete(key: string) {
        return innerStorage.delete(key);
      },
    };

    const makeBearerToken = async (secretFill: string, amount: bigint) => {
      const secretHex = secretFill.repeat(32);
      const leaf = await mint.injectNoteLeaf({
        treeId,
        amountGrains: amount,
        secretHex,
        lockHashHex: BEARER_LOCK_HASH_HEX,
      });
      return encodeEcashToken({
        federationId: fedId,
        gatewayUrl: mint.baseUrl,
        notes: [{ treeId, leafIndex: leaf.leafIndex, amount, secretHex }],
      });
    };

    const [tok1, tok2, tok3, tok4] = await Promise.all([
      makeBearerToken('c1', 20_000n),
      makeBearerToken('c2', 30_000n),
      makeBearerToken('c3', 40_000n),
      makeBearerToken('c4', 50_000n),
    ]);

    // 1. Fire two parallel standalone `receiveWithPrepared` calls sharing the SAME StorageAdapter + bundle!
    const [res1, res2] = await Promise.all([
      receiveWithPrepared(tok1, bundle, { storage: delayedStorage }),
      receiveWithPrepared(tok2, bundle, { storage: delayedStorage }),
    ]);

    const standaloneCounters = [res1.receipt.counter, res2.receipt.counter].sort((a, b) => a - b);
    expect(standaloneCounters).toEqual([0, 1]);

    // Persisted bundle in storage MUST reflect BOTH receives accurately!
    const afterStandalone = deserializePreparedReceiveBundle(
      (await innerStorage.get(`prepared-receive:${fedId}`))!,
    );
    expect(afterStandalone.secrets.map((s) => s.counter)).toEqual([2, 3]);
    expect(afterStandalone.consumedSlots).toEqual([`${treeId}:0`, `${treeId}:1`]);
    expect(afterStandalone.federation.currentUnspentGrains).toBe(49_998n); // 19,999 + 29,999

    // 2. Also fire two parallel receives across TWO separate PreparedReceiveVault instances sharing the same storage!
    const storageKey = `prepared-receive:${fedId}`;
    const [vaultA, vaultB] = await Promise.all([
      PreparedReceiveVault.load({ storage: delayedStorage, storageKey }),
      PreparedReceiveVault.load({ storage: delayedStorage, storageKey }),
    ]);
    const [r3, r4] = await Promise.all([vaultA!.receive(tok3), vaultB!.receive(tok4)]);
    const vaultCounters = [r3.counter, r4.counter].sort((a, b) => a - b);
    expect(vaultCounters).toEqual([2, 3]);

    // All 4 receipts verify & import cleanly into EcashWallet with zero counter overlap!
    for (const rcpt of [res1.receipt, res2.receipt, r3, r4]) {
      const imp = await wallet.importPreparedReceive(rcpt);
      expect(imp.alreadyImported).toBe(false);
    }
    expect(wallet.getBalance(fedId)).toBe(139_996n); // (20+30+40+50)*1000 - 4*1
    expect(wallet.listPreparedReservations(fedId)).toEqual([]);
  });
});
