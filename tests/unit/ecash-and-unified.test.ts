import http from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  blake3DomainHash,
  computeEpochAttestationDigest,
  computeFederationId,
  computeHtlcSha256Digest,
  computeMintQuoteAttestationDigest,
  computeNotePrimitives,
  decodeTransaction,
  deriveHdKey,
  mldsa65Keygen,
  mldsa65SignBft,
  verifyStarkProof,
} from '../../src/crypto/index.js';
import { EcashWallet } from '../../src/ecash/wallet.js';
import type { ChainProvider } from '../../src/providers/chain-provider.js';
import {
  LOCK_TAG_HTLC,
  LOCK_TAG_HTLC_SHA256,
  LOCK_TAG_P2PK,
  type FederationInfo,
  type MeltQuote,
  type MeltRequest,
  type MintQuote,
  type MintRequest,
  type RecoveryHintEnvelope,
  type SwapRequest,
} from '../../src/types/ecash.js';
import type { SpendableUtxo } from '../../src/types/onchain.js';
import { ScrupleWallet } from '../../src/wallet/scruple-wallet.js';

/**
 * Full cryptographic mock SIP-0002 federated mint server with:
 * - Real 3-of-4 NIST FIPS-204 ML-DSA-65 guardian signatures
 * - Real depth-28 BLAKE3 incremental Merkle tree + 1,024-leaf subtree endpoint
 * - Real Winterfell FRI STARK proof verification on /v1/swap and /v1/melt/xsl!
 */
async function startCryptographicMockMint() {
  const guardians = [];
  const guardianSks: string[] = [];
  const dummySeed = '77'.repeat(64);
  for (let i = 0; i < 4; i++) {
    const mldsa = await mldsa65Keygen();
    const cold = await deriveHdKey(dummySeed, 200 + i * 2);
    const hot = await deriveHdKey(dummySeed, 201 + i * 2);
    guardianSks.push(mldsa.secretKeyHex);
    guardians.push({
      guardian_id: i,
      name: `g${i}`,
      url: '', // filled after bind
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
  const epochTimestamp = 1_800_000_000;
  const commitments: string[] = [];
  const spentNullifiers = new Set<string>();
  const pendingNullifiers = new Set<string>();
  const hintsStore: Array<{ tag: string; tree_id: number; leaf_index: number; ciphertext: string }> =
    [];
  const mintQuotes = new Map<string, MintQuote>();
  const meltQuotes = new Map<string, MeltQuote>();
  const swapRequests: SwapRequest[] = [];
  let nextQuoteSeq = 1;

  async function computeTreeSnapshot() {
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

  async function signEpoch(anchorRoot: string, leafCount: number) {
    const digest = await computeEpochAttestationDigest({
      federationId: fedInfo.federation_id,
      epochId,
      epochTimestamp,
      treeId: 0,
      leafCount,
      anchorRootHex: anchorRoot,
    });
    const sigs = [];
    for (let i = 0; i < 3; i++) {
      sigs.push({ guardian_id: i, signature: await mldsa65SignBft(guardianSks[i]!, digest) });
    }
    return sigs;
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
          return sendJson(200, { ...fedInfo, epoch_id: epochId, epoch_timestamp: epochTimestamp });
        }

        if (req.method === 'GET' && url.startsWith('/v1/merkle/root/')) {
          const snap = await computeTreeSnapshot();
          const sigs = await signEpoch(snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            tree_id: 0,
            state: 'ACTIVE',
            leaf_count: snap.leafCount,
            anchor_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'GET' && url.startsWith('/v1/merkle/subtree/')) {
          const snap = await computeTreeSnapshot();
          const sigs = await signEpoch(snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            tree_id: 0,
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
            state: 'PAID', // Immediately paid for fast end-to-end test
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
          const leafIndices: number[] = [];
          for (const out of mreq.outputs) {
            // Compute cm = BLAKE3("scruple-ecash-cm-v1" || fed_id || tree_id_le || amount_le || lock_hash || note_id)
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
            const leafIdx = commitments.length;
            commitments.push(cm);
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
          const snap = await computeTreeSnapshot();
          const sigs = await signEpoch(snap.anchorRoot, snap.leafCount);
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
          swapRequests.push(sreq);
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
          for (const nf of sreq.nullifiers) {
            if (spentNullifiers.has(nf)) {
              return sendJson(409, { code: 4002, detail: 'nullifier already spent' });
            }
            spentNullifiers.add(nf);
          }
          const leafIndices: number[] = [];
          for (let i = 0; i < sreq.out_commitments.length; i++) {
            const leafIdx = commitments.length;
            commitments.push(sreq.out_commitments[i]!);
            leafIndices.push(leafIdx);
          }
          // Store recovery hints aligned to wallet outputs (hints attached to outputs with hints).
          for (let i = 0; i < sreq.recovery_hints.length; i++) {
            const h: RecoveryHintEnvelope = sreq.recovery_hints[i]!;
            // In send (output[0]=recipient no hint, output[1]=change with hint) or receive (output[0] with hint)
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
          const snap = await computeTreeSnapshot();
          const sigs = await signEpoch(snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            request_id: sreq.request_id,
            out_tree_id: sreq.out_tree_id,
            leaf_indices: leafIndices,
            new_root: snap.anchorRoot,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'POST' && url === '/v1/melt/quote/xsl') {
          const parsed = JSON.parse(body) as { address: string; amount_grains: number; speed: 'batched' | 'immediate' };
          const qid = `meltq_${nextQuoteSeq++}`;
          const quote: MeltQuote = {
            quote_id: qid,
            address: parsed.address,
            amount_grains: parsed.amount_grains,
            fee_reserve_grains: 500,
            speed: parsed.speed,
            state: 'UNPAID',
            expiry_unix: epochTimestamp + 3600,
            confirmations: 0,
            required_confirmations: 6,
            change_leaf_indices: [],
            guardian_sigs: [],
          };
          meltQuotes.set(qid, quote);
          return sendJson(200, quote);
        }

        if (req.method === 'POST' && url === '/v1/melt/xsl') {
          const mreq = JSON.parse(body) as MeltRequest;
          const q = meltQuotes.get(mreq.quote_id);
          if (!q) return sendJson(404, { code: 3001, detail: 'melt quote not found' });
          const meltAmount = BigInt(q.amount_grains + q.fee_reserve_grains);
          const valid = await verifyStarkProof(
            {
              federationId: fedInfo.federation_id,
              inTreeId: mreq.in_tree_id,
              outTreeId: mreq.out_tree_id,
              anchorRootHex: mreq.anchor_root,
              nullifiersHex: mreq.nullifiers,
              outCommitmentsHex: mreq.out_commitments,
              inLockHashesHex: mreq.in_lock_hashes,
              meltAmountGrains: meltAmount,
              feeGrains: BigInt(mreq.fee),
              bindDigestHex: mreq.bind_digest,
            },
            mreq.stark_proof_b64,
          );
          if (!valid) {
            return sendJson(400, { code: 1001, detail: 'Melt STARK verification failed' });
          }

          for (const nf of mreq.nullifiers) spentNullifiers.add(nf);
          const changeLeafIndices: number[] = [];
          for (let i = 0; i < mreq.out_commitments.length; i++) {
            const idx = commitments.length;
            commitments.push(mreq.out_commitments[i]!);
            changeLeafIndices.push(idx);
            if (mreq.recovery_hints[i]) {
              hintsStore.push({
                tag: mreq.recovery_hints[i]!.tag,
                tree_id: mreq.out_tree_id,
                leaf_index: idx,
                ciphertext: mreq.recovery_hints[i]!.ciphertext,
              });
            }
          }
          q.state = 'CONFIRMED';
          q.confirmations = 6;
          q.l1_txid = 'cc'.repeat(32);
          q.change_leaf_indices = changeLeafIndices;
          epochId++;
          const snap = await computeTreeSnapshot();
          const sigs = await signEpoch(snap.anchorRoot, snap.leafCount);
          return sendJson(200, {
            request_id: mreq.request_id,
            quote_id: mreq.quote_id,
            state: 'CONFIRMED',
            l1_txid: q.l1_txid,
            confirmations: 6,
            required_confirmations: 6,
            change_leaf_indices: changeLeafIndices,
            epoch_id: epochId,
            epoch_timestamp: epochTimestamp,
            guardian_sigs: sigs,
          });
        }

        if (req.method === 'GET' && url.startsWith('/v1/melt/quote/xsl/')) {
          const qid = decodeURIComponent(url.split('/').pop()!);
          const q = meltQuotes.get(qid);
          return q ? sendJson(200, q) : sendJson(404, { code: 3001, detail: 'not found' });
        }

        if (req.method === 'POST' && url === '/v1/checkstate') {
          const { tree_id, nullifiers } = JSON.parse(body) as {
            tree_id: number;
            nullifiers: string[];
          };
          return sendJson(200, {
            tree_id,
            states: nullifiers.map((nf) =>
              spentNullifiers.has(nf)
                ? 'SPENT'
                : pendingNullifiers.has(nf)
                  ? 'PENDING'
                  : 'UNSPENT',
            ),
          });
        }

        if (req.method === 'POST' && url === '/v1/restore') {
          const { hint_tags } = JSON.parse(body) as { hint_tags: string[] };
          const set = new Set(hint_tags.map((t) => t.toLowerCase()));
          return sendJson(200, {
            hints: hintsStore.filter((h) => set.has(h.tag.toLowerCase())),
          });
        }

        sendJson(404, { code: 3001, detail: `unknown endpoint ${req.method} ${url}` });
      } catch (err) {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ code: 5000, detail: String(err) }));
      }
    });
  });

  let port = 0;
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      port = (server.address() as { port: number }).port;
      resolve();
    });
  });

  const baseUrl = `http://127.0.0.1:${port}`;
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
  fedInfo = { ...baseInfo, federation_id: await computeFederationId(baseInfo) };

  // Sanity reference to keep helper import used
  expect(computeNotePrimitives).toBeTypeOf('function');

  return {
    server,
    baseUrl,
    fedInfo,
    swapRequests,
    setSupportedLockTags(tags: number[] | undefined) {
      if (tags === undefined) {
        const next = { ...fedInfo };
        delete next.supported_lock_tags;
        fedInfo = next;
      } else {
        fedInfo = { ...fedInfo, supported_lock_tags: tags };
      }
    },
  };
}

describe('End-to-End Unified ScrupleWallet + SIP-0002 EcashWallet (Real ML-DSA-65 + Winterfell STARKs)', () => {
  let mint: Awaited<ReturnType<typeof startCryptographicMockMint>>;

  beforeAll(async () => {
    mint = await startCryptographicMockMint();
  });

  afterAll(async () => {
    mint.server.close();
  });

  it('completes full L1 -> Mint -> Bearer Send/Receive -> P2PK -> HTLC -> Melt -> BIP-39 Seed Restore', async () => {
    // Create Alice's unified wallet funded with 5 XSL on-chain
    const { wallet: alice, mnemonic: aliceMnemonic } = await ScrupleWallet.create({
      network: 'testnet',
    });
    const aliceKey0 = alice.onchain.listKeys()[0]!;
    const utxos: SpendableUtxo[] = [
      {
        outpoint: { height: 10n, txIndex: 0, outIndex: 0 },
        txid: 'dd'.repeat(32),
        addrVersion: 1,
        addrHashHex: aliceKey0.addrHashHex,
        amount: 500_000_000n,
        isCoinbase: false,
        mature: true,
      },
    ];
    const provider: ChainProvider = {
      kind: 'mock',
      async getChainInfo() {
        return {
          network: 'testnet',
          height: 50,
          coinbaseMaturity: 6,
          dustFloor: 5_000n,
          minRelayFeePerByte: 1n,
        };
      },
      async getUtxos() {
        return utxos;
      },
      async getSeenAddresses() {
        return [aliceKey0.addrHashHex];
      },
      async getAddressHistory() {
        return [];
      },
      async getRawTransaction() {
        return null;
      },
      async broadcastTransaction(txHex) {
        return (await decodeTransaction(txHex)).txid;
      },
      async bumpTransaction() {
        return 'ee'.repeat(32);
      },
      async estimateFeeRate() {
        return 1n;
      },
    };
    alice.onchain.setProvider(provider);
    await alice.onchain.sync();

    // 1. Alice joins the 3-of-4 federation & bridges 1 XSL from L1 -> eCash in one call!
    const fed = await alice.ecash.joinFederation(mint.baseUrl);
    expect(fed.federation_id).toBe(mint.fedInfo.federation_id);

    const { quote, l1Tx } = await alice.depositToMint(fed.federation_id, 100_000_000n);
    expect(l1Tx.txid).toHaveLength(64);
    const mintedNotes = await alice.ecash.claimMintQuote(fed.federation_id, quote.quote_id);
    expect(mintedNotes).toHaveLength(1);
    expect(alice.ecash.getBalance(fed.federation_id)).toBe(100_000_000n);

    // 2. Alice sends a portable scashA... bearer token of 30,000,000 grains (0.3 XSL) to Bob!
    const { wallet: bob } = await EcashWallet.create({ network: 'testnet' });
    const sentBearer = await alice.ecash.send(fed.federation_id, 30_000_000n, { memo: 'Coffee' });
    expect(sentBearer.token.startsWith('scashA')).toBe(true);
    expect(alice.ecash.getBalance(fed.federation_id)).toBe(69_999_999n); // 1 grain swap fee

    // Bob explicitly opts in to auto-join (pinned to token's fed_id) and performs mandatory STARK swap-on-receipt!
    const bobReceived = await bob.receive(sentBearer.token, { autoJoinFederation: true });
    expect(bobReceived.receivedGrains).toBe(29_999_999n);
    expect(bob.getBalance(fed.federation_id)).toBe(29_999_999n);

    // 3. Alice sends a P2PK-locked token to Bob's SQIsign pubkey & Bob claims it!
    const bobPk = await bob.getLockPubkeyHex();
    const sentP2pk = await alice.ecash.sendP2pk(fed.federation_id, 10_000_000n, bobPk);
    const bobP2pkRecv = await bob.receive(sentP2pk.token);
    expect(bobP2pkRecv.receivedGrains).toBe(9_999_999n);

    // 4. Bob creates a post-quantum BLAKE3 HTLC invoice; Alice locks an HTLC note; Bob claims with preimage!
    const { invoice, preimageHex } = await bob.createHtlcInvoice(fed.federation_id, 5_000_000n);
    const { send: htlcSend } = await alice.ecash.createHtlcNote(
      fed.federation_id,
      invoice.amountGrains,
      invoice.htlcDigestHex,
      invoice.receiverPkHex,
      600n,
    );
    const bobHtlcRecv = await bob.claimHtlc(htlcSend.token, preimageHex);
    expect(bobHtlcRecv.receivedGrains).toBe(4_999_999n);

    // 5. Alice withdraws 10,000,000 grains (0.1 XSL) back to her on-chain wallet via withdrawFromMint()!
    const balanceBeforeMelt = alice.ecash.getBalance(fed.federation_id);
    const { melt, address: meltDest } = await alice.withdrawFromMint(
      fed.federation_id,
      10_000_000n,
      { refundMode: 'pathB' },
    );
    expect(meltDest.startsWith('txsl1p')).toBe(true);
    expect(melt.state).toBe('CONFIRMED');
    // M1: MeltRequest.fee = 0; balance reduced by strictly payout (10,000,000) + fee_reserve (500) = 10,000,500
    expect(alice.ecash.getBalance(fed.federation_id)).toBe(balanceBeforeMelt - 10_000_500n);

    // 6. BIP-39 Deterministic Seed Restore: brand-new wallet from Alice's mnemonic recovers her exact eCash balance!
    const aliceRecovered = await EcashWallet.fromMnemonic(aliceMnemonic, { network: 'testnet' });
    await aliceRecovered.joinFederation(mint.baseUrl);
    const restoreRes = await aliceRecovered.restoreFromSeed(fed.federation_id, { gapLimit: 64 });
    expect(restoreRes.recoveredGrains).toBe(alice.ecash.getBalance(fed.federation_id));
    expect(aliceRecovered.getBalance(fed.federation_id)).toBe(
      alice.ecash.getBalance(fed.federation_id),
    );
  });

  it('completes SHA-256 HTLC (0x03) invoice, lock, verifyIncomingHtlc, claim, and refund end-to-end', async () => {
    const { wallet: alice } = await EcashWallet.create({ network: 'testnet' });
    const { wallet: bob } = await EcashWallet.create({ network: 'testnet' });

    const fed = await alice.joinFederation(mint.baseUrl);
    await bob.joinFederation(mint.baseUrl);
    expect(alice.supportsLockTag(fed.federation_id, LOCK_TAG_HTLC_SHA256)).toBe(true);

    // Mint 20,000,000 grains for Alice
    const quote = await alice.requestMintQuote(fed.federation_id, 20_000_000n);
    await alice.claimMintQuote(fed.federation_id, quote.quote_id);

    // 1. Bob creates a SHA-256 HTLC invoice; Alice locks a 0x03 note; Bob verifies & claims it!
    const { invoice: shaInvoice, preimageHex: shaPreimage } = await bob.createHtlcSha256Invoice(
      fed.federation_id,
      4_000_000n,
    );
    expect(shaInvoice.hashType).toBe('sha256');
    expect(await computeHtlcSha256Digest(shaPreimage)).toBe(shaInvoice.htlcDigestHex);

    const { send: shaSend } = await alice.createHtlcSha256Note(
      fed.federation_id,
      shaInvoice.amountGrains,
      shaInvoice.htlcDigestHex,
      shaInvoice.receiverPkHex,
      900n,
      { memo: 'LN SHA-256 HTLC' },
    );
    const inspectedSha = await bob.inspectToken(shaSend.token);
    expect(inspectedSha.notes[0]?.lock?.kind).toBe('htlc_sha256');
    expect(inspectedSha.notes[0]?.lockDescHex?.startsWith('03')).toBe(true);

    // Also create a 0x02 BLAKE3 HTLC to verify strict hash-type separation in verifyIncomingHtlc.
    const { invoice: blake3Invoice, preimageHex: blake3Preimage } = await bob.createHtlcInvoice(
      fed.federation_id,
      1_500_000n,
    );
    const { send: blake3Send } = await alice.createHtlcNote(
      fed.federation_id,
      blake3Invoice.amountGrains,
      blake3Invoice.htlcDigestHex,
      blake3Invoice.receiverPkHex,
      900n,
    );

    // Blocking #1: omitted expectedHashType strictly defaults to 'blake3' (0x02) — accepts 0x02 and rejects 0x03!
    await bob.verifyIncomingHtlc(blake3Send.token, {
      expectedFederationId: fed.federation_id,
      expectedHtlcDigestHex: blake3Invoice.htlcDigestHex,
      minAmountGrains: 1_500_000n,
      outgoingLocktimeSecs: 300n,
    });
    await bob.verifyIncomingHtlc(blake3Send.token, {
      expectedFederationId: fed.federation_id,
      expectedHtlcDigestHex: blake3Invoice.htlcDigestHex,
      minAmountGrains: 1_500_000n,
      outgoingLocktimeSecs: 300n,
      expectedHashType: 'blake3',
    });
    await expect(
      bob.verifyIncomingHtlc(blake3Send.token, {
        expectedFederationId: fed.federation_id,
        expectedHtlcDigestHex: blake3Invoice.htlcDigestHex,
        minAmountGrains: 1_500_000n,
        outgoingLocktimeSecs: 300n,
        expectedHashType: 'sha256',
      }),
    ).rejects.toThrow(/does not match/i);
    await expect(
      bob.verifyIncomingHtlc(shaSend.token, {
        expectedFederationId: fed.federation_id,
        expectedHtlcDigestHex: shaInvoice.htlcDigestHex,
        minAmountGrains: 4_000_000n,
        outgoingLocktimeSecs: 300n,
      }),
    ).rejects.toThrow(/does not match/i);
    await expect(
      bob.verifyIncomingHtlc(shaSend.token, {
        expectedFederationId: fed.federation_id,
        expectedHtlcDigestHex: shaInvoice.htlcDigestHex,
        minAmountGrains: 4_000_000n,
        outgoingLocktimeSecs: 300n,
        expectedHashType: 'blake3',
      }),
    ).rejects.toThrow(/does not match/i);
    await bob.verifyIncomingHtlc(shaSend.token, {
      expectedFederationId: fed.federation_id,
      expectedHtlcDigestHex: shaInvoice.htlcDigestHex,
      minAmountGrains: 4_000_000n,
      outgoingLocktimeSecs: 300n,
      expectedHashType: 'sha256',
    });

    // Blocking #2: verifyIncomingHtlc, receive, claimHtlc, and refundHtlc MUST reject 0x03 tokens
    // when the federation advertises [1, 2] or omits supported_lock_tags (before proving/submitting).
    const swapsBeforeUnsupported = mint.swapRequests.length;
    try {
      for (const unsupportedTags of [[LOCK_TAG_P2PK, LOCK_TAG_HTLC], undefined] as const) {
        mint.setSupportedLockTags(unsupportedTags ? [...unsupportedTags] : undefined);
        await expect(
          bob.verifyIncomingHtlc(shaSend.token, {
            expectedFederationId: fed.federation_id,
            expectedHtlcDigestHex: shaInvoice.htlcDigestHex,
            minAmountGrains: 4_000_000n,
            outgoingLocktimeSecs: 300n,
            expectedHashType: 'sha256',
          }),
        ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
        await expect(
          bob.receive(shaSend.token, { htlcPreimageHex: shaPreimage }),
        ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
        await expect(bob.claimHtlc(shaSend.token, shaPreimage)).rejects.toThrow(
          /does not advertise support for lock tag 0x03/i,
        );
        await expect(alice.refundHtlc(shaSend.token)).rejects.toThrow(
          /does not advertise support for lock tag 0x03/i,
        );
        // Auto-join receive path must also reject 0x03 on [1, 2] / legacy federation.
        const { wallet: freshReceiver } = await EcashWallet.create({ network: 'testnet' });
        await expect(
          freshReceiver.receive(shaSend.token, {
            autoJoinFederation: true,
            htlcPreimageHex: shaPreimage,
          }),
        ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
      }
      expect(mint.swapRequests.length).toBe(swapsBeforeUnsupported);
    } finally {
      mint.setSupportedLockTags([LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256]);
    }

    // Claim both the 0x02 and 0x03 HTLCs once [1, 2, 3] is advertised again.
    const bobBlake3Claim = await bob.claimHtlc(blake3Send.token, blake3Preimage);
    expect(bobBlake3Claim.receivedGrains).toBe(1_499_999n);

    const bobShaClaim = await bob.claimHtlc(shaSend.token, shaPreimage);
    expect(bobShaClaim.receivedGrains).toBe(3_999_999n);
    const lastClaimSwap = mint.swapRequests[mint.swapRequests.length - 1]!;
    expect(lastClaimSwap.lock_witnesses[0]?.descriptor.type).toBe('htlc_sha256');
    expect(lastClaimSwap.lock_witnesses[0]?.witness).toMatchObject({
      type: 'htlc_sha256',
      path: 'claim',
      preimage: shaPreimage,
    });

    // 2. Alice locks a BOLT-11 payment_hash 0x03 note and refunds it back to her own wallet!
    const bobPk = await bob.getLockPubkeyHex();
    const bolt11Preimage = '000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f';
    const bolt11PaymentHash = await computeHtlcSha256Digest(bolt11Preimage);
    const { send: shaRefundSend } = await alice.createHtlcSha256Note(
      fed.federation_id,
      2_000_000n,
      bolt11PaymentHash,
      bobPk,
      600n,
    );
    const aliceRefunded = await alice.refundHtlc(shaRefundSend.token);
    expect(aliceRefunded.receivedGrains).toBe(1_999_999n);
    const lastRefundSwap = mint.swapRequests[mint.swapRequests.length - 1]!;
    expect(lastRefundSwap.lock_witnesses[0]?.descriptor.type).toBe('htlc_sha256');
    expect(lastRefundSwap.lock_witnesses[0]?.witness).toMatchObject({
      type: 'htlc_sha256',
      path: 'refund',
    });
  });
});
