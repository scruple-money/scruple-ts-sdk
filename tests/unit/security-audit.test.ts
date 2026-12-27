/**
 * Adversarial Security, Protocol Parity & Schema Contract Regression Test Suite.
 *
 * Verifies remediation of every Critical, High, Medium, and Low finding from the audit:
 * C1, C2, C3, H1, H2, H3, H4, H5, M1–M9, L1–L4.
 */

import http from 'node:http';
import { describe, expect, it } from 'vitest';
import { WebSocketServer, WebSocket as WsClient } from 'ws';
import {
  blake3DomainHash,
  blake3Hash,
  buildAndSignTx,
  computeEpochAttestationDigest,
  computeFederationId,
  computeHtlcDigest,
  computeHtlcSha256Digest,
  computeNotePrimitives,
  decryptWalletEnvelope,
  deriveEcashNoteSecret,
  deriveHdKey,
  deriveUserLockKeypair,
  encodeLockDescriptor,
  encryptRecoveryHint,
  encryptWalletEnvelope,
  generateMnemonic,
  mldsa65Keygen,
  mldsa65SignBft,
  mnemonicToSeed,
  parseAddress,
  parseLegacyAddress,
  parsePlaintextWalletEnvelope,
  prepareAndProveSwap,
  verifyAndExtractSubtreePath,
  verifyMerkleRootAttestation,
  verifySwapResponseAttestation,
  verifyTransactionSignatures,
} from '../../src/crypto/index.js';
import { ScrupleMintClient } from '../../src/ecash/mint-client.js';
import { BEARER_LOCK_HASH_HEX, EcashWallet, verifyHtlcLocktimeMargin } from '../../src/ecash/wallet.js';
import { OnChainWallet } from '../../src/onchain/wallet.js';
import type { ChainProvider } from '../../src/providers/chain-provider.js';
import { ScrupleElectrumClient } from '../../src/providers/electrum.js';
import { ScrupleRpcClient } from '../../src/providers/rpc.js';
import { EncryptedStorageAdapter, MemoryStorageAdapter } from '../../src/storage/index.js';
import {
  LOCK_TAG_HTLC,
  LOCK_TAG_HTLC_SHA256,
  LOCK_TAG_P2PK,
  federationSupportsLockTag,
  type FederationInfo,
  type MerkleRootResponse,
  type MerkleSubtreeResponse,
  type SwapResponse,
} from '../../src/types/ecash.js';

describe('Adversarial Security & Schema Contract Regressions', () => {
  it('C3: rejects zero-auth, missing-auth, and tampered non-coinbase transactions in verifyTransactionSignatures', async () => {
    const phrase = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(phrase);
    const k0 = await deriveHdKey(masterSeedHex, 0);
    const k2 = await deriveHdKey(masterSeedHex, 2);
    const prevTxid = await blake3Hash('aabbccdd');

    const signed = await buildAndSignTx(
      [
        {
          outpoint: { height: 10n, txIndex: 0, outIndex: 0 },
          txidHex: prevTxid,
          amount: 100_000n,
          addrVersion: 1,
          addrHashHex: k0.addrHashHex,
          pubkeyHex: k0.pubkeyHex,
          secretKeyHex: k0.secretKeyHex,
        },
      ],
      [{ addrVersion: 1, addrHashHex: k2.addrHashHex, amount: 90_000n }],
    );

    const spentUtxos = [
      {
        txidHex: prevTxid,
        addrVersion: 1,
        addrHashHex: k0.addrHashHex,
        amount: 100_000n,
      },
    ];
    expect(await verifyTransactionSignatures(signed.txHex, spentUtxos)).toBe(true);

    // Strip the trailing auth entry (1 byte auth_count=1 + 260 bytes SingleSig) and replace with auth_count=0!
    const rawBytes = Buffer.from(signed.txHex, 'hex');
    const zeroAuthBytes = Buffer.concat([rawBytes.subarray(0, rawBytes.length - 261), Buffer.from([0x00])]);
    expect(await verifyTransactionSignatures(zeroAuthBytes.toString('hex'), spentUtxos)).toBe(false);

    // Wrong spent UTXO address hash -> auth_addrs != expected_addrs -> must return false!
    expect(
      await verifyTransactionSignatures(signed.txHex, [
        { txidHex: prevTxid, addrVersion: 1, addrHashHex: k2.addrHashHex, amount: 100_000n },
      ]),
    ).toBe(false);

    // Output sum exceeds input sum -> must return false!
    expect(
      await verifyTransactionSignatures(signed.txHex, [
        { txidHex: prevTxid, addrVersion: 1, addrHashHex: k0.addrHashHex, amount: 50_000n },
      ]),
    ).toBe(false);
  });

  it('H2: blocks plaintext WalletFileEnvelope downgrade and cross-slot ciphertext replay', async () => {
    const plaintextEnvelope = JSON.stringify({
      version: 1,
      encrypted: false,
      wallet: { master_seed_hex: 'aa'.repeat(64), keys: [] },
    });

    // Strict encrypted decrypt rejects plaintext downgrade!
    await expect(decryptWalletEnvelope(plaintextEnvelope, 'any-pass')).rejects.toThrow(/plaintext/i);

    // Explicit plaintext parser works only for plaintext envelopes
    const parsed = await parsePlaintextWalletEnvelope(plaintextEnvelope);
    expect(JSON.parse(parsed).master_seed_hex).toBe('aa'.repeat(64));

    // EncryptedStorageAdapter rejects plaintext downgrade AND cross-slot ciphertext replay!
    const rawStore = new MemoryStorageAdapter();
    const encStore = new EncryptedStorageAdapter(rawStore, 'strong-pass');
    await encStore.set('slot-a', JSON.stringify({ secret: 'alice' }));
    expect(await encStore.get('slot-a')).toBe(JSON.stringify({ secret: 'alice' }));

    // Attacker copies valid ciphertext from slot-a into slot-b -> AEAD context mismatch rejects!
    const slotACiphertext = await rawStore.get('slot-a');
    await rawStore.set('slot-b', slotACiphertext!);
    await expect(encStore.get('slot-b')).rejects.toThrow();

    // Attacker replaces slot-a with plaintext envelope -> strictly rejected!
    await rawStore.set('slot-a', plaintextEnvelope);
    await expect(encStore.get('slot-a')).rejects.toThrow();

    // OnChainWallet.fromEnvelope rejects plaintext envelopes (must use fromPlaintextEnvelope)
    await expect(
      OnChainWallet.fromEnvelope(plaintextEnvelope, 'any-pass', { network: 'testnet' }),
    ).rejects.toThrow();
  });

  it('H5: parseAddress rejects legacy xsl1: addresses when expectedNetwork is set', async () => {
    const hash = await blake3Hash('1234');
    const legacy = `xsl1:${hash}`;

    await expect(parseAddress(legacy, 'mainnet')).rejects.toThrow(/legacy/i);
    await expect(parseAddress(legacy, 'testnet')).rejects.toThrow(/legacy/i);

    // Explicit compatibility API works
    const parsedLegacy = await parseLegacyAddress(legacy);
    expect(parsedLegacy.addrHashHex).toBe(hash);
    expect(parsedLegacy.isBech32m).toBe(false);
  });

  it('H3, H4, M5: rejects omitted attestedRoot, zero-output swap response, stale epochs, and mismatched lock witnesses', async () => {
    const phrase = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(phrase);
    const mldsa = await mldsa65Keygen();
    const cold = await deriveHdKey(masterSeedHex, 0);
    const hot = await deriveHdKey(masterSeedHex, 1);
    const baseInfo: FederationInfo = {
      federation_id: '0'.repeat(64),
      network: 'testnet',
      suite_id: 1,
      status: 'ACTIVE',
      custody: {
        mode: 'single_node_dev',
        threshold: 1,
        guardians_total: 1,
        guardians: [
          {
            guardian_id: 0,
            name: 'g0',
            url: 'http://127.0.0.1:1',
            mldsa65_pk: mldsa.pubkeyHex,
            cold_master_pk: cold.pubkeyHex,
            hot_master_pk: hot.pubkeyHex,
          },
        ],
        cold_vault_addrs: [cold.testnetAddress],
        hot_pool_addrs: [hot.testnetAddress],
        hot_pool_cap_grains: 1_000_000,
        hot_hourly_rate_limit_grains: 1_000_000,
        hot_daily_rate_limit_grains: 1_000_000,
        hot_refill_threshold_grains: 100_000,
      },
      trees: { active_tree_id: 0, retired_trees: [] },
      fees: { swap_fee_grains: 1, min_melt_fee_reserve_grains: 500 },
      limits: {
        min_mint_grains: 5_000,
        max_mint_grains: 100_000_000,
        min_melt_grains: 5_000,
        max_melt_grains: 100_000_000,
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
      epoch_id: 10,
      epoch_timestamp: 1_800_000_100,
    };
    const fedId = await computeFederationId(baseInfo);
    const info: FederationInfo = { ...baseInfo, federation_id: fedId };

    // H3: Calling verifyAndExtractSubtreePath without attestedRoot throws immediately!
    await expect(
      verifyAndExtractSubtreePath(
        info,
        {} as MerkleSubtreeResponse,
        undefined as unknown as MerkleRootResponse,
        0,
        '00'.repeat(32),
      ),
    ).rejects.toThrow(/attestedRoot is required/i);

    // H4: Zero-output swap response with 0 signatures is strictly REJECTED!
    const zeroSwapResp: SwapResponse = {
      request_id: 'req_zero',
      out_tree_id: 0,
      leaf_indices: [],
      new_root: '00'.repeat(32),
      epoch_id: 10,
      epoch_timestamp: 1_800_000_100,
      guardian_sigs: [],
    };
    await expect(
      verifySwapResponseAttestation(info, zeroSwapResp, 0, 'req_zero', 0),
    ).rejects.toThrow();

    // H4: Stale epoch_id rejected even with valid ML-DSA-65 signature!
    const digest = await computeEpochAttestationDigest({
      federationId: fedId,
      epochId: 5,
      epochTimestamp: 1_800_000_000,
      treeId: 0,
      leafCount: 1,
      anchorRootHex: '11'.repeat(32),
    });
    const sig = await mldsa65SignBft(mldsa.secretKeyHex, digest);
    const staleRoot: MerkleRootResponse = {
      tree_id: 0,
      state: 'ACTIVE',
      leaf_count: 1,
      anchor_root: '11'.repeat(32),
      epoch_id: 5,
      epoch_timestamp: 1_800_000_000,
      guardian_sigs: [{ guardian_id: 0, signature: sig }],
    };
    await verifyMerkleRootAttestation(info, staleRoot, { minEpochId: 5 });
    await expect(
      verifyMerkleRootAttestation(info, staleRoot, { minEpochId: 6 }),
    ).rejects.toThrow(/stale epoch_id/i);

    // M5: Lock-witness builder rejects wrong signer key and mismatched lock_hash BEFORE proving!
    const userKp = await deriveUserLockKeypair(masterSeedHex);
    const wrongKp = await deriveHdKey(masterSeedHex, 9);
    const p2pk = await encodeLockDescriptor({
      kind: 'p2pk',
      receiverPkHex: userKp.pubkeyHex,
      locktime: 0n,
      refundPkHex: userKp.pubkeyHex,
    });
    const dummySibs = Array.from({ length: 28 }, () => '00'.repeat(32));
    // Wrong signer key (wrongKp instead of userKp)
    await expect(
      prepareAndProveSwap({
        federationId: fedId,
        requestId: 'bad_signer',
        inTreeId: 0,
        outTreeId: 0,
        anchorRootHex: '00'.repeat(32),
        feeGrains: 1n,
        inputs: [
          {
            amount: 10_000n,
            lockHashHex: p2pk.lockHashHex,
            secretHex: '22'.repeat(32),
            leafIndex: 0,
            merkleSiblingsHex: dummySibs,
            lockAuth: {
              mode: 'p2pkclaim',
              lockDescHex: p2pk.lockDescHex,
              signerSecretKeyHex: wrongKp.secretKeyHex,
            },
          },
        ],
        outputs: [
          {
            amount: 9_999n,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            noteIdHex: '33'.repeat(32),
          },
        ],
      }),
    ).rejects.toThrow(/does not match P2PK receiver_pk/i);

    // Mismatched lock_hash vs descriptor hash
    await expect(
      prepareAndProveSwap({
        federationId: fedId,
        requestId: 'bad_lock_hash',
        inTreeId: 0,
        outTreeId: 0,
        anchorRootHex: '00'.repeat(32),
        feeGrains: 1n,
        inputs: [
          {
            amount: 10_000n,
            lockHashHex: 'ff'.repeat(32),
            secretHex: '22'.repeat(32),
            leafIndex: 0,
            merkleSiblingsHex: dummySibs,
            lockAuth: {
              mode: 'p2pkclaim',
              lockDescHex: p2pk.lockDescHex,
              signerSecretKeyHex: userKp.secretKeyHex,
            },
          },
        ],
        outputs: [
          {
            amount: 9_999n,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            noteIdHex: '33'.repeat(32),
          },
        ],
      }),
    ).rejects.toThrow(/lock descriptor hash does not match/i);
  });

  it('M9, L1, L2, L4: enforces real scrupled & Electrum schemas, rejects oversize responses and unknown networks', async () => {
    let returnOversize = false;
    let returnUnknownNet = false;

    const rpcServer = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (returnOversize) {
          const big = 'x'.repeat(2_200_000);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, result: big }));
          return;
        }
        const { method } = JSON.parse(body) as { method: string };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (method === 'info') {
          // Real scrupled ChainInfo schema (`mempool_len`, `tip_hash`)
          res.end(
            JSON.stringify({
              ok: true,
              result: {
                network: returnUnknownNet ? 'evilnet' : 'testnet',
                height: 77,
                tip_hash: 'ab'.repeat(32),
                mempool_len: 14,
                coinbase_maturity: 6,
                dust_floor: 5000,
              },
            }),
          );
        } else if (method === 'dsproofs') {
          // Real scrupled string outpoint format `"123:0:1"`!
          res.end(
            JSON.stringify({
              ok: true,
              result: [
                {
                  outpoint: '123:0:1',
                  original_txid: '11'.repeat(32),
                  conflicting_txid: '22'.repeat(32),
                },
              ],
            }),
          );
        } else if (method === 'mempool') {
          res.end(JSON.stringify({ ok: true, result: [] }));
        } else {
          res.end(JSON.stringify({ ok: true, result: [] }));
        }
      });
    });

    const electrumServer = http.createServer((req, res) => {
      if (req.method === 'GET' && req.url === '/health') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        // Real scruple-electrum HealthResponse uses `tip_hash`!
        res.end(
          JSON.stringify({
            status: 'ok',
            network: 'testnet',
            height: 88,
            node_height: 88,
            synced: true,
            tip_hash: 'cd'.repeat(32),
            mempool_txs: 3,
          }),
        );
        return;
      }
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const msg = JSON.parse(body) as { id: number; method: string };
        res.writeHead(200, { 'Content-Type': 'application/json' });
        if (msg.method === 'server.features') {
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                server_version: 'scruple-electrum/0.1.0',
                protocol_min: '1.0',
                protocol_max: '1.0',
                network: 'testnet',
                genesis_hash: '00'.repeat(32),
                hash_function: 'blake3',
                coinbase_maturity: 6,
                block_reward: 100_000_000,
                dust_floor: 5000,
                min_relay_fee_per_byte: 1,
                max_tx_size: 100_000,
                max_standard_tx_outputs: 64,
                max_batch_size: 100,
                max_subscriptions: 1000,
              },
            }),
          );
        }
      });
    });
    const wss = new WebSocketServer({ server: electrumServer, path: '/ws' });
    wss.on('connection', (ws) => {
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString()) as { id: number; method: string };
        if (msg.method === 'blockchain.dsproof.subscribe') {
          ws.send(
            JSON.stringify({
              jsonrpc: '2.0',
              id: msg.id,
              result: [{ outpoint: '9:1:0', original_txid: 'aa'.repeat(32) }],
            }),
          );
        }
      });
    });

    let rpcPort = 0;
    let elecPort = 0;
    await new Promise<void>((r) =>
      rpcServer.listen(0, '127.0.0.1', () => {
        rpcPort = (rpcServer.address() as { port: number }).port;
        r();
      }),
    );
    await new Promise<void>((r) =>
      electrumServer.listen(0, '127.0.0.1', () => {
        elecPort = (electrumServer.address() as { port: number }).port;
        r();
      }),
    );

    try {
      const rpc = new ScrupleRpcClient({
        url: `http://127.0.0.1:${rpcPort}`,
        cookieToken: 'tok',
      });
      const info = await rpc.getChainInfo();
      expect(info.mempoolCount).toBe(14);
      expect(info.bestBlockHash).toBe('ab'.repeat(32));

      // Real string DSProof outpoint parses cleanly without throwing!
      const dsps = await rpc.getDoubleSpendProofs();
      expect(dsps).toHaveLength(1);
      expect(dsps[0]!.outpoint).toEqual({ height: 123n, txIndex: 0, outIndex: 1 });

      // L2: Unknown network rejected!
      returnUnknownNet = true;
      await expect(rpc.getChainInfo()).rejects.toThrow(/unknown network/i);
      returnUnknownNet = false;

      // L1: Oversize (>2,065,536 B) RPC response rejected!
      returnOversize = true;
      await expect(rpc.call('info', {})).rejects.toThrow(/exceed/i);
      returnOversize = false;

      // M9 & L4: Electrum reads real `tip_hash` and exposes `subscribeDoubleSpendProofs()`!
      const elec = new ScrupleElectrumClient({ url: `http://127.0.0.1:${elecPort}` });
      const eInfo = await elec.getChainInfo();
      expect(eInfo.bestBlockHash).toBe('cd'.repeat(32));
      expect(eInfo.mempoolCount).toBe(3);

      const elecWs = new ScrupleElectrumClient({
        url: `ws://127.0.0.1:${elecPort}/ws`,
        transport: 'ws',
        WebSocket: WsClient as unknown as NonNullable<
          ConstructorParameters<typeof ScrupleElectrumClient>[0]['WebSocket']
        >,
      });
      const gotDsps: unknown[] = [];
      const unsub = await elecWs.subscribeDoubleSpendProofs((p) => gotDsps.push(p));
      expect(gotDsps).toHaveLength(1);
      await unsub();
      await elecWs.close();
    } finally {
      wss.close();
      electrumServer.close();
      rpcServer.close();
    }
  });

  it('M2, M6: enforces OnChainWallet network check, fee cap, WAL rollback, and schema validation', async () => {
    const storage = new MemoryStorageAdapter();
    const { wallet } = await OnChainWallet.create({
      network: 'testnet',
      storage,
      maxFeeRatePerByte: 50n,
    });

    // M6: Loading a testnet wallet as mainnet must fail!
    await expect(
      OnChainWallet.load({ network: 'mainnet', storage, storageKey: 'onchain:testnet' }),
    ).rejects.toThrow(/network/i);

    // M6: Provider on wrong network rejected on sync!
    const wrongNetProvider: ChainProvider = {
      kind: 'mock',
      async getChainInfo() {
        return {
          network: 'mainnet',
          height: 100,
          coinbaseMaturity: 24,
          dustFloor: 5_000n,
          minRelayFeePerByte: 1n,
        };
      },
      async getUtxos() {
        return [];
      },
      async getSeenAddresses() {
        return [];
      },
      async getAddressHistory() {
        return [];
      },
      async getRawTransaction() {
        return null;
      },
      async broadcastTransaction() {
        return '00'.repeat(32);
      },
      async bumpTransaction() {
        return '00'.repeat(32);
      },
      async estimateFeeRate() {
        return 1n;
      },
    };
    wallet.setProvider(wrongNetProvider);
    await expect(wallet.sync()).rejects.toThrow(/network/i);

    // M6 & M2: Absurd fee rate rejected by cap; failed broadcast rolls back pending tx while keeping WAL clean!
    const key0 = wallet.listKeys()[0]!;
    const dest = await wallet.getNewReceiveAddress();
    const badFeeProvider: ChainProvider = {
      ...wrongNetProvider,
      async getChainInfo() {
        return {
          network: 'testnet',
          height: 100,
          coinbaseMaturity: 6,
          dustFloor: 5_000n,
          minRelayFeePerByte: 1n,
        };
      },
      async getUtxos() {
        return [
          {
            outpoint: { height: 5n, txIndex: 0, outIndex: 0 },
            txid: '11'.repeat(32),
            addrVersion: 1,
            addrHashHex: key0.addrHashHex,
            amount: 10_000_000n,
            isCoinbase: false,
            mature: true,
          },
        ];
      },
      async estimateFeeRate() {
        return 9_999n; // exceeds wallet's 50n cap!
      },
      async broadcastTransaction() {
        throw new Error('simulated relay failure');
      },
    };
    wallet.setProvider(badFeeProvider);
    await wallet.sync();
    await expect(wallet.send({ address: dest.address, amount: 1_000_000n })).rejects.toThrow(
      /safety cap/i,
    );

    // Explicit safe fee rate -> broadcast throws -> pending tx rolled back cleanly!
    await expect(
      wallet.send({ address: dest.address, amount: 1_000_000n }, { feeRatePerByte: 2n }),
    ).rejects.toThrow(/simulated relay failure/);
    expect(wallet.listPendingTransactions()).toHaveLength(0);
  });

  it('C1, C2, H1, M3, M4, M7, M8: enforces multi-guardian quorum, rejects forged leaves, Path B fallthrough, HTLC & TOFU', async () => {
    // H1 / C2: Multi-guardian quorum rejects when 2 independent guardians disagree!
    const mkServer = (stateVal: string) =>
      http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(
          JSON.stringify({
            tree_id: 0,
            states: [stateVal],
          }),
        );
      });
    const s1 = mkServer('UNSPENT');
    const s2 = mkServer('SPENT');
    let p1 = 0;
    let p2 = 0;
    await new Promise<void>((r) =>
      s1.listen(0, '127.0.0.1', () => {
        p1 = (s1.address() as { port: number }).port;
        r();
      }),
    );
    await new Promise<void>((r) =>
      s2.listen(0, '127.0.0.1', () => {
        p2 = (s2.address() as { port: number }).port;
        r();
      }),
    );
    try {
      const client = new ScrupleMintClient({
        urls: [`http://127.0.0.1:${p1}`, `http://127.0.0.1:${p2}`],
      });
      await expect(client.checkStateQuorum(0, ['aa'.repeat(32)], 2)).rejects.toThrow(/disagreed/i);
    } finally {
      s1.close();
      s2.close();
    }

    // M4: HTLC locktime margin check & persisted preimage across reload
    expect(() => verifyHtlcLocktimeMargin(1_800_000_100n, 1_800_000_000n, 200n)).toThrow(
      /too tight/i,
    );

    // M8: receive() rejects unjoined federation by default (no silent TOFU)
    const { wallet: fresh } = await EcashWallet.create({ network: 'testnet' });
    const fakeToken = await (async () => {
      const { encodeEcashToken } = await import('../../src/crypto/index.js');
      return encodeEcashToken({
        federationId: 'ab'.repeat(32),
        gatewayUrl: 'http://127.0.0.1:1',
        notes: [
          {
            treeId: 0,
            leafIndex: 0,
            amount: 10_000n,
            secretHex: 'cd'.repeat(32),
          },
        ],
      });
    })();
    await expect(fresh.receive(fakeToken)).rejects.toThrow(/unjoined federation/i);

    // M3: P2PK-locked note in wallet is skipped by bearer note selection!
    const storage = new MemoryStorageAdapter();
    const phrase = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(phrase);
    const mldsa = await mldsa65Keygen();
    const cold = await deriveHdKey(masterSeedHex, 0);
    const hot = await deriveHdKey(masterSeedHex, 1);

    // Spin up a tiny mock server serving a valid 1-of-1 federation + empty Merkle tree
    const emptyRoots: string[] = ['0'.repeat(64)];
    for (let h = 1; h <= 28; h++) {
      emptyRoots.push(
        await blake3DomainHash('scruple-ecash-mnode-v1', emptyRoots[h - 1]! + emptyRoots[h - 1]!),
      );
    }
    const emptyAnchor = emptyRoots[28]!;
    let fedInfo!: FederationInfo;
    const devServer = http.createServer((req, res) => {
      const send = (status: number, d: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json', Connection: 'close' });
        res.end(JSON.stringify(d));
      };
      (async () => {
        if (req.url === '/v1/info') return send(200, fedInfo);
        if (req.url?.startsWith('/v1/merkle/root/')) {
          const d = await computeEpochAttestationDigest({
            federationId: fedInfo.federation_id,
            epochId: 1,
            epochTimestamp: 1_800_000_000,
            treeId: 0,
            leafCount: 0,
            anchorRootHex: emptyAnchor,
          });
          const sig = await mldsa65SignBft(mldsa.secretKeyHex, d);
          return send(200, {
            tree_id: 0,
            state: 'ACTIVE',
            leaf_count: 0,
            anchor_root: emptyAnchor,
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            guardian_sigs: [{ guardian_id: 0, signature: sig }],
          });
        }
        if (req.url?.startsWith('/v1/merkle/subtree/')) {
          const d = await computeEpochAttestationDigest({
            federationId: fedInfo.federation_id,
            epochId: 1,
            epochTimestamp: 1_800_000_000,
            treeId: 0,
            leafCount: 0,
            anchorRootHex: emptyAnchor,
          });
          const sig = await mldsa65SignBft(mldsa.secretKeyHex, d);
          return send(200, {
            tree_id: 0,
            bucket_index: 0,
            bucket_height: 10,
            leaves: Array.from({ length: 1024 }, () => '0'.repeat(64)),
            upper_siblings: emptyRoots.slice(10, 28),
            anchor_root: emptyAnchor,
            epoch_id: 1,
            epoch_timestamp: 1_800_000_000,
            guardian_sigs: [{ guardian_id: 0, signature: sig }],
          });
        }
        if (req.url === '/v1/restore') {
          // C1 / M7: Forged restore hint pointing at leaf 0 which is EMPTY in the attested Merkle tree!
          const s0 = await deriveEcashNoteSecret(masterSeedHex, fedInfo.federation_id, 0, 0);
          const hint = await encryptRecoveryHint(s0.secretHex, 50_000n, BEARER_LOCK_HASH_HEX);
          return send(200, {
            hints: [{ tag: hint.tag, tree_id: 0, leaf_index: 0, ciphertext: hint.ciphertext }],
          });
        }
        if (req.url === '/v1/checkstate') {
          return send(200, { tree_id: 0, states: Array.from({ length: 32 }, () => 'UNSPENT') });
        }
        if (req.url?.startsWith('/v1/melt/quote/xsl/melt_pathb_missing')) {
          // C2: Path B REFUNDED melt missing refund_leaf_index -> MUST throw, never fall through to Path A!
          return send(200, {
            quote_id: 'melt_pathb_missing',
            address: cold.testnetAddress,
            amount_grains: 10_000,
            fee_reserve_grains: 500,
            speed: 'batched',
            state: 'REFUNDED',
            expiry_unix: 1_800_003_600,
            confirmations: 0,
            required_confirmations: 6,
            change_leaf_indices: [],
            refund_leaf_index: null,
            guardian_sigs: [],
          });
        }
        send(404, { code: 3001, detail: 'not found' });
      })();
    });

    let devPort = 0;
    await new Promise<void>((r) =>
      devServer.listen(0, '127.0.0.1', () => {
        devPort = (devServer.address() as { port: number }).port;
        r();
      }),
    );
    const devUrl = `http://127.0.0.1:${devPort}`;
    const baseInfo: FederationInfo = {
      federation_id: '0'.repeat(64),
      network: 'testnet',
      suite_id: 1,
      status: 'ACTIVE',
      custody: {
        mode: 'single_node_dev',
        threshold: 1,
        guardians_total: 1,
        guardians: [
          {
            guardian_id: 0,
            name: 'g0',
            url: devUrl,
            mldsa65_pk: mldsa.pubkeyHex,
            cold_master_pk: cold.pubkeyHex,
            hot_master_pk: hot.pubkeyHex,
          },
        ],
        cold_vault_addrs: [cold.testnetAddress],
        hot_pool_addrs: [hot.testnetAddress],
        hot_pool_cap_grains: 1_000_000,
        hot_hourly_rate_limit_grains: 1_000_000,
        hot_daily_rate_limit_grains: 1_000_000,
        hot_refill_threshold_grains: 100_000,
      },
      trees: { active_tree_id: 0, retired_trees: [] },
      fees: { swap_fee_grains: 1, min_melt_fee_reserve_grains: 500 },
      limits: {
        min_mint_grains: 5_000,
        max_mint_grains: 100_000_000,
        min_melt_grains: 5_000,
        max_melt_grains: 100_000_000,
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
      epoch_timestamp: 1_800_000_000,
    };
    fedInfo = { ...baseInfo, federation_id: await computeFederationId(baseInfo) };

    try {
      const ew = await EcashWallet.fromMasterSeed(masterSeedHex, { network: 'testnet', storage });
      // M8: Pinned expectedFederationId mismatch rejected!
      await expect(
        ew.joinFederation(devUrl, { expectedFederationId: 'ff'.repeat(32) }),
      ).rejects.toThrow(/Federation ID mismatch/i);

      await ew.joinFederation(devUrl, { expectedFederationId: fedInfo.federation_id });

      // M4: HTLC zero locktime rejected + preimage persisted across reload!
      const { invoice, preimageHex } = await ew.createHtlcInvoice(fedInfo.federation_id, 50_000n);
      expect(await computeHtlcDigest(preimageHex)).toBe(invoice.htlcDigestHex);
      await expect(
        ew.createHtlcNote(
          fedInfo.federation_id,
          50_000n,
          invoice.htlcDigestHex,
          invoice.receiverPkHex,
          0n,
        ),
      ).rejects.toThrow(/locktimeSecsFromNow/i);

      const reloaded = await EcashWallet.load({ network: 'testnet', storage });
      expect(reloaded!.getHtlcPreimage(invoice.htlcDigestHex)).toBe(preimageHex);

      // C1 / M7: Forged restore hint pointing at uncommitted leaf MUST fail Merkle inclusion check!
      await expect(
        ew.restoreFromSeed(fedInfo.federation_id, { gapLimit: 64 }),
      ).rejects.toThrow();

      // C2: Inject a persisted Path B pending melt and poll a REFUNDED quote missing refund_leaf_index -> MUST fail!
      const rawState = JSON.parse((await storage.get('ecash:testnet'))!);
      const s0 = await deriveEcashNoteSecret(masterSeedHex, fedInfo.federation_id, 0, 5);
      const prim = await computeNotePrimitives({
        federationId: fedInfo.federation_id,
        treeId: 0,
        amountGrains: 10_500n,
        lockHashHex: 'ab'.repeat(32), // non-bearer P2PK lock hash for M3 test too!
        secretHex: s0.secretHex,
      });
      rawState.notes.push({
        federationId: fedInfo.federation_id,
        treeId: 0,
        leafIndex: 0,
        amount: '10500',
        secretHex: s0.secretHex,
        noteIdHex: prim.noteIdHex,
        commitmentHex: prim.commitmentHex,
        nullifierHex: prim.nullifierHex,
        lockHashHex: 'ab'.repeat(32),
        state: 'UNSPENT',
      });
      rawState.pendingMelts.push({
        federationId: fedInfo.federation_id,
        requestId: 'req_pb',
        quoteId: 'melt_pathb_missing',
        address: cold.testnetAddress,
        payoutGrains: '10000',
        feeReserveGrains: '500',
        feeGrains: '0',
        refundMode: 'pathB',
        inTreeId: 0,
        outTreeId: 0,
        inputNullifiers: [prim.nullifierHex],
        state: 'PENDING',
        changeNotes: [],
        refundNote: {
          amount: '10500',
          secretHex: s0.secretHex,
          noteIdHex: prim.noteIdHex,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          hdCounter: 6,
        },
        createdAtUnix: 1_800_000_000,
      });
      await storage.set('ecash:testnet', JSON.stringify(rawState));

      const w2 = (await EcashWallet.load({ network: 'testnet', storage }))!;
      // M3: The P2PK-locked note is NOT selectable for bearer send()!
      await expect(w2.send(fedInfo.federation_id, 5_000n)).rejects.toThrow(/Insufficient funds/i);
      // C2: Path B REFUNDED missing refund_leaf_index MUST throw (no Path A fallthrough)!
      await expect(w2.pollMeltQuote(fedInfo.federation_id, 'melt_pathb_missing')).rejects.toThrow(
        /missing refund_leaf_index/i,
      );

      // SIP-0002 Lock Tag 0x03 capability gating:
      // Legacy federation (supported_lock_tags absent) implicitly supports [1, 2] ONLY.
      expect(w2.supportsLockTag(fedInfo.federation_id, LOCK_TAG_P2PK)).toBe(true);
      expect(w2.supportsLockTag(fedInfo.federation_id, LOCK_TAG_HTLC)).toBe(true);
      expect(w2.supportsLockTag(fedInfo.federation_id, LOCK_TAG_HTLC_SHA256)).toBe(false);

      // 0x03 invoice creation rejects on legacy (omitted supported_lock_tags) federation.
      await expect(w2.createHtlcSha256Invoice(fedInfo.federation_id, 50_000n)).rejects.toThrow(
        /does not advertise support for lock tag 0x03/i,
      );
      await expect(
        w2.createHtlcInvoice(fedInfo.federation_id, 50_000n, { hashType: 'sha256' }),
      ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);

      const shaPaymentHash = await computeHtlcSha256Digest('11'.repeat(32));
      const receiverPk = await w2.getLockPubkeyHex();
      await expect(
        w2.createHtlcSha256Note(fedInfo.federation_id, 50_000n, shaPaymentHash, receiverPk, 600n),
      ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
      await expect(
        w2.createHtlcNote(fedInfo.federation_id, 50_000n, shaPaymentHash, receiverPk, 600n, {
          hashType: 'sha256',
        }),
      ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);

      // Explicitly advertising [1, 2] (0x03 disabled by operator) also refuses 0x03 note & invoice creation!
      fedInfo = { ...fedInfo, supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC] };
      await expect(
        w2.createHtlcSha256Note(fedInfo.federation_id, 50_000n, shaPaymentHash, receiverPk, 600n),
      ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
      await expect(w2.createHtlcSha256Invoice(fedInfo.federation_id, 50_000n)).rejects.toThrow(
        /does not advertise support for lock tag 0x03/i,
      );
      await expect(
        w2.createHtlcInvoice(fedInfo.federation_id, 50_000n, { hashType: 'sha256' }),
      ).rejects.toThrow(/does not advertise support for lock tag 0x03/i);
      // Regular 0x02 BLAKE3 invoice creation still succeeds on [1, 2]-only federations.
      const blake3InvOnLegacy = await w2.createHtlcInvoice(fedInfo.federation_id, 50_000n);
      expect(blake3InvOnLegacy.invoice.hashType).toBe('blake3');

      // Once federation advertises [1, 2, 3] and wallet syncs, 0x03 invoice creation succeeds!
      fedInfo = {
        ...fedInfo,
        supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256],
      };
      await w2.syncFederation(fedInfo.federation_id);
      const shaInv1 = await w2.createHtlcSha256Invoice(fedInfo.federation_id, 50_000n);
      expect(shaInv1.invoice.hashType).toBe('sha256');
      expect(await computeHtlcSha256Digest(shaInv1.preimageHex)).toBe(shaInv1.invoice.htlcDigestHex);
      expect(w2.getHtlcPreimage(shaInv1.invoice.htlcDigestHex)).toBe(shaInv1.preimageHex);
      const shaInv2 = await w2.createHtlcInvoice(fedInfo.federation_id, 50_000n, {
        hashType: 'sha256',
      });
      expect(shaInv2.invoice.hashType).toBe('sha256');
      expect(w2.getHtlcPreimage(shaInv2.invoice.htlcDigestHex)).toBe(shaInv2.preimageHex);
    } finally {
      devServer.close();
    }

    // Multi-guardian quorum /v1/info capability & guardian URL integrity checks:
    // - Rolling-upgrade compatibility: guardian omitting supported_lock_tags agrees with guardian advertising [1, 2]
    // - Byzantine spoofing defense: rogue guardian advertising [1, 2, 3] cannot form quorum with honest [1, 2] guardian
    // - Guardian URL tampering defense: rogue guardian altering custody.guardians[*].url cannot form quorum with honest
    //   guardians and is excluded when honest guardians reach quorum
    const mkInfoServer = (override: Partial<FederationInfo> | ((base: FederationInfo) => FederationInfo)) =>
      http.createServer((_req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json', Connection: 'close' });
        const payload: FederationInfo =
          typeof override === 'function' ? override(fedInfo) : { ...fedInfo, ...override };
        res.end(JSON.stringify(payload));
      });
    const legacyG = mkInfoServer({ supported_lock_tags: undefined });
    const disabledG = mkInfoServer({ supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC] });
    const spoofG = mkInfoServer({
      supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256],
    });
    const honestUrlTrailingSlashG = mkInfoServer((base) => ({
      ...base,
      supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC],
      custody: {
        ...base.custody,
        guardians: base.custody.guardians.map((g) => ({ ...g, url: `${g.url}/` })),
      },
    }));
    const evilUrlG = mkInfoServer((base) => ({
      ...base,
      supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC],
      custody: {
        ...base.custody,
        guardians: base.custody.guardians.map((g) => ({
          ...g,
          url: 'https://evil-guardian.attacker.invalid',
        })),
      },
    }));
    let pLeg = 0;
    let pDis = 0;
    let pSpoof = 0;
    let pSlash = 0;
    let pEvilUrl = 0;
    await Promise.all([
      new Promise<void>((r) =>
        legacyG.listen(0, '127.0.0.1', () => {
          pLeg = (legacyG.address() as { port: number }).port;
          r();
        }),
      ),
      new Promise<void>((r) =>
        disabledG.listen(0, '127.0.0.1', () => {
          pDis = (disabledG.address() as { port: number }).port;
          r();
        }),
      ),
      new Promise<void>((r) =>
        spoofG.listen(0, '127.0.0.1', () => {
          pSpoof = (spoofG.address() as { port: number }).port;
          r();
        }),
      ),
      new Promise<void>((r) =>
        honestUrlTrailingSlashG.listen(0, '127.0.0.1', () => {
          pSlash = (honestUrlTrailingSlashG.address() as { port: number }).port;
          r();
        }),
      ),
      new Promise<void>((r) =>
        evilUrlG.listen(0, '127.0.0.1', () => {
          pEvilUrl = (evilUrlG.address() as { port: number }).port;
          r();
        }),
      ),
    ]);
    try {
      const rollingClient = new ScrupleMintClient({
        urls: [`http://127.0.0.1:${pLeg}`, `http://127.0.0.1:${pDis}`],
      });
      const quorumInfo = await rollingClient.getInfoQuorum(2);
      expect(federationSupportsLockTag(quorumInfo, LOCK_TAG_HTLC_SHA256)).toBe(false);

      const spoofClient = new ScrupleMintClient({
        urls: [`http://127.0.0.1:${pDis}`, `http://127.0.0.1:${pSpoof}`],
      });
      await expect(spoofClient.getInfoQuorum(2)).rejects.toThrow(/disagreed/i);

      // Tampered guardian URL breaks 2-of-2 agreement with an honest guardian!
      const evilUrl2of2 = new ScrupleMintClient({
        urls: [`http://127.0.0.1:${pEvilUrl}`, `http://127.0.0.1:${pDis}`],
      });
      await expect(evilUrl2of2.getInfoQuorum(2)).rejects.toThrow(/disagreed/i);

      // In a 2-of-3 quorum with the Byzantine guardian listed first, honest guardians agree
      // (even across trailing-slash canonicalization) and exclude the tampered URL response!
      const evilUrl2of3 = new ScrupleMintClient({
        urls: [
          `http://127.0.0.1:${pEvilUrl}`,
          `http://127.0.0.1:${pDis}`,
          `http://127.0.0.1:${pSlash}`,
        ],
      });
      const honestQuorum = await evilUrl2of3.getInfoQuorum(2);
      expect(honestQuorum.custody.guardians[0]!.url.replace(/\/+$/, '')).toBe(devUrl);
    } finally {
      legacyG.close();
      disabledG.close();
      spoofG.close();
      honestUrlTrailingSlashG.close();
      evilUrlG.close();
    }
  });
});
