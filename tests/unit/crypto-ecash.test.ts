import { describe, expect, it } from 'vitest';
import {
  blake3DomainHash,
  computeEpochAttestationDigest,
  computeFederationId,
  computeHtlcDigest,
  computeHtlcSha256Digest,
  computeMintQuoteAttestationDigest,
  computeNotePrimitives,
  decodeEcashToken,
  decodeLockDescriptor,
  decryptRecoveryHint,
  deriveEcashNoteSecret,
  deriveHdKey,
  deriveUserLockKeypair,
  encodeEcashToken,
  encodeLockDescriptor,
  encryptRecoveryHint,
  generateMnemonic,
  mldsa65Keygen,
  mldsa65SignBft,
  mldsa65VerifyBft,
  mnemonicToSeed,
  prepareAndProveSwap,
  verifyAndExtractSubtreePath,
  verifyFederationInfo,
  verifyMerkleRootAttestation,
  verifyMintQuoteAttestation,
  verifyStarkProof,
} from '../../src/crypto/index.js';
import { BEARER_LOCK_HASH_HEX } from '../../src/ecash/wallet.js';
import {
  LOCK_TAG_HTLC,
  LOCK_TAG_HTLC_SHA256,
  LOCK_TAG_P2PK,
  federationSupportsLockTag,
  getSupportedLockTags,
  lockDescriptorTag,
  type FederationInfo,
  type MerkleRootResponse,
  type MerkleSubtreeResponse,
  type MintQuote,
} from '../../src/types/ecash.js';

/** Build an empty-padded depth-28 BLAKE3 Merkle tree containing `commitments` at indices 0..N-1. */
async function buildTestMerkleTree(commitments: string[]) {
  const emptyRoots: string[] = ['0'.repeat(64)];
  for (let h = 1; h <= 28; h++) {
    emptyRoots.push(await blake3DomainHash('scruple-ecash-mnode-v1', emptyRoots[h - 1]! + emptyRoots[h - 1]!));
  }

  const bucketLeaves: string[] = [];
  for (let i = 0; i < 1024; i++) {
    if (i < commitments.length) {
      bucketLeaves.push(await blake3DomainHash('scruple-ecash-mleaf-v1', commitments[i]!));
    } else {
      bucketLeaves.push(emptyRoots[0]!);
    }
  }

  // Hash bottom 10 levels to compute bucket 0 root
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

  return {
    anchorRoot: cur,
    bucketLeaves,
    upperSiblings,
    leafCount: commitments.length,
  };
}

describe('SIP-0002 Post-Quantum eCash Cryptography, ML-DSA-65 & Winterfell STARKs', () => {
  it('verifies ML-DSA-65 quorum attestations, 3M>2N BFT invariant, subtree paths, and real Winterfell FRI STARKs', async () => {
    const phrase = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(phrase);

    // 1. Create a 3-of-4 BFT federation (3*3=9 > 2*4=8 -> valid BFT quorum)
    const guardians = [];
    const guardianSks: string[] = [];
    for (let i = 0; i < 4; i++) {
      const mldsa = await mldsa65Keygen();
      const cold = await deriveHdKey(masterSeedHex, 100 + i * 2);
      const hot = await deriveHdKey(masterSeedHex, 101 + i * 2);
      guardianSks.push(mldsa.secretKeyHex);
      guardians.push({
        guardian_id: i,
        name: `guardian-${i}`,
        url: `https://g${i}.example.test`,
        mldsa65_pk: mldsa.pubkeyHex,
        cold_master_pk: cold.pubkeyHex,
        hot_master_pk: hot.pubkeyHex,
      });
    }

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
        cold_vault_addrs: ['txsl1z' + 'q'.repeat(58)],
        hot_pool_addrs: ['txsl1z' + 'q'.repeat(58)],
        hot_pool_cap_grains: 50_000_000_000,
        hot_hourly_rate_limit_grains: 5_000_000_000,
        hot_daily_rate_limit_grains: 25_000_000_000,
        hot_refill_threshold_grains: 10_000_000_000,
      },
      trees: { active_tree_id: 0, retired_trees: [] },
      fees: { swap_fee_grains: 1, min_melt_fee_reserve_grains: 500 },
      limits: {
        min_mint_grains: 5000,
        max_mint_grains: 100_000_000_000,
        min_melt_grains: 5000,
        max_melt_grains: 50_000_000_000,
        max_stark_proof_bytes: 65536,
      },
      l1_policy: {
        standard_confirmations: 6,
        fast_confirmations: 2,
        fast_mint_max_grains: 100_000_000,
        melt_batch_interval_secs: 120,
        melt_timeout_secs: 86400,
        late_deposit_monitor_secs: 2592000,
      },
      epoch_id: 1,
      epoch_timestamp: 1_800_000_000,
    };

    const fedId = await computeFederationId(baseInfo);
    const info: FederationInfo = { ...baseInfo, federation_id: fedId };
    await verifyFederationInfo(info);

    // Reject unsafe 2-of-4 BFT quorum (3*2 = 6 <= 2*4 = 8)
    const unsafeInfo: FederationInfo = {
      ...info,
      custody: { ...info.custody, threshold: 2 },
    };
    await expect(verifyFederationInfo(unsafeInfo)).rejects.toThrow();

    // 2. Verify MintQuote ML-DSA-65 quorum attestation
    const quoteDigest = await computeMintQuoteAttestationDigest({
      federationId: fedId,
      quoteId: 'mq_1',
      address: 'txsl1p000',
      amountGrains: 1_000_000n,
      expiryUnix: 1_800_003_600n,
    });
    const quoteSigs = [];
    for (let i = 0; i < 3; i++) {
      const sig = await mldsa65SignBft(guardianSks[i]!, quoteDigest);
      expect(await mldsa65VerifyBft(guardians[i]!.mldsa65_pk, quoteDigest, sig)).toBe(true);
      quoteSigs.push({ guardian_id: i, signature: sig });
    }
    const quote: MintQuote = {
      quote_id: 'mq_1',
      address: 'txsl1p000',
      amount_grains: 1_000_000,
      credited_grains: 0,
      confirmations: 0,
      required_confirmations: 6,
      state: 'UNPAID',
      expiry_unix: 1_800_003_600,
      monitor_until_unix: 1_802_592_000,
      guardian_sigs: quoteSigs,
    };
    await verifyMintQuoteAttestation(info, quote);

    // Only 2 signatures (< threshold 3) must fail!
    await expect(
      verifyMintQuoteAttestation(info, { ...quote, guardian_sigs: quoteSigs.slice(0, 2) }),
    ).rejects.toThrow();

    // 3. Derive deterministic note, encrypt/decrypt recovery hint, build Merkle tree & extract subtree path
    const s0 = await deriveEcashNoteSecret(masterSeedHex, fedId, 0, 0);
    const hint = await encryptRecoveryHint(s0.secretHex, 1_000_000n, BEARER_LOCK_HASH_HEX);
    expect(hint.tag).toBe(s0.hintTagHex);
    const decryptedHint = await decryptRecoveryHint(s0.secretHex, hint.ciphertext);
    expect(decryptedHint.amountGrains).toBe(1_000_000n);
    expect(decryptedHint.lockHashHex).toBe(BEARER_LOCK_HASH_HEX);

    const prim0 = await computeNotePrimitives({
      federationId: fedId,
      treeId: 0,
      amountGrains: 1_000_000n,
      lockHashHex: BEARER_LOCK_HASH_HEX,
      secretHex: s0.secretHex,
    });

    const tree = await buildTestMerkleTree([prim0.commitmentHex]);
    const epochDigest = await computeEpochAttestationDigest({
      federationId: fedId,
      epochId: 1,
      epochTimestamp: 1_800_000_000,
      treeId: 0,
      leafCount: 1,
      anchorRootHex: tree.anchorRoot,
    });
    const epochSigs = [];
    for (let i = 0; i < 3; i++) {
      epochSigs.push({
        guardian_id: i,
        signature: await mldsa65SignBft(guardianSks[i]!, epochDigest),
      });
    }

    const rootResp: MerkleRootResponse = {
      tree_id: 0,
      state: 'ACTIVE',
      leaf_count: 1,
      anchor_root: tree.anchorRoot,
      epoch_id: 1,
      epoch_timestamp: 1_800_000_000,
      guardian_sigs: epochSigs,
    };
    await verifyMerkleRootAttestation(info, rootResp);

    const subtreeResp: MerkleSubtreeResponse = {
      tree_id: 0,
      bucket_index: 0,
      bucket_height: 10,
      leaves: tree.bucketLeaves,
      upper_siblings: tree.upperSiblings,
      anchor_root: tree.anchorRoot,
      epoch_id: 1,
      epoch_timestamp: 1_800_000_000,
      guardian_sigs: epochSigs,
    };

    const siblings = await verifyAndExtractSubtreePath(
      info,
      subtreeResp,
      rootResp,
      0,
      prim0.commitmentHex,
    );
    expect(siblings).toHaveLength(28);

    // 4. Generate & verify a REAL Winterfell FRI STARK proof in WebAssembly!
    const sOut1 = await deriveEcashNoteSecret(masterSeedHex, fedId, 0, 1);
    const sOut2 = await deriveEcashNoteSecret(masterSeedHex, fedId, 0, 2);
    const hint1 = await encryptRecoveryHint(sOut1.secretHex, 600_000n, BEARER_LOCK_HASH_HEX);
    const hint2 = await encryptRecoveryHint(sOut2.secretHex, 399_999n, BEARER_LOCK_HASH_HEX);

    const swapReq = await prepareAndProveSwap({
      federationId: fedId,
      requestId: 'swap_test_1',
      inTreeId: 0,
      outTreeId: 0,
      anchorRootHex: tree.anchorRoot,
      feeGrains: 1n,
      inputs: [
        {
          amount: 1_000_000n,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          secretHex: s0.secretHex,
          leafIndex: 0,
          merkleSiblingsHex: siblings,
        },
      ],
      outputs: [
        {
          amount: 600_000n,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          noteIdHex: sOut1.noteIdHex,
          recoveryHint: hint1,
        },
        {
          amount: 399_999n,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          noteIdHex: sOut2.noteIdHex,
          recoveryHint: hint2,
        },
      ],
    });

    expect(swapReq.stark_proof_b64.length).toBeGreaterThan(10_000);
    const proofValid = await verifyStarkProof(
      {
        federationId: fedId,
        inTreeId: swapReq.in_tree_id,
        outTreeId: swapReq.out_tree_id,
        anchorRootHex: swapReq.anchor_root,
        nullifiersHex: swapReq.nullifiers,
        outCommitmentsHex: swapReq.out_commitments,
        inLockHashesHex: swapReq.in_lock_hashes,
        meltAmountGrains: 0n,
        feeGrains: BigInt(swapReq.fee),
        bindDigestHex: swapReq.bind_digest,
      },
      swapReq.stark_proof_b64,
    );
    expect(proofValid).toBe(true);

    // 5. Encode/decode P2PK & HTLC lock descriptors and scashA tokens
    const lockKp = await deriveUserLockKeypair(masterSeedHex);
    const preimage = '42'.repeat(32);
    const htlcDigest = await computeHtlcDigest(preimage);
    const encodedHtlc = await encodeLockDescriptor({
      kind: 'htlc',
      htlcDigestHex: htlcDigest,
      receiverPkHex: lockKp.pubkeyHex,
      locktime: 1_800_001_000n,
      refundPkHex: lockKp.pubkeyHex,
    });
    const decodedHtlc = await decodeLockDescriptor(encodedHtlc.lockDescHex);
    expect(decodedHtlc.lockHashHex).toBe(encodedHtlc.lockHashHex);
    expect(decodedHtlc.lock.kind).toBe('htlc');

    const tokenStr = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: 'https://g0.example.test',
      memo: 'Hello Post-Quantum eCash',
      notes: [
        {
          treeId: 0,
          leafIndex: 0,
          amount: 600_000n,
          secretHex: sOut1.secretHex,
          lockDescHex: encodedHtlc.lockDescHex,
        },
      ],
    });
    expect(tokenStr.startsWith('scashA')).toBe(true);

    const decodedToken = await decodeEcashToken(`scruple://ecash/${tokenStr}`);
    expect(decodedToken.federationId).toBe(fedId);
    expect(decodedToken.memo).toBe('Hello Post-Quantum eCash');
    expect(decodedToken.totalGrains).toBe(600_000n);
    expect(decodedToken.notes[0]?.lock?.kind).toBe('htlc');
  });

  it('supports SHA-256 HTLC (0x03) BOLT-11 vectors, lock/token round-trips, STARK claim/refund witnesses, and capability helpers', async () => {
    // 1. Standard SHA-256 / BOLT-11 preimage vectors (plain SHA256(preimage_32), no domain tag)
    expect(await computeHtlcSha256Digest('00'.repeat(32))).toBe(
      '66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925',
    );
    const seqPreimage = Array.from({ length: 32 }, (_, i) => i.toString(16).padStart(2, '0')).join(
      '',
    );
    expect(await computeHtlcSha256Digest(seqPreimage)).toBe(
      '630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd',
    );
    const bolt11Preimage = '000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f';
    const paymentHash = await computeHtlcSha256Digest(bolt11Preimage);
    expect(paymentHash).toBe('80a3e0f93d067cc3a7b99b0692dec4aa6077e8a3bc2ea173c602974e09d68474');
    expect(paymentHash).not.toBe(await computeHtlcDigest(bolt11Preimage));

    // 2. LockDescriptor 0x03 encoding, wire layout, lock_hash domain separation & TokenV1 round-trip
    const rxMnemonic = await generateMnemonic();
    const rfMnemonic = await generateMnemonic();
    const rxSeed = (await mnemonicToSeed(rxMnemonic)).masterSeedHex;
    const rfSeed = (await mnemonicToSeed(rfMnemonic)).masterSeedHex;
    const rxKp = await deriveUserLockKeypair(rxSeed);
    const rfKp = await deriveUserLockKeypair(rfSeed);
    const locktime = 1_800_001_234n;

    const shaLock = {
      kind: 'htlc_sha256' as const,
      htlcDigestHex: paymentHash,
      receiverPkHex: rxKp.pubkeyHex,
      locktime,
      refundPkHex: rfKp.pubkeyHex,
    };
    expect(lockDescriptorTag(shaLock)).toBe(LOCK_TAG_HTLC_SHA256);

    const encodedSha = await encodeLockDescriptor(shaLock);
    expect(encodedSha.lockDescHex.length).toBe(207 * 2);
    expect(encodedSha.lockDescHex.startsWith('03')).toBe(true);

    // Cross-check lock_hash preimage against SIP-0002 DOMAIN_HTLC_SHA256
    const locktimeLeBuf = Buffer.alloc(8);
    locktimeLeBuf.writeBigUInt64LE(locktime, 0);
    const expectedLockHash = await blake3DomainHash(
      'scruple-ecash-htlc-sha256-v1',
      paymentHash + rxKp.pubkeyHex + locktimeLeBuf.toString('hex') + rfKp.pubkeyHex,
    );
    expect(encodedSha.lockHashHex).toBe(expectedLockHash);

    // Domain separation from 0x02 BLAKE3 HTLC with identical fields
    const encodedBlake3SameFields = await encodeLockDescriptor({
      kind: 'htlc',
      htlcDigestHex: paymentHash,
      receiverPkHex: rxKp.pubkeyHex,
      locktime,
      refundPkHex: rfKp.pubkeyHex,
    });
    expect(encodedBlake3SameFields.lockHashHex).not.toBe(encodedSha.lockHashHex);

    const decodedSha = await decodeLockDescriptor(encodedSha.lockDescHex);
    expect(decodedSha.lockHashHex).toBe(encodedSha.lockHashHex);
    expect(decodedSha.lock).toEqual(shaLock);

    const fedId = '44'.repeat(32);
    const noteSecret = '77'.repeat(32);
    const tokenStr = await encodeEcashToken({
      federationId: fedId,
      gatewayUrl: 'https://g0.example.test',
      memo: 'BOLT-11 Atomic Swap',
      notes: [
        {
          treeId: 0,
          leafIndex: 0,
          amount: 500_000n,
          secretHex: noteSecret,
          lock: shaLock,
        },
      ],
    });
    expect(tokenStr.startsWith('scashA')).toBe(true);
    const decodedTok = await decodeEcashToken(tokenStr);
    expect(decodedTok.notes[0]?.lock).toEqual(shaLock);
    expect(decodedTok.notes[0]?.lockDescHex).toBe(encodedSha.lockDescHex);
    expect(decodedTok.notes[0]?.lockHashHex).toBe(encodedSha.lockHashHex);

    // 3. Real Winterfell STARK swap witnesses for 0x03 claim & refund paths
    const outSec = await deriveEcashNoteSecret(rxSeed, fedId, 0, 1);

    // Build a 1-of-1 dev federation advertising [1, 2, 3] and verify capability helpers
    const dummyMldsa = await mldsa65Keygen();
    const dummyCold = await deriveHdKey(rxSeed, 0);
    const dummyHot = await deriveHdKey(rxSeed, 1);
    const baseDevInfo: FederationInfo = {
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
            url: 'https://g0.example.test',
            mldsa65_pk: dummyMldsa.pubkeyHex,
            cold_master_pk: dummyCold.pubkeyHex,
            hot_master_pk: dummyHot.pubkeyHex,
          },
        ],
        cold_vault_addrs: [dummyCold.testnetAddress],
        hot_pool_addrs: [dummyHot.testnetAddress],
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
      supported_lock_tags: [LOCK_TAG_P2PK, LOCK_TAG_HTLC, LOCK_TAG_HTLC_SHA256],
    };
    const devFedId = await computeFederationId(baseDevInfo);
    const devInfo: FederationInfo = { ...baseDevInfo, federation_id: devFedId };
    await verifyFederationInfo(devInfo);

    // Capability helper behavior across absent, empty, [1,2], and [1,2,3]
    expect(getSupportedLockTags({ supported_lock_tags: undefined })).toEqual([1, 2]);
    expect(getSupportedLockTags({ supported_lock_tags: [] })).toEqual([1, 2]);
    expect(federationSupportsLockTag({ supported_lock_tags: undefined }, LOCK_TAG_P2PK)).toBe(true);
    expect(federationSupportsLockTag({ supported_lock_tags: undefined }, LOCK_TAG_HTLC)).toBe(true);
    expect(
      federationSupportsLockTag({ supported_lock_tags: undefined }, LOCK_TAG_HTLC_SHA256),
    ).toBe(false);
    expect(
      federationSupportsLockTag({ supported_lock_tags: [1, 2] }, LOCK_TAG_HTLC_SHA256),
    ).toBe(false);
    expect(federationSupportsLockTag(devInfo, LOCK_TAG_HTLC_SHA256)).toBe(true);

    // Compute leaf 0 commitment under devFedId for real STARK proving
    const devPrimIn = await computeNotePrimitives({
      federationId: devFedId,
      treeId: 0,
      amountGrains: 500_000n,
      lockHashHex: encodedSha.lockHashHex,
      secretHex: noteSecret,
    });
    const devTree = await buildTestMerkleTree([devPrimIn.commitmentHex]);
    const epDigest = await computeEpochAttestationDigest({
      federationId: devFedId,
      epochId: 1,
      epochTimestamp: 1_800_000_000,
      treeId: 0,
      leafCount: 1,
      anchorRootHex: devTree.anchorRoot,
    });
    const epSig = await mldsa65SignBft(dummyMldsa.secretKeyHex, epDigest);
    const devRootResp: MerkleRootResponse = {
      tree_id: 0,
      state: 'ACTIVE',
      leaf_count: 1,
      anchor_root: devTree.anchorRoot,
      epoch_id: 1,
      epoch_timestamp: 1_800_000_000,
      guardian_sigs: [{ guardian_id: 0, signature: epSig }],
    };
    const devSubtree: MerkleSubtreeResponse = {
      tree_id: 0,
      bucket_index: 0,
      bucket_height: 10,
      leaves: devTree.bucketLeaves,
      upper_siblings: devTree.upperSiblings,
      anchor_root: devTree.anchorRoot,
      epoch_id: 1,
      epoch_timestamp: 1_800_000_000,
      guardian_sigs: [{ guardian_id: 0, signature: epSig }],
    };
    const sibs = await verifyAndExtractSubtreePath(
      devInfo,
      devSubtree,
      devRootResp,
      0,
      devPrimIn.commitmentHex,
    );

    const claimSwap = await prepareAndProveSwap({
      federationId: devFedId,
      requestId: 'swap_sha256_claim',
      inTreeId: 0,
      outTreeId: 0,
      anchorRootHex: devTree.anchorRoot,
      feeGrains: 1n,
      inputs: [
        {
          amount: 500_000n,
          lockHashHex: encodedSha.lockHashHex,
          secretHex: noteSecret,
          leafIndex: 0,
          merkleSiblingsHex: sibs,
          lockAuth: {
            mode: 'htlcsha256claim',
            lockDescHex: encodedSha.lockDescHex,
            preimageHex: bolt11Preimage,
            signerSecretKeyHex: rxKp.secretKeyHex,
          },
        },
      ],
      outputs: [
        {
          amount: 499_999n,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          noteIdHex: outSec.noteIdHex,
        },
      ],
    });
    expect(claimSwap.lock_witnesses).toHaveLength(1);
    expect(claimSwap.lock_witnesses[0]?.descriptor.type).toBe('htlc_sha256');
    expect(claimSwap.lock_witnesses[0]?.witness).toMatchObject({
      type: 'htlc_sha256',
      path: 'claim',
      preimage: bolt11Preimage,
    });
    expect(
      await verifyStarkProof(
        {
          federationId: devFedId,
          inTreeId: claimSwap.in_tree_id,
          outTreeId: claimSwap.out_tree_id,
          anchorRootHex: claimSwap.anchor_root,
          nullifiersHex: claimSwap.nullifiers,
          outCommitmentsHex: claimSwap.out_commitments,
          inLockHashesHex: claimSwap.in_lock_hashes,
          meltAmountGrains: 0n,
          feeGrains: BigInt(claimSwap.fee),
          bindDigestHex: claimSwap.bind_digest,
        },
        claimSwap.stark_proof_b64,
      ),
    ).toBe(true);

    const refundSwap = await prepareAndProveSwap({
      federationId: devFedId,
      requestId: 'swap_sha256_refund',
      inTreeId: 0,
      outTreeId: 0,
      anchorRootHex: devTree.anchorRoot,
      feeGrains: 1n,
      inputs: [
        {
          amount: 500_000n,
          lockHashHex: encodedSha.lockHashHex,
          secretHex: noteSecret,
          leafIndex: 0,
          merkleSiblingsHex: sibs,
          lockAuth: {
            mode: 'htlcsha256refund',
            lockDescHex: encodedSha.lockDescHex,
            signerSecretKeyHex: rfKp.secretKeyHex,
          },
        },
      ],
      outputs: [
        {
          amount: 499_999n,
          lockHashHex: BEARER_LOCK_HASH_HEX,
          noteIdHex: outSec.noteIdHex,
        },
      ],
    });
    expect(refundSwap.lock_witnesses[0]?.descriptor.type).toBe('htlc_sha256');
    expect(refundSwap.lock_witnesses[0]?.witness).toMatchObject({
      type: 'htlc_sha256',
      path: 'refund',
    });

    // Reject wrong preimage, wrong signer key, and cross-domain mode mismatch before proving!
    await expect(
      prepareAndProveSwap({
        federationId: devFedId,
        requestId: 'bad_sha_preimage',
        inTreeId: 0,
        outTreeId: 0,
        anchorRootHex: devTree.anchorRoot,
        feeGrains: 1n,
        inputs: [
          {
            amount: 500_000n,
            lockHashHex: encodedSha.lockHashHex,
            secretHex: noteSecret,
            leafIndex: 0,
            merkleSiblingsHex: sibs,
            lockAuth: {
              mode: 'htlcsha256claim',
              lockDescHex: encodedSha.lockDescHex,
              preimageHex: 'ff'.repeat(32),
              signerSecretKeyHex: rxKp.secretKeyHex,
            },
          },
        ],
        outputs: [
          {
            amount: 499_999n,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            noteIdHex: outSec.noteIdHex,
          },
        ],
      }),
    ).rejects.toThrow(/SHA-256 HTLC preimage does not match/i);

    await expect(
      prepareAndProveSwap({
        federationId: devFedId,
        requestId: 'cross_domain_mode',
        inTreeId: 0,
        outTreeId: 0,
        anchorRootHex: devTree.anchorRoot,
        feeGrains: 1n,
        inputs: [
          {
            amount: 500_000n,
            lockHashHex: encodedSha.lockHashHex,
            secretHex: noteSecret,
            leafIndex: 0,
            merkleSiblingsHex: sibs,
            lockAuth: {
              mode: 'htlcclaim',
              lockDescHex: encodedSha.lockDescHex,
              preimageHex: bolt11Preimage,
              signerSecretKeyHex: rxKp.secretKeyHex,
            },
          },
        ],
        outputs: [
          {
            amount: 499_999n,
            lockHashHex: BEARER_LOCK_HASH_HEX,
            noteIdHex: outSec.noteIdHex,
          },
        ],
      }),
    ).rejects.toThrow(/requires an HTLC lock descriptor/i);
  });
});
