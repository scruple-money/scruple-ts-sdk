import { describe, expect, it } from 'vitest';
import {
  blake3DomainHash,
  computeEpochAttestationDigest,
  computeFederationId,
  computeHtlcDigest,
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
import type { FederationInfo, MerkleRootResponse, MerkleSubtreeResponse, MintQuote } from '../../src/types/ecash.js';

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
      0,
      prim0.commitmentHex,
      rootResp,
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
});
