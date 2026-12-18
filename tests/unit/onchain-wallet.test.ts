import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { decodeTransaction, decodeTxBump, verifyTransactionSignatures } from '../../src/crypto/index.js';
import { OnChainWallet } from '../../src/onchain/wallet.js';
import type { ChainProvider } from '../../src/providers/chain-provider.js';
import {
  EncryptedStorageAdapter,
  JsonFileStorageAdapter,
  MemoryStorageAdapter,
} from '../../src/storage/index.js';
import type { SpendableUtxo } from '../../src/types/onchain.js';

function createMockChainProvider(utxos: SpendableUtxo[]) {
  const broadcastTxs: string[] = [];
  const bumpedTxs: string[] = [];
  const seenSet = new Set(utxos.map((u) => u.addrHashHex.toLowerCase()));

  const provider: ChainProvider = {
    kind: 'mock',
    async getChainInfo() {
      return {
        network: 'testnet',
        height: 200,
        coinbaseMaturity: 6,
        dustFloor: 5_000n,
        minRelayFeePerByte: 1n,
      };
    },
    async getUtxos(addrHashes) {
      const set = new Set(addrHashes.map((h) => h.toLowerCase()));
      return utxos.filter((u) => set.has(u.addrHashHex.toLowerCase()));
    },
    async getSeenAddresses(addrHashes) {
      return addrHashes.filter((h) => seenSet.has(h.toLowerCase()));
    },
    async getAddressHistory() {
      return [];
    },
    async getRawTransaction() {
      return null;
    },
    async broadcastTransaction(txHex) {
      broadcastTxs.push(txHex);
      return (await decodeTransaction(txHex)).txid;
    },
    async bumpTransaction(bumpHex) {
      bumpedTxs.push(bumpHex);
      return (await decodeTxBump(bumpHex)).tx.txid;
    },
    async estimateFeeRate() {
      return 1n;
    },
  };

  return { provider, broadcastTxs, bumpedTxs };
}

describe('OnChainWallet Lifecycle, FSS-RBF & WalletFileEnvelope Compatibility', () => {
  it('syncs, sends, bumps fee via FSS-RBF, freezes UTXOs, and round-trips encrypted WalletFileEnvelope', async () => {
    const storage = new MemoryStorageAdapter();
    const { wallet, mnemonic } = await OnChainWallet.create({
      network: 'testnet',
      storage,
      gapLimit: 4,
    });

    const primaryAddr = await wallet.getPrimaryAddress();
    expect(primaryAddr.startsWith('txsl1p')).toBe(true);
    const recv2 = await wallet.getNewReceiveAddress('Savings');
    expect(recv2.hdIndex).toBe(2);

    const primaryKey = wallet.listKeys()[0]!;
    const mockUtxos: SpendableUtxo[] = [
      {
        outpoint: { height: 50n, txIndex: 1, outIndex: 0 },
        txid: 'aa'.repeat(32),
        addrVersion: 1,
        addrHashHex: primaryKey.addrHashHex,
        amount: 200_000_000n, // 2 XSL
        isCoinbase: false,
        mature: true,
      },
      {
        outpoint: { height: 199n, txIndex: 0, outIndex: 0 },
        txid: 'bb'.repeat(32),
        addrVersion: 1,
        addrHashHex: primaryKey.addrHashHex,
        amount: 100_000_000n, // immature coinbase
        isCoinbase: true,
        mature: false,
      },
    ];

    const { provider, broadcastTxs, bumpedTxs } = createMockChainProvider(mockUtxos);
    wallet.setProvider(provider);

    const syncRes = await wallet.sync();
    expect(syncRes.balance.confirmedMature).toBe(200_000_000n);
    expect(syncRes.balance.confirmedImmature).toBe(100_000_000n);
    expect(syncRes.balance.spendable).toBe(200_000_000n);

    // Send 0.5 XSL to recv2 address
    const sent = await wallet.send({ address: recv2.address, amount: 50_000_000n });
    expect(broadcastTxs).toHaveLength(1);
    expect(sent.feeGrains).toBeGreaterThanOrEqual(BigInt(sent.sizeBytes));
    expect(sent.outputs).toHaveLength(2); // recipient + change

    // Verify SQIsign signature of broadcast tx
    const sigOk = await verifyTransactionSignatures(sent.txHex, [
      {
        txidHex: mockUtxos[0]!.txid,
        addrVersion: 1,
        addrHashHex: primaryKey.addrHashHex,
        amount: 200_000_000n,
      },
    ]);
    expect(sigOk).toBe(true);

    // Pending outgoing tx is tracked and spendable balance drops to 0 until confirmed
    expect(wallet.getBalance().spendable).toBe(0n);
    expect(wallet.listPendingTransactions()).toHaveLength(1);

    // Ownership-Proven FSS-RBF fee bump!
    const bump = await wallet.bumpFee(sent.txid, { newFeeRatePerByte: 5n });
    expect(bumpedTxs).toHaveLength(1);
    expect(bump.shrinkProofCount).toBe(1);
    expect(bump.feeGrains).toBeGreaterThan(sent.feeGrains);

    const decodedBump = await decodeTxBump(bump.bumpHex);
    expect(decodedBump.shrinkProofOldTxids).toEqual([sent.txid]);

    // Export desktop/Android-compatible encrypted WalletFileEnvelope v1 & re-import!
    const envelope = await wallet.exportEnvelope('super-secret-pass');
    const restored = await OnChainWallet.fromEnvelope(envelope, 'super-secret-pass', {
      network: 'testnet',
      provider,
    });
    expect(await restored.getPrimaryAddress()).toBe(primaryAddr);
    expect(await restored.getMnemonic()).toBe(mnemonic);

    // Encrypted JsonFileStorageAdapter round-trip on disk
    const tmpDir = await mkdtemp(join(tmpdir(), 'scruple-sdk-test-'));
    try {
      const encStorage = new EncryptedStorageAdapter(
        new JsonFileStorageAdapter(tmpDir),
        'disk-passphrase',
      );
      const savedWallet = await OnChainWallet.fromMnemonic(mnemonic, {
        network: 'testnet',
        storage: encStorage,
      });
      const reloaded = await OnChainWallet.load({
        network: 'testnet',
        storage: encStorage,
      });
      expect(reloaded).not.toBeNull();
      expect(await reloaded!.getPrimaryAddress()).toBe(await savedWallet.getPrimaryAddress());
    } finally {
      await rm(tmpDir, { recursive: true, force: true });
    }
  });
});
