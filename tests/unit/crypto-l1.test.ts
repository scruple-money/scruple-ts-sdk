import { describe, expect, it } from 'vitest';
import {
  addressHashFromPubkey,
  blake3DomainHash,
  blake3Hash,
  buildAndSignRbfBump,
  buildAndSignTx,
  decodeTransaction,
  decodeTxBump,
  decryptWalletEnvelope,
  deriveHdKey,
  deriveMultisigHdKey,
  encryptWalletEnvelope,
  entropyToMnemonic,
  formatAddressBech32m,
  formatAddressLegacy,
  generateMnemonic,
  mnemonicToSeed,
  multisigAddressHash,
  parseAddress,
  sqisignSign,
  sqisignVerify,
  validateAddress,
  validateMnemonic,
  verifyTransactionSignatures,
} from '../../src/crypto/index.js';
import { estimateSingleSigTxBytes } from '../../src/onchain/coin-selection.js';
import {
  DUST_FLOOR_GRAINS,
  GRAINS_PER_XSL,
  formatXsl,
  parseXsl,
} from '../../src/types/common.js';

describe('L1 Cryptography, Codec, RBF & WalletFileEnvelope', () => {
  it('formats and parses lossless XSL grain amounts', () => {
    expect(formatXsl(GRAINS_PER_XSL)).toBe('1');
    expect(formatXsl(150_000_000n, { fixedDecimals: 4 })).toBe('1.5000');
    expect(formatXsl(DUST_FLOOR_GRAINS, { symbol: true })).toBe('0.00005 XSL');
    expect(formatXsl(123_456_789n, { unicodeSymbol: true })).toBe('℈1.23456789');
    expect(parseXsl('1.25')).toBe(125_000_000n);
    expect(parseXsl('℈0.00005')).toBe(5_000n);
    expect(parseXsl('2.5 XSL')).toBe(250_000_000n);
    expect(() => parseXsl('1.123456789')).toThrow();
  });

  it('generates and round-trips 24-word BIP-39 mnemonics and deterministic SQIsign HD keys', async () => {
    const phrase = await generateMnemonic();
    expect(phrase.split(' ')).toHaveLength(24);
    expect(await validateMnemonic(phrase)).toBe(true);
    expect(await validateMnemonic('not a valid mnemonic phrase')).toBe(false);

    const { masterSeedHex, entropyHex } = await mnemonicToSeed(phrase);
    expect(masterSeedHex).toHaveLength(128);
    expect(entropyHex).toHaveLength(64);
    expect(await entropyToMnemonic(entropyHex)).toBe(phrase);

    // Deterministic HD derivation (same seed + index -> bit-for-bit identical SQIsign keypair)
    const k0a = await deriveHdKey(masterSeedHex, 0);
    const k0b = await deriveHdKey(masterSeedHex, 0);
    expect(k0a).toEqual(k0b);
    expect(k0a.pubkeyHex).toHaveLength(83 * 2);
    expect(k0a.addrHashHex).toHaveLength(64);
    expect(k0a.mainnetAddress.startsWith('xsl1p')).toBe(true);
    expect(k0a.testnetAddress.startsWith('txsl1p')).toBe(true);
    expect(k0a.devnetAddress.startsWith('dxsl1p')).toBe(true);
    expect(k0a.legacyAddress).toBe(`xsl1:${k0a.addrHashHex}`);

    // Address hash matches pubkey directly
    expect(await addressHashFromPubkey(k0a.pubkeyHex)).toBe(k0a.addrHashHex);

    // Multisig HD derivation at (0,0) matches single-sig index 0 per Scruple spec
    const ms00 = await deriveMultisigHdKey(masterSeedHex, 0, 0);
    expect(ms00.pubkeyHex).toBe(k0a.pubkeyHex);

    // SQIsign sign & verify
    const msgHex = await blake3DomainHash('scruple-test-v1', 'deadbeef');
    const sigHex = await sqisignSign(k0a.secretKeyHex, msgHex);
    expect(sigHex).toHaveLength(176 * 2);
    expect(await sqisignVerify(k0a.pubkeyHex, msgHex, sigHex)).toBe(true);
    const wrongMsg = await blake3Hash('cafebabe');
    expect(await sqisignVerify(k0a.pubkeyHex, wrongMsg, sigHex)).toBe(false);
  });

  it('encodes, parses, and validates Bech32m & legacy addresses with network checks', async () => {
    const hash = await blake3Hash('01020304');
    const mainnetV1 = await formatAddressBech32m('mainnet', 1, hash);
    const testnetV2 = await formatAddressBech32m('testnet', 2, hash);
    const legacyV1 = await formatAddressLegacy(1, hash);

    expect(mainnetV1.startsWith('xsl1p')).toBe(true);
    expect(testnetV2.startsWith('txsl1z')).toBe(true);
    expect(legacyV1).toBe(`xsl1:${hash}`);

    const parsed = await parseAddress(mainnetV1, 'mainnet');
    expect(parsed.version).toBe(1);
    expect(parsed.addrHashHex).toBe(hash);
    expect(parsed.network).toBe('mainnet');
    expect(parsed.isBech32m).toBe(true);

    // Network mismatch rejected
    expect(await validateAddress(mainnetV1, 'testnet')).toBe(false);
    // Corrupted checksum rejected
    const corrupted = mainnetV1.slice(0, -1) + (mainnetV1.endsWith('q') ? 'p' : 'q');
    expect(await validateAddress(corrupted, 'mainnet')).toBe(false);

    // Legacy address accepted
    const parsedLegacy = await parseAddress(legacyV1);
    expect(parsedLegacy.addrHashHex).toBe(hash);
    expect(parsedLegacy.isBech32m).toBe(false);
  });

  it('builds, signs, decodes, verifies L1 transactions & FSS-RBF TxBump with exact byte estimation', async () => {
    const phrase = await generateMnemonic();
    const { masterSeedHex } = await mnemonicToSeed(phrase);
    const sender = await deriveHdKey(masterSeedHex, 0);
    const change = await deriveHdKey(masterSeedHex, 1);
    const recipient = await deriveHdKey(masterSeedHex, 2);

    const prevTxid = await blake3Hash('11223344');
    const utxoInput = {
      outpoint: { height: 42n, txIndex: 1, outIndex: 0 },
      txidHex: prevTxid,
      amount: 100_000_000n,
      addrVersion: 1,
      addrHashHex: sender.addrHashHex,
      isCoinbase: false,
      pubkeyHex: sender.pubkeyHex,
      secretKeyHex: sender.secretKeyHex,
    };

    const outputs = [
      { addrVersion: 1, addrHashHex: recipient.addrHashHex, amount: 40_000_000n },
      { addrVersion: 1, addrHashHex: change.addrHashHex, amount: 59_999_000n },
    ];

    const signed = await buildAndSignTx([utxoInput], outputs);
    expect(signed.feeGrains).toBe(1_000n);
    expect(signed.txid).toHaveLength(64);
    expect(signed.wtxid).toHaveLength(64);
    expect(signed.txid).not.toBe(signed.wtxid);

    // Verify our pure-TS LEB128 byte estimator matches exact Rust binary wire length bit-for-bit!
    const estBytes = estimateSingleSigTxBytes(
      [
        {
          outpoint: utxoInput.outpoint,
          txid: prevTxid,
          addrVersion: 1,
          addrHashHex: sender.addrHashHex,
          amount: utxoInput.amount,
          isCoinbase: false,
          mature: true,
        },
      ],
      outputs,
    );
    expect(estBytes).toBe(signed.sizeBytes);

    // Decode & cryptographically verify SQIsign signatures
    const decoded = await decodeTransaction(signed.txHex);
    expect(decoded.txid).toBe(signed.txid);
    expect(decoded.inputs).toHaveLength(1);
    expect(decoded.outputs).toHaveLength(2);
    expect(decoded.auth).toHaveLength(1);

    const sigOk = await verifyTransactionSignatures(signed.txHex, [
      {
        txidHex: prevTxid,
        addrVersion: 1,
        addrHashHex: sender.addrHashHex,
        amount: utxoInput.amount,
      },
    ]);
    expect(sigOk).toBe(true);

    // Build Ownership-Proven FSS-RBF TxBump shrinking change output by 2,000 grains
    const bump = await buildAndSignRbfBump(
      [utxoInput],
      [
        { addrVersion: 1, addrHashHex: recipient.addrHashHex, amount: 40_000_000n },
        { addrVersion: 1, addrHashHex: change.addrHashHex, amount: 59_997_000n },
      ],
      [
        {
          oldTxidHex: signed.txid,
          pubkeyHex: change.pubkeyHex,
          secretKeyHex: change.secretKeyHex,
        },
      ],
    );
    expect(bump.feeGrains).toBe(3_000n);
    expect(bump.shrinkProofCount).toBe(1);
    expect(bump.txid).not.toBe(signed.txid);

    const decodedBump = await decodeTxBump(bump.bumpHex);
    expect(decodedBump.tx.txid).toBe(bump.txid);
    expect(decodedBump.shrinkProofOldTxids).toEqual([signed.txid]);

    // Multisig v2 address hash check (strictly ascending pubkeys)
    const sortedPks = [sender.pubkeyHex, recipient.pubkeyHex].sort();
    const msHash = await multisigAddressHash(2, sortedPks);
    expect(msHash).toHaveLength(64);
  });

  it('encrypts and decrypts WalletFileEnvelope v1 with Argon2id + ChaCha20-Poly1305', async () => {
    const payload = { version: 1, master_seed_hex: 'aa'.repeat(64), keys: [] };
    const envelope = await encryptWalletEnvelope(payload, 'correct-horse-battery-staple');
    const parsedEnv = JSON.parse(envelope) as Record<string, unknown>;
    expect(parsedEnv.version).toBe(1);
    expect(parsedEnv.encrypted).toBe(true);
    expect(parsedEnv.kdf).toBe('argon2id');
    expect(parsedEnv.kdf_m_cost).toBe(19456);

    const decrypted = await decryptWalletEnvelope(envelope, 'correct-horse-battery-staple');
    expect(JSON.parse(decrypted)).toEqual(payload);

    await expect(decryptWalletEnvelope(envelope, 'wrong-passphrase')).rejects.toThrow();

    // Tampered KDF metadata must fail AAD authentication
    parsedEnv.kdf_t_cost = 3;
    await expect(
      decryptWalletEnvelope(JSON.stringify(parsedEnv), 'correct-horse-battery-staple'),
    ).rejects.toThrow();
  });
});
