import { describe, expect, it } from 'vitest';
import {
  DEFAULT_SUBSEED_GAP_LIMIT,
  MAX_SUBSEED_INDEX,
  SUBSEED_TOKEN_LENGTH,
  SUBSEED_TOKEN_PREFIX,
  SUBSEED_TOKEN_VERSION_V1,
  blake3DomainHash,
  decodeSubSeedToken,
  deriveEcashNoteSecret,
  deriveEcashSendNoteSecret,
  deriveHdKey,
  deriveSubSeed,
  deriveSubSeedToken,
  deriveUserLockKeypair,
  encodeSubSeedToken,
  initScrupleCrypto,
  mnemonicToSeed,
  validateSubSeedToken,
} from '../../src/crypto/index.js';
import { EcashWallet } from '../../src/ecash/wallet.js';
import { OnChainWallet } from '../../src/onchain/wallet.js';
import { MemoryStorageAdapter } from '../../src/storage/index.js';
import { ScrupleWallet } from '../../src/wallet/scruple-wallet.js';

// ================================================================================================
// SIP-0003 §3.6 Canonical Golden Test Vectors
// ================================================================================================

const VECTOR_A_MASTER_SEED_HEX = '11'.repeat(64);
const VECTOR_A_SUBSEED_1_HEX =
  '569fdd821a79028dde4d9f3820a8178af950aee201e7984528c5dcb8d6558b9c5ab391ddfdbc440388a5b62a2c1788547d750193682f763877b4ca99ad5eea58';
const VECTOR_A_TOKEN_1 =
  'xslsubAAQEAAABWn92CGnkCjd5NnzggqBeK-VCu4gHnmEUoxdy41lWLnFqzkd39vEQDiKW2KiwXiFR9dQGTaC92OHe0ypmtXupYToe9lA';
const VECTOR_A_SUBSEED_1_L1_HD_CHILD_0 =
  '49e7a30ec8b397aec61f3fe1cab286ef4e95871d1c8edf98c5d49e0d04bbb44c';
const VECTOR_A_SUBSEED_1_ECASH_SECRET_0 =
  '4558e160691a3d7d4d816896e3d456ad603efb015535efd235a95c56efecddf5';
const VECTOR_A_SUBSEED_1_ECASH_SEND_SECRET_0 =
  'c201372935b57b9214df78bfdc7ea64d2b53bd9562fbf0751fe25490948c21f4';

const VECTOR_A_SUBSEED_2_HEX =
  'c5fd1e8b9d1ded3453b387d697c7a40734b5298425248869a8534a8e651ea28301150ee7f9060abe5d0f0b2722c1269b2a18696f8be3e104ba6a680ee4bf3429';
const VECTOR_A_TOKEN_2 =
  'xslsubAAQIAAADF_R6LnR3tNFOzh9aXx6QHNLUphCUkiGmoU0qOZR6igwEVDuf5Bgq-XQ8LJyLBJpsqGGlvi-PhBLpqaA7kvzQpDPVsOg';

const VECTOR_B_MNEMONIC =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art';
const VECTOR_B_MASTER_SEED_HEX =
  '408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840';
const VECTOR_B_SUBSEED_1_HEX =
  'dda57fcdb087a72bf088590fc72d11b20a0b6874d13e545bdf098f386061cd5cb59c45f057f666cc4306608094d939c459c88ea4a5f7a285b83b296b9485ad10';
const VECTOR_B_TOKEN_1 =
  'xslsubAAQEAAADdpX_NsIenK_CIWQ_HLRGyCgtodNE-VFvfCY84YGHNXLWcRfBX9mbMQwZggJTZOcRZyI6kpfeihbg7KWuUha0QA87XVQ';

async function forgeSubSeedToken(
  version: number,
  subseedIndex: number,
  subSeedHex: string,
  corruptChecksum = false,
): Promise<string> {
  const payload = Buffer.alloc(69);
  payload.writeUInt8(version, 0);
  payload.writeUInt32LE(subseedIndex >>> 0, 1);
  Buffer.from(subSeedHex, 'hex').copy(payload, 5);

  const checksumHex = await blake3DomainHash('scruple-subseed-token-v1', payload.toString('hex'));
  const checksum = Buffer.from(checksumHex.slice(0, 8), 'hex');
  if (corruptChecksum) {
    checksum[0] = (checksum[0]! ^ 0xff) & 0xff;
  }

  const raw = Buffer.concat([payload, checksum]);
  return `${SUBSEED_TOKEN_PREFIX}${raw.toString('base64url')}`;
}

async function expectErrorWithoutSecret(
  fn: () => Promise<unknown>,
  secretFragments: string[],
  messagePattern?: RegExp,
): Promise<void> {
  let caught: unknown;
  try {
    await fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeDefined();
  const text = `${caught instanceof Error ? caught.message : String(caught)} ${
    caught instanceof Error && caught.cause !== undefined ? String(caught.cause) : ''
  }`;
  if (messagePattern) {
    expect(text).toMatch(messagePattern);
  }
  for (const frag of secretFragments) {
    if (frag.length > 0) {
      expect(text).not.toContain(frag);
    }
  }
}

describe('SIP-0003 Deterministic One-Way Sub-Seed Derivation & xslsubA Codec', () => {
  it('matches ALL SIP-0003 §3.6 Vector A golden vectors and downstream L1/L2 derivations bit-for-bit', async () => {
    expect(SUBSEED_TOKEN_PREFIX).toBe('xslsubA');
    expect(SUBSEED_TOKEN_VERSION_V1).toBe(1);
    expect(SUBSEED_TOKEN_LENGTH).toBe(105);
    expect(MAX_SUBSEED_INDEX).toBe(0xffff_ffff);
    expect(DEFAULT_SUBSEED_GAP_LIMIT).toBe(5);

    const masterSeedBytes = new Uint8Array(64).fill(0x11);

    // subseed_index = 0 MUST error (hex and Uint8Array)
    await expectErrorWithoutSecret(
      () => deriveSubSeed(VECTOR_A_MASTER_SEED_HEX, 0),
      ['11111111'],
      /InvalidSubSeedIndex\(0\)/,
    );
    await expectErrorWithoutSecret(
      () => deriveSubSeed(masterSeedBytes, 0),
      ['11111111'],
      /InvalidSubSeedIndex\(0\)/,
    );

    // subseed_index = 1
    const sub1FromHex = await deriveSubSeed(VECTOR_A_MASTER_SEED_HEX, 1);
    const sub1FromBytes = await deriveSubSeed(masterSeedBytes, 1);
    expect(sub1FromHex).toBe(VECTOR_A_SUBSEED_1_HEX);
    expect(sub1FromBytes).toBe(VECTOR_A_SUBSEED_1_HEX);

    const tok1 = await encodeSubSeedToken(1, sub1FromHex);
    const tok1FromBytes = await encodeSubSeedToken(1, Buffer.from(sub1FromHex, 'hex'));
    const tok1Convenience = await deriveSubSeedToken(VECTOR_A_MASTER_SEED_HEX, 1);
    expect(tok1).toHaveLength(105);
    expect(tok1).toBe(VECTOR_A_TOKEN_1);
    expect(tok1FromBytes).toBe(VECTOR_A_TOKEN_1);
    expect(tok1Convenience).toBe(VECTOR_A_TOKEN_1);
    expect(await validateSubSeedToken(tok1)).toBe(true);

    const dec1 = await decodeSubSeedToken(tok1);
    expect(dec1).toEqual({
      version: 1,
      subseedIndex: 1,
      subSeedHex: VECTOR_A_SUBSEED_1_HEX,
    });

    // Downstream L1 scruple-hd-v1 child seed (index = 0, 32 B)
    const l1ChildSeed0 = await blake3DomainHash('scruple-hd-v1', `${sub1FromHex}00000000`);
    expect(l1ChildSeed0).toBe(VECTOR_A_SUBSEED_1_L1_HD_CHILD_0);
    const l1MasterKey0 = await deriveHdKey(VECTOR_A_MASTER_SEED_HEX, 0);
    const l1SubKey0 = await deriveHdKey(sub1FromHex, 0);
    expect(l1SubKey0.addrHashHex).not.toBe(l1MasterKey0.addrHashHex);

    // Downstream SIP-0002 scruple-ecash-secret-v1 (fed_id = [0xAA; 32], tree_id = 0, counter = 0)
    const fedId = 'aa'.repeat(32);
    const ecashSec0 = await deriveEcashNoteSecret(sub1FromHex, fedId, 0, 0);
    expect(ecashSec0.secretHex).toBe(VECTOR_A_SUBSEED_1_ECASH_SECRET_0);

    // Downstream SIP-0002 scruple-ecash-send-secret-v1 (fed_id = [0xAA; 32], tree_id = 0, send_counter = 0)
    const sendSec0 = await deriveEcashSendNoteSecret(sub1FromHex, fedId, 0, 0);
    expect(sendSec0.secretHex).toBe(VECTOR_A_SUBSEED_1_ECASH_SEND_SECRET_0);
    expect(sendSec0.secretHex).not.toBe(ecashSec0.secretHex);

    // subseed_index = 2
    const sub2 = await deriveSubSeed(VECTOR_A_MASTER_SEED_HEX, 2);
    expect(sub2).toBe(VECTOR_A_SUBSEED_2_HEX);
    expect(sub2).not.toBe(sub1FromHex);

    const tok2 = await encodeSubSeedToken(2, sub2);
    expect(tok2).toHaveLength(105);
    expect(tok2).toBe(VECTOR_A_TOKEN_2);
    expect(await decodeSubSeedToken(tok2)).toEqual({
      version: 1,
      subseedIndex: 2,
      subSeedHex: VECTOR_A_SUBSEED_2_HEX,
    });

    // Upper u32 boundary (0xFFFF_FFFF) round-trips cleanly
    const subMax = await deriveSubSeed(VECTOR_A_MASTER_SEED_HEX, MAX_SUBSEED_INDEX);
    const tokMax = await encodeSubSeedToken(MAX_SUBSEED_INDEX, subMax);
    expect(tokMax).toHaveLength(105);
    expect(await decodeSubSeedToken(tokMax)).toEqual({
      version: 1,
      subseedIndex: MAX_SUBSEED_INDEX,
      subSeedHex: subMax,
    });
  });

  it('matches SIP-0003 §3.6 Vector B (BIP-39 24-word zero-entropy mnemonic, index 1)', async () => {
    const { masterSeedHex } = await mnemonicToSeed(VECTOR_B_MNEMONIC);
    expect(masterSeedHex).toBe(VECTOR_B_MASTER_SEED_HEX);

    const sub1 = await deriveSubSeed(masterSeedHex, 1);
    expect(sub1).toBe(VECTOR_B_SUBSEED_1_HEX);

    const tok1 = await encodeSubSeedToken(1, sub1);
    expect(tok1).toBe(VECTOR_B_TOKEN_1);
    expect(await deriveSubSeedToken(masterSeedHex, 1)).toBe(VECTOR_B_TOKEN_1);
    expect(await validateSubSeedToken(tok1)).toBe(true);
    expect(await decodeSubSeedToken(tok1)).toEqual({
      version: 1,
      subseedIndex: 1,
      subSeedHex: VECTOR_B_SUBSEED_1_HEX,
    });
  });

  it('strictly enforces subseedIndex, seed validation, xslsubA codec rules, and never leaks secrets in errors', async () => {
    const secretMarker = 'deadbeefcafebabe';
    const customSeed = secretMarker.repeat(8); // 128 hex chars

    // 1. Reject invalid subseedIndex values across both TS API and raw WASM boundary
    const badIndices = [
      0,
      -1,
      -42,
      0.5,
      1.5,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      0x1_0000_0000,
      0x1_0000_0001,
      Number.MAX_SAFE_INTEGER,
    ];
    const wasm = await initScrupleCrypto();
    for (const idx of badIndices) {
      await expectErrorWithoutSecret(() => deriveSubSeed(customSeed, idx), [secretMarker]);
      await expectErrorWithoutSecret(() => encodeSubSeedToken(idx, customSeed), [secretMarker]);
      expect(() => wasm.derive_sub_seed(customSeed, idx)).toThrow();
      expect(() => wasm.encode_sub_seed_token(idx, customSeed)).toThrow();
    }

    // 2. Reject invalid seed formats & all-zero subSeed without echoing input
    for (const badSeed of [
      '',
      'deadbeef',
      `${customSeed}00`,
      ` ${customSeed}`,
      `${customSeed}\n`,
      `${secretMarker.slice(0, 14)}zz`.repeat(8),
    ]) {
      await expectErrorWithoutSecret(() => deriveSubSeed(badSeed, 1), [secretMarker, 'zz']);
      await expectErrorWithoutSecret(() => encodeSubSeedToken(1, badSeed), [secretMarker, 'zz']);
    }
    await expectErrorWithoutSecret(
      () => deriveSubSeed(new Uint8Array(63).fill(0xab), 1),
      ['abab'],
    );
    await expectErrorWithoutSecret(
      () => encodeSubSeedToken(1, '00'.repeat(64)),
      ['00000000'],
      /all-zero/i,
    );
    await expectErrorWithoutSecret(
      () => encodeSubSeedToken(1, new Uint8Array(64)),
      ['00000000'],
      /all-zero/i,
    );

    // 3. Strict xslsubA... decoder negative cases
    const valid = VECTOR_A_TOKEN_1;
    const validSecretFragment = 'Wn92CGnkCjd5';

    // Non-canonical trailing bits: last char of 73-byte base64url MUST have low 4 bits == 0.
    expect(valid.endsWith('A')).toBe(true);
    const nonCanonicalTrailing = `${valid.slice(0, -1)}B`;

    // Corrupted payload char (checksum mismatch)
    const flippedChar = valid[20] === 'a' ? 'b' : 'a';
    const corruptedChecksum = `${valid.slice(0, 20)}${flippedChar}${valid.slice(21)}`;

    // Forged valid-checksum payloads violating schema invariants
    const forgedVersion0 = await forgeSubSeedToken(0, 1, customSeed);
    const forgedVersion2 = await forgeSubSeedToken(2, 1, customSeed);
    const forgedIndex0 = await forgeSubSeedToken(1, 0, customSeed);
    const forgedZeroSeed = await forgeSubSeedToken(1, 1, '00'.repeat(64));

    // Checksum MUST be verified BEFORE payload fields (forged invalid version/index/zero-seed + bad checksum)
    const forgedBadChecksumAndBadFields = await forgeSubSeedToken(9, 0, '00'.repeat(64), true);

    const invalidCases: Array<{ label: string; token: string; pattern?: RegExp }> = [
      { label: 'leading space', token: ` ${valid}` },
      { label: 'trailing space', token: `${valid} ` },
      { label: 'trailing newline', token: `${valid}\n` },
      { label: 'embedded space', token: `${valid.slice(0, 20)} ${valid.slice(21)}` },
      { label: 'wrong prefix scashA', token: valid.replace('xslsubA', 'scashA') },
      { label: 'wrong prefix lowercase', token: valid.replace('xslsubA', 'xslsuba') },
      { label: 'URI wrapper', token: `scruple:${valid}` },
      { label: 'base64url padding', token: `${valid}==` },
      { label: 'single padding at len 105', token: `${valid.slice(0, 104)}=` },
      { label: 'std base64 plus', token: valid.replace('-', '+') },
      { label: 'std base64 slash', token: VECTOR_A_TOKEN_2.replace('_', '/') },
      { label: 'truncated 104 chars', token: valid.slice(0, 104) },
      { label: 'overlong 106 chars', token: `${valid}A` },
      { label: 'raw 128-char hex seed', token: customSeed },
      { label: 'raw 24-word mnemonic', token: VECTOR_B_MNEMONIC },
      { label: 'non-canonical trailing bits', token: nonCanonicalTrailing },
      { label: 'corrupted checksum', token: corruptedChecksum, pattern: /checksum/i },
      { label: 'version 0', token: forgedVersion0, pattern: /version/i },
      { label: 'version 2', token: forgedVersion2, pattern: /version/i },
      { label: 'subseed_index 0', token: forgedIndex0, pattern: /InvalidSubSeedIndex\(0\)/ },
      { label: 'all-zero sub_seed', token: forgedZeroSeed, pattern: /all-zero/i },
      {
        label: 'checksum checked before payload fields',
        token: forgedBadChecksumAndBadFields,
        pattern: /checksum/i,
      },
    ];

    for (const c of invalidCases) {
      expect(await validateSubSeedToken(c.token), c.label).toBe(false);
      await expectErrorWithoutSecret(
        () => decodeSubSeedToken(c.token),
        [validSecretFragment, secretMarker, 'abandon', c.token.slice(7, 25)],
        c.pattern,
      );
    }

    // Non-string token rejected cleanly
    expect(await validateSubSeedToken(null as unknown as string)).toBe(false);
    await expect(decodeSubSeedToken(12345 as unknown as string)).rejects.toThrow(/expected string/i);
  });

  it('round-trips OnChainWallet.fromSubSeed with full isolation, envelope parity, and nested-derivation guardrails', async () => {
    const primaryStorage = new MemoryStorageAdapter();
    const primary = await OnChainWallet.fromMnemonic(VECTOR_B_MNEMONIC, {
      network: 'testnet',
      storage: primaryStorage,
    });
    expect(primary.isSubSeedWallet()).toBe(false);
    expect(primary.getSubSeedIndex()).toBeNull();

    // Primary wallet derives exact SIP-0003 Vector B xslsubA... token
    const token1 = await primary.deriveSubSeedToken(1);
    expect(token1).toBe(VECTOR_B_TOKEN_1);
    await expect(primary.deriveSubSeedToken(0)).rejects.toThrow(/InvalidSubSeedIndex\(0\)/);

    // Construct sub-seed wallet from xslsubA... envelope
    const subStorage = new MemoryStorageAdapter();
    const subWallet = await OnChainWallet.fromSubSeed(token1, {
      network: 'testnet',
      storage: subStorage,
    });
    expect(subWallet.isSubSeedWallet()).toBe(true);
    expect(subWallet.getSubSeedIndex()).toBe(1);
    expect(await subWallet.getMnemonic()).toBeNull();

    // L1 addresses derive from sub_seed_64 starting at index 0 and are disjoint from primary
    const expectedKey0 = await deriveHdKey(VECTOR_B_SUBSEED_1_HEX, 0);
    expect(await subWallet.getPrimaryAddress()).toBe(expectedKey0.testnetAddress);
    expect(await subWallet.getPrimaryAddress()).not.toBe(await primary.getPrimaryAddress());

    const recv2 = await subWallet.getNewReceiveAddress('Agent Inbox');
    const expectedKey2 = await deriveHdKey(VECTOR_B_SUBSEED_1_HEX, 2);
    expect(recv2.hdIndex).toBe(2);
    expect(recv2.address).toBe(expectedKey2.testnetAddress);

    // Persisted storage NEVER contains master mnemonic, entropy, or master seed
    const rawPersisted = await subStorage.get('onchain:testnet');
    expect(rawPersisted).not.toBeNull();
    expect(rawPersisted).not.toContain('mnemonicEntropyHex');
    expect(rawPersisted).not.toContain(VECTOR_B_MASTER_SEED_HEX);
    expect(rawPersisted).not.toContain('abandon');
    expect(JSON.parse(rawPersisted!).subseedIndex).toBe(1);

    // Nested sub-seed derivation is strictly refused
    await expect(subWallet.deriveSubSeedToken(1)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });
    await expect(subWallet.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // Reload from storage preserves sub-seed status & guardrails
    const reloaded = await OnChainWallet.load({ network: 'testnet', storage: subStorage });
    expect(reloaded).not.toBeNull();
    expect(reloaded!.isSubSeedWallet()).toBe(true);
    expect(reloaded!.getSubSeedIndex()).toBe(1);
    expect(await reloaded!.getMnemonic()).toBeNull();
    expect(await reloaded!.getPrimaryAddress()).toBe(expectedKey0.testnetAddress);
    await expect(reloaded!.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // WalletFileEnvelope export & re-import preserves subseed_index & zero master mnemonic
    const encEnv = await subWallet.exportEnvelope('agent-vault-pass');
    const fromEnv = await OnChainWallet.fromEnvelope(encEnv, 'agent-vault-pass', {
      network: 'testnet',
    });
    expect(fromEnv.isSubSeedWallet()).toBe(true);
    expect(fromEnv.getSubSeedIndex()).toBe(1);
    expect(await fromEnv.getMnemonic()).toBeNull();
    expect(await fromEnv.getPrimaryAddress()).toBe(expectedKey0.testnetAddress);
    await expect(fromEnv.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    const plainEnv = await subWallet.exportEnvelope();
    expect(plainEnv).not.toContain('mnemonic_entropy_hex');
    expect(JSON.parse(plainEnv).wallet.subseed_index).toBe(1);

    // Cross-repo Rust/serde interop: desktop envelopes may serialize absent Option<T> as JSON null
    const primaryPlainObj = JSON.parse(await primary.exportEnvelope()) as {
      version: number;
      encrypted: boolean;
      wallet: Record<string, unknown>;
    };
    primaryPlainObj.wallet.subseed_index = null;
    const importedPrimaryNullSubseed = await OnChainWallet.fromPlaintextEnvelope(
      JSON.stringify(primaryPlainObj),
      { network: 'testnet' },
    );
    expect(importedPrimaryNullSubseed.isSubSeedWallet()).toBe(false);
    expect(importedPrimaryNullSubseed.getSubSeedIndex()).toBeNull();
    expect(await importedPrimaryNullSubseed.getMnemonic()).toBe(VECTOR_B_MNEMONIC);
    expect(await importedPrimaryNullSubseed.deriveSubSeedToken(1)).toBe(VECTOR_B_TOKEN_1);

    const subPlainObj = JSON.parse(plainEnv) as {
      version: number;
      encrypted: boolean;
      wallet: Record<string, unknown>;
    };
    subPlainObj.wallet.mnemonic_entropy_hex = null;
    const importedSubNullMnemonic = await OnChainWallet.fromPlaintextEnvelope(
      JSON.stringify(subPlainObj),
      { network: 'testnet' },
    );
    expect(importedSubNullMnemonic.isSubSeedWallet()).toBe(true);
    expect(importedSubNullMnemonic.getSubSeedIndex()).toBe(1);
    expect(await importedSubNullMnemonic.getMnemonic()).toBeNull();
    expect(await importedSubNullMnemonic.getPrimaryAddress()).toBe(expectedKey0.testnetAddress);
    await expect(importedSubNullMnemonic.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // Sub-seed desktop envelope with non-null mnemonic_entropy_hex MUST still be rejected
    subPlainObj.wallet.mnemonic_entropy_hex = '00'.repeat(32);
    await expect(
      OnChainWallet.fromPlaintextEnvelope(JSON.stringify(subPlainObj), { network: 'testnet' }),
    ).rejects.toThrow(/mnemonic_entropy_hex/i);

    // Reject raw hex & raw mnemonics in fromSubSeed
    await expect(
      OnChainWallet.fromSubSeed(VECTOR_B_MASTER_SEED_HEX, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);
    await expect(
      OnChainWallet.fromSubSeed(VECTOR_B_MNEMONIC, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);
    await expect(
      OnChainWallet.fromSubSeed(
        { subseedIndex: 0, subSeedHex: VECTOR_B_SUBSEED_1_HEX },
        { network: 'testnet' },
      ),
    ).rejects.toThrow(/InvalidSubSeedIndex\(0\)/);
    await expect(
      OnChainWallet.fromSubSeed(
        { subseedIndex: 1, subSeedHex: '00'.repeat(64) },
        { network: 'testnet' },
      ),
    ).rejects.toThrow(/all-zero/i);

    // Reject corrupted persisted sub-seed states on load()
    const badStore = new MemoryStorageAdapter();
    const parsedState = JSON.parse(rawPersisted!) as Record<string, unknown>;
    await badStore.set('onchain:testnet', JSON.stringify({ ...parsedState, subseedIndex: 0 }));
    await expect(OnChainWallet.load({ network: 'testnet', storage: badStore })).rejects.toThrow(
      /subseedIndex/i,
    );
    await badStore.set(
      'onchain:testnet',
      JSON.stringify({ ...parsedState, mnemonicEntropyHex: '00'.repeat(32) }),
    );
    await expect(OnChainWallet.load({ network: 'testnet', storage: badStore })).rejects.toThrow(
      /mnemonicEntropyHex/i,
    );
  });

  it('round-trips EcashWallet.fromSubSeed and ScrupleWallet.fromSubSeed with strict isolation & guardrails', async () => {
    // 1. Standalone EcashWallet
    const primaryEcash = await EcashWallet.fromMnemonic(VECTOR_B_MNEMONIC, { network: 'testnet' });
    expect(primaryEcash.isSubSeedWallet()).toBe(false);
    expect(primaryEcash.getSubSeedIndex()).toBeNull();
    const token1 = await primaryEcash.deriveSubSeedToken(1);
    expect(token1).toBe(VECTOR_B_TOKEN_1);

    const ecashSubStorage = new MemoryStorageAdapter();
    const subEcash = await EcashWallet.fromSubSeed(token1, {
      network: 'testnet',
      storage: ecashSubStorage,
    });
    expect(subEcash.isSubSeedWallet()).toBe(true);
    expect(subEcash.getSubSeedIndex()).toBe(1);

    const expectedLockKp = await deriveUserLockKeypair(VECTOR_B_SUBSEED_1_HEX);
    expect(await subEcash.getLockPubkeyHex()).toBe(expectedLockKp.pubkeyHex);
    expect(await subEcash.getLockPubkeyHex()).not.toBe(await primaryEcash.getLockPubkeyHex());

    await expect(subEcash.deriveSubSeedToken(1)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });
    await expect(
      EcashWallet.fromSubSeed(VECTOR_B_MASTER_SEED_HEX, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);
    await expect(
      EcashWallet.fromSubSeed(VECTOR_B_MNEMONIC, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);

    const reloadedEcash = await EcashWallet.load({ network: 'testnet', storage: ecashSubStorage });
    expect(reloadedEcash).not.toBeNull();
    expect(reloadedEcash!.isSubSeedWallet()).toBe(true);
    expect(reloadedEcash!.getSubSeedIndex()).toBe(1);
    expect(await reloadedEcash!.getLockPubkeyHex()).toBe(expectedLockKp.pubkeyHex);
    await expect(reloadedEcash!.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // 2. Unified ScrupleWallet
    const primaryUnified = await ScrupleWallet.fromMnemonic(VECTOR_B_MNEMONIC, {
      network: 'testnet',
    });
    expect(primaryUnified.isSubSeedWallet()).toBe(false);
    expect(primaryUnified.getSubSeedIndex()).toBeNull();
    const unifiedTok1 = await primaryUnified.deriveSubSeedToken(1);
    const unifiedTok2 = await primaryUnified.deriveSubSeedToken(2);
    expect(unifiedTok1).toBe(VECTOR_B_TOKEN_1);
    expect(unifiedTok2).not.toBe(unifiedTok1);

    const subUnifiedStorage = new MemoryStorageAdapter();
    const subUnified1 = await ScrupleWallet.fromSubSeed(unifiedTok1, {
      network: 'testnet',
      storage: subUnifiedStorage,
      storagePrefix: 'agent-1',
    });
    const subUnified2 = await ScrupleWallet.fromSubSeed(unifiedTok2, {
      network: 'testnet',
    });

    expect(subUnified1.isSubSeedWallet()).toBe(true);
    expect(subUnified1.getSubSeedIndex()).toBe(1);
    expect(subUnified1.onchain.isSubSeedWallet()).toBe(true);
    expect(subUnified1.ecash.isSubSeedWallet()).toBe(true);
    expect(await subUnified1.getMnemonic()).toBeNull();

    // Slot 1, slot 2, and primary wallet have completely disjoint L1 & eCash identities
    const primaryAddr = await primaryUnified.onchain.getPrimaryAddress();
    const slot1Addr = await subUnified1.onchain.getPrimaryAddress();
    const slot2Addr = await subUnified2.onchain.getPrimaryAddress();
    expect(new Set([primaryAddr, slot1Addr, slot2Addr]).size).toBe(3);

    const primaryLockPk = await primaryUnified.ecash.getLockPubkeyHex();
    const slot1LockPk = await subUnified1.ecash.getLockPubkeyHex();
    const slot2LockPk = await subUnified2.ecash.getLockPubkeyHex();
    expect(new Set([primaryLockPk, slot1LockPk, slot2LockPk]).size).toBe(3);

    // Zero master seed or master mnemonic anywhere in unified sub-wallet storage
    for (const key of ['agent-1:onchain:testnet', 'agent-1:ecash:testnet']) {
      const val = await subUnifiedStorage.get(key);
      expect(val).not.toBeNull();
      expect(val).not.toContain(VECTOR_B_MASTER_SEED_HEX);
      expect(val).not.toContain('mnemonicEntropyHex');
      expect(val).not.toContain('abandon');
    }

    // Refuse nested sub-seed derivation on unified, onchain, and ecash handles
    await expect(subUnified1.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });
    await expect(subUnified1.onchain.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });
    await expect(subUnified1.ecash.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // Reload unified sub-wallet cleanly
    const reloadedUnified = await ScrupleWallet.load({
      network: 'testnet',
      storage: subUnifiedStorage,
      storagePrefix: 'agent-1',
    });
    expect(reloadedUnified).not.toBeNull();
    expect(reloadedUnified!.isSubSeedWallet()).toBe(true);
    expect(reloadedUnified!.getSubSeedIndex()).toBe(1);
    expect(await reloadedUnified!.getMnemonic()).toBeNull();
    expect(await reloadedUnified!.onchain.getPrimaryAddress()).toBe(slot1Addr);
    expect(await reloadedUnified!.ecash.getLockPubkeyHex()).toBe(slot1LockPk);
    await expect(reloadedUnified!.deriveSubSeedToken(3)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // Fallback load when ecash storage slot is missing must STILL restore ecash as a sub-seed wallet!
    await subUnifiedStorage.delete('agent-1:ecash:testnet');
    const rebuiltUnified = await ScrupleWallet.load({
      network: 'testnet',
      storage: subUnifiedStorage,
      storagePrefix: 'agent-1',
    });
    expect(rebuiltUnified).not.toBeNull();
    expect(rebuiltUnified!.ecash.isSubSeedWallet()).toBe(true);
    expect(rebuiltUnified!.ecash.getSubSeedIndex()).toBe(1);
    await expect(rebuiltUnified!.ecash.deriveSubSeedToken(2)).rejects.toMatchObject({
      code: 'SUBSEED_DERIVATION_FORBIDDEN',
    });

    // Mismatched subseedIndex between onchain and ecash storage slots must fail load()
    const ecashRaw = JSON.parse((await subUnifiedStorage.get('agent-1:ecash:testnet'))!) as Record<
      string,
      unknown
    >;
    await subUnifiedStorage.set(
      'agent-1:ecash:testnet',
      JSON.stringify({ ...ecashRaw, subseedIndex: 2 }),
    );
    await expect(
      ScrupleWallet.load({
        network: 'testnet',
        storage: subUnifiedStorage,
        storagePrefix: 'agent-1',
      }),
    ).rejects.toThrow(/subseedIndex/i);

    // Reject raw hex & raw mnemonics in ScrupleWallet.fromSubSeed
    await expect(
      ScrupleWallet.fromSubSeed(VECTOR_B_MASTER_SEED_HEX, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);
    await expect(
      ScrupleWallet.fromSubSeed(VECTOR_B_MNEMONIC, { network: 'testnet' }),
    ).rejects.toThrow(/xslsubA/);
  });
});
