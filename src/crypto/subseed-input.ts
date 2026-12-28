import {
  SUBSEED_TOKEN_VERSION_V1,
  decodeSubSeedToken,
  encodeSubSeedToken,
  type DecodedSubSeed,
  type SubSeedInput,
} from './index.js';
import { CryptoError } from '../types/errors.js';

/**
 * Internal helper shared by `OnChainWallet.fromSubSeed`, `EcashWallet.fromSubSeed`, and
 * `ScrupleWallet.fromSubSeed`.
 *
 * - String inputs MUST be strictly valid 105-char `xslsubA...` envelopes (raw 128-char hex
 *   seeds and raw 24-word mnemonics are hard-rejected).
 * - Typed object inputs (`{ subseedIndex, subSeedHex }`) undergo the exact same strict index,
 *   length, hex, and non-all-zero validation via `encodeSubSeedToken` + `decodeSubSeedToken`.
 */
export async function resolveSubSeedInput(input: SubSeedInput): Promise<DecodedSubSeed> {
  if (typeof input === 'string') {
    return decodeSubSeedToken(input);
  }
  if (input && typeof input === 'object') {
    const maybeVersion = (input as { version?: unknown }).version;
    if (maybeVersion !== undefined && maybeVersion !== SUBSEED_TOKEN_VERSION_V1) {
      throw new CryptoError(
        `invalid sub-seed input: unsupported version ${String(maybeVersion)} (expected ${SUBSEED_TOKEN_VERSION_V1})`,
      );
    }
    const token = await encodeSubSeedToken(input.subseedIndex, input.subSeedHex);
    return decodeSubSeedToken(token);
  }
  throw new CryptoError(
    'invalid sub-seed input: expected xslsubA... token or DecodedSubSeed object',
  );
}
