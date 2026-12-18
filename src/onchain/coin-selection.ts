/**
 * Exact canonical LEB128 size estimation & deterministic coin selection for Scruple L1.
 *
 * Takes advantage of Scruple's deduplicated `TxAuth` (1 x 260 B `TxAuth::SingleSig` per unique
 * input address hash, regardless of how many UTXOs share that address).
 */

import {
  DUST_FLOOR_GRAINS,
  MAX_STANDARD_TX_OUTPUTS,
  MAX_TX_SIZE,
  MIN_RELAY_FEE_PER_BYTE,
} from '../types/common.js';
import type { OutPoint, SpendableUtxo, TxOutput } from '../types/onchain.js';
import { InsufficientFundsError, ScrupleError } from '../types/errors.js';

/** Fixed wire size of a `TxAuth::SingleSig` entry: 1 B tag + 83 B pubkey + 176 B sig = 260 B. */
export const SINGLE_SIG_AUTH_BYTES = 260;

/** Canonical unsigned LEB128 varint length in bytes. */
export function varintLength(value: bigint | number): number {
  let v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) throw new Error('varint value must be non-negative');
  let len = 1;
  while (v >= 0x80n) {
    v >>= 7n;
    len++;
  }
  return len;
}

export function outpointWireLength(op: OutPoint): number {
  return varintLength(op.height) + varintLength(op.txIndex) + varintLength(op.outIndex);
}

export function outputWireLength(out: Pick<TxOutput, 'amount'>): number {
  return 1 + 32 + varintLength(out.amount);
}

/**
 * Exact serialized wire byte length of a single-sig Scruple L1 transaction.
 */
export function estimateSingleSigTxBytes(
  inputs: SpendableUtxo[],
  outputs: Array<Pick<TxOutput, 'amount'>>,
): number {
  const uniqueSigners = new Set(inputs.map((u) => `${u.addrVersion}:${u.addrHashHex.toLowerCase()}`));
  let bytes = 1; // tx flag (0 = normal)
  bytes += varintLength(inputs.length);
  for (const inp of inputs) {
    bytes += outpointWireLength(inp.outpoint);
  }
  bytes += varintLength(outputs.length);
  for (const out of outputs) {
    bytes += outputWireLength(out);
  }
  bytes += varintLength(uniqueSigners.size);
  bytes += uniqueSigners.size * SINGLE_SIG_AUTH_BYTES;
  return bytes;
}

export interface CoinSelectionResult {
  selected: SpendableUtxo[];
  totalInput: bigint;
  totalOutput: bigint;
  feeGrains: bigint;
  changeGrains: bigint;
  estimatedBytes: number;
}

export function outpointKey(op: OutPoint): string {
  return `${op.height.toString()}:${op.txIndex}:${op.outIndex}`;
}

/**
 * Select confirmed, mature, unfrozen UTXOs to fund `recipients` at `feeRatePerByte`.
 *
 * Strategy:
 * 1. Sort UTXOs by largest amount first (minimizing input count & signature count),
 *    with deterministic tie-breaking by `OutPoint`.
 * 2. Accumulate inputs until `totalIn >= targetOut + fee(with change)` or exact/dust-absorbed fit.
 * 3. If leftover `< DUST_FLOOR_GRAINS`, absorb dust into the miner fee (no dust change output).
 */
export function selectCoins(params: {
  utxos: SpendableUtxo[];
  recipients: Array<{ amount: bigint }>;
  feeRatePerByte?: bigint;
  dustFloor?: bigint;
}): CoinSelectionResult {
  const feeRate =
    params.feeRatePerByte !== undefined && params.feeRatePerByte >= MIN_RELAY_FEE_PER_BYTE
      ? params.feeRatePerByte
      : MIN_RELAY_FEE_PER_BYTE;
  const dustFloor = params.dustFloor ?? DUST_FLOOR_GRAINS;

  if (params.recipients.length === 0) {
    throw new ScrupleError('INVALID_TX', 'Transaction requires at least one recipient output');
  }
  if (params.recipients.length > MAX_STANDARD_TX_OUTPUTS) {
    throw new ScrupleError(
      'INVALID_TX',
      `Recipient count ${params.recipients.length} exceeds MAX_STANDARD_TX_OUTPUTS (${MAX_STANDARD_TX_OUTPUTS})`,
    );
  }

  let targetOut = 0n;
  for (const r of params.recipients) {
    if (r.amount < dustFloor) {
      throw new ScrupleError(
        'DUST_OUTPUT',
        `Recipient amount ${r.amount} grains is below dust floor (${dustFloor} grains)`,
      );
    }
    targetOut += r.amount;
  }

  const eligible = params.utxos
    .filter((u) => u.mature && !u.spentInMempool && u.addrVersion === 1)
    .sort((a, b) => {
      if (a.amount !== b.amount) return a.amount > b.amount ? -1 : 1;
      if (a.outpoint.height !== b.outpoint.height) {
        return a.outpoint.height < b.outpoint.height ? -1 : 1;
      }
      if (a.outpoint.txIndex !== b.outpoint.txIndex) return a.outpoint.txIndex - b.outpoint.txIndex;
      return a.outpoint.outIndex - b.outpoint.outIndex;
    });

  const totalAvailable = eligible.reduce((acc, u) => acc + u.amount, 0n);
  const selected: SpendableUtxo[] = [];
  let totalIn = 0n;

  for (const utxo of eligible) {
    selected.push(utxo);
    totalIn += utxo.amount;

    const bytesNoChange = estimateSingleSigTxBytes(selected, params.recipients);
    if (bytesNoChange > MAX_TX_SIZE) {
      throw new ScrupleError(
        'TX_TOO_LARGE',
        `Selected transaction exceeds MAX_TX_SIZE (${MAX_TX_SIZE} bytes)`,
      );
    }
    const feeNoChange = BigInt(bytesNoChange) * feeRate;
    if (totalIn < targetOut + feeNoChange) {
      continue;
    }

    const leftoverNoChange = totalIn - targetOut - feeNoChange;
    if (leftoverNoChange < dustFloor) {
      // Exact fit or sub-dust remainder: absorb remainder into miner fee (no change output).
      return {
        selected,
        totalInput: totalIn,
        totalOutput: targetOut,
        feeGrains: totalIn - targetOut,
        changeGrains: 0n,
        estimatedBytes: bytesNoChange,
      };
    }

    // Check if adding a change output still yields >= dustFloor change.
    const outputsWithChange = [...params.recipients, { amount: leftoverNoChange }];
    const bytesWithChange = estimateSingleSigTxBytes(selected, outputsWithChange);
    const feeWithChange = BigInt(bytesWithChange) * feeRate;
    const changeGrains = totalIn - targetOut - feeWithChange;

    if (changeGrains >= dustFloor) {
      // Re-verify exact varint length with final change amount.
      const finalBytes = estimateSingleSigTxBytes(selected, [
        ...params.recipients,
        { amount: changeGrains },
      ]);
      const finalFee = BigInt(finalBytes) * feeRate;
      const finalChange = totalIn - targetOut - finalFee;
      if (finalChange >= dustFloor) {
        return {
          selected,
          totalInput: totalIn,
          totalOutput: targetOut,
          feeGrains: finalFee,
          changeGrains: finalChange,
          estimatedBytes: finalBytes,
        };
      }
    }

    // Adding a change output pushed remainder below dust floor; absorb into fee.
    return {
      selected,
      totalInput: totalIn,
      totalOutput: targetOut,
      feeGrains: totalIn - targetOut,
      changeGrains: 0n,
      estimatedBytes: bytesNoChange,
    };
  }

  const minEstimatedFee = BigInt(
    estimateSingleSigTxBytes(eligible.length > 0 ? eligible : [], params.recipients) +
      (eligible.length === 0 ? SINGLE_SIG_AUTH_BYTES + 4 : 0),
  ) * feeRate;
  throw new InsufficientFundsError(totalAvailable, targetOut + minEstimatedFee);
}
