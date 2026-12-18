/**
 * Structured error hierarchy for `@scruple/sdk`.
 */

export class ScrupleError extends Error {
  readonly code: string;
  readonly cause?: unknown;

  constructor(code: string, message: string, cause?: unknown) {
    super(message);
    this.name = 'ScrupleError';
    this.code = code;
    this.cause = cause;
  }
}

export class CryptoError extends ScrupleError {
  constructor(message: string, cause?: unknown) {
    super('CRYPTO_ERROR', message, cause);
    this.name = 'CryptoError';
  }
}

export class InvalidAddressError extends ScrupleError {
  constructor(message: string, cause?: unknown) {
    super('INVALID_ADDRESS', message, cause);
    this.name = 'InvalidAddressError';
  }
}

export class InsufficientFundsError extends ScrupleError {
  readonly availableGrains: bigint;
  readonly requiredGrains: bigint;

  constructor(availableGrains: bigint, requiredGrains: bigint, detail?: string) {
    super(
      'INSUFFICIENT_FUNDS',
      detail ??
        `Insufficient funds: available ${availableGrains} grains, required ${requiredGrains} grains`,
    );
    this.name = 'InsufficientFundsError';
    this.availableGrains = availableGrains;
    this.requiredGrains = requiredGrains;
  }
}

export class NetworkError extends ScrupleError {
  readonly status?: number;

  constructor(message: string, options?: { status?: number; cause?: unknown }) {
    super('NETWORK_ERROR', message, options?.cause);
    this.name = 'NetworkError';
    this.status = options?.status;
  }
}

export class RpcError extends ScrupleError {
  readonly method: string;
  readonly rpcCode?: number;

  constructor(method: string, message: string, rpcCode?: number, cause?: unknown) {
    super('RPC_ERROR', `RPC "${method}" failed: ${message}`, cause);
    this.name = 'RpcError';
    this.method = method;
    this.rpcCode = rpcCode;
  }
}

export class ElectrumError extends ScrupleError {
  readonly method: string;
  readonly rpcCode?: number;

  constructor(method: string, message: string, rpcCode?: number, cause?: unknown) {
    super('ELECTRUM_ERROR', `Electrum "${method}" failed: ${message}`, cause);
    this.name = 'ElectrumError';
    this.method = method;
    this.rpcCode = rpcCode;
  }
}

/** SIP-0002 Mint API error codes matching `scruple-mint-api/src/error.rs`. */
export const MintErrorCode = {
  INVALID_REQUEST: 1000,
  STARK_VERIFICATION_FAILED: 1001,
  PROOF_TOO_LARGE: 1002,
  BODY_TOO_LARGE: 1003,
  LOCK_VERIFICATION_FAILED: 1004,
  QUOTE_EXPIRED: 1005,
  INVALID_ANCHOR_ROOT: 1006,
  MINT_AUTH_FAILED: 1007,
  PAYMENT_REQUIRED: 2001,
  NOT_FOUND: 3001,
  CONFLICT: 4001,
  NULLIFIER_ALREADY_SPENT: 4002,
  NULLIFIER_PENDING: 4003,
  TREE_PRUNED: 4010,
  RATE_LIMITED: 4290,
  INTERNAL_ERROR: 5000,
  SERVICE_UNAVAILABLE: 5001,
  FEDERATION_MIGRATING: 5002,
  INSUFFICIENT_HOT_LIQUIDITY: 5003,
  CIRCUIT_BREAKER_TRIPPED: 5004,
} as const;

export class MintApiError extends ScrupleError {
  readonly httpStatus: number;
  readonly apiCode: number;
  readonly detail: string;

  constructor(httpStatus: number, apiCode: number, detail: string) {
    super(`MINT_API_${apiCode}`, `Mint API error ${apiCode} (HTTP ${httpStatus}): ${detail}`);
    this.name = 'MintApiError';
    this.httpStatus = httpStatus;
    this.apiCode = apiCode;
    this.detail = detail;
  }
}

export class AttestationError extends ScrupleError {
  constructor(message: string, cause?: unknown) {
    super('ATTESTATION_ERROR', message, cause);
    this.name = 'AttestationError';
  }
}

export class StorageError extends ScrupleError {
  constructor(message: string, cause?: unknown) {
    super('STORAGE_ERROR', message, cause);
    this.name = 'StorageError';
  }
}
