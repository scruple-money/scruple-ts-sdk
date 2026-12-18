export {
  DEFAULT_MAX_ONCHAIN_FEE_RATE,
  OnChainWallet,
  type OnChainWalletEvents,
  type OnChainWalletOptions,
} from './wallet.js';
export {
  SINGLE_SIG_AUTH_BYTES,
  estimateSingleSigTxBytes,
  outpointKey,
  outpointWireLength,
  outputWireLength,
  selectCoins,
  varintLength,
  type CoinSelectionResult,
} from './coin-selection.js';
