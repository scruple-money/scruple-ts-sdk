# Contributing to `@scruple/sdk`

Thank you for your interest in contributing to **`scruple-ts-sdk`** (`@scruple/sdk`), the official TypeScript SDK for **[Scruple (XSL / ℈)](https://scruple.money)** post-quantum on-chain and SIP-0002 federated eCash wallets!

Please review our [Code of Conduct](./CODE_OF_CONDUCT.md) and [Security Policy](./SECURITY.md) before opening issues or pull requests.

---

## Development Setup

### Prerequisites

- **Node.js `>= 20`** (`npm`)
- **Rust stable (`1.89+`)** with the `wasm32-unknown-unknown` target:
  ```bash
  rustup target add wasm32-unknown-unknown
  ```
- **`wasm-bindgen-cli` `=0.2.130`** (must match `wasm/Cargo.toml`):
  ```bash
  cargo install wasm-bindgen-cli --version 0.2.130 --locked
  ```

### Build & Test Locally

```bash
git clone https://github.com/scruple-money/scruple-ts-sdk.git
cd scruple-ts-sdk
npm install

# Compile Rust -> WebAssembly and bundle ESM/CJS/d.ts
npm run build

# Typecheck and run the full unit + cryptographic test suite
npm run typecheck
npm test
```

### Rust WASM Checks

```bash
cd wasm
cargo fmt --all -- --check
cargo clippy --target wasm32-unknown-unknown --all-targets -- -D warnings
```

---

## Protocol & Cryptography Guardrails

When modifying cryptographic or wire-format code, please keep these strict invariants in mind:

1. **Deterministic SQIsign HD Derivation:** Never upgrade `sqisign-rs` or `rand_chacha` without coordinating across [`scruple`](https://github.com/scruple-money/scruple) and [`scruple-mint`](https://github.com/scruple-money/scruple-mint). Both are pinned to exact versions (`sqisign-rs = "=0.6.1"`) so 24-word BIP-39 seeds derive bit-for-bit identical addresses across desktop, Android, browser, and TypeScript wallets.
2. **Lossless `bigint` Currency Math:** All public TypeScript APIs must accept and return grain amounts as `bigint` (never IEEE-754 `number` for values that can exceed `2^53 - 1`), and serialize `u64` fields across the WASM boundary as decimal strings.
3. **SIP-0002 Security Invariants:** Never relax `3M > 2N` BFT quorum validation, ML-DSA-65 attestation verification, mandatory swap-on-receipt, monotonic HD note counter progression, or privacy padding multiples (64 for `/v1/restore`, 32 for `/v1/checkstate`).
4. **Universal Runtime Compatibility:** Keep `src/` runtime-agnostic (Node.js + Browser + Chrome MV3 extensions). Any Node built-in (`node:fs/promises`, `node:path`, `node:url`) must be dynamically imported only inside Node-specific paths so browser bundlers can tree-shake cleanly.

---

## Pull Request Process

1. Fork the repository and create a feature or fix branch from `main`.
2. Add or update unit/integration tests covering your changes.
3. Ensure `npm run typecheck`, `npm run build`, `npm test`, and Rust `cargo fmt` / `cargo clippy` all pass cleanly.
4. Update [CHANGELOG.md](./CHANGELOG.md) under `[Unreleased]` for any user-facing change.
5. Open a pull request using the PR template and link any relevant issue(s).
