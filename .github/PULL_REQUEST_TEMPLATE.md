## Summary

<!-- Describe what this PR changes and why. Reference any related issue(s). -->

Closes #

## Change Classification

- [ ] Bug fix (non-breaking)
- [ ] New feature / enhancement (non-breaking)
- [ ] **Breaking API or wire-format change**
- [ ] Cryptographic / WASM engine change (`wasm/`)
- [ ] Security hardening
- [ ] Documentation / examples / CI

## Checklist

- [ ] `npm run typecheck` passes with zero errors.
- [ ] `npm run build` succeeds (WASM + ESM + CJS + `.d.ts`).
- [ ] `npm test` passes, with new tests covering the change.
- [ ] If `wasm/` was touched: `cargo fmt --all -- --check` and `cargo clippy --target wasm32-unknown-unknown --all-targets -- -D warnings` pass cleanly.
- [ ] All grain amounts in public TypeScript APIs use lossless `bigint` (no IEEE-754 `number` truncation).
- [ ] No private keys, mnemonics, seeds, passphrases, or `.cookie` tokens are logged.
- [ ] [`CHANGELOG.md`](CHANGELOG.md) is updated for user-facing changes.
