# Security Policy

`@scruple/sdk` handles private post-quantum key material (SQIsign Round-3 Level 1, BIP-39 seeds, encrypted `WalletFileEnvelope` v1 files) and verifies cryptographic attestations (NIST FIPS-204 ML-DSA-65, BLAKE3 Merkle trees, and Winterfell FRI STARKs) on behalf of Scruple (`XSL` / `℈`) wallets. We take every security report seriously.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue, pull request, or discussion for any security vulnerability.**

Please report security vulnerabilities exclusively through **GitHub Private Vulnerability Reporting**:

1. Go to the **Security** tab of [`scruple-money/scruple-ts-sdk`](https://github.com/scruple-money/scruple-ts-sdk/security/advisories/new).
2. Click **"Report a vulnerability"** to open a private security advisory directly with the maintainers.

*(For vulnerabilities in the Scruple full node, Electrum server, or Mint federation server themselves, please report them directly to [`scruple-money/scruple`](https://github.com/scruple-money/scruple/security/advisories/new), [`scruple-money/scruple-electrum`](https://github.com/scruple-money/scruple-electrum/security/advisories/new), or [`scruple-money/scruple-mint`](https://github.com/scruple-money/scruple-mint/security/advisories/new).)*

### What to Include

- **Affected component(s):** e.g., Rust WASM engine (`wasm/src/`), L1 transaction signing / FSS-RBF (`src/onchain/`), SIP-0002 eCash / attestation verification (`src/ecash/`), Electrum/RPC providers (`src/providers/`), or storage encryption (`src/storage/`).
- **Version & runtime:** Package version or commit SHA, runtime (Node.js / Browser / Extension), and network (`mainnet`, `testnet`, `devnet`).
- **Impact & reproduction:** Minimal PoC or unit test demonstrating the issue.

---

## Scope & Severity Classification

| Severity | Scope & Examples |
| --- | --- |
| **Critical** | Private key, seed, or passphrase leakage; silent signature / ML-DSA-65 quorum / Merkle proof / STARK verification bypass; deterministic HD key derivation divergence causing fund loss; transaction construction bug redirecting funds or corrupting sighashes. |
| **High** | `WalletFileEnvelope` encryption/AAD bypass; nonce or HD counter reuse; FSS-RBF shrink-proof misuse; address parsing confusion allowing cross-network sends; unverified federation join bypassing `3M > 2N` BFT safety. |
| **Medium** | Privacy degradation (missing restore/checkstate padding or unnecessary `/v1/merkle/path` leakage); coin-selection edge cases; RPC/Electrum transport parsing issues or unhandled promise rejections. |
| **Low** | Non-exploitable edge cases, minor error-message discrepancies, or documentation inaccuracies. |

---

## Response Timeline

- **Acknowledgment:** Within **48 hours** of receiving a report.
- **Initial triage & severity assessment:** Within **5 business days**.
- **Coordinated disclosure:** For Critical and High issues, we will coordinate a fix, regression test, and release before public disclosure, and publish a GitHub Security Advisory crediting the reporter (unless anonymity is requested).

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) / `main` | Yes |
| Older snapshots | No |

---

## Maintainer Release Signing Key

Official release tags are signed with the following GPG key:

- **Maintainer:** Barry Deen (`barrydeen@protonmail.com`)
- **Key ID:** `017B5EE0BF31899A`
- **Fingerprint:** `5D25 3CCE 56A9 C4D7 71F0 7181 017B 5EE0 BF31 899A`

---

## Safe Harbor

We support good-faith security research. Testing performed against local `devnet` instances or isolated mock servers without harming third-party users or public infrastructure, reported privately via GitHub Private Vulnerability Reporting, is treated as authorized research.
