# Security Policy

## Scope

Witness (`v0.4.0-rc.11`) is independent verification software for **QMS Testnet 2** (chain ID `19480`, `bundle-2`). It is a release candidate and has **not** undergone an independent external security audit or FIPS certification.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using **GitHub Security Advisories** ("Report a vulnerability" on the repository's **Security** tab once the repository is public) or contact the maintainer privately with:

1. Affected version/commit and component (e.g., `src/tx-evidence.js`, `src/state-proof.js`, `home/wallet.mjs`).
2. Reproduction steps or a minimal failing test vector (with no private keys, seed phrases, tokens, or real user wallet data).
3. Impact assessment and suggested fix if known.

Never send private keys, seed phrases, API tokens, or real user credentials.

## Supported Versions

| Version | Status |
|---|---|
| `0.4.0-rc.11` | Current release candidate (security fixes accepted) |
| `<= 0.4.0-rc.10` | Superseded historical release candidates |

## Security Boundaries & Known Limits

- **Pinned trust model:** QMS Testnet 2 finality currently relies on a **single authorized CFT hybrid finalizer** pinned in `genesis.ssz`. A compromise of that key would allow forging finality signatures until protocol-level key rotation or BFT quorum finality exists.
- **No external audit / FIPS certification:** Pure-JS `ML-DSA-44` (`@noble/post-quantum@0.8.1`) passed prior RC5 ACVP checks (`115/115` applicable vectors), which is **not** FIPS certification.
- **Read-only browser wallet:** Witness invokes only `eth_requestAccounts` (explicit click), `eth_accounts`, and `eth_chainId`. It never signs, sends transactions, switches networks, or reads private keys.
- **Historical proofs only:** Valid proofs authenticate committed historical state (`implies_current_head: false`).
- **Local gateway:** The optional local Proof Gateway (`src/gateway.js`) is intended for local/private use and must not be exposed publicly without proper reverse-proxy TLS, authentication, and rate limiting.
