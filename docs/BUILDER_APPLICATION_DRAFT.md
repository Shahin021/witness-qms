# Witness — QMS Builder Program Cohort II Application Draft (`v0.4.0-rc.11`)

> **Status:** Draft only — **not submitted**.
> **Official application URL:** https://qms.finance/builders-program/apply

## Applicant & Links (Owner to Fill / Confirm After Publish)

- **Project Name:** Witness
- **Category:** Developer Tooling / Security Infrastructure
- **Founder / Maintainer:** `[OWNER: Name / Handle / Contact Email]`
- **GitHub Repository:** https://github.com/Shahin021/witness-qms
- **Release (`v0.4.0-rc.11`, preserved):** https://github.com/Shahin021/witness-qms/releases/tag/v0.4.0-rc.11
- **Live Demo (HTTPS):** https://witness-qms.vercel.app/
- **Advanced Developer Console (HTTPS):** https://witness-qms.vercel.app/console/index.html
- **Demo Video:** `witness-qms-v0.4.0-rc.11-live-demo.webm` (`57.8 s`, `6,996,447` B, silent WebM recorded directly on `https://witness-qms.vercel.app/`, `SHA-256: 14e436404030896f08ab67698f69f55a9d6afd8d4ca943938fa30837bc5a1ced`; upload/attach when submitting)

## Problem & Solution

Public Ethereum JSON-RPC endpoints expose block headers, transactions, receipts, and a self-reported `finalized` tag, but do **not** expose QMS's raw hybrid cryptographic finality signatures or SSZ inclusion branches. Developers, wallets, payment backends, exchanges, relayers, and auditors must therefore either trust an RPC operator or operate their own Casimir + Reth node pair.

**Witness** is independent cryptographic verification infrastructure for **QMS Testnet 2** (`chain ID 19480`, `bundle-2`). It packages finality proofs, SSZ inclusion proofs, EVM headers, transaction/receipt MPT proofs, and finalized EIP-1186 state proofs into portable, fail-closed evidence that verifies **offline** in Node.js or a zero-CDN browser under a pinned genesis trust anchor.

## Why QMS

QMS combines an EVM-compatible execution layer with post-quantum hybrid finality (**ML-DSA-44 + Ed25519**). Witness makes that security guarantee directly verifiable at the application edge without requiring every integrator to run full consensus infrastructure. It is built strictly as independent verification infrastructure — not a generic explorer or dashboard.

## Technical Achievements (`v0.4.0-rc.11`)

- **Cryptographic core (Node.js & browser without global `Buffer`):**
  - Pinned QMS Testnet 2 `genesis.ssz` finalizer authorization (`SHA-256: 8d9ce711...1cbc`).
  - Pure external **ML-DSA-44** (`@noble/post-quantum@0.8.1`; prior RC5 run passed `115/115` applicable NIST ACVP FIPS 204 vectors, not FIPS certification) + strict **Ed25519 (`zip215: false`)**.
  - SSZ execution binding (`gindex 972` and `966`, depth `9`) and Prague 21-field EVM header RLP/Keccak-256 reconstruction.
- **Genuine QMS Testnet 2 verification evidence:**
  - Complete hybrid-finality bundles (`1724 → 1721`, `3983 → 3979`).
  - Complete verified transaction & receipt (`#186`, type `0x2`), direct and via descendant ancestry (`#187`).
  - Finalized EIP-1186 state proofs (`#5468`): account inclusion, exclusion, and Deposit contract bytecode + storage slots (from local QMS Reth `2.11.0`, `--rpc.eth-proof-window=64`).
  - Block `#155407` trie reconstruction (`88` txs: `15` type `0x0`, `73` type `0x2`, no Casimir bundle attached).
- **Zero-CDN browser verification + developer SDK:**
  - Proof Seal homepage (hash-derived seal, optional expected tx hash binding, Alter/Restore tamper testing, sanitized export, hardened read-only EIP-6963 / EIP-1193 wallet comparison with passive reload restore, focus sync, and fail-closed error handling).
  - Advanced Developer Console (Verify & Tamper Lab, State Proofs, Batch Verifier, opt-in Local Gateway & Index, SDK/CLI Docs).
  - TypeScript SDK (`12` subpaths), CLI, `ProofCache v2`, `ProofIndexer v2`, OpenAPI 3.1 local Proof Gateway, equivocation evidence, and 3-stage ERC-20 payment SDK example with cross-process replay protection.
  - Strict export sanitization across all export paths; `115/115` automated tests passing; deterministic double builds verified.

## Intended Users

- Wallet developers verifying transaction finality independently of RPC endpoints.
- Payment processors and exchanges confirming deposits with replay protection.
- Bridge relayers and cross-chain verifiers checking finalized headers and state proofs.
- Security engineers and auditors inspecting portable offline evidence.

## Relevant Limitations (Stated Openly)

- Single authorized CFT hybrid finalizer pinned in `genesis.ssz` (not trustless BFT quorum finality).
- Historical proofs only (`implies_current_head: false`); reverted transactions (`status: 0`) can still be finalized.
- QMS Testnet user accounts remain secp256k1 (not post-quantum accounts).
- Public RPC `eth_getProof(finalized)` returns error `4444`.
- EIP-2930 (`0x1`) and EIP-7702 (`0x4`) are specification-tested only (`0x4` reports `execution_verified: false`); blob type `0x3` is unsupported.
- No external security audit, FIPS certification, verified customer adoption, or QMS partnership is claimed.
- Real MetaMask smoke tests on `https://witness-qms.vercel.app/`: **owner-confirmed passed (`2026-12-25`)**. Automated checks remain unit/DOM and headless Edge CDP mock tests; Rabby was not separately reported.
- Note: Under Vercel's `trailingSlash: false` setting, direct requests to `/console/` redirect to `/console` and miss relative assets; use `/console/index.html` (the homepage button already links to `console/index.html`).

## Realistic 90-Day Roadmap

- **Days 1–30:** Align Ed25519 verification semantics (ZIP-215 vs. RFC 8032) with upstream Casimir; capture genuine finalized type `0x1`/`0x4` fixtures if live on Testnet 2; complete owner real-wallet testing and community issue triage.
- **Days 31–60:** Add conformance test integration against official QMS hybrid signature vectors and build an opt-in proof-relay client once raw finality proofs are publicly served.
- **Days 61–90:** Design validator key rotation / revocation handling and draft Afgjort BFT finality verifier architecture once official specifications are published.

## Technical Support Requested from QMS

1. **Official hybrid signature specifications & conformance vectors** (including exact Ed25519 ZIP-215 vs. RFC 8032 semantics).
2. **Public access to raw finality proof data** (and public `eth_getProof` proof window configuration so `eth_getProof(finalized)` stops returning error `4444`).
3. **Validator key rotation and revocation rules.**
4. **Future Afgjort BFT finality integration specification and test vectors.**
