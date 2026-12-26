# Witness — QMS Builder Program Project Description (`v0.4.0-rc.11`)

**Witness — Independent Verification Infrastructure for QMS.**

Cryptographic transaction, receipt and state verification backed by QMS post-quantum hybrid finality (**ML-DSA-44 + Ed25519**).

- **Live Demo:** [https://witness-qms.vercel.app/](https://witness-qms.vercel.app/) ([Advanced Console](https://witness-qms.vercel.app/console/index.html))
- **Repository:** [https://github.com/Shahin021/witness-qms](https://github.com/Shahin021/witness-qms)

## Problem

Public Ethereum JSON-RPC endpoints expose block headers, transactions, receipts, and a self-reported `finalized` tag, but do not expose raw QMS cryptographic finality proofs. Integrators, wallets, auditors, and bridges currently must trust an RPC operator or run their own Casimir + Reth node pair to confirm finality.

## Proof Generation vs. Verification

Generating new QMS hybrid finality proofs currently requires access to the relevant Casimir and Reth node data, either directly or through a proof provider. Once a proof has been produced, Witness can verify it locally without running a full node or trusting an RPC provider's finality assertion.

## Solution

Witness verifies compact, credential-free evidence packages **100% independently and offline** in Node.js, CI pipelines, or a zero-CDN browser console:

- On QMS Testnet 2, Witness pins the authorized finalizer public key (`SHA-256: 8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`), extracted from the pinned `genesis.ssz` file (`SHA-256: a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1`).
- Verifies pure external **ML-DSA-44** (`@noble/post-quantum@0.8.1`; prior `v0.4.0-rc.5` NIST ACVP FIPS 204 run passed `115/115` applicable vectors, which is **not** FIPS certification) + strict **Ed25519 (`zip215: false`)** composite signatures.
- Reconstructs full **SSZ Merkle inclusion proofs** (`gindex 972` / `966`, depth `9`), canonical Prague 21-field EVM headers, transaction/receipt MPT proofs (genuine `#186` type `0x2` full hybrid finality; genuine `#155407` trie reconstruction for `0x0`/`0x2`; EIP-2930 `0x1` and EIP-7702 `0x4` specification-tested only with `0x4` reporting `execution_verified: false`; blob `0x3` rejected fail-closed), and **genuine finalized EIP-1186 state proofs at block `#5468`** (account inclusion, exclusion, deposit contract bytecode + storage).
- Provides hardened infrastructure: TOCTOU-safe `ProofCache v2`, referentially consistent `ProofIndexer v2` with coverage reporting, RPC-free historical discovery, DoS-hardened localhost HTTP Proof Gateway (OpenAPI 3.1), portable equivocation evidence, 3-stage ERC-20 payment verification SDK with cross-process persistent replay protection, portable Transaction & State Evidence Packs, and read-only EIP-6963 / EIP-1193 wallet comparison on the Proof Seal homepage.

## Honest Scope & Readiness (`v0.4.0-rc.11`)

- **Suitable for:** QMS Builder Program Cohort II technical review and demonstration (a Cohort II application was submitted separately; this document makes no claim of acceptance, funding, partnership, or endorsement).
- **Not claimed:** Post-quantum user transaction signatures, trustless BFT quorum finality (uses a single authorized CFT finalizer), current-head freshness from historical proofs, full EVM re-execution, live EIP-2930/EIP-7702 fixture availability, external security audit, or FIPS certification.
- **License:** Licensed under the Apache License, Version 2.0 (see [LICENSE](../LICENSE)). `package.json` keeps `"private": true` separately to prevent accidental npm publication.
