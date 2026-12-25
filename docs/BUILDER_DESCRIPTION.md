# Witness — QMS Builder Program Project Description (`v0.4.0-rc.6`)

**Witness — Independent Verification Infrastructure for QMS.**

Cryptographic transaction, receipt and state verification backed by QMS post-quantum hybrid finality (**ML-DSA-44 + Ed25519**).

## Problem

Public Ethereum JSON-RPC endpoints expose block headers, transactions, receipts, and a self-reported `finalized` tag, but do not expose raw QMS cryptographic finality proofs. Integrators, wallets, auditors, and bridges currently must trust an RPC operator or run their own Casimir + Reth node pair to confirm finality.

## Solution

Witness extracts compact, credential-free evidence packages and verifies them **100% independently and offline** in Node.js, CI pipelines, or a zero-CDN browser console:

- Verifies **ML-DSA-44 (FIPS 204, 115/115 NIST ACVP vectors passed)** + strict **Ed25519 (`zip215: false`)** composite signatures anchored to the immutable pinned Testnet 2 `genesis.ssz` finalizer key.
- Reconstructs full **SSZ Merkle inclusion proofs** (`gindex 972` / `966`, depth `9`), canonical Prague 21-field EVM headers, transaction/receipt MPT proofs (`0x0`/`0x1`/`0x2` live-verified; EIP-7702 `0x4` spec-tested; blob `0x3` rejected per QMS docs), and **genuine finalized EIP-1186 state proofs at block `#5468`** (account inclusion, exclusion, deposit contract bytecode + storage).
- Provides hardened infrastructure: TOCTOU-safe `ProofCache v2`, referentially consistent `ProofIndexer v2` with coverage reporting, RPC-free historical discovery, DoS-hardened localhost HTTP Proof Gateway (OpenAPI 3.1), portable equivocation evidence, official 3-stage ERC-20 payment verification SDK with cross-process persistent replay protection, and portable Transaction & State Evidence Packs.

## Honest Scope & Readiness (`v0.4.0-rc.6`)

- **Suitable for:** QMS Builder Program Cohort II technical review and demonstration.
- **Not claimed:** Post-quantum user transaction signatures, trustless BFT quorum finality, full EVM re-execution, live EIP-7702 fixture availability, or production certification.
- **License:** Pending owner selection (MIT / Apache-2.0 / AGPL-3.0).
