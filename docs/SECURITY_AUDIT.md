# Witness `v0.4.0-rc.9` — Security & Release Audit

## Scope of Audit

Focused SDK release patch applied on an isolated extraction of `QMS-Witness-v0.4.0-rc.8.zip` (`SHA-256: 7e93375349402164e6e82110f3efe8f197eca1de046b309a28323784c299f5b4`), preserving all prior releases, Docker containers, nodes, Judiciary, wallets, and public registries untouched.

## `v0.4.0-rc.9` SDK Patch Findings

| ID | Area | Finding & Fix | Status |
|---|---|---|---|
| `RC9-01` | `ProofCache.put()` & `ProofIndexer.indexTransactionEvidence()` | Both sanitized caller input before verification. Fixed to synchronously freeze the original input (TOCTOU safe), verify the original BEFORE sanitization (rejecting wrong `chain_id`, `network`, or `protocol`, including in `verifyStateProofPackage()`), then sanitize and independently re-verify before atomic admission/persistence. | **PASS** |
| `RC9-02` | `generateStateEvidencePack()` | Did not forward `strictStorageMatch` or `maxAncestryLength`. Fixed to forward all documented `VerifyStateProofOptions`. | **PASS** |
| `RC9-03` | `ProofCache` state proof snapshots | Used `structuredClone` instead of `sanitizeStateProofPackage()`, retaining arbitrary top-level/nested metadata. Fixed to sanitize via `sanitizeStateProofPackage()` on put and snapshot import. | **PASS** |

## Audit Findings & Final Disposition

| Area | Review Result | Status |
|---|---|---|
| **Trust-anchor authorization & cross-network replay** | On QMS Testnet 2, pins the authorized finalizer public key (`SHA-256: 8d9ce711…1cbc`) extracted from `genesis.ssz` (`SHA-256: a259d9f5…78b1`), with `chain_id: 19480`, `fork_version`, `context_type`, and strict `Ed25519` (`zip215: false`) enforced. Key rotation and Afgjort BFT remain rejected fail-closed. | **PASS** |
| **SDK, CLI & Gateway fail-closed behavior** | Empty expectations, empty batches, non-loopback HTTP bind without API key, upstream URL override fields (SSRF), non-canonical hex, blob type `0x3`, and unknown EVM header fields all fail closed. CLI exports (`collect-tx`, `collect-state`, `discover-tx`, `extract`) now pass through strict allowlist sanitizers. | **PASS** |
| **Cache & Indexer consistency** | Synchronous JSON clone + sanitize + `deepFreeze` prior to async awaits, `cascade_evict_dependent_tx_locations` retention, persisted `untrusted_hint` schema, `fsyncSync` atomic persistence with rollback, and `getCoverage()`. | **PASS** |
| **Strict Export Sanitization (`RC7-01`)** | Replaced partial clone sanitization with strict schema-based allowlisting across `src/http-utils.js`, `src/evidence-pack.js`, `src/state-evidence-pack.js`, `src/cli.js`, `home/seal-source.js`, and `web/src/app.js`. Top-level and nested fake secret sentinels (`api_key`, `Bearer`, credential URLs, unknown fields) never leak into sanitized exports or packs; authenticated proof bytes are preserved verbatim and independently re-verified. | **PASS** |
| **Frontend Verification-State Defects (`RC7-B1`, `RC7-B2`, `RC7-B3`)** | Fixed stale proof resurrection on failed/cancelled/oversized/incomplete/unsupported imports; fixed silent tamper restoration across expected-hash edits on both home and console; fixed false `HASH_MISMATCH` classification by enforcing sole error `expected_transaction_hash_mismatch`, all authenticated checks green, and independent self-verification against the proof's own `tx_hash`. | **PASS** |
| **Async races & file-size limits** | Monotonic sequence guards (`opId`, `activeOpId`, `activeStateOpId`, `activeBatchOpId`, `activeGwOpId`) + immediate clearing & export disable during file reads across Verify, State Proofs, Batch, and Gateway tabs. Pre-read byte limits (`10 MiB` tx/batch, `4 MiB` state, `8 MiB` Gateway stream). | **PASS** |
| **Error redaction & Connected vs. Offline labels** | `sanitizeErrorMessage()` strips credentials, Bearer/Basic tokens, API keys, query secrets, and URL paths. Console clearly distinguishes `Standalone Offline · Zero external requests`, `Connected Gateway`, `Gateway Degraded`, and `Unauthorized (Offline Mode)`. | **PASS** |
| **Wallet read-only security** | EIP-6963/EIP-1193 allows only `eth_requestAccounts` (explicit user click), `eth_accounts`, and `eth_chainId`. Deduplicates by object ref and `uuid`, cleans untrusted metadata, handles reject/pending/unauthorized/locked/wrong-chain/account-switch/network-switch/local-disconnect, and clears wallet match immediately on invalid proof. Real MetaMask on `https://witness-qms.vercel.app/`: **owner-confirmed PASS (`2026-12-25`)**; Rabby has not been separately verified. | **PASS (Mocked + Owner MetaMask)** |
| **Browser accessibility & reduced motion** | Focus restoration on modal close, keyboard arrow navigation on Console tabs, `aria-live` verdicts, explicit `Pause motion` toggle, and `@media (prefers-reduced-motion: reduce)` tested cleanly in Edge (`0` overflow at `320`, `390`, `430`, `768`, `1280`, `1440`). | **PASS** |
| **Documentation & fixture accuracy** | Verified `block_186` is type `0x2` (full hybrid finality) and `block_155407` has `15×0x0` + `73×0x2` + `0×0x1` (trie reconstruction only). Added specification-based EIP-2930 (`0x1`) regression test (`RC7-02`). Retained all honest limitations. | **PASS** |

## Honest Residual Risks & Non-Claims

1. Single authorized CFT hybrid finalizer key pinned in `genesis.ssz` (not trustless BFT quorum finality).
2. No independent external professional security audit or FIPS certification (prior RC5 NIST ACVP FIPS 204 pass of `115/115` vectors is not FIPS certification).
3. Automated browser QA covers deterministic mocks only; real MetaMask smoke tests on `https://witness-qms.vercel.app/` were owner-confirmed PASSED (`2026-12-25`). Rabby has not been separately verified.
4. No genuine type `0x1` or type `0x4` fixtures exist in the archive (both remain specification-tested; `0x4` reports `execution_verified: false`).
5. Public RPC `eth_getProof(finalized)` still returns error `4444` (local Reth with `--rpc.eth-proof-window=64` required).
6. Licensed under **Apache-2.0** (`private: true` preserved to prevent accidental npm publication).
