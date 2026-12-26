# Witness Architecture (`v0.4.0-rc.11`)

> Note: Wire/evidence schema version constants remain at `0.4.0-rc.5` independently of the `v0.4.0-rc.11` release label.

```mermaid
flowchart LR
  UI["Multi-View Web Console\nweb/dist/witness.js\n(Offline Default / Connected Mode)"] -->|Independent Local Verify| SDK["Verifier SDK\nsrc/index.js + src/index.d.ts"]
  CLI["CLI\nsrc/cli.js"] --> SDK
  GW["HTTP Proof Gateway\nsrc/gateway.js\n(127.0.0.1 default, CORS allowlist)"] --> DISC["Discovery Engine\nsrc/discovery.js"]
  GW --> BATCH["Batch Verifier\nsrc/batch.js + batch-worker.mjs"]
  DISC --> CACHE["ProofCache v2\nsrc/cache.js"]
  DISC --> IDX["ProofIndexer v2\nsrc/indexer.js"]
  DISC --> COL["Collector / Extractor\nsrc/collector.js + src/extract.js"]
  SDK --> TX["Tx Evidence Verifier\nsrc/tx-evidence.js"]
  SDK --> STATE["EIP-1186 State Verifier\nsrc/state-proof.js"]
  TX --> ANCH["Pinned Trust Anchor\nsrc/trust-anchor.js"]
  TX --> CFT["CFT Hybrid Adapter\n(ML-DSA-44 + Ed25519)"]
  TX --> SSZ["SSZ Engine\ngindex 972 & 966, depth 9"]
  TX --> ANC["Ancestry Verifier\nsrc/ancestry.js"]
  TX --> EVM["EVM Header + Tx/Receipt MPT\nsrc/evm/*"]
```

## Module Responsibilities

- `src/trust-anchor.js` — Immutable pinned QMS Testnet 2 constants (`genesis.ssz` file SHA-256: `a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1`; extracted authorized finalizer public key SHA-256: `8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`) and `validateGenesisBytes()`.
- `src/validation.js` — Canonical `uint64` / `uint256` parsers, strict hex decoding, constant-time equality, and size bounds (`MAX_BUNDLE_BYTES = 1 MiB`).
- `src/http-utils.js` — Streaming byte-limited JSON fetcher with `AbortController` timeouts, `redirect: 'error'`, external `AbortSignal` forwarding, origin-only URL sanitization, and nested evidence sanitizers.
- `src/ssz.js` — QMS `BeaconBlockHeader`, `BeaconBlockBody`, optional `FinalizationMessage`, and `ExecutionPayload` `hash_tree_root`, plus fixed-depth Merkle inclusion proofs (`gindex 972`, `gindex 966`, depth `9`).
- `src/adapters/qms-cft-hybrid.js` — Hybrid `ML-DSA-44` (pure external, empty context; prior `v0.4.0-rc.5` run passed `115/115` applicable NIST ACVP FIPS 204 vectors, not FIPS certification) + strict `Ed25519` (`zip215: false`) verification over QMS domain context and message representative.
- `src/adapters/protocol-adapter.js` — Adapter boundary returning `unsupported_protocol` for Afgjort BFT / unknown protocols.
- `src/evm/*` — Prague 21-field EVM header RLP/Keccak-256, `0x0`/`0x2` genuine transaction encoding (`#186` full hybrid finality `0x2`; `#155407` trie reconstruction `0x0`/`0x2`), EIP-2930 `0x1` and EIP-7702 `0x4` specification-tested only (`0x4` reports `execution_verified: false`), blob `0x3` rejected fail-closed per QMS docs, receipt encoding, and indexed MPT proofs.
- `src/checkpoint.js` & `src/ancestry.js` — Anchor-pinned checkpoints and bounded direct/descendant header ancestry.
- `src/tx-evidence.js` — End-to-end transaction/receipt finality verification with strict `expectedTxHash`, `expectedBlockNumber`, and duplicate finality consistency checks.
- `src/state-proof.js` & `src/state-evidence-pack.js` — Browser-safe EIP-1186 end-of-block account/storage/bytecode verifier enforcing exact requested slot return, non-duplication, plain-object `expectedStorageSlots`, required bytecode, `minFinalizedHeight`, `verification_scope`, and error redaction. Includes `generateStateEvidencePack()` for portable verified bundles. Genuinely verified at finalized block `#5468` (inclusion, exclusion, deposit contract bytecode + storage).
- `src/equivocation.js` — Portable equivocation evidence detection/verification against the immutable pinned Testnet 2 anchor (no production override), bounded atomic `EquivocationStore`, and segregated `verifySyntheticEquivocationFixture()`.
- `src/payment.js` — Official 3-stage ERC-20 `Transfer` payment verification SDK (`verifyTransactionFinalityStrict` -> `evaluateErc20TransferPolicy` -> `FilePaymentReplayStore` with atomic cross-process lock, multi-log same-tx identity, idempotency, conflict rejection, and write-failure rollback).
- `src/cache.js` — TOCTOU-safe content-addressed LRU cache (`witness-cache-v2`) with synchronous immutable sanitized snapshots before async checks, `fsync` + atomic writes, and atomic snapshot import.
- `src/indexer.js` — Persistent resumable proof indexer (`witness-index-v2`) with synchronous TOCTOU snapshots, cascade eviction (`cascade_evict_dependent_tx_locations`), persisted `untrusted_hint` schema, `fsync` + atomic rollback, and `getCoverage()` separating verified ranges/gaps from scanned carrier ranges.
- `src/discovery.js` — Checks verified `ProofCache` and persisted `ProofIndexer` `tx_evidence` first (RPC-free with independent re-verification and `historical_cached: true, implies_current_head: false`), falls back to execution RPC + bounded Casimir carrier scan, and never exposes raw upstream error strings.
- `src/batch.js` & `src/batch-worker.mjs` — Rejects empty batches, enforces server ceilings, and supports explicit `cooperative_async` (browser + Node) and CPU-parallel `worker_threads` (Node only via dynamic import).
- `src/gateway.js` & `src/client.js` — Localhost-first HTTP Proof Gateway (bind guard in constructor and `listen()`, explicit CORS allowlist, abortable `readJsonBody` preventing partial-body semaphore leaks, `/v1/index/coverage`, active `/v1/ready` probe, redacted errors) and independent-verifying typed client handling HTTP `422` mixed batches and `location.tx_evidence`.
- `examples/integrations/*.mjs` — Dry-run wallet, payment, exchange-deposit, and bridge-relayer examples using explicit fail-closed policies.
- `web/` — Zero-CDN, safe-DOM multi-view browser console with pre-read upload size limits, monotonic sequence guards, and immediate state clearing across Verify, State Proofs, Batch, and Gateway & Index views.
