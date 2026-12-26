# Changelog

All notable changes to Witness are documented here. Wire/evidence schema version constants remain at `0.4.0-rc.5` independently of release candidate tags.

## `v0.4.0-rc.11` (Current Release Candidate)

- **Fail-closed `walletSession.sync()`:** Connectivity and inconclusive RPC failures (`4100`, `4900`, `4901`, timeouts, internal errors) now immediately clear the displayed address, green QMS status, and event listeners.
- **Fixed `finishChain()` vs. `sync()` race:** Unified monotonic `acctSeq` and `chainSeq` counters across events and validated `sync()` results so a delayed initial `eth_chainId` response (or late rejection) can never overwrite or wipe newer network state.
- **Tests:** Added `test/v040-rc11-wallet-patch.test.mjs` (`115/115` total passing).
- **Publication & live deployment (`2026-12-25`):** Licensed under **Apache-2.0** (`"private": true` preserved). Added public-ready `LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`, `.gitignore`, and static `vercel.json`. Published pre-release `v0.4.0-rc.11` (preserved at `80e7b74`), deployed live at `https://witness-qms.vercel.app/` (console at `/console/index.html`), and recorded owner-confirmed real MetaMask smoke tests passing on the deployed site (Rabby has not been separately verified).
- **Post-publication maintenance (`2026-12-26`):** Added explicit permanent redirects in `vercel.json` for `/console` and `/console/` -> `/console/index.html`; corrected ambiguous trust-anchor hash wording (`genesis.ssz` `a259d9f5…78b1` vs. authorized finalizer public key `8d9ce711…1cbc`); replaced stale license text in `web/index.html` and current docs with Apache-2.0; clarified proof generation vs. offline verification; and aligned wallet roadmap and Builder overview docs (no code, trust-anchor, crypto, or package version changes).

## `v0.4.0-rc.10`

- **Wallet lifecycle remediation:** Added passive EIP-6963 reload restoration (`eth_accounts` + `eth_chainId` only, matching `rdns`/`uuid`), manual disconnect suppression via minimal non-sensitive preference storage, immediate `accountsChanged` rendering with immutable snapshots, `sync()` on `focus`/`visibilitychange`, numeric and hex `chainChanged` normalization (still rejecting invalid values), `.off()`-only listener cleanup compatibility, and unmistakable wrong-network button styling.
- **Tests:** Added `test/v040-rc10-wallet-lifecycle.test.mjs` (`112/112` total passing) and headless Microsoft Edge CDP QA (`11/11` with EIP-6963 mocks).

## `v0.4.0-rc.9`

- **SDK patch:** `ProofCache.put()` and `ProofIndexer.indexTransactionEvidence()` now verify the frozen original input before sanitization (rejecting wrong `chain_id`, `network`, or `protocol`), then sanitize and re-verify before atomic admission.
- `verifyStateProofPackage()` now rejects mismatched `chain_id` and `network`.
- `generateStateEvidencePack()` forwards all documented `VerifyStateProofOptions`, including `strictStorageMatch` and `maxAncestryLength`.
- State proof cache snapshots now use `sanitizeStateProofPackage()`.
- **Tests:** `104/104` total passing.

## `v0.4.0-rc.8`

- Strict export sanitization across `http-utils.js`, evidence packs, CLI, home, and console: validated version/protocol/network/chain/trust fields, byte-derived tx/receipt types, removed free-text `warning`/`note`, and removed silent `.filter()` proof-array repair.
- **Tests:** `99/99` total passing.

## `v0.4.0-rc.7`

- Fixed stale proof resurrection and tamper restoration across expected-hash edits.
- Strict `HASH_MISMATCH` classification distinct from forged finality.
- Added spec-based EIP-2930 (`0x1`) coverage test (`RC7-02`).

## `v0.4.0-rc.6`

- Introduced Witness Proof Seal homepage (`home/`), read-only EIP-6963/EIP-1193 wallet comparison, offline watch-only mode, Advanced Developer Console refinements, and deterministic pure-Node release packaging.
- **Tests:** `92/92` total passing.

## `v0.4.0-rc.5` and earlier

- Established pinned `genesis.ssz` authorization, pure external `ML-DSA-44` + strict `Ed25519` (`zip215: false`) finality verification, SSZ execution binding (`gindex 972`, `966`), Prague 21-field EVM header verification, transaction/receipt MPT proofs (`#186`, `#155407`), EIP-1186 finalized state proofs (`#5468`), `ProofCache v2`, `ProofIndexer v2`, Proof Gateway API (OpenAPI 3.1), payment SDK, and prior NIST ACVP FIPS 204 test run (`115/115` applicable vectors; not FIPS certification).
