# Witness `v0.4.0-rc.8` — Export Security Remediation Report

- **Release:** `Witness v0.4.0-rc.8` (`QMS-Witness-v0.4.0-rc.8.zip`)
- **Baseline:** `QMS-Witness-v0.4.0-rc.7.zip` (`SHA-256: 8c5fb22753369be574a72c381fd96c2034868e9140470606c94f5a2dd33cf9a9`)
- **License:** `UNLICENSED` (`"private": true`) pending owner selection
- **Verdict:** **`CONDITIONAL GO`** for QMS Builder Program Cohort II review & local/offline demonstration (both confirmed RC7 export-security findings are demonstrably fixed and verified; real MetaMask/Rabby browser extension smoke tests remain `OWNER_REQUIRED`; finality uses a single authorized CFT finalizer; no external audit or FIPS certification)

## Finding 1 — Strict Nested Field Value Validation (`RC8-01`)

- **Affected fields:** `transaction.type`, `receipt.type`, `evidence_version`, `finality_bundle.bundle_version`, `checkpoint.trust_model`, `unverified_provenance.warning` (plus free-text `note`).
- **Root cause in RC7:** `src/http-utils.js` checked allowlisted key names only, allowing arbitrary string values (and in some nested positions, non-canonical values or free-text `warning`/`note`) to pass through sanitization.
- **RC8 fix:**
  - Enforced strict type and value allowlists in `src/http-utils.js` across `evidence_version` (`0.3.0-rc.1`, `0.3.0-rc.2`, `0.4.0-rc.5`), `bundle_version` (`0.2.0-rc.2`, `0.4.0-rc.5`), `checkpoint_version` (`0.3.0-rc.1`, `0.3.0-rc.2`), `state_proof_version` (`0.4.0-rc.4`, `0.4.0-rc.5`), `protocol` (`qms-cft-hybrid`), `network` (`qms-testnet-2`), `chain_id` (`19480`), `context_type` (`0`), `trust_model` (`cft_single_authorized_finalizer`), canonical uint64s, strict hex lengths, and origin-only URLs.
  - Derived `transaction.type` and `receipt.type` strictly from decoded authenticated bytes (`decodeSignedTransaction(raw).type` and `decodeReceipt(raw).type`) instead of trusting metadata. Spoofed numeric, string, or nested-object types never survive.
  - Removed free-text `warning` and `note` fields from `ALLOWED_PROVENANCE_KEYS`, keeping minimal structured safe provenance only (`collected_at_iso`, `execution_rpc`, `casimir_api`, `source`, `receipt_fetch_method`, `carrier_block_id_requested`, `rpc_tx_metadata`, `rpc_receipt_metadata`).
  - Prevented nested arbitrary objects/arrays from surviving in any scalar or metadata field without modifying authenticated proof bytes.
- **Verification:** `RC8-01` (primitive strings, nested objects, arrays with objects, spoofed numeric types, genuine historical version preservation) + real Edge browser QA (Home Export, Console Export Evidence, Console Builder Pack).

## Finding 2 — Prevent Sanitization From Repairing Invalid Proofs (`RC8-02`)

- **Affected scenarios (all 6 confirmed):**
  1. Non-string transaction MPT proof node
  2. Non-string receipt MPT proof node
  3. Non-array `ancestry_headers` (including `null`)
  4. Non-string `accountProof` node
  5. Non-object `storageProof` entry
  6. Non-string storage MPT proof node
- **Root cause in RC7:** `src/http-utils.js` used `.filter()` to silently drop malformed proof-array elements and non-object `storageProof` entries, and omitted non-array `ancestry_headers`. In addition, `generateBuilderEvidencePack()`, `generateStateEvidencePack()`, `home/seal-source.js`, and `web/src/app.js` sanitized evidence **before** running verification, allowing invalid inputs to be repaired into valid ones. `src/tx-evidence.js` and `src/state-proof.js` also coerced `ancestry_headers: null` via `?? []`.
- **RC8 fix:**
  - Removed all silent `.filter()` repair behavior from `src/http-utils.js`; `assertStrictHexProofArray()`, `sanitizeOptionalAncestryHeaders()`, and `storageProof` mapping throw fail-closed on any malformed structure or element.
  - Fixed `ancestry_headers` handling in `src/tx-evidence.js` and `src/state-proof.js` (`=== undefined ? [] : pkg.ancestry_headers`) so `null` is rejected fail-closed.
  - Updated `generateBuilderEvidencePack()` (`src/evidence-pack.js`), `generateStateEvidencePack()` (`src/state-evidence-pack.js`), Home export (`home/seal-source.js`), Console export (`web/src/app.js`), and CLI export paths (`src/cli.js`: `collect-state`, `collect-tx`, `discover-tx`, `extract`) to **verify original evidence FIRST, sanitize non-authenticated metadata only, and independently verify the sanitized result before export**.
  - Updated `test/v040-rc7-hardening.test.mjs` (`RC7-01`) to explicitly assert that pack generators reject invalid `evm_header` fields instead of repairing them before verification.
- **Verification:** `RC8-02` (all 6 scenarios across verifiers, sanitizers, `generateBuilderEvidencePack()`, and `generateStateEvidencePack()`) + real Edge browser QA rejecting malformed tx & state proofs on Home and Console.

## Recorded Demo Version Distinction

- The previously recorded `105.0 s` demo video (`witness-rc7-demo.webm`, `SHA-256: bfaeb99be14ff2a1d7106f3021bf3a1d6636dfec3dd5a7e9026a66099bcbf80e`) was recorded on **`v0.4.0-rc.7`**, **not** `v0.4.0-rc.8`.
- `v0.4.0-rc.8` makes **zero** visual redesign or workflow changes (only the version label string `RC8` / `v0.4.0-rc.8` and export-security patches).

## Honest Boundaries & Unchanged Items

- No cryptographic protocol changes; no website redesign; no new product features; no Docker/node restarts or resync; no Judiciary or previous-release edits; no public deployment, GitHub push, npm publish, or Builder submission.
- Real MetaMask/Rabby extension smoke testing remains **`OWNER_REQUIRED`**.
- Software license remains **`UNLICENSED`** pending owner selection.
