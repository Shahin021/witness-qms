# Witness `v0.4.0-rc.9` — Final SDK Release Patch Report

- **Release:** `Witness v0.4.0-rc.9` (`QMS-Witness-v0.4.0-rc.9.zip`)
- **Baseline:** `QMS-Witness-v0.4.0-rc.8.zip` (`SHA-256: 7e93375349402164e6e82110f3efe8f197eca1de046b309a28323784c299f5b4`)
- **License:** `UNLICENSED` (`"private": true`) pending owner selection
- **Verdict:** **`CONDITIONAL GO`** for QMS Builder Program Cohort II review & local/offline demonstration

## Fixed Reproduced Defects

1. **`ProofCache.put()` & `ProofIndexer.indexTransactionEvidence()` verify-before-sanitize (`RC9-01`, `RC9-02`):**
   - Both previously sanitized caller input before running cryptographic verification, allowing invalid `chain_id`, `network`, or `protocol` fields (and `evm_header` unknowns) to be stripped before validation.
   - `src/cache.js` (`ProofCache.put()`): synchronously clones and freezes the **original** input (TOCTOU safe), verifies the original **before** sanitization, checks `aliasKey`, sanitizes non-authenticated metadata only, and independently re-verifies the sanitized frozen snapshot before cache admission and atomic persistence (`fsyncSync` + rename). `importSnapshot()` now also re-verifies the sanitized snapshot before staging.
   - `src/indexer.js` (`ProofIndexer.indexTransactionEvidence()`): synchronously clones and freezes the **original** input before any `await`, verifies the original **before** sanitization, sanitizes non-authenticated metadata only, and independently re-verifies the sanitized frozen snapshot before atomic indexing/rollback and persistence.
   - `src/state-proof.js` (`verifyStateProofPackage()`): added explicit `chain_id` and `network` checks matching `src/tx-evidence.js` and `src/adapters/qms-cft-hybrid.js` so genuine state proofs with explicitly wrong `chain_id` or `network` fail closed before sanitization.

2. **`generateStateEvidencePack()` option forwarding (`RC9-03`):**
   - `src/state-evidence-pack.js` now forwards all documented `VerifyStateProofOptions` to `verifyStateProofStrict()`, adding `strictStorageMatch` and `maxAncestryLength`.
   - Regression-verified against genuine block `#5468` Deposit contract proof (2 storage slots): rejected with `unexpected_substituted_slot` when `strictStorageMatch: true` and only 1 slot is requested; accepted when `strictStorageMatch: false` or when both slots are required.
   - Verified `maxAncestryLength: 0` fails with `ancestry_chain_exceeds_limit:1>0` and `maxAncestryLength: 1` passes the length check.

3. **State proof cache snapshot sanitization (`RC9-04`):**
   - `src/cache.js`: replaced `structuredClone` fallback for `kind === 'state_proof'` with `sanitizeStateProofPackage(payload)`.
   - Verified fake secret sentinels in top-level and nested fields (`api_key`, `authorization`, `nested_secret`, credential-bearing `source`, `account_proof` extras, `storageProof` extras, `finality_bundle` extras) never appear in `exportSnapshot()` or on-disk saved cache files.

## Documentation & Metadata

- Bumped `package.json`, `package-lock.json`, `home/index.html`, `web/index.html`, and version assertions in `RC6`/`RC8`/`RC9` tests to `v0.4.0-rc.9` (`private: true`, `license: "UNLICENSED"`).
- Corrected remaining stale `RC7` / `0.4.0-rc.7` labels in `README.md`, `docs/BUILDER_APPLICATION_DRAFT.md`, `docs/COVERAGE_MATRIX.md`, `docs/RELEASE_READINESS_CHECKLIST.md`, `docs/REMEDIATION_MATRIX.md`, `docs/SECURITY_AUDIT.md`, `docs/TRUST_MODEL.md`, and `docs/DEMO_NARRATION_AND_SHOTLIST.md`.
- Kept wire/evidence schema constants (`0.4.0-rc.5`) and historical test IDs (`RC7-02`, etc.) unchanged.
- Kept the existing `105.0 s` demo video (`witness-rc7-demo.webm`, `SHA-256: bfaeb99be14ff2a1d7106f3021bf3a1d6636dfec3dd5a7e9026a66099bcbf80e`) clearly labeled as recorded on **`v0.4.0-rc.7`**, not `v0.4.0-rc.9`.

## Scope & Honest Boundaries

- No new features, no UI redesign, no Docker/node restarts or resync, no public deployment, no GitHub push, no npm publish, and no Builder submission.
- Browser QA from RC8 (Microsoft Edge 159) was not re-run in this SDK patch turn because no frontend logic or layout changed (only `RC9` / `v0.4.0-rc.9` labels and SDK backend modules).
- Real MetaMask/Rabby browser extension smoke tests remain `OWNER_REQUIRED`; license remains `UNLICENSED`; finality uses a single authorized CFT finalizer; no external audit or FIPS certification exists.
