# Witness — Independent Verification Infrastructure for QMS (`v0.4.0-rc.11`)

Witness independently verifies **QMS Testnet 2** transactions, receipts, and end-of-block EIP-1186 state proofs against QMS post-quantum hybrid finality (**ML-DSA-44 + Ed25519**), entirely offline in Node.js or a browser — under a pinned trust anchor, without trusting an RPC provider's self-reported `finalized` tag.

> **Status:** Technical release candidate `v0.4.0-rc.11` (published pre-release for QMS Builder Program Cohort II review).
> **Live Demo:** [https://witness-qms.vercel.app/](https://witness-qms.vercel.app/) ([Advanced Console](https://witness-qms.vercel.app/console/index.html))
> **Release:** [`v0.4.0-rc.11`](https://github.com/Shahin021/witness-qms/releases/tag/v0.4.0-rc.11) (tag preserved at `80e7b74`)
> **License:** [Apache-2.0](LICENSE) (`"private": true` in `package.json` to prevent accidental npm publication)
> **Schema Version Note:** Wire/evidence schema constants (`TX_EVIDENCE_VERSION`, `STATE_PROOF_VERSION`, `EQUIVOCATION_EVIDENCE_VERSION`, `BUILDER_PACK_VERSION`, `GATEWAY_VERSION`, `PAYMENT_SDK_VERSION`) remain at `0.4.0-rc.5` independently of the `0.4.0-rc.11` release label.

## Why Witness Matters for QMS

Public Ethereum JSON-RPC endpoints return headers, transactions, receipts, and a self-reported `finalized` tag, **not** raw QMS hybrid finality signatures or SSZ inclusion branches. Today, wallets, payment processors, exchanges, relayers, and auditors must either trust an RPC operator or run their own Casimir + Reth node pair.

Witness closes that gap by providing portable, self-verifying evidence packages and a zero-CDN verifier that runs locally in Node.js and the browser:

- **For wallets & users:** Read-only EIP-6963 / EIP-1193 address comparison (plus offline watch-only mode) against verified transaction senders and outer destinations.
- **For payment backends & exchanges:** Strict, fail-closed transaction/receipt finality checks with optional replay protection examples.
- **For bridges, relayers & auditors:** Portable finality bundles, Merkle-Patricia proofs, and finalized EIP-1186 state/bytecode/storage verification.
- **For QMS Testnet 2:** Demonstrates independent verification of QMS's hybrid **ML-DSA-44 + Ed25519** finality without requiring RPC trust.

## Proof Generation vs. Verification

Generating new QMS hybrid finality proofs currently requires access to the relevant Casimir and Reth node data, either directly or through a proof provider. Once a proof has been produced, Witness can verify it locally without running a full node or trusting an RPC provider's finality assertion.

- **Proof generation:** Collects raw Casimir finality bundles, SSZ inclusion branches, EVM headers, and transaction/receipt or EIP-1186 proofs from node data (public Ethereum JSON-RPC alone does not expose all required hybrid finality evidence).
- **Proof distribution:** Portable JSON evidence packages can be relayed, archived, or served via the optional local Proof Gateway without granting signing authority or trust.
- **Offline proof verification:** Witness independently validates the trust anchor, hybrid signature, SSZ binding, header, and Merkle proofs locally in Node.js or a zero-CDN browser.
- **Historical finality vs. current chain head:** A valid proof authenticates committed historical finality (`historical_only: true`, `implies_current_head: false`); it does not establish the latest network head or imply trustless BFT quorum finality.

## Architecture

```mermaid
flowchart LR
    A["Pinned genesis.ssz\n(Single CFT Finalizer Key)"] --> B["Hybrid Signature\nML-DSA-44 + Ed25519 (strict)"]
    B --> C["SSZ Execution Binding\ngindex 972 & 966 (depth 9)"]
    C --> D["EVM Header\nPrague 21-field RLP / Keccak-256"]
    D --> E["Ancestry Chain\nDirect or Bounded Descendants"]
    E --> F["Tx & Receipt MPT Proofs\n+ EIP-1186 End-of-Block State"]
```

## Quick Start (Offline, Zero External Requests)

Requires **Node.js 24+** (uses native `node:test`).

```bash
npm ci --prefer-offline --no-audit --no-fund
npm run verify:manifests
npm run typecheck
npm run build:site
npm test
```

- **Live Demo (HTTPS):** Open [https://witness-qms.vercel.app/](https://witness-qms.vercel.app/) directly in your browser. The Advanced Console is served at [https://witness-qms.vercel.app/console/index.html](https://witness-qms.vercel.app/console/index.html) (`/console` and `/console/` redirect permanently to `/console/index.html`).
- **Demo Video:** `witness-qms-v0.4.0-rc.11-live-demo.webm` (`57.8 s`, silent WebM recorded directly on the live HTTPS deployment; see [docs/DEMO_NARRATION_AND_SHOTLIST.md](docs/DEMO_NARRATION_AND_SHOTLIST.md)).
- **Local preview:** `npm run preview:site` (serves `site/` strictly on `127.0.0.1` with an ephemeral port).
  - `site/index.html` — **Witness Proof Seal** homepage (hash-derived seal, optional expected tx hash binding, Alter/Restore tamper toggle, read-only EIP-6963 / EIP-1193 wallet lifecycle with passive reload restore and focus sync, offline watch-only mode, sanitized export).
  - `site/console/index.html` — **Advanced Developer Console** (Verify & Tamper Lab, State Proofs, Batch Verifier, opt-in Local Gateway & Index, SDK & CLI Docs).
- **Portable packaging:** `npm run package:release` updates SHA-256 manifests and builds `QMS-Witness-v0.4.0-rc.11.zip` and `Witness-Static-Demo-v0.4.0-rc.11.zip` with pure Node.js.

## CLI Examples (Offline)

### 1. Transaction & Receipt Finality (`#186`)

```bash
node src/cli.js verify-tx vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json \
  --expected-tx-hash 0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5 \
  --expected-block-number 186
```

### 2. Descendant Ancestry Finality (`#186` via `#187`)

```bash
node src/cli.js verify-tx vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json \
  --expected-tx-hash 0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5 \
  --expected-block-number 186
```

### 3. Finalized EIP-1186 Contract State, Bytecode & Storage Proof (`#5468`)

```bash
node src/cli.js verify-state vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json \
  --expected-address 0x00000000219ab540356cbb839cbe05303d7705fa \
  --expected-block-hash 0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942 \
  --expected-block-number 5468 \
  --require-bytecode --strict
```

### 4. ERC-20 Payment Check with Replay Protection (Dry-Run)

```bash
node examples/integrations/payment-backend.mjs
# Or via CLI with your own policy.json and replay.json:
node src/cli.js verify-payment tx-evidence.json --policy policy.json --replay-store replay.json
```

## SDK Examples

```js
import fs from 'node:fs';
import { verifyTransactionFinalityStrict } from 'qms-witness';
import { verifyStateProofStrict } from 'qms-witness/state-proof';

// Verify a genuine historical tx evidence package strictly offline
const txPkg = JSON.parse(fs.readFileSync('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json', 'utf8'));
const txResult = await verifyTransactionFinalityStrict(
  txPkg,
  '0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5'
);
console.log(txResult.valid, txResult.verified_block_number, txResult.finality_mode);

// Verify a finalized EIP-1186 state proof strictly offline
const statePkg = JSON.parse(fs.readFileSync('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json', 'utf8'));
const stateResult = await verifyStateProofStrict(statePkg, {
  expectedAddress: '0x00000000219ab540356cbb839cbe05303d7705fa',
  expectedBlockNumber: 5468,
  requireBytecode: true,
});
console.log(stateResult.valid, stateResult.verified_block_number);
```

Additional dry-run integration examples live in [examples/integrations/](examples/integrations/):
- `wallet-verify.mjs`
- `payment-backend.mjs`
- `exchange-deposit.mjs`
- `bridge-relayer.mjs`

## Genuine QMS Evidence vs. Specification-Tested Coverage

| Evidence / Feature | Coverage Type | Details |
|---|---|---|
| Finality bundles (`1724 → 1721`, `3983 → 3979`) | Genuine QMS Testnet 2 | Complete hybrid finality + SSZ binding + header verification |
| Transaction & receipt (`#186`, type `0x2`) | Genuine QMS Testnet 2 | Verified directly and via descendant ancestry (`#187`) |
| Finalized EIP-1186 state proofs (`#5468`) | Genuine QMS Testnet 2 | Account inclusion, exclusion, and Deposit contract bytecode + storage slots (captured from local QMS Reth `2.11.0`, `--rpc.eth-proof-window=64`) |
| Block trie reconstruction (`#155407`) | Genuine execution data only | `88` txs (`15` type `0x0`, `73` type `0x2`, `0` type `0x1`); verifies `transactionsRoot` & `receiptsRoot` without an attached Casimir finality bundle |
| EIP-2930 (`0x1`) | Specification-tested only | Verified via `RC7-02`; no genuine `0x1` fixture in archive |
| EIP-7702 (`0x4`) | Specification-tested only | Verified via `RC4-06`, `RC4-07`, `RC5-04`; always reports `execution_verified: false` |
| Blob (`0x3`) | Unsupported | Rejected by QMS Testnet 2 (`-32003`); fails closed |

## Reproducible Verification (`v0.4.0-rc.11`)

- **Strict TypeScript check:** `npm run typecheck` (`0` errors)
- **Full regression suite:** `npm test` (`115/115` passing — core, RC2–RC11 hardening, export security, wallet lifecycle)
- **Deterministic double build:** `npm run build:site` produces identical SHA-256 digests for `site/seal.js` and `site/console/dist/witness.js` (unchanged from RC9/RC10)
- **Manifest verification:** `npm run verify:manifests` (`root` and `builder-pack`)
- **Browser wallet testing note:** Automated wallet checks and headless Microsoft Edge CDP QA use deterministic EIP-6963 mock providers. **Separately, on `2026-12-25`, the repository owner confirmed completing the real MetaMask smoke tests successfully on `https://witness-qms.vercel.app/`.** (Rabby has not been separately verified.)

## Trust Assumptions & Explicit Limitations

Witness verifies evidence **independently of the RPC provider**, under its pinned trust anchor. It does **not** claim:

- **Trustless BFT quorum finality** — On QMS Testnet 2, Witness pins the authorized finalizer public key (`SHA-256: 8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`), extracted from the pinned `genesis.ssz` file (`SHA-256: a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1`). This single authorized CFT finalizer is distinct from hybrid signature verification and execution block binding, and is **not** trustless BFT quorum finality.
- **Post-quantum user accounts** — Testnet 2 user accounts use standard secp256k1.
- **Current head freshness** — Historical proofs are `historical_only: true` (`implies_current_head: false`); reverted transactions (`status: 0`) can still be finalized.
- **Live proof availability via public RPC** — Public `eth_getProof(finalized)` returns error `4444`; local archive Reth with `--rpc.eth-proof-window=64` is required to capture finalized state proofs.
- **Production, FIPS, or external audit certification** — Prior RC5 NIST ACVP FIPS 204 test runs (`115/115` applicable vectors, [docs/NIST_ACVP_FIPS204_EVIDENCE.json](docs/NIST_ACVP_FIPS204_EVIDENCE.json)) do **not** constitute FIPS certification, and no independent external security audit has been performed.
- **Afgjort BFT or key rotation** — Both await official protocol specifications and conformance vectors.
- **Verified customer adoption or official QMS endorsement/partnership.**

## Security Reporting

Please review [SECURITY.md](SECURITY.md) before reporting vulnerabilities. Never open public issues with exploits, private keys, or credentials.

## License & Third-Party Notices

- **Project license:** Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)). `package.json` keeps `"private": true` separately to prevent accidental npm publication.
- **Third-party licenses & asset review:** See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [docs/THIRD_PARTY_INVENTORY.md](docs/THIRD_PARTY_INVENTORY.md). Note that four `@ethereumjs/*` runtime dependencies use **MPL-2.0**.

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Trust Model & Known Limitations](docs/TRUST_MODEL.md)
- [Security & Release Audit](docs/SECURITY_AUDIT.md)
- [RC11 Wallet Patch & RC10 Lifecycle Report](docs/RC10_WALLET_LIFECYCLE_REPORT.md)
- [RC9 SDK Patch Report](docs/RC9_SDK_PATCH_REPORT.md)
- [RC8 Export Security Report](docs/RC8_REMEDIATION_REPORT.md)
- [Remediation Matrix](docs/REMEDIATION_MATRIX.md)
- [Coverage Matrix](docs/COVERAGE_MATRIX.md)
- [Test Evidence](docs/TEST_EVIDENCE.txt)
- [Owner Wallet Smoke Checklist (MetaMask owner-confirmed)](docs/OWNER_WALLET_SMOKE_CHECKLIST.md)
- [Builder Program Project Overview](docs/BUILDER_APPLICATION_DRAFT.md)
- [Adoption & Usage Report](docs/ADOPTION.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
