# Witness — Two-Minute Offline Demo Walkthrough (`v0.4.0-rc.6`, Historical)

> **Version note:** This CLI walkthrough was authored at `v0.4.0-rc.6` (`92/92` tests at that time). The current published pre-release is `v0.4.0-rc.11` (`115/115` tests); live HTTPS demo recording details are in [DEMO_NARRATION_AND_SHOTLIST.md](DEMO_NARRATION_AND_SHOTLIST.md).

Every step runs **100% offline** using genuine QMS Testnet 2 cryptographic fixtures bundled in this repository. No Docker, node resync, wallets, or external requests are required.

## 1. Run Full Verification Suite & Strict Type Check (~30s)

```bash
npm ci
npm run build:web
npm run typecheck
npm test
```

Expected: `web/dist/witness.js` builds cleanly, `site/` builds deterministically, `tsc --noEmit` exits `0` under `strict: true`, and **92/92** tests pass (`80` core + `6` RC6 hardening + `6` wallet tests).

## 2. Verify a Genuine Finalized Transaction Offline (~15s)

```bash
node src/cli.js verify-tx vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json \
  --expected-tx-hash 0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5 \
  --expected-block-number 186
```

Verifies pinned `genesis.ssz` key, hybrid **ML-DSA-44 + Ed25519 (`zip215: false`)**, SSZ execution binding (`gindex 972` / `966`), Prague 21-field EVM header, and transaction/receipt MPT inclusion proofs.

## 3. Verify Genuine Finalized EIP-1186 Contract, Storage & Bytecode State Proof (~15s)

```bash
node src/cli.js verify-state vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json \
  --expected-address 0x00000000219ab540356cbb839cbe05303d7705fa \
  --expected-block-hash 0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942 \
  --expected-block-number 5468 \
  --expected-storage 0x0000000000000000000000000000000000000000000000000000000000000022=0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b \
  --expected-storage 0x0000000000000000000000000000000000000000000000000000000000000000=0x0 \
  --require-bytecode --strict
```

Confirm `"verification_scope": "complete_requested_state"`, `"bytecode_verified": true`, `"historical_only": true`, and `"implies_current_head": false`.

## 4. Export a Portable State Evidence Pack (~10s)

```bash
node src/cli.js export-state-pack vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json \
  --out-dir ./demo-state-pack --require-bytecode
```

Inspect `demo-state-pack/REPORT.md`, `COMMANDS.txt`, and `SHA256SUMS.txt`.

## 5. Run Dry-Run Payment, Wallet, Exchange & Bridge Examples (~15s)

```bash
node examples/integrations/wallet-verify.mjs
node examples/integrations/payment-backend.mjs
node examples/integrations/exchange-deposit.mjs
node examples/integrations/bridge-relayer.mjs
```

Demonstrates fail-closed behavior: valid finality on block `#186` alone does **not** authorize crediting funds without a matching canonical ERC-20 `Transfer` event and durable replay registration.

## 6. Inspect NIST ACVP FIPS 204 ML-DSA-44 Evidence (~10s)

Open `docs/NIST_ACVP_FIPS204_EVIDENCE.json` (historical `v0.4.0-rc.5` evidence record): **25/25** `keyGen`, **60/60** applicable `sigGen`, and **30/30** applicable `sigVer` vectors (`115/115` total applicable vectors) passed against `@noble/post-quantum@0.8.1`. This is **not** FIPS certification.

## 7. Open the Zero-CDN Browser Console (~25s)

Use the standalone `site/` build via `npm run preview:site` (or double-click `preview-witness.bat` in the delivery folder) — bound strictly to `127.0.0.1` with automatic free port:

- **Proof Seal Homepage (`/`):** Auto-shows orange `READY` seal; click **Try block 186**, test **Alter one byte** / **Restore proof**, enter an optional expected hash, and test watch-only wallet comparison with `0xd83a953b8af73e9198e58f23f0ca46c0a8d87dff`.
- **Advanced Console (`/console/index.html`):** Verify & Tamper Lab (7 tamper buttons), State Proofs (all 3 genuine `#5468` proofs without global `Buffer`), Batch Verifier (4/4 genuine, 2/4 mixed), hardened opt-in Gateway & Index, and SDK/CLI Docs.
