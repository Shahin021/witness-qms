# Witness Demo Narration & Shot List (Live `v0.4.0-rc.11` Recording)

## Primary Recording (`v0.4.0-rc.11` Live HTTPS Deployment)

- **File:** `witness-qms-v0.4.0-rc.11-live-demo.webm`
- **Source URL:** `https://witness-qms.vercel.app/` (Proof Seal) and `https://witness-qms.vercel.app/console/index.html` (Advanced Console)
- **Format:** Silent WebM (`57.76 s`, `6,996,447` bytes)
- **SHA-256:** `14e436404030896f08ab67698f69f55a9d6afd8d4ca943938fa30837bc5a1ced`
- **Recorded:** `2026-12-25` (real browser session against the deployed production HTTPS site; no mocks or synthetic edits)

| Approx. Time | Scene | Verified Visual Action | Suggested Voiceover |
|---|---|---|---|
| `00:00–00:06` | Proof Seal Ready | `https://witness-qms.vercel.app/` in `Ready to verify` state with the Witness Proof Seal and read-only `Connect wallet` control. | "Witness independently verifies QMS Testnet 2 transactions, receipts, and finalized state proofs directly in your browser under a pinned genesis trust anchor." |
| `00:06–00:13` | Verify Genuine `#186` | Click **Try block 186 ↗**; seal turns green (`Transaction finalized`, `33.2 ms` local browser compute). | "Clicking Try block 186 runs ML-DSA-44 plus Ed25519 hybrid finality, SSZ binding, header, transaction, and receipt verification entirely locally." |
| `00:13–00:20` | Tamper Rejection | Click **Alter one byte**; seal turns dark X (`Altered proof rejected`, `7.1 ms`, export disabled). | "Flipping a single byte fails closed immediately and disables export." |
| `00:20–00:26` | Restore Proof | Click **Restore proof**; seal returns to green (`Transaction finalized`, `6.7 ms`). | "Only explicitly restoring the proof returns the original verified state." |
| `00:26–00:33` | Advanced Console (`TX_FINALIZED`) | Follow **Advanced console ↗** to `/console/index.html`; genuine `#186` verifies cleanly (`35.9 ms`, `TX_FINALIZED`) with Tamper Lab visible. | "The Advanced Console exposes every cryptographic check, expectation source, and seven-vector Tamper Lab." |
| `00:33–00:40` | Finalized State Proofs (`#5468`) | Open **State Proofs** and run **Genuine #5468 Contract + Storage** (`16.2 ms`, `end_of_block_state`). | "Witness verifies genuine finalized EIP-1186 contract bytecode and storage proofs at block 5468, clearly marked historical only." |
| `00:40–00:46` | Batch Verifier (Genuine 4/4) | Open **Batch Verifier** and run **Run Genuine Fixture Batch (4 items)** (`4 valid, 0 invalid`). | "Bounded batch verification checks multiple proofs independently in the browser." |
| `00:46–00:58` | Batch Verifier (Mixed 2/4) | Run **Run Mixed Valid + Tampered Batch (4 items)** (`2 valid, 2 invalid`; failures isolated cleanly). | "Mixed batches reject tampered and mismatched items without hiding valid siblings." |

## Prior Archival Note

An earlier silent demo recording (`witness-rc7-demo.webm`, `105.0 s`, `SHA-256: bfaeb99be14ff2a1d7106f3021bf3a1d6636dfec3dd5a7e9026a66099bcbf80e`) was captured offline on `v0.4.0-rc.7` and is superseded by the live `v0.4.0-rc.11` recording above.
