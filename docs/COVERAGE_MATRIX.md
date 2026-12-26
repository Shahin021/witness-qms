# Witness `v0.4.0-rc.11` — Coverage Matrix (A / B / C / D)

## A. Genuinely Verified (Live QMS Testnet 2 Cryptographic Fixtures)

| Capability | File(s) | Exact Verified Evidence |
|---|---|---|
| Hybrid finality (`ML-DSA-44 + Ed25519` + SSZ gindex `972`/`966`) | `src/verifier.js`, `src/ssz.js`, `src/adapters/qms-cft-hybrid.js` | Genuine Casimir `bundle-2` fixtures: `1724 → 1721`, `3983 → 3979`, `186`, `187`, `5471 → 5468`. Strict Ed25519 (`zip215: false`). Prior RC5 NIST ACVP FIPS 204 record: `115/115` applicable ML-DSA-44 vectors (not FIPS certification). |
| EVM header RLP + Keccak-256 (Prague 21-field) | `src/evm/header.js` | Genuine blocks `186`, `187`, `1721`, `3979`, `5468`, and `155407`. |
| **Complete hybrid-finality verified transaction (`#186`, type `0x2`)** | `src/tx-evidence.js`, `vectors/tx-evidence/` | Single genuine type `0x2` transaction verified end-to-end (hybrid signature + SSZ binding + header + tx/receipt MPT), both directly (`#186`) and via descendant ancestry (`#187`, depth `1`). |
| **Transaction & receipt trie reconstruction (`#155407`: `0x0`, `0x2`)** | `src/evm/transaction.js`, `src/evm/receipt.js`, `src/evm/mpt.js` | Reconstructs exact `transactionsRoot` and `receiptsRoot` across all `88` genuine txs/receipts (`15` type `0x0`, `73` type `0x2`, `0` type `0x1`). **Note:** trie reconstruction only; no Casimir finality bundle attached to `#155407`. |
| **Finalized EIP-1186 account inclusion proof (`#5468`)** | `src/state-proof.js`, `vectors/state-proofs/qms_testnet2_genuine_state_inclusion_5468.json` | Local QMS Reth `2.11.0` (`--rpc.eth-proof-window=64`) bound to Casimir `#5468`. Fee recipient `0x0000...0101`, `balance: 70586032199333001037114 wei`, `nonce: 0`, 4 MPT nodes. Verified without global `Buffer`. |
| **Finalized EIP-1186 account exclusion proof (`#5468`)** | `src/state-proof.js`, `vectors/state-proofs/qms_testnet2_genuine_state_exclusion_5468.json` | Absent address `0x0000...beef` proven absent at finalized `#5468` (2 MPT nodes). |
| **Finalized EIP-1186 contract bytecode + storage proof (`#5468`)** | `src/state-proof.js`, `vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json` | Deposit contract `0x00000000219ab540356cbb839cbe05303d7705fa` at finalized `#5468`: 6,358-byte bytecode hash (`0x6c029a23...666`), non-zero slot `0x22` (`0xf5a5fd42...fb4b`), excluded slot `0x00` (`0x0`). |
| Strict export sanitization (`RC7-01`) | `src/http-utils.js`, `src/evidence-pack.js`, `src/state-evidence-pack.js`, `src/cli.js`, `home/`, `web/` | Strict schema allowlisting strips fake top-level and nested secret sentinels without mutating authenticated proof bytes; sanitized outputs independently re-verify. |
| Browser Proof Seal & Advanced Console | `home/`, `web/`, `site/` | Verified in real Microsoft Edge (offline, zero external requests) including stale-proof clearing, tamper persistence, strict `HASH_MISMATCH`, import/cancel safety, responsive viewports `320`–`1440`. |

## B. Specification-Tested / Synthetic

| Capability | File(s) | Honest Status |
|---|---|---|
| **EIP-2930 type `0x1` AccessList tx & receipt** | `src/evm/transaction.js`, `src/evm/receipt.js`, `test/v040-rc7-hardening.test.mjs` | **No genuine type `0x1` fixture exists in the archive.** Verified via specification-based regression test (`RC7-02`): canonical `0x01` serialization, decoding, hash, accessList preservation, receipt encoding/decoding, and MPT inclusion. |
| **EIP-7702 type `0x4` SetCode tx & receipt** | `src/evm/transaction.js`, `src/evm/receipt.js`, `src/tx-evidence.js` | Verified against synthetic spec vectors (`RC4-06`, `RC4-07`, `RC5-04`), including mixed `0x0`/`0x2`/`0x4` block trie reconstruction. Always reports `execution_verified: false`. No live type-4 tx found. |
| Read-only EIP-6963 / EIP-1193 wallet & watch mode | `home/wallet.mjs`, `home/wallet.test.mjs` | Automated tests verify deterministic mock providers (dedup, reject, pending race, locked wallet, wrong chain, account/network switch, local disconnect, watch match/non-match, invalid proof clearing). Real MetaMask smoke tests on `https://witness-qms.vercel.app/` were owner-confirmed PASSED (`2026-12-25`); Rabby has not been separately verified. |
| Content-addressed Proof Cache (`witness-cache-v2`) | `src/cache.js` | TOCTOU-safe synchronous snapshot + freeze, `fsync` atomic persistence, corruption rejection. |
| Persistent Resumable Proof Indexer (`witness-index-v2`) | `src/indexer.js` | Cascade retention, persisted `untrusted_hint` schema, `fsync` rollback, `getCoverage()`. |
| Automatic Proof Discovery & Local Gateway (OpenAPI 3.1) | `src/discovery.js`, `src/gateway.js`, `src/client.js` | Abortable body parsing, HTTP `422` mixed-batch client derivation, `location.tx_evidence` verification, `/v1/index/coverage`, CORS allowlist, redacted errors. |
| Portable Equivocation Evidence & ERC-20 Payment SDK | `src/equivocation.js`, `src/payment.js` | Pinned-anchor equivocation verifier (synthetic isolated as `genuine_qms_incident: false`); 3-stage ERC-20 `Transfer` policy + cross-process replay store. |

## C. Unsupported by QMS

| Capability | Reason | Witness Behavior |
|---|---|---|
| Blob transactions (`0x3` / EIP-4844) | Official QMS docs confirm QMS Testnet rejects type-3 with `-32003 transaction type not supported`. | Rejected fail-closed (`unsupported_transaction_type:3` / `unsupported_receipt_type:3`). |
| Post-quantum user accounts | Official QMS docs state Testnet accounts use standard Ethereum secp256k1 signatures. | Not claimed as PQ account security. |

## D. Blocked Pending Official Specifications or Data Availability

| Item | Precise Blocker | Required to Unblock |
|---|---|---|
| Public RPC `eth_getProof` on `finalized` | `https://rpc.testnet.qms.finance` (dRPC) returns `code: 4444` on `finalized`. | QMS / dRPC enabling `--rpc.eth-proof-window` (e.g. `64`) on public nodes. |
| Genuine live `0x1` & `0x4` transaction fixtures | No `0x1` tx in archive (`#155407` has `15×0x0`, `73×0x2`; `#186` is `0x2`); no live `0x4` tx found in bounded scans. | Genuine finalized type-1 / type-4 transaction hashes on QMS Testnet 2. |
| Afgjort BFT finality & validator key rotation | Official specs, SSZ wire formats, quorum/stake rules, and conformance vectors are unpublished. | Authoritative specifications listed in [AFGJORT_AND_KEY_ROTATION_READINESS.md](AFGJORT_AND_KEY_ROTATION_READINESS.md). |
| Additional real browser extension testing | Automated environment has no disposable extension profile. | Real MetaMask smoke tests on `https://witness-qms.vercel.app/`: **owner-confirmed PASSED (`2026-12-25`)**. Rabby and additional wallet providers have not been separately verified. See [OWNER_WALLET_SMOKE_CHECKLIST.md](OWNER_WALLET_SMOKE_CHECKLIST.md). |
| External security audit | No independent professional audit performed. | Project is licensed under **Apache-2.0** (`private: true`); third-party security audit remains future work. |
