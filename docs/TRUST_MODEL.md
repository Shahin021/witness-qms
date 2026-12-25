# Trust Model & Known Limitations (`v0.4.0-rc.11`)

## Current Trust Model (QMS Testnet 2 `bundle-2`)

- **Single Authorized CFT Finalizer:** QMS Testnet 2 finality currently relies on one authorized hybrid finalizer key pinned in `genesis.ssz` (offset `524468`, SHA-256 `8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`). It is **not** trustless BFT quorum finality.
- **Composite Signatures:** Pure external `ML-DSA-44` (empty context; prior RC5 run passed `115/115` applicable official NIST ACVP FIPS 204 vectors, which does **not** constitute FIPS certification) + strict `Ed25519` (`zip215: false`, compatible with all genuine Testnet 2 vectors). Casimir's upstream Ed25519 verifier semantics (ZIP-215 vs RFC 8032) are not formally documented.
- **Domain Separation Limit:** Identical domains with reused keys cannot be distinguished without additional authenticated protocol rules.
- **Historical Proofs Only:** Offline verification authenticates committed historical evidence (`historical_only: true`, `implies_current_head: false`). It never establishes the current network head, and absence of a historical proof never implies lack of finality.

## Honest Verification Scope

- **Complete hybrid-finality verified:** `1724 → 1721`, `3983 → 3979`, `#186` (single genuine type `0x2` transaction, direct and via descendant `#187`), and finalized EIP-1186 state proofs at `#5468` (inclusion, exclusion, Deposit contract bytecode + storage slots).
- **Transaction/receipt trie reconstruction only:** Genuine block `#155407` (`88` txs: `15` type `0x0`, `73` type `0x2`, `0` type `0x1`) reconstructs exact `transactionsRoot` and `receiptsRoot` without an attached Casimir finality bundle.
- **Specification-tested only:** EIP-2930 type `0x1` (`RC7-02`; no genuine `0x1` fixture in archive) and EIP-7702 type `0x4` (`RC4-06`, `RC4-07`, `RC5-04`; always reports `execution_verified: false`).
- **Event vs. Balance:** ERC-20 `Transfer` payment verification authenticates receipt logs and receipt-local log index (`balance_change_verified: false`, `evm_execution_reverified: false`). External ledgers must enforce atomic accounting constraints.
- **Unsupported / Blocked:** Blob type `0x3` (rejected by QMS), post-quantum user accounts, Afgjort BFT, validator key rotation, and public RPC `eth_getProof(finalized)` (error `4444`).
- **Safe Export Sanitization:** All export paths (`home`, `console`, `evidence-pack`, `state-evidence-pack`, `cli`) apply strict schema-based allowlisting to strip unknown fields, credentials, tokens, and private URLs without altering authenticated proof bytes.
- **Provenance & Manifests:** RPC metadata (`from`, `gasUsed`, `effectiveGasPrice`, `logIndex`) is unverified provenance. `SHA256SUMS.txt` provides file integrity only, never blockchain finality.
- **External Audit:** No independent professional security audit or FIPS certification has been performed.
