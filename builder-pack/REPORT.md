# QMS Witness — Builder Evidence Pack Report

- **Pack Version:** `0.3.0-rc.2`
- **Status:** `verified_finalized_transaction` (`valid: true`)
- **Network:** `qms-testnet-2` (chain ID `19480`)
- **Protocol / Trust Model:** `qms-cft-hybrid` / `cft_single_authorized_finalizer`
- **Pinned Genesis SHA-256:** `a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1`
- **Pinned Hybrid Finalizer Key SHA-256:** `8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`
- **Finality Binding Mode:** `direct` (ancestry depth: `0`)
- **Verified Transaction Hash:** `0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5`
- **Verified Transaction Index / Type:** `0` / type `2`
- **Verified Execution Block:** `#186` (`0xa0d70fe3bd9c7a82411ec69f3054b72510c609c77c01a99ba9eb7f3ae794a9df`)
- **Verified Transactions Root:** `0xd8f16f618ee67cb1ffb03226eef07b0b7498773224ecc8a4c6797831f8a627a9`
- **Verified Receipts Root:** `0xc4941457eb13587c341a71c12f8e671268d543bc276c8a08c15d435e6984a751`
- **Verified Receipt Status / Execution Succeeded:** `1` / `true`
- **Verified Cumulative Gas Used:** `1235637`
- **Verified Logs Count:** `1`
- **Finalized Beacon Root / Height:** `0xf2478a3034d62674683772ed21d4168985bcc66e30b23f56b195e1a5674b3882` / `186`
- **Finalized Execution Block:** `#186` (`0xa0d70fe3bd9c7a82411ec69f3054b72510c609c77c01a99ba9eb7f3ae794a9df`)

## Reproducible Offline Verification Commands

Run from the **Witness project root directory** (for example `QMS-Witness-v0.3.0-rc.2/`):

```bash
node src/cli.js verify-tx builder-pack/evidence-bundle.json --expected-tx-hash 0x7e3b3c4761162f08cf1c45ccf428219f045b049442680693c2f0e05a126964c5 --expected-block-number 186
node src/cli.js verify-header builder-pack/evm-header.json
node src/cli.js verify-checkpoint builder-pack/checkpoint.json
```

To verify pack file integrity from inside `builder-pack/`:

```bash
cd builder-pack && sha256sum -c SHA256SUMS.txt
```

## Trust Assumptions & Explicit Limitations

- Current QMS Testnet 2 finality is **CFT single-finalizer hybrid** (ML-DSA-44 + Ed25519). It is **not** trustless BFT quorum finality.
- Key rotation is **unsupported** and explicitly rejected.
- Afgjort BFT is **unsupported** and explicitly rejected.
- A reverted transaction (`status: 0`) can still have a cryptographically valid inclusion proof.
- Informational RPC fields (`from`, `gasUsed`, `effectiveGasPrice`, `contractAddress`) are separated under `provenance.json` and are **not** claimed as authenticated.
- `SHA256SUMS.txt` provides file integrity only, **not** blockchain finality authentication.
