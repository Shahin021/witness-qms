# Owner Wallet Smoke Checklist — Real Extensions (`OWNER_REQUIRED`)

> **Status:** `OWNER_REQUIRED`. Automated QA tests **only** deterministic EIP-6963 mock providers and the no-extension fallback. No disposable MetaMask/Rabby extension profile is present in the automated test environment, so mock tests are **not** claimed as real extension tests.

## Safety Rules Before Starting

- Use a **throwaway / test** public address only (never main funds).
- Witness must **never** request a signature (`personal_sign`, `eth_signTypedData`), transaction (`eth_sendTransaction`), token approval, seed phrase, private key, or automatic network switch (`wallet_switchEthereumChain`).
- Only `eth_requestAccounts` (after explicit click) and `eth_chainId` are permitted.

## Checklist

1. **No auto-connect:** Open Witness via `preview-witness.bat` (`http://127.0.0.1:<port>/`). Confirm MetaMask/Rabby popup does **not** appear automatically.
2. **Provider discovery & dedup:** Click **Connect wallet**. Confirm installed wallet(s) appear cleanly without duplicates or broken icons.
3. **Cancel / Reject:** Click your wallet, then reject/cancel in the extension popup. Confirm Witness stays disconnected and shows `"Connection cancelled in wallet."`
4. **Wrong network pause:** Approve read-only access on Ethereum Mainnet (`0x1`). Confirm `"Wrong network · Select QMS Testnet 2 (19480 / 0x4c18) in your wallet. Address comparison paused."`
5. **Account & network switch:** Manually switch to QMS Testnet 2 (`19480` / `0x4c18`), verify sample Tx `#186`, switch accounts, and confirm comparison updates immediately.
6. **Invalid proof clears match:** Alter one byte (or import malformed JSON) and confirm the previous wallet match banner disappears immediately.
7. **Local disconnect & revoke:** Click **Disconnect locally** in Witness and confirm the address disappears; optionally revoke site permissions inside the wallet extension.
8. **Watch-only check:** Enter `0xd83a953b8af73e9198e58f23f0ca46c0a8d87dff` offline and confirm sender match on verified Tx `#186`.
