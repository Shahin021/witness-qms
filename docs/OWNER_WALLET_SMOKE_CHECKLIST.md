# Owner Wallet Smoke Checklist — Real Extensions

> **Status:** **Owner-confirmed PASSED for MetaMask** on `https://witness-qms.vercel.app/` (`2026-12-25`). Rabby has not been separately verified.
> Automated QA tests **only** deterministic EIP-6963 mock providers and the no-extension fallback, so owner-confirmed real extension results are tracked separately from automated mock/CDP results.

## Completion Record

- **Date:** `2026-12-25`
- **Origin tested:** `https://witness-qms.vercel.app/` (`v0.4.0-rc.11`)
- **Reported by:** Repository owner (`owner-confirmed`, not independently replayed inside the automated headless environment)
- **Wallet tested:** Real MetaMask browser extension (passed)
- **Not separately verified:** Rabby and additional browser wallet extensions (future compatibility testing target)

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
