# Witness v0.4.0-rc.10 — Wallet Lifecycle Audit & Remediation Report

**Historical RC10 Status:** `CONDITIONAL GO` at RC10 release (all reproduced wallet lifecycle defects fixed and verified via unit/DOM mocks and real Microsoft Edge headless QA with EIP-6963 mocks; at RC10 time real MetaMask/Rabby extension testing was `OWNER_REQUIRED`. See Section 6 for the subsequent post-deployment `v0.4.0-rc.11` update: owner-confirmed MetaMask PASS; Rabby not separately verified).

## 1. Reproduced Defects on Unmodified `v0.4.0-rc.9`

Baseline checks against unmodified `QMS-Witness-v0.4.0-rc.9/home/wallet.mjs` reproduced 6 defects (`repro-rc9-wallet.json`):

1. **No reload restoration (`R1`):** `mountWallet()` did not listen for `eip6963:announceProvider` until button click, stored no provider preference, and never called `eth_accounts` + `eth_chainId` passively on page load.
2. **In-place session mutation & pending-chain `accountsChanged` deferral (`R2`):** `walletSession()` mutated the same `session` object across renders and skipped rendering `accountsChanged` until `session.chain` existed.
3. **`eth_chainId` rejection after `chainChanged` wiped valid sessions (`R3`):** If `chainChanged` arrived while `eth_chainId` was in flight and `eth_chainId` subsequently rejected, the outer `catch` called `stop()` and cleared the session.
4. **`.off()`-only providers leaked listeners (`R4`):** Cleanup called only `provider.removeListener?.(...)`, leaking all 3 listeners on providers exposing `.off()` instead.
5. **No passive reconciliation for missed extension events (`R5`):** No `sync()` ran on `window.focus` or `document.visibilitychange`, leaving stale account/network state when an extension popup switched state without firing an event on the tab.
6. **Numeric `chainChanged` payloads destroyed sessions (`R6`):** Valid integer chain IDs (e.g., `1`, `19480`) emitted by wrappers/providers triggered `stop('Could not read the wallet network.')`.

## 2. Targeted Fixes Applied in `v0.4.0-rc.10`

Only wallet lifecycle files, version markers, and tests were modified. No cryptographic core (`src/`), `home/seal-source.js`, or `web/src/app.js` logic changed (`site/console/dist/witness.js` matches RC9 byte-for-byte: `d692cb27910c8608b5eb3ea8ae86d8e24381a4287a696a177b2b7519468b1fd6`).

- **`home/wallet.mjs`:**
  - Strict `normalizeChainId()` accepting EIP-1193 hex strings (`0x...`, case-insensitive, `> 0`) and safe positive integer numbers; rejects `'a'`, `0`, `'0x0'`, `null`, etc. and clears state immediately.
  - Immutable shallow snapshots `{ ...session }` emitted on every `render()`.
  - Immediate `accountsChanged` rendering (checksummed normalized to lowercase), clearing state on empty/invalid lists, never showing green (`ok`) until `chain === '19480'`.
  - Passive `restore()` using **only** `eth_accounts` and `eth_chainId` (never `eth_requestAccounts`), matching saved EIP-6963 `rdns` (or `uuid` / legacy fallback) across reloads.
  - Minimal non-sensitive `localStorage` preference (`qms_witness_wallet_pref_v1`): stores only `{ mode: 'authorized', providerId }` or `{ mode: 'disconnected' }` — **never** an address, chain, balance, or secret.
  - Manual disconnect writes `{ mode: 'disconnected' }`, preventing automatic reconnection on reload and blocking further RPC calls.
  - Passive `sync()` on `window.focus` / `document.visibilitychange` (active live non-manual sessions only), guarded by `epoch`, `syncSeq`, `acctEventSeq`, and `chainEventSeq` so stale async responses never overwrite newer live events.
  - Compatible listener cleanup calling `removeListener`, falling back to `off`.
  - Clear `data-status` states (`ok`, `wrong`, `pending`, `watch`, `''`), `aria-label`, and short wrong-net button label (`0x… · Wrong net`).
- **`home/index.html`:** Added `#walletButton[data-status=wrong]` orange inset ring (`#ff9157`) and `#walletButton[data-status=pending]` muted icon; updated footer marker to `RC10`.
- **`web/index.html`, `package.json`, `package-lock.json`:** Version bumped to `0.4.0-rc.10` (`private: true`, `license: UNLICENSED`).
- **`test/v040-rc10-wallet-lifecycle.test.mjs`:** Added 8 regression tests (`RC10-01` through `RC10-08`).

## 3. Read-Only Safety Guarantee

Only these EIP-1193 RPC methods can ever be called:
- `eth_requestAccounts` (exclusively on explicit user click)
- `eth_accounts` (passive reload restore & focus sync)
- `eth_chainId` (connect, passive restore & focus sync)

No signing (`personal_sign`, `eth_sign*`), transfers (`eth_send*`), automatic network switching (`wallet_switchEthereumChain`), permission prompts (`wallet_requestPermissions`), or private key access exist anywhere in Witness.

## 4. Verification Summary (Mock vs Real Browser vs Real Extensions)

| Layer | Result | Notes |
|---|---|---|
| TypeScript (`tsc --strict`) | **PASS** (`EXIT 0`) | `0` errors |
| Unit & DOM mock tests (`npm test`) | **PASS** (`112/112`) | `104` preserved baseline + `8` new RC10 tests (`2,302.75 ms`) |
| Deterministic double build (`build:site`) | **PASS** | `site/seal.js`: `7a355ed0…`, `witness.js`: `d692cb27…` (identical to RC9) |
| Real Microsoft Edge headless QA (CDP, **EIP-6963 mocks**) | **PASS** (`11/11`) | `0` console errors, `0` external requests, screenshots verified |
| **Real MetaMask / Rabby browser extensions** | **`OWNER_REQUIRED`** | **Not executed here.** Mock/CDP tests do **not** replace owner testing with a disposable test address via `OWNER_WALLET_SMOKE_CHECKLIST.md`. |

## 5. Preserved RC9 Baseline

- `QMS-Witness-v0.4.0-rc.9.zip` (`c4bfd769c2429b986524bb09b41bfd3176971cce9d6da2353ee2b6f3108569c5`) — untouched.
- `Witness-RC9-Final-Review.zip` (`feefa8f57b0356da29ac4c71d201a52a42ec4fcb04200b9e99991841055012a7`) — untouched.

## 6. Post-Deployment Owner Update (`v0.4.0-rc.11`, `2026-12-25`)

- Automated verification above reflects unit/DOM mocks and Edge headless CDP mock providers only.
- Separately, after deployment to `https://witness-qms.vercel.app/`, the repository owner confirmed completing real MetaMask browser extension smoke tests successfully (`owner-confirmed`). Rabby has not been separately verified.
