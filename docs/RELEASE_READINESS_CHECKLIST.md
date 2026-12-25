# Witness `v0.4.0-rc.9` — Owner Release Readiness Checklist

Complete these owner-controlled actions before making any public release or submitting to the QMS Builder Program:

## 1. Software License Selection (Required before public GitHub/npm)
- Currently: `"private": true`, `"license": "UNLICENSED"`.
- Pick one license (`MIT`, `Apache-2.0`, or `AGPL-3.0`), add the `LICENSE` file at repo root, and update `package.json` + `package-lock.json`.

## 2. Third-Party Asset & Brand Attribution Review
- Review `docs/THIRD_PARTY_INVENTORY.md` for all icons/marks under `home/marks/` (`qms.svg`, `ethereum.svg`, `ethjs.png`, `nodedotjs.svg`, `typescript.svg`, `reth.png`, `docker.svg`).
- Confirm trademark/logo usage terms before hosting publicly.

## 3. Real Browser Extension Wallet Smoke Test (`OWNER_REQUIRED`)
- Automated QA tested deterministic mock EIP-6963 providers only.
- Run `docs/OWNER_WALLET_SMOKE_CHECKLIST.md` with a disposable throwaway test address in MetaMask and/or Rabby.

## 4. GitHub Repository & CI Verification
- Keep repo private until license and brand review are complete.
- Verify `.github/workflows/ci.yml` passes on Node 24 (`npm ci`, `verify:manifests`, `typecheck`, double `build:site` determinism check, `npm test`).

## 5. Public Static Demo Hosting
- Upload the exact contents of `Witness-Static-Demo-v0.4.0-rc.9.zip` (root must contain `index.html`, `seal.js`, `marks/`, `console/`).
- Verify `/` and `/console/index.html` load with zero console errors, zero external requests, and working back-navigation (`../index.html`).

## 6. QMS Builder Program Submission
- Review `docs/BUILDER_APPLICATION_DRAFT.md`, confirm no sensitive/local info is included, and submit via https://qms.finance/builders-program (official channel).
- Attach or link the existing demo video (`witness-rc7-demo.webm`, clearly noted as recorded on `v0.4.0-rc.7`, not `v0.4.0-rc.9`) and static demo URL if ready.
