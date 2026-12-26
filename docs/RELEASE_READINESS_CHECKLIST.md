# Witness `v0.4.0-rc.11` — Release Readiness Status

Current status for the published `v0.4.0-rc.11` pre-release (originally authored as an RC9 pre-publication checklist):

## 1. Software License (Complete)
- Licensed under the **Apache License, Version 2.0** (see [LICENSE](../LICENSE)).
- `package.json` intentionally keeps `"private": true` separately from the open-source license to prevent accidental npm publication.
- Third-party dependency licenses and verbatim texts are preserved in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

## 2. Third-Party Asset & Brand Attribution Review (Ongoing / Nominative)
- Local static marks under `home/marks/` (`qms.svg`, `ethereum.svg`, `ethjs.png`, `nodedotjs.svg`, `typescript.svg`, `reth.png`, `docker.svg`) are inventoried in [THIRD_PARTY_INVENTORY.md](THIRD_PARTY_INVENTORY.md).
- No trademark ownership or explicit license grant is claimed; continue reviewing upstream trademark terms as needed.

## 3. Real Browser Extension Wallet Compatibility
- **Real MetaMask:** Owner-confirmed **PASSED** on `https://witness-qms.vercel.app/` (`2026-12-25`); see [OWNER_WALLET_SMOKE_CHECKLIST.md](OWNER_WALLET_SMOKE_CHECKLIST.md).
- **Automated mock-provider testing:** Separately verified via unit/DOM mocks and headless Microsoft Edge CDP QA.
- **Open follow-up:** Expand real browser-extension compatibility testing, including Rabby and additional wallet providers (Rabby has not been separately verified).

## 4. GitHub Repository & CI Verification (Complete)
- Public repository: https://github.com/Shahin021/witness-qms
- `.github/workflows/ci.yml` runs on Node 24 (`verify:manifests`, `npm ci`, `typecheck`, double `build:site` determinism check, `npm test`, post-build manifests).
- Original `v0.4.0-rc.11` tag (`80e7b74`) and release assets are preserved unchanged.

## 5. Live Static Demo Hosting (Complete)
- Production deployment: https://witness-qms.vercel.app/
- Advanced Console: https://witness-qms.vercel.app/console/index.html (`/console` and `/console/` redirect permanently to `/console/index.html`).
- Security headers and Content Security Policy are configured in `vercel.json`.

## 6. QMS Builder Program Status
- A QMS Builder Program Cohort II application was submitted separately. This repository makes no claim of acceptance, funding, partnership, or endorsement.
- The live `v0.4.0-rc.11` demo recording (`witness-qms-v0.4.0-rc.11-live-demo.webm`, see [DEMO_NARRATION_AND_SHOTLIST.md](DEMO_NARRATION_AND_SHOTLIST.md)) supersedes the earlier archival `v0.4.0-rc.7` offline video (`witness-rc7-demo.webm`).
