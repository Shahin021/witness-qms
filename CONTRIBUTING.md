# Contributing to Witness

The `v0.4.0-rc.11` technical scope is currently **frozen** for QMS Builder Program Cohort II review. Please open an issue before proposing feature work, protocol redesigns, or cryptographic core changes.

## Bug Reports & Security Issues

- **Security vulnerabilities:** Follow [SECURITY.md](SECURITY.md) — never post exploits, secrets, or private wallet data publicly.
- **Non-security bugs:** Include Witness version, Node.js version, OS, reproduction steps, and expected vs. actual output.

## Local Verification Workflow

Every pull request must pass the full offline verification suite:

```bash
npm ci --prefer-offline --no-audit --no-fund
npm run verify:manifests
npm run typecheck
npm run build:site
npm test
```

## Rules for Changes

- **Fail closed:** Never repair, filter, or silently coerce invalid proof fields.
- **No invented specs or fixtures:** Label synthetic/spec-tested vectors clearly as `SYNTHETIC` and never claim them as genuine QMS Testnet 2 captures.
- **Zero remote runtime dependencies in the browser:** Keep `site/` offline-capable with zero CDN fetches.
- **Read-only wallets:** Do not add signing, transfers, automatic network switching, or private key access.
- **Clean privacy:** Never commit `.env`, `jwt.hex`, private keys, personal Windows/POSIX paths, or private wallet addresses.
- **Schema versions:** Do not bump evidence schema constants (`0.4.0-rc.5`) solely to match a release tag.
- **Determinism:** Rebuild `site/` twice and verify byte-for-byte identical `site/seal.js` and `site/console/dist/witness.js`.
