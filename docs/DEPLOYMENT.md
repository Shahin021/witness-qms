# Witness — Gateway Deployment & Security Guide (`v0.4.0-rc.11`)

> **Version note:** Originally authored at `v0.4.0-rc.5`; wire/evidence schema versions remain `0.4.0-rc.5`. Static frontend deployment is configured via `vercel.json`.

## Localhost Default & DoS Controls

The Proof Gateway binds to `127.0.0.1:8787` by default. Non-loopback binding requires both `allowNonLoopback: true` and a non-empty `WITNESS_API_KEY`, enforced at both construction and `listen()`.

- Upstream RPC/Casimir URLs are configured **only** administratively; caller URL overrides return `400 SSRF_BLOCKED`.
- Abortable request-body reading (`readJsonBody` with `AbortSignal`), `requestTimeout` / `headersTimeout`, client-disconnect listeners, and guaranteed single semaphore slot release protect against slow/partial-body slot exhaustion.
- Explicit `--allowed-origin` / `WITNESS_ALLOWED_ORIGINS` controls CORS with `Vary: Origin`.

```bash
export WITNESS_RPC_URL="http://127.0.0.1:18545"
export WITNESS_BEACON_URL="http://127.0.0.1:15052"
export WITNESS_INDEX_PATH="./data/witness-index.json"
export WITNESS_API_KEY="replace-with-strong-random-key"
export WITNESS_ALLOWED_ORIGINS="http://127.0.0.1:4173"

node src/cli.js serve --host 127.0.0.1 --port 8787
```

## Production Reverse-Proxy Requirements

- Terminate TLS 1.3 at Nginx/Caddy/load balancer; never expose plaintext HTTP publicly.
- Set `WITNESS_API_KEY` on all non-loopback deployments and configure explicit CORS allowlists.
- Clients must treat gateway responses as untrusted transport and verify locally using `WitnessGatewayClient({ independentVerify: true })` (default).
- Monitor `GET /v1/health`, `GET /v1/ready`, `GET /v1/index/coverage`, and `GET /v1/metrics?format=prometheus`.
- Note on finalized state proofs: local QMS Reth nodes require `--rpc.eth-proof-window=<N>` (e.g. `64`) to serve historical `eth_getProof(finalized)`.
- Note on external payment ledgers: `FilePaymentReplayStore` protects Witness-side uniqueness across restarts and local processes; external crediting databases must wrap credit application in their own atomic unique constraint.
