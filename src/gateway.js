import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ProofCache } from './cache.js';
import { ProofIndexer } from './indexer.js';
import { discoverTransactionProof } from './discovery.js';
import { verifyTransactionEvidence } from './tx-evidence.js';
import { verifyProofBundle } from './verifier.js';
import { verifyStateProofPackage } from './state-proof.js';
import { verifyBatch } from './batch.js';
import { generateBuilderEvidencePack } from './evidence-pack.js';
import { buildCheckpoint } from './checkpoint.js';
import { fetchJsonWithGuards, sanitizeEndpointUrl, sanitizeErrorMessage } from './http-utils.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_OPENAPI_PATH = path.resolve(__dirname, '..', 'openapi', 'witness-v1.openapi.json');

export const GATEWAY_VERSION = '0.4.0-rc.5';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

function assertBindHostAllowed(targetHost, allowNonLoopback, apiKey) {
  if (typeof targetHost !== 'string' || targetHost.trim() === '') {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Gateway bind host must be a non-empty string', null, 400);
  }
  const normalized = targetHost.trim().toLowerCase();
  if (!LOOPBACK_HOSTS.has(normalized)) {
    const hasKey = typeof apiKey === 'string' && apiKey.trim().length > 0;
    if (!allowNonLoopback || !hasKey) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_INPUT,
        'Non-loopback gateway binding requires explicit allowNonLoopback: true and a non-empty apiKey',
        null,
        400,
      );
    }
  }
  return targetHost.trim();
}

function redactSecretsInText(str) {
  return sanitizeErrorMessage(str, 1024);
}

function defaultLog(entry) {
  const safe = { ts: new Date().toISOString(), ...entry };
  if (safe.message) safe.message = redactSecretsInText(String(safe.message));
  if (safe.path) safe.path = redactSecretsInText(String(safe.path));
  process.stdout.write(JSON.stringify(safe) + '\n');
}

function validateAdminUpstreamUrl(rawUrl, label) {
  if (rawUrl === null || rawUrl === undefined || rawUrl === '') return null;
  let parsed;
  try {
    parsed = new URL(String(rawUrl));
  } catch {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, `Invalid administrative ${label} URL`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, `${label} URL must use http or https scheme`);
  }
  return parsed.toString();
}

function readJsonBody(req, maxBytes, signal = null) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const chunks = [];
    let total = 0;

    const cleanup = () => {
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      req.removeListener('close', onClose);
      signal?.removeEventListener?.('abort', onSignalAbort);
    };

    const fail = (err, destroyReq = false) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (destroyReq) {
        try {
          req.destroy();
        } catch {
          // ignore destroy error
        }
      }
      reject(err);
    };

    const onSignalAbort = () => {
      fail(new WitnessError(WITNESS_ERROR_CODES.UPSTREAM_TIMEOUT, 'Request body read aborted or timed out', null, 504), true);
    };

    const onAborted = () => {
      fail(new WitnessError(WITNESS_ERROR_CODES.REQUEST_ABORTED, 'Client aborted request body upload', null, 400), true);
    };

    const onClose = () => {
      if (!req.readableEnded) {
        fail(new WitnessError(WITNESS_ERROR_CODES.REQUEST_ABORTED, 'Client disconnected before completing request body', null, 400), false);
      }
    };

    const onError = () => {
      fail(new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Failed to read request body', null, 400), false);
    };

    const onData = (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        fail(new WitnessError(WITNESS_ERROR_CODES.PAYLOAD_TOO_LARGE, `Request body exceeds ${maxBytes} bytes`, null, 413), true);
        return;
      }
      chunks.push(chunk);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      if (chunks.length === 0) {
        resolve({});
        return;
      }
      try {
        const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Request body must be a JSON object', null, 400));
          return;
        }
        resolve(parsed);
      } catch {
        reject(new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Request body must be valid JSON', null, 400));
      }
    };

    if (signal?.aborted) {
      onSignalAbort();
      return;
    }

    const declared = req.headers['content-length'];
    if (declared !== undefined) {
      const n = Number(declared);
      if (Number.isFinite(n) && n > maxBytes) {
        fail(new WitnessError(WITNESS_ERROR_CODES.PAYLOAD_TOO_LARGE, `Request body exceeds ${maxBytes} bytes`, null, 413), true);
        return;
      }
    }

    signal?.addEventListener?.('abort', onSignalAbort, { once: true });
    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onClose);
  });
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  if (res.writableEnded || res.destroyed || res.headersSent) return false;
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
  return true;
}

function assertNoUpstreamUrlOverride(body) {
  if (!body || typeof body !== 'object') return;
  for (const forbidden of [
    'rpcUrl',
    'rpc_url',
    'beaconUrl',
    'beacon_url',
    'upstreamUrl',
    'upstream_url',
    'endpoint',
    'url',
  ]) {
    if (body[forbidden] !== undefined) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.SSRF_BLOCKED,
        `Request field '${forbidden}' is forbidden; upstream endpoints must be configured administratively on the gateway`,
        null,
        400,
      );
    }
  }
}

function parsePositiveIntCeiling(raw, defaultValue, ceiling, fieldName) {
  if (raw === undefined || raw === null) return Math.min(defaultValue, ceiling);
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw <= 0) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, `${fieldName} must be a positive integer`, null, 400);
  }
  return Math.min(raw, ceiling);
}

/**
 * Hardened locally runnable HTTP Proof Gateway (v0.4.0-rc.2).
 * Binds to 127.0.0.1 by default; non-loopback binding requires explicit
 * `allowNonLoopback: true` AND an `apiKey`.
 */
export function createProofGateway(options = {}) {
  const allowNonLoopback = Boolean(options.allowNonLoopback);
  const apiKey = options.apiKey ?? null;
  const host = assertBindHostAllowed(options.host ?? '127.0.0.1', allowNonLoopback, apiKey);
  const port = options.port ?? 0;

  const rpcUrl = validateAdminUpstreamUrl(options.rpcUrl, 'rpcUrl');
  const beaconUrl = validateAdminUpstreamUrl(options.beaconUrl, 'beaconUrl');
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const maxBodyBytes = options.maxBodyBytes ?? 10 * 1024 * 1024;
  const maxConcurrent = Number.isInteger(options.maxConcurrent) && options.maxConcurrent > 0 ? options.maxConcurrent : 16;
  const maxQueue = Number.isInteger(options.maxQueue) && options.maxQueue >= 0 ? options.maxQueue : 32;
  const maxBatchSize = Number.isInteger(options.maxBatchSize) && options.maxBatchSize > 0 ? options.maxBatchSize : 100;
  const maxBatchConcurrency =
    Number.isInteger(options.maxBatchConcurrency) && options.maxBatchConcurrency > 0 ? options.maxBatchConcurrency : 8;
  const maxAncestryLimit =
    Number.isInteger(options.maxAncestryLength) && options.maxAncestryLength > 0 ? options.maxAncestryLength : 64;
  const maxCarrierScanLimit =
    Number.isInteger(options.maxCarrierScan) && options.maxCarrierScan >= 0 ? options.maxCarrierScan : 32;
  const rateLimitPerMin = options.rateLimitPerMin ?? 120;
  const requestTimeoutMs = options.requestTimeoutMs ?? 15_000;
  const log = options.logger ?? (options.silent ? () => {} : defaultLog);
  const indexer = options.indexer ?? new ProofIndexer(options.indexerPath ? { filePath: options.indexerPath } : {});
  const cache = options.cache ?? new ProofCache(options.cacheOptions);
  const allowedOrigins = new Set(options.allowedOrigins ?? []);

  const startedAtMs = Date.now();
  let activeCount = 0;
  let peakActive = 0;
  const waitQueue = [];
  const jobs = new Map();
  const rateBuckets = new Map();

  const metrics = {
    requests_total: 0,
    requests_ok: 0,
    requests_error: 0,
    rate_limited_total: 0,
    queue_rejected_total: 0,
    ssrf_blocked_total: 0,
    timeouts_total: 0,
    upstream_errors_total: 0,
    verifications_total: 0,
    verifications_failed: 0,
    latencies_ms: [],
  };

  function acquireSlot(signal) {
    if (signal?.aborted) {
      return Promise.reject(
        new WitnessError(WITNESS_ERROR_CODES.REQUEST_ABORTED, 'Request aborted before acquiring slot', null, 504),
      );
    }
    if (activeCount < maxConcurrent) {
      activeCount += 1;
      if (activeCount > peakActive) peakActive = activeCount;
      return Promise.resolve();
    }
    if (waitQueue.length >= maxQueue) {
      return Promise.reject(
        new WitnessError(WITNESS_ERROR_CODES.QUEUE_FULL, 'Server queue capacity exceeded', null, 503),
      );
    }
    return new Promise((resolve, reject) => {
      let done = false;
      const entry = {
        resolve: () => {
          if (done) return;
          done = true;
          signal?.removeEventListener?.('abort', onAbort);
          resolve();
        },
      };
      const onAbort = () => {
        if (done) return;
        done = true;
        const idx = waitQueue.indexOf(entry);
        if (idx !== -1) waitQueue.splice(idx, 1);
        reject(new WitnessError(WITNESS_ERROR_CODES.UPSTREAM_TIMEOUT, 'Request aborted while queued', null, 504));
      };
      signal?.addEventListener?.('abort', onAbort, { once: true });
      waitQueue.push(entry);
    });
  }

  function releaseSlot() {
    if (waitQueue.length > 0) {
      const next = waitQueue.shift();
      next.resolve();
    } else {
      activeCount = Math.max(0, activeCount - 1);
    }
  }

  function recordLatency(ms) {
    metrics.latencies_ms.push(ms);
    if (metrics.latencies_ms.length > 500) metrics.latencies_ms.shift();
  }

  function percentile(arr, p) {
    if (arr.length === 0) return 0;
    const sorted = [...arr].sort((a, b) => a - b);
    const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
    return Number(sorted[idx].toFixed(2));
  }

  function checkRateLimit(ip) {
    const now = Date.now();
    const bucket = rateBuckets.get(ip) ?? { tokens: rateLimitPerMin, lastRefillMs: now };
    const elapsedMin = (now - bucket.lastRefillMs) / 60_000;
    bucket.tokens = Math.min(rateLimitPerMin, bucket.tokens + elapsedMin * rateLimitPerMin);
    bucket.lastRefillMs = now;
    if (bucket.tokens < 1) {
      rateBuckets.set(ip, bucket);
      return false;
    }
    bucket.tokens -= 1;
    rateBuckets.set(ip, bucket);
    return true;
  }

  function checkAuth(req, pathname) {
    if (!apiKey) return true;
    if (pathname === '/v1/health' || pathname === '/v1/ready' || pathname === '/v1/openapi.json') return true;
    const headerKey = req.headers['x-witness-api-key'];
    const authHeader = req.headers['authorization'];
    const bearer = typeof authHeader === 'string' && authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const candidate = typeof headerKey === 'string' ? headerKey.trim() : bearer;
    if (!candidate) return false;
    const a = Buffer.from(candidate);
    const b = Buffer.from(apiKey);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  async function probeReadiness(signal) {
    const result = {
      offline_ready: true,
      mode: rpcUrl || beaconUrl ? 'live_and_offline' : 'offline_only',
      upstreams_configured: {
        execution_rpc: Boolean(rpcUrl),
        casimir_api: Boolean(beaconUrl),
      },
      upstreams_reachable: {
        execution_rpc: null,
        casimir_api: null,
      },
      network_identity_verified: {
        execution_chain_id: null,
        matches_qms_testnet2: null,
      },
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    };

    const probeTimeout = Math.min(requestTimeoutMs, 3_000);
    if (rpcUrl) {
      try {
        const resp = await fetchJsonWithGuards(rpcUrl, {
          method: 'POST',
          body: { jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] },
          fetchImpl,
          timeoutMs: probeTimeout,
          maxRetries: 0,
          signal,
        });
        result.upstreams_reachable.execution_rpc = true;
        if (typeof resp?.result === 'string' && /^0x[0-9a-fA-F]+$/.test(resp.result)) {
          const cid = BigInt(resp.result).toString(10);
          result.network_identity_verified.execution_chain_id = cid;
          result.network_identity_verified.matches_qms_testnet2 =
            cid === String(QMS_TESTNET2_TRUST_ANCHOR.chainId);
        } else {
          result.network_identity_verified.matches_qms_testnet2 = false;
        }
      } catch {
        result.upstreams_reachable.execution_rpc = false;
        result.network_identity_verified.matches_qms_testnet2 = false;
      }
    }

    if (beaconUrl) {
      try {
        await fetchJsonWithGuards(`${beaconUrl.replace(/\/+$/, '')}/eth/v1/node/health`, {
          method: 'GET',
          fetchImpl,
          timeoutMs: probeTimeout,
          maxRetries: 0,
          signal,
        }).catch(async () => {
          // Fallback to finalized header endpoint for Casimir nodes that omit /node/health
          await fetchJsonWithGuards(`${beaconUrl.replace(/\/+$/, '')}/eth/v1/beacon/headers/finalized`, {
            method: 'GET',
            fetchImpl,
            timeoutMs: probeTimeout,
            maxRetries: 0,
            signal,
          });
        });
        result.upstreams_reachable.casimir_api = true;
      } catch {
        result.upstreams_reachable.casimir_api = false;
      }
    }

    const rpcOk = !rpcUrl || (result.upstreams_reachable.execution_rpc === true && result.network_identity_verified.matches_qms_testnet2 === true);
    const beaconOk = !beaconUrl || result.upstreams_reachable.casimir_api === true;
    result.ready = result.offline_ready && rpcOk && beaconOk;
    return result;
  }

  function getSnapshotMetrics() {
    const mem = process.memoryUsage();
    return {
      version: GATEWAY_VERSION,
      uptime_seconds: Number(((Date.now() - startedAtMs) / 1000).toFixed(2)),
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      upstreams: {
        execution_rpc: rpcUrl ? sanitizeEndpointUrl(rpcUrl) : null,
        casimir_api: beaconUrl ? sanitizeEndpointUrl(beaconUrl) : null,
      },
      limits: {
        max_concurrent: maxConcurrent,
        max_queue: maxQueue,
        max_batch_size: maxBatchSize,
        max_batch_concurrency: maxBatchConcurrency,
        max_body_bytes: maxBodyBytes,
        request_timeout_ms: requestTimeoutMs,
      },
      queue: {
        active: activeCount,
        queued: waitQueue.length,
        peak_active: peakActive,
        max_concurrent: maxConcurrent,
        max_queue: maxQueue,
      },
      counters: {
        requests_total: metrics.requests_total,
        requests_ok: metrics.requests_ok,
        requests_error: metrics.requests_error,
        rate_limited_total: metrics.rate_limited_total,
        queue_rejected_total: metrics.queue_rejected_total,
        ssrf_blocked_total: metrics.ssrf_blocked_total,
        timeouts_total: metrics.timeouts_total,
        upstream_errors_total: metrics.upstream_errors_total,
        verifications_total: metrics.verifications_total,
        verifications_failed: metrics.verifications_failed,
      },
      latency_ms: {
        p50: percentile(metrics.latencies_ms, 50),
        p95: percentile(metrics.latencies_ms, 95),
        samples: metrics.latencies_ms.length,
      },
      memory: {
        rss_bytes: mem.rss,
        heap_used_bytes: mem.heapUsed,
        heap_total_bytes: mem.heapTotal,
      },
      indexer: indexer.stats(),
      cache: cache.stats(),
      jobs_count: jobs.size,
    };
  }

  function toPrometheus(snap) {
    return [
      '# HELP witness_uptime_seconds Gateway uptime in seconds',
      '# TYPE witness_uptime_seconds gauge',
      `witness_uptime_seconds ${snap.uptime_seconds}`,
      '# HELP witness_requests_total Total HTTP requests handled',
      '# TYPE witness_requests_total counter',
      `witness_requests_total ${snap.counters.requests_total}`,
      '# HELP witness_verifications_total Total cryptographic verifications run',
      '# TYPE witness_verifications_total counter',
      `witness_verifications_total ${snap.counters.verifications_total}`,
      '# HELP witness_verifications_failed Total failed verifications',
      '# TYPE witness_verifications_failed counter',
      `witness_verifications_failed ${snap.counters.verifications_failed}`,
      '# HELP witness_upstream_errors_total Total sanitized upstream errors',
      '# TYPE witness_upstream_errors_total counter',
      `witness_upstream_errors_total ${snap.counters.upstream_errors_total}`,
      '# HELP witness_queue_active Current active requests',
      '# TYPE witness_queue_active gauge',
      `witness_queue_active ${snap.queue.active}`,
      '# HELP witness_queue_queued Current queued requests',
      '# TYPE witness_queue_queued gauge',
      `witness_queue_queued ${snap.queue.queued}`,
      '# HELP witness_indexer_blocks Indexed verified finalized blocks',
      '# TYPE witness_indexer_blocks gauge',
      `witness_indexer_blocks ${snap.indexer.indexed_blocks}`,
      '# HELP witness_cache_bytes Cache memory utilization in bytes',
      '# TYPE witness_cache_bytes gauge',
      `witness_cache_bytes ${snap.cache.total_bytes}`,
      '# HELP witness_latency_p95_ms Request p95 latency in milliseconds',
      '# TYPE witness_latency_p95_ms gauge',
      `witness_latency_p95_ms ${snap.latency_ms.p95}`,
      '',
    ].join('\n');
  }

  const server = http.createServer(async (req, res) => {
    const reqStart = performance.now();
    metrics.requests_total += 1;

    const reqOrigin = req.headers.origin;
    const corsHeaders =
      reqOrigin && allowedOrigins.has(reqOrigin)
        ? {
            'Access-Control-Allow-Origin': reqOrigin,
            'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Witness-API-Key',
            'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
            Vary: 'Origin',
          }
        : reqOrigin
          ? { Vary: 'Origin' }
          : {};

    if (req.method === 'OPTIONS') {
      res.writeHead(204, corsHeaders);
      res.end();
      return;
    }

    let urlObj;
    try {
      const safeHost = typeof req.headers.host === 'string' && /^[A-Za-z0-9.\-:\[\]]+$/.test(req.headers.host)
        ? req.headers.host
        : '127.0.0.1';
      urlObj = new URL(req.url ?? '/', `http://${safeHost}`);
    } catch {
      metrics.requests_error += 1;
      sendJson(res, 400, { error: WITNESS_ERROR_CODES.INVALID_INPUT, message: 'Malformed request URL or Host header' }, corsHeaders);
      return;
    }
    const pathname = urlObj.pathname;
    const ip = req.socket?.remoteAddress ?? 'unknown';

    if (!checkRateLimit(ip)) {
      metrics.rate_limited_total += 1;
      metrics.requests_error += 1;
      sendJson(res, 429, { error: WITNESS_ERROR_CODES.RATE_LIMITED, message: 'Rate limit exceeded' }, corsHeaders);
      return;
    }

    if (!checkAuth(req, pathname)) {
      metrics.requests_error += 1;
      sendJson(res, 401, { error: WITNESS_ERROR_CODES.UNAUTHORIZED, message: 'Valid API key required' }, corsHeaders);
      return;
    }

    const ac = new AbortController();
    let timedOut = false;
    const timeoutHandle = setTimeout(() => {
      timedOut = true;
      metrics.timeouts_total += 1;
      ac.abort();
      sendJson(res, 504, { error: WITNESS_ERROR_CODES.UPSTREAM_TIMEOUT, message: 'Request timed out' }, corsHeaders);
    }, requestTimeoutMs);

    const onClientClose = () => {
      if (!res.writableEnded) ac.abort();
    };
    res.on('close', onClientClose);
    req.on('aborted', onClientClose);

    let slotAcquired = false;
    try {
      await acquireSlot(ac.signal);
      slotAcquired = true;

      if (ac.signal.aborted) {
        return;
      }

      // GET /v1/health
      if (req.method === 'GET' && pathname === '/v1/health') {
        metrics.requests_ok += 1;
        sendJson(res, 200, {
          status: 'ok',
          version: GATEWAY_VERSION,
          uptime_seconds: Number(((Date.now() - startedAtMs) / 1000).toFixed(2)),
        }, corsHeaders);
        return;
      }

      // GET /v1/ready
      if (req.method === 'GET' && pathname === '/v1/ready') {
        const readiness = await probeReadiness(ac.signal);
        metrics.requests_ok += 1;
        sendJson(res, readiness.ready ? 200 : 503, readiness, corsHeaders);
        return;
      }

      // GET /v1/metrics
      if (req.method === 'GET' && pathname === '/v1/metrics') {
        const snap = getSnapshotMetrics();
        metrics.requests_ok += 1;
        if (urlObj.searchParams.get('format') === 'prometheus') {
          if (!res.writableEnded && !res.headersSent) {
            res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4', ...corsHeaders });
            res.end(toPrometheus(snap));
          }
        } else {
          sendJson(res, 200, snap, corsHeaders);
        }
        return;
      }

      // GET /v1/openapi.json
      if (req.method === 'GET' && pathname === '/v1/openapi.json') {
        if (fs.existsSync(DEFAULT_OPENAPI_PATH)) {
          const spec = fs.readFileSync(DEFAULT_OPENAPI_PATH, 'utf8');
          metrics.requests_ok += 1;
          if (!res.writableEnded && !res.headersSent) {
            res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...corsHeaders });
            res.end(spec);
          }
          return;
        }
        throw new WitnessError(WITNESS_ERROR_CODES.NOT_FOUND, 'OpenAPI spec not found', null, 404);
      }

      // GET /v1/cache/stats
      if (req.method === 'GET' && pathname === '/v1/cache/stats') {
        metrics.requests_ok += 1;
        sendJson(res, 200, cache.stats(), corsHeaders);
        return;
      }

      // GET /v1/index/coverage
      if (req.method === 'GET' && pathname === '/v1/index/coverage') {
        metrics.requests_ok += 1;
        sendJson(res, 200, indexer.getCoverage(), corsHeaders);
        return;
      }

      // GET /v1/index/search
      if (req.method === 'GET' && pathname === '/v1/index/search') {
        const query = urlObj.searchParams.get('q') ?? '';
        const limitRaw = urlObj.searchParams.get('limit');
        let limit = 50;
        if (limitRaw !== null) {
          const parsed = Number(limitRaw);
          if (!Number.isInteger(parsed) || parsed < 1) {
            throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'limit must be a positive integer', null, 400);
          }
          limit = Math.min(parsed, 200);
        }
        metrics.requests_ok += 1;
        sendJson(res, 200, {
          ...indexer.search({ query, limit }),
          historical_only: true,
          implies_current_head: false,
        }, corsHeaders);
        return;
      }

      // GET /v1/finality/checkpoint
      if (req.method === 'GET' && pathname === '/v1/finality/checkpoint') {
        const latest = indexer.getLatestRecord();
        if (!latest) {
          throw new WitnessError(WITNESS_ERROR_CODES.NOT_FOUND, 'No verified checkpoint indexed yet', null, 404);
        }
        const cp = buildCheckpoint(latest.finality_bundle);
        metrics.requests_ok += 1;
        sendJson(res, 200, {
          checkpoint: cp,
          historical_cached: true,
          implies_current_head: false,
          note: 'Clients MUST independently verify this checkpoint against the pinned genesis anchor.',
        }, corsHeaders);
        return;
      }

      // GET /v1/tx/:txHash
      if (req.method === 'GET' && pathname.startsWith('/v1/tx/')) {
        const txHash = pathname.slice('/v1/tx/'.length);
        if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'txHash must be a 32-byte 0x hex string', null, 400);
        }
        const cached = cache.getByAlias('tx_evidence', txHash.toLowerCase());
        if (cached) {
          metrics.requests_ok += 1;
          sendJson(res, 200, { found: true, source: 'cache', ...cached }, corsHeaders);
          return;
        }
        const loc = indexer.findByTransactionHash(txHash);
        if (loc) {
          metrics.requests_ok += 1;
          sendJson(res, 200, { found: true, source: 'index', location: loc, historical_cached: true, implies_current_head: false }, corsHeaders);
          return;
        }
        throw new WitnessError(WITNESS_ERROR_CODES.NOT_FOUND, 'Transaction evidence not found in cache or index', null, 404);
      }

      // GET /v1/jobs/:jobId
      if (req.method === 'GET' && pathname.startsWith('/v1/jobs/')) {
        const jobId = pathname.slice('/v1/jobs/'.length);
        const job = jobs.get(jobId);
        if (!job) throw new WitnessError(WITNESS_ERROR_CODES.NOT_FOUND, 'Job not found', null, 404);
        metrics.requests_ok += 1;
        sendJson(res, 200, job, corsHeaders);
        return;
      }

      // POST /v1/tx/discover
      if (req.method === 'POST' && pathname === '/v1/tx/discover') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (typeof body.txHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(body.txHash)) {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'txHash must be a 32-byte 0x hex string', null, 400);
        }
        const maxAncestryLength = parsePositiveIntCeiling(body.maxAncestryLength, maxAncestryLimit, maxAncestryLimit, 'maxAncestryLength');
        const maxCarrierScan = body.maxCarrierScan !== undefined
          ? parsePositiveIntCeiling(body.maxCarrierScan, maxCarrierScanLimit, maxCarrierScanLimit, 'maxCarrierScan')
          : maxCarrierScanLimit;

        const jobId = crypto.randomUUID();
        let discovered;
        try {
          discovered = await discoverTransactionProof({
            txHash: body.txHash,
            rpcUrl,
            beaconUrl,
            cache,
            indexer,
            carrierBlockId: body.carrierBlockId ?? null,
            ...(body.expectedBlockNumber !== undefined ? { expectedBlockNumber: body.expectedBlockNumber } : {}),
            maxAncestryLength,
            maxCarrierScan,
            fetchImpl,
            timeoutMs: requestTimeoutMs,
            signal: ac.signal,
          });
        } catch (err) {
          metrics.upstream_errors_total += 1;
          if (timedOut || ac.signal.aborted) {
            throw new WitnessError(WITNESS_ERROR_CODES.UPSTREAM_TIMEOUT, 'Upstream discovery timed out or was cancelled', null, 504);
          }
          throw new WitnessError(
            WITNESS_ERROR_CODES.UPSTREAM_ERROR,
            'Upstream discovery failed; raw upstream error details were redacted',
            null,
            502,
          );
        }

        // Defense in depth: redact any URL, path, credential, or token in reason before returning
        if (typeof discovered.reason === 'string') {
          discovered.reason = redactSecretsInText(discovered.reason);
        }

        if (discovered.status === 'discovered' && discovered.package && !discovered.historical_cached) {
          try {
            await cache.put({
              kind: 'tx_evidence',
              payload: discovered.package,
              expectedTxHash: discovered.tx_hash,
              aliasKey: discovered.tx_hash.toLowerCase(),
              metadata: { block_number: discovered.verification.verified_block_number },
            });
          } catch {
            // Cache refusal must not turn an unverified package into discovered
            discovered.status = 'invalid';
            discovered.valid = false;
            discovered.package = null;
          }
        }
        jobs.set(jobId, {
          job_id: jobId,
          status: discovered.status,
          tx_hash: discovered.tx_hash,
          updated_at_iso: new Date().toISOString(),
        });
        if (jobs.size > 500) jobs.delete(jobs.keys().next().value);
        metrics.requests_ok += 1;
        const httpStatus =
          discovered.status === 'discovered' ? 200 : discovered.status === 'invalid' ? 422 : 202;
        sendJson(res, httpStatus, { job_id: jobId, ...discovered }, corsHeaders);
        return;
      }

      // POST /v1/tx/verify
      if (req.method === 'POST' && pathname === '/v1/tx/verify') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (!body.evidence || typeof body.expectedTxHash !== 'string' || body.expectedTxHash.trim() === '') {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'evidence and non-empty expectedTxHash are required', null, 400);
        }
        if (body.expectedBlockNumber !== undefined && (body.expectedBlockNumber === null || body.expectedBlockNumber === '')) {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'expectedBlockNumber cannot be empty or null when supplied', null, 400);
        }
        metrics.verifications_total += 1;
        const result = await verifyTransactionEvidence(body.evidence, {
          expectedTxHash: body.expectedTxHash,
          requireExpectedTxHash: true,
          ...(body.expectedBlockNumber !== undefined ? { expectedBlockNumber: body.expectedBlockNumber } : {}),
        });
        if (!result.valid) metrics.verifications_failed += 1;
        metrics.requests_ok += 1;
        sendJson(res, result.valid ? 200 : 422, { ...result, independently_verifiable: true }, corsHeaders);
        return;
      }

      // POST /v1/finality/verify
      if (req.method === 'POST' && pathname === '/v1/finality/verify') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (!body.bundle) throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'bundle is required', null, 400);

        const opts = {
          requireExecutionBinding: body.requireExecutionBinding !== undefined ? Boolean(body.requireExecutionBinding) : true,
        };
        if (Object.prototype.hasOwnProperty.call(body, 'expectedExecutionBlockHash')) {
          if (typeof body.expectedExecutionBlockHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(body.expectedExecutionBlockHash)) {
            throw new WitnessError(
              WITNESS_ERROR_CODES.INVALID_INPUT,
              'expectedExecutionBlockHash must be a valid 32-byte 0x hex string when supplied',
              null,
              400,
            );
          }
          opts.expectedExecutionBlockHash = body.expectedExecutionBlockHash;
        }
        if (Object.prototype.hasOwnProperty.call(body, 'expectedExecutionBlockNumber')) {
          if (body.expectedExecutionBlockNumber === null || body.expectedExecutionBlockNumber === '') {
            throw new WitnessError(
              WITNESS_ERROR_CODES.INVALID_INPUT,
              'expectedExecutionBlockNumber cannot be empty or null when supplied',
              null,
              400,
            );
          }
          opts.expectedExecutionBlockNumber = body.expectedExecutionBlockNumber;
        }

        metrics.verifications_total += 1;
        const result = verifyProofBundle(body.bundle, opts);
        if (!result.valid) metrics.verifications_failed += 1;
        metrics.requests_ok += 1;
        sendJson(res, result.valid ? 200 : 422, { ...result, independently_verifiable: true }, corsHeaders);
        return;
      }

      // POST /v1/state/verify
      if (req.method === 'POST' && pathname === '/v1/state/verify') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (!body.evidence) throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'evidence is required', null, 400);
        metrics.verifications_total += 1;
        const result = await verifyStateProofPackage(body.evidence, {
          ...(body.expectedAddress !== undefined ? { expectedAddress: body.expectedAddress } : {}),
          ...(body.expectedBlockHash !== undefined ? { expectedBlockHash: body.expectedBlockHash } : {}),
          ...(body.expectedBlockNumber !== undefined ? { expectedBlockNumber: body.expectedBlockNumber } : {}),
          ...(body.expectedStorageSlots !== undefined ? { expectedStorageSlots: body.expectedStorageSlots } : {}),
          ...(body.requiredStorageKeys !== undefined ? { requiredStorageKeys: body.requiredStorageKeys } : {}),
          ...(body.requireBytecode !== undefined ? { requireBytecode: body.requireBytecode } : {}),
          ...(body.minFinalizedHeight !== undefined ? { minFinalizedHeight: body.minFinalizedHeight } : {}),
        });
        if (!result.valid) metrics.verifications_failed += 1;
        metrics.requests_ok += 1;
        sendJson(res, result.valid ? 200 : 422, { ...result, independently_verifiable: true }, corsHeaders);
        return;
      }

      // POST /v1/batch/verify
      if (req.method === 'POST' && pathname === '/v1/batch/verify') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (!Array.isArray(body.items) || body.items.length === 0) {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'items must be a non-empty array', null, 400);
        }
        // Admin ceiling is IMMUTABLE; caller can only request a smaller maxBatchSize
        const effectiveMaxBatch = parsePositiveIntCeiling(body.maxBatchSize, maxBatchSize, maxBatchSize, 'maxBatchSize');
        if (body.items.length > effectiveMaxBatch) {
          throw new WitnessError(
            WITNESS_ERROR_CODES.BATCH_LIMIT_EXCEEDED,
            `Batch size ${body.items.length} exceeds server ceiling (${effectiveMaxBatch})`,
            null,
            400,
          );
        }
        const effectiveConcurrency = parsePositiveIntCeiling(
          body.concurrency,
          Math.min(4, maxBatchConcurrency),
          maxBatchConcurrency,
          'concurrency',
        );
        const effectiveTimeout = parsePositiveIntCeiling(body.itemTimeoutMs, 10_000, requestTimeoutMs, 'itemTimeoutMs');

        metrics.verifications_total += body.items.length;
        const batchRes = await verifyBatch(body.items, {
          concurrency: effectiveConcurrency,
          maxBatchSize: effectiveMaxBatch,
          itemTimeoutMs: effectiveTimeout,
          signal: ac.signal,
        });
        metrics.verifications_failed += batchRes.failed;
        metrics.requests_ok += 1;
        sendJson(res, batchRes.all_valid ? 200 : 422, batchRes, corsHeaders);
        return;
      }

      // POST /v1/pack/export
      if (req.method === 'POST' && pathname === '/v1/pack/export') {
        const body = await readJsonBody(req, maxBodyBytes, ac.signal);
        assertNoUpstreamUrlOverride(body);
        if (!body.evidence) throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'evidence is required', null, 400);
        const pack = await generateBuilderEvidencePack(body.evidence, body.expectedTxHash ?? null);
        metrics.requests_ok += 1;
        sendJson(res, 200, pack, corsHeaders);
        return;
      }

      throw new WitnessError(WITNESS_ERROR_CODES.NOT_FOUND, `Endpoint not found: ${req.method} ${pathname}`, null, 404);
    } catch (err) {
      metrics.requests_error += 1;
      if (err instanceof WitnessError) {
        if (err.code === WITNESS_ERROR_CODES.SSRF_BLOCKED) metrics.ssrf_blocked_total += 1;
        if (err.code === WITNESS_ERROR_CODES.QUEUE_FULL) metrics.queue_rejected_total += 1;
        sendJson(res, err.httpStatus, err.toJSON(), corsHeaders);
      } else {
        sendJson(res, 500, { error: 'INTERNAL_ERROR', message: 'Internal gateway error' }, corsHeaders);
      }
      log({ level: 'warn', method: req.method, path: pathname, error: err?.code ?? 'INTERNAL_ERROR' });
    } finally {
      res.removeListener('close', onClientClose);
      req.removeListener('aborted', onClientClose);
      clearTimeout(timeoutHandle);
      if (slotAcquired) {
        slotAcquired = false;
        releaseSlot();
      }
      recordLatency(performance.now() - reqStart);
    }
  });

  server.requestTimeout = requestTimeoutMs + 1000;
  server.headersTimeout = Math.min(requestTimeoutMs + 2000, 30_000);
  server.keepAliveTimeout = 5_000;

  return {
    server,
    indexer,
    cache,
    getMetrics: getSnapshotMetrics,
    async listen(listenPort = port, listenHost = host) {
      const validatedHost = assertBindHostAllowed(listenHost, allowNonLoopback, apiKey);
      await new Promise((resolve, reject) => {
        const onError = (err) => {
          server.removeListener('listening', onListening);
          reject(err);
        };
        const onListening = () => {
          server.removeListener('error', onError);
          resolve();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(listenPort, validatedHost);
      });
      const addr = server.address();
      return {
        host: addr.address,
        port: addr.port,
        url: `http://${addr.address}:${addr.port}`,
      };
    },
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
