import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { verifyProofBundle } from './verifier.js';
import { verifyCheckpoint } from './checkpoint.js';
import { verifyStateProofPackage } from './state-proof.js';
import { fetchJsonWithGuards, sanitizeErrorMessage } from './http-utils.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';

function classifyHttpError(err) {
  const status = err?.httpStatus ?? null;
  if (status === 404) return 'unavailable_proof';
  if (status === 400 || status === 401 || status === 403 || status === 413 || status === 429) return 'request_error';
  if (err?.message && /cancelled|aborted/i.test(err.message)) return 'cancelled';
  return 'transport_failure';
}

/**
 * Typed client for the local Witness v1 HTTP Proof Gateway (v0.4.0-rc.5).
 *
 * Security invariant:
 * When `independentVerify` is enabled (the default), authoritative verdicts
 * (`status`, `valid`, `verification`) are derived EXCLUSIVELY from local
 * cryptographic verification. Server claims are quarantined under
 * `untrusted_server_response` and NEVER accepted as finality proof.
 */
export class WitnessGatewayClient {
  constructor(baseUrl, options = {}) {
    if (!baseUrl || typeof baseUrl !== 'string') {
      throw new Error('Gateway baseUrl is required');
    }
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.apiKey = options.apiKey ?? null;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? 15_000;
    this.independentVerify = options.independentVerify !== false;
  }

  _headers() {
    return this.apiKey ? { 'X-Witness-API-Key': this.apiKey } : {};
  }

  async _get(route, extraOpts = {}) {
    return fetchJsonWithGuards(`${this.baseUrl}${route}`, {
      method: 'GET',
      headers: this._headers(),
      fetchImpl: this.fetchImpl,
      timeoutMs: this.timeoutMs,
      maxRetries: 1,
      ...extraOpts,
    });
  }

  async _post(route, body, extraOpts = {}) {
    return fetchJsonWithGuards(`${this.baseUrl}${route}`, {
      method: 'POST',
      body,
      headers: this._headers(),
      fetchImpl: this.fetchImpl,
      timeoutMs: this.timeoutMs,
      maxRetries: 0,
      ...extraOpts,
    });
  }

  health() {
    return this._get('/v1/health');
  }

  ready() {
    return this._get('/v1/ready');
  }

  metrics() {
    return this._get('/v1/metrics');
  }

  indexCoverage() {
    return this._get('/v1/index/coverage');
  }

  searchIndex(query = '', limit = 50) {
    return this._get(`/v1/index/search?q=${encodeURIComponent(query)}&limit=${encodeURIComponent(String(limit))}`);
  }

  cacheStats() {
    return this._get('/v1/cache/stats');
  }

  async latestCheckpoint() {
    const serverRes = await this._get('/v1/finality/checkpoint');
    if (!this.independentVerify) return serverRes;

    const cp = serverRes?.checkpoint;
    if (!cp) {
      return {
        valid: false,
        status: 'invalid',
        checkpoint: null,
        local_verification: null,
        errors: ['missing_checkpoint_in_gateway_response'],
        untrusted_server_response: { untrusted: true, historical_cached: serverRes?.historical_cached ?? null },
      };
    }
    const localCheck = verifyCheckpoint(cp);
    return {
      valid: localCheck.valid,
      status: localCheck.valid ? 'verified_checkpoint' : 'invalid',
      checkpoint: localCheck.valid ? cp : null,
      local_verification: localCheck,
      historical_cached: Boolean(serverRes?.historical_cached),
      implies_current_head: false,
      errors: localCheck.errors,
      untrusted_server_response: { untrusted: true, note: serverRes?.note ?? null },
    };
  }

  async getTx(txHash, { expectedBlockNumber, signal = null } = {}) {
    const serverRes = await this._get(`/v1/tx/${encodeURIComponent(txHash)}`, { signal });
    if (!this.independentVerify) return serverRes;

    // Complete evidence may arrive under serverRes.payload (cache) OR serverRes.location.tx_evidence (index)
    const candidateEvidence = serverRes?.payload ?? serverRes?.location?.tx_evidence ?? null;
    if (candidateEvidence && typeof candidateEvidence === 'object') {
      const txOpts = expectedBlockNumber !== undefined ? { expectedBlockNumber } : {};
      const localCheck = await verifyTransactionFinalityStrict(candidateEvidence, txHash, txOpts);
      return {
        found: true,
        valid: localCheck.valid,
        status: localCheck.valid ? 'verified_cached_tx' : 'invalid',
        failure_kind: localCheck.valid ? null : 'invalid_proof',
        source: serverRes.source ?? (serverRes.payload ? 'cache' : 'index'),
        payload: localCheck.valid ? candidateEvidence : null,
        local_verification: localCheck,
        historical_cached: true,
        implies_current_head: false,
        errors: localCheck.errors,
        untrusted_server_response: { untrusted: true, source: serverRes.source ?? null },
      };
    }

    // Location-only response carries NO cryptographic proof -> explicitly untrusted hint
    const safeHint = serverRes?.location && typeof serverRes.location === 'object'
      ? {
          tx_hash: serverRes.location.tx_hash ?? txHash,
          location_ref: serverRes.location.location_ref ?? null,
          verified_location: false,
          trust_status: 'untrusted_hint',
        }
      : null;

    return {
      found: Boolean(serverRes?.found),
      valid: false,
      status: 'unverified_index_hint',
      failure_kind: 'unavailable_proof',
      source: serverRes?.source ?? 'index',
      location: safeHint,
      historical_cached: true,
      implies_current_head: false,
      errors: ['index_location_hint_requires_full_package_for_local_verification'],
      untrusted_server_response: { untrusted: true, source: serverRes?.source ?? null },
    };
  }

  async discoverTx(txHash, { carrierBlockId = null, expectedBlockNumber, maxAncestryLength, maxCarrierScan } = {}) {
    const serverRes = await this._post('/v1/tx/discover', {
      txHash,
      ...(carrierBlockId ? { carrierBlockId } : {}),
      ...(maxAncestryLength !== undefined ? { maxAncestryLength } : {}),
      ...(maxCarrierScan !== undefined ? { maxCarrierScan } : {}),
    });

    if (!this.independentVerify) return serverRes;

    const untrustedSummary = {
      untrusted: true,
      server_status: serverRes?.status ?? null,
      server_source: serverRes?.source ?? null,
      server_job_id: serverRes?.job_id ?? null,
      server_reason: serverRes?.reason ?? null,
    };

    // Pending or unavailable states carry no cryptographic proof
    if (serverRes?.status === 'pending' || serverRes?.status === 'unavailable') {
      return {
        status: serverRes.status,
        valid: false,
        tx_hash: txHash,
        package: null,
        local_verification: null,
        verification: null,
        trace: serverRes.trace ?? [],
        reason: serverRes.reason ?? null,
        elapsed_ms: serverRes.elapsed_ms ?? 0,
        untrusted_server_response: untrustedSummary,
      };
    }

    // Any claimed discovery MUST carry a package that passes local strict verification
    if (!serverRes?.package) {
      return {
        status: 'invalid',
        valid: false,
        tx_hash: txHash,
        package: null,
        local_verification: null,
        verification: null,
        errors: ['gateway_returned_no_evidence_package'],
        trace: serverRes?.trace ?? [],
        untrusted_server_response: untrustedSummary,
      };
    }

    const txOpts = expectedBlockNumber !== undefined ? { expectedBlockNumber } : {};
    const localVer = await verifyTransactionFinalityStrict(serverRes.package, txHash, txOpts);
    return {
      status: localVer.valid ? 'discovered' : 'invalid',
      valid: localVer.valid,
      tx_hash: localVer.valid ? localVer.verified_transaction_hash : txHash,
      source: serverRes.source ?? null,
      finality_mode: localVer.valid ? localVer.finality_mode : null,
      ancestry_length: localVer.valid ? localVer.ancestry_length : 0,
      package: localVer.valid ? serverRes.package : null,
      local_verification: localVer,
      verification: localVer,
      errors: localVer.errors,
      trace: serverRes.trace ?? [],
      elapsed_ms: serverRes.elapsed_ms ?? 0,
      untrusted_server_response: untrustedSummary,
    };
  }

  async verifyTx(evidence, expectedTxHash, { expectedBlockNumber } = {}) {
    if (this.independentVerify) {
      return verifyTransactionFinalityStrict(evidence, expectedTxHash, {
        ...(expectedBlockNumber !== undefined ? { expectedBlockNumber } : {}),
      });
    }
    return this._post('/v1/tx/verify', { evidence, expectedTxHash, expectedBlockNumber });
  }

  async verifyFinality(bundle, options = {}) {
    if (this.independentVerify) {
      return verifyProofBundle(bundle, options);
    }
    return this._post('/v1/finality/verify', { bundle, ...options });
  }

  async verifyState(evidence, options = {}) {
    if (this.independentVerify) {
      return verifyStateProofPackage(evidence, options);
    }
    return this._post('/v1/state/verify', { evidence, ...options });
  }

  async batchVerify(items, options = {}) {
    if (!Array.isArray(items) || items.length === 0) {
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Batch items must be a non-empty array');
    }
    const signal = options.signal ?? null;
    if (signal?.aborted) {
      throw new WitnessError(WITNESS_ERROR_CODES.BATCH_CANCELLED, 'Batch verification cancelled');
    }

    let serverStatus = null;
    let serverRes = null;
    let serverError = null;
    let serverFailureKind = null;
    try {
      const resp = await this._post(
        '/v1/batch/verify',
        { items, ...options, signal: undefined },
        { acceptStatuses: [422], returnMeta: true, signal },
      );
      serverStatus = resp.status;
      serverRes = resp.data;
    } catch (err) {
      serverFailureKind = classifyHttpError(err);
      serverError = sanitizeErrorMessage(err);
      if (!this.independentVerify || serverFailureKind === 'request_error' || serverFailureKind === 'cancelled') {
        throw err;
      }
    }

    if (!this.independentVerify) return serverRes;

    // Re-derive every batch item's verdict locally from the caller's items — even when an honest Gateway returned HTTP 422!
    const verifiedItems = [];
    for (let i = 0; i < items.length; i++) {
      if (signal?.aborted) {
        verifiedItems.push({
          index: i,
          id: items[i]?.id ?? `item-${i}`,
          kind: items[i]?.kind ?? 'unknown',
          valid: false,
          status: 'cancelled',
          failure_kind: 'cancelled',
          errors: ['batch_cancelled'],
          result: null,
        });
        continue;
      }
      const item = items[i];
      let local;
      if (!item || typeof item !== 'object') {
        local = { valid: false, status: 'invalid', errors: ['invalid_batch_item'] };
      } else if (item.kind === 'finality') {
        local = verifyProofBundle(item.evidence, {
          requireExecutionBinding: item.options?.requireExecutionBinding ?? true,
          ...(item.expectedExecutionBlockHash !== undefined ? { expectedExecutionBlockHash: item.expectedExecutionBlockHash } : {}),
          ...(item.expectedExecutionBlockNumber !== undefined ? { expectedExecutionBlockNumber: item.expectedExecutionBlockNumber } : {}),
        });
      } else if (item.kind === 'transaction') {
        local = await verifyTransactionFinalityStrict(item.evidence, item.expectedTxHash, {
          ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
        });
      } else if (item.kind === 'state') {
        local = await verifyStateProofPackage(item.evidence, {
          ...(item.expectedAddress !== undefined ? { expectedAddress: item.expectedAddress } : {}),
          ...(item.expectedBlockHash !== undefined ? { expectedBlockHash: item.expectedBlockHash } : {}),
          ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
          ...(item.expectedStorageSlots !== undefined ? { expectedStorageSlots: item.expectedStorageSlots } : {}),
          ...(item.requiredStorageKeys !== undefined ? { requiredStorageKeys: item.requiredStorageKeys } : {}),
          ...(item.requireBytecode !== undefined ? { requireBytecode: item.requireBytecode } : {}),
          ...(item.minFinalizedHeight !== undefined ? { minFinalizedHeight: item.minFinalizedHeight } : {}),
        });
      } else {
        local = { valid: false, status: 'invalid', errors: [`unsupported_kind:${String(item.kind)}`] };
      }
      const ok = Boolean(local.valid);
      verifiedItems.push({
        index: i,
        id: item?.id ?? `item-${i}`,
        kind: item?.kind ?? 'unknown',
        valid: ok,
        status: local.status,
        failure_kind: ok ? null : (item && typeof item === 'object' && ['finality', 'transaction', 'state'].includes(item.kind) ? 'invalid_proof' : 'request_error'),
        errors: local.errors ?? [],
        result: local,
      });
    }
    const passed = verifiedItems.filter((r) => r.valid).length;
    const failed = verifiedItems.length - passed;
    return {
      total: verifiedItems.length,
      passed,
      failed,
      all_valid: verifiedItems.length > 0 && failed === 0,
      cancelled: Boolean(signal?.aborted),
      locally_verified: true,
      gateway_transport_error: serverError,
      gateway_failure_kind: serverFailureKind,
      results: verifiedItems,
      untrusted_server_response: {
        untrusted: true,
        http_status: serverStatus,
        server_all_valid: serverRes?.all_valid ?? null,
        server_passed: serverRes?.passed ?? null,
        server_failed: serverRes?.failed ?? null,
      },
    };
  }

  exportPack(evidence, expectedTxHash = null) {
    return this._post('/v1/pack/export', { evidence, expectedTxHash });
  }
}
