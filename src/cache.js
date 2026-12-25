import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { verifyProofBundle } from './verifier.js';
import { verifyCheckpoint } from './checkpoint.js';
import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { verifyStateProofPackage } from './state-proof.js';
import {
  sanitizeCheckpoint,
  sanitizeEndpointUrl,
  sanitizeFinalityBundle,
  sanitizeStateProofPackage,
  sanitizeTransactionEvidencePackage,
} from './http-utils.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';

export const CACHE_SCHEMA_VERSION = 'witness-cache-v2';
export const SUPPORTED_CACHE_KINDS = Object.freeze(['finality', 'checkpoint', 'tx_evidence', 'state_proof']);

const ALLOWED_METADATA_KEYS = new Set([
  'block_number',
  'block_hash',
  'beacon_height',
  'beacon_root',
  'tx_hash',
  'address',
  'finality_mode',
  'state_scope',
  'source',
  'note',
]);

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function writeFileAtomic(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  let fd = null;
  try {
    fd = fs.openSync(tmp, 'w', 0o600);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmp, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

function deepFreeze(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  Object.freeze(obj);
  for (const val of Object.values(obj)) {
    deepFreeze(val);
  }
  return obj;
}

function cloneAndFreezeOriginalForCache(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return null;
  }
  const serialized = JSON.stringify(payload);
  return {
    serialized,
    frozen: deepFreeze(JSON.parse(serialized)),
  };
}

function cloneAndSanitizeForCache(kind, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return null;
  }
  const cloned = JSON.parse(JSON.stringify(payload));
  const sanitized = sanitizePayloadByKind(kind, cloned);
  return {
    serialized: JSON.stringify(sanitized),
    frozen: deepFreeze(sanitized),
  };
}

function sanitizeMetadata(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {};
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (!ALLOWED_METADATA_KEYS.has(k)) continue;
    if (k === 'source' && typeof v === 'string') {
      out[k] = sanitizeEndpointUrl(v);
    } else if (typeof v === 'string') {
      out[k] = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(v.trim()) ? sanitizeEndpointUrl(v) : v.slice(0, 256);
    } else if (typeof v === 'number' || typeof v === 'boolean' || v === null) {
      out[k] = v;
    }
  }
  return out;
}

function sanitizePayloadByKind(kind, payload) {
  if (kind === 'finality') return sanitizeFinalityBundle(payload);
  if (kind === 'checkpoint') return sanitizeCheckpoint(payload);
  if (kind === 'tx_evidence') return sanitizeTransactionEvidencePackage(payload);
  if (kind === 'state_proof') return sanitizeStateProofPackage(payload);
  return structuredClone(payload);
}

/**
 * Cryptographically verifies a payload before cache admission.
 * NEVER trusts any caller-supplied `verified` boolean.
 */
async function validatePayloadForCache(kind, payload, opts = {}) {
  if (!SUPPORTED_CACHE_KINDS.includes(kind)) {
    throw new WitnessError(
      WITNESS_ERROR_CODES.INVALID_INPUT,
      `Unsupported cache entry kind: ${String(kind)}`,
    );
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_PROOF, `Cache payload for ${kind} must be a plain object`);
  }

  if (kind === 'finality') {
    const res = verifyProofBundle(payload, { requireExecutionBinding: true });
    if (!res.valid || res.status !== 'execution_bound') {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_PROOF,
        `Refusing to cache invalid finality bundle: ${res.errors.join(', ') || res.status}`,
      );
    }
    const allowedAliases = new Set([
      res.verified_execution_block_number,
      res.verified_execution_block_hash.toLowerCase(),
      res.finalized_root.toLowerCase(),
      res.finalized_height,
    ]);
    return {
      allowedAliases,
      derivedMetadata: {
        block_number: res.verified_execution_block_number,
        block_hash: res.verified_execution_block_hash.toLowerCase(),
        beacon_height: res.finalized_height,
        beacon_root: res.finalized_root.toLowerCase(),
      },
    };
  }

  if (kind === 'checkpoint') {
    const res = verifyCheckpoint(payload);
    if (!res.valid) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_PROOF,
        `Refusing to cache invalid checkpoint: ${res.errors.join(', ')}`,
      );
    }
    const allowedAliases = new Set([
      res.execution_block_number,
      res.execution_block_hash.toLowerCase(),
      res.finalized_beacon_root.toLowerCase(),
      res.finalized_beacon_height,
    ]);
    return {
      allowedAliases,
      derivedMetadata: {
        block_number: res.execution_block_number,
        block_hash: res.execution_block_hash.toLowerCase(),
        beacon_height: res.finalized_beacon_height,
        beacon_root: res.finalized_beacon_root.toLowerCase(),
      },
    };
  }

  if (kind === 'tx_evidence') {
    const expTxHash = opts.expectedTxHash ?? payload.tx_hash;
    if (typeof expTxHash !== 'string' || !expTxHash) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_INPUT,
        'tx_evidence cache entry requires expectedTxHash or payload.tx_hash',
      );
    }
    const res = await verifyTransactionFinalityStrict(payload, expTxHash, {
      ...(opts.expectedBlockNumber !== undefined ? { expectedBlockNumber: opts.expectedBlockNumber } : {}),
    });
    if (!res.valid) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_PROOF,
        `Refusing to cache invalid transaction evidence: ${res.errors.join(', ')}`,
      );
    }
    const allowedAliases = new Set([
      res.verified_transaction_hash.toLowerCase(),
      res.verified_block_number,
      res.verified_block_hash.toLowerCase(),
    ]);
    return {
      allowedAliases,
      derivedMetadata: {
        tx_hash: res.verified_transaction_hash.toLowerCase(),
        block_number: res.verified_block_number,
        block_hash: res.verified_block_hash.toLowerCase(),
        finality_mode: res.finality_mode,
      },
    };
  }

  // state_proof
  const res = await verifyStateProofPackage(payload, {
    ...(opts.expectedAddress !== undefined ? { expectedAddress: opts.expectedAddress } : {}),
    ...(opts.expectedBlockHash !== undefined ? { expectedBlockHash: opts.expectedBlockHash } : {}),
    ...(opts.expectedBlockNumber !== undefined ? { expectedBlockNumber: opts.expectedBlockNumber } : {}),
  });
  if (!res.valid) {
    throw new WitnessError(
      WITNESS_ERROR_CODES.INVALID_PROOF,
      `Refusing to cache invalid state proof: ${res.errors.join(', ')}`,
    );
  }
  const allowedAliases = new Set([
    `${res.verified_block_number}:${res.verified_address.toLowerCase()}`,
    res.verified_address.toLowerCase(),
    res.verified_block_number,
  ]);
  return {
    allowedAliases,
    derivedMetadata: {
      address: res.verified_address.toLowerCase(),
      block_number: res.verified_block_number,
      block_hash: res.verified_block_hash.toLowerCase(),
      state_scope: res.state_scope,
    },
  };
}

/**
 * Computes a versioned, trust-anchor-aware, content-addressed cache key.
 */
export function computeCacheKey({
  kind,
  payload,
  protocol = 'qms-cft-hybrid',
  genesisSha256 = QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
  pkSha256 = QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
}) {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload);
  const contentHash = sha256Hex(serialized);
  const scopeHash = sha256Hex(
    `${CACHE_SCHEMA_VERSION}|${protocol}|${genesisSha256}|${pkSha256}|${kind}`,
  ).slice(0, 16);
  return `${kind}:${scopeHash}:${contentHash}`;
}

/**
 * Hardened content-addressed, trust-anchor-aware LRU proof cache.
 *
 * Security invariants (v0.4.0-rc.2):
 * - NEVER trusts a caller-supplied `verified` boolean.
 * - Cryptographically validates every entry before admission AND on snapshot import.
 * - Recomputes keys, content SHA-256 hashes, and byte sizes on import.
 * - Rejects invalid aliases that disagree with verified cryptographic facts.
 * - Snapshot import is atomic: any invalid entry leaves the existing cache unchanged.
 * - Returned entries are cloned to prevent external mutation of internal records.
 */
export class ProofCache {
  constructor(options = {}) {
    this.maxEntries = Number.isInteger(options.maxEntries) && options.maxEntries > 0 ? options.maxEntries : 500;
    this.maxBytes = Number.isInteger(options.maxBytes) && options.maxBytes > 0 ? options.maxBytes : 50 * 1024 * 1024;
    this.ttlMs = Number.isFinite(options.ttlMs) && options.ttlMs >= 0 ? options.ttlMs : 0;
    this.genesisSha256 = options.genesisSha256 ?? QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256;
    this.pkSha256 = options.pkSha256 ?? QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256;
    this.protocol = options.protocol ?? 'qms-cft-hybrid';

    /** @type {Map<string, object>} ordered oldest -> newest for LRU */
    this.entries = new Map();
    this.totalBytes = 0;
    this.statsCounters = {
      hits: 0,
      misses: 0,
      sets: 0,
      deduped: 0,
      evictions: 0,
      corrupt_rejections: 0,
      incompatible_rejections: 0,
      invalid_proof_rejections: 0,
      expired_evictions: 0,
    };
  }

  _evictIfNeeded() {
    while (this.entries.size > this.maxEntries || this.totalBytes > this.maxBytes) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) break;
      const entry = this.entries.get(oldestKey);
      this.entries.delete(oldestKey);
      this.totalBytes -= entry.byte_size;
      this.statsCounters.evictions += 1;
    }
  }

  /**
   * Cryptographically verifies and stores a proof payload in the cache.
   * Creates an immutable snapshot of the ORIGINAL input synchronously BEFORE
   * any async validation (prevents TOCTOU), verifies the original input BEFORE
   * sanitization, sanitizes non-authenticated metadata only, and independently
   * re-verifies the sanitized snapshot before admission.
   * Any caller-supplied `verified` boolean is intentionally ignored.
   */
  async put({
    kind,
    payload,
    metadata = {},
    aliasKey = null,
    expectedTxHash,
    expectedBlockNumber,
    expectedAddress,
    expectedBlockHash,
  } = {}) {
    if (
      this.genesisSha256 !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256 ||
      this.pkSha256 !== QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256 ||
      this.protocol !== 'qms-cft-hybrid'
    ) {
      this.statsCounters.incompatible_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.CACHE_INCOMPATIBLE,
        'Cache trust anchor or protocol does not match pinned QMS Testnet 2 anchor',
      );
    }

    if (!SUPPORTED_CACHE_KINDS.includes(kind)) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, `Unsupported cache entry kind: ${String(kind)}`);
    }

    // 1. Snapshot & freeze ORIGINAL caller-owned inputs SYNCHRONOUSLY before any await (prevents TOCTOU)
    let origSnap;
    try {
      origSnap = cloneAndFreezeOriginalForCache(payload);
    } catch {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_PROOF, `Cache payload for ${kind} could not be serialized`);
    }
    if (!origSnap) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_PROOF, `Cache payload for ${kind} must be a plain object`);
    }
    const metadataSnapshot = sanitizeMetadata(metadata);
    const aliasSnapshot = aliasKey !== null && aliasKey !== undefined ? String(aliasKey).toLowerCase() : null;

    // 2. Verify ORIGINAL immutable snapshot BEFORE any sanitization
    let origValidated;
    try {
      origValidated = await validatePayloadForCache(kind, origSnap.frozen, {
        expectedTxHash,
        expectedBlockNumber,
        expectedAddress,
        expectedBlockHash,
      });
    } catch (err) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw err;
    }

    if (aliasSnapshot !== null && !origValidated.allowedAliases.has(aliasSnapshot)) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_INPUT,
        `Cache aliasKey '${aliasSnapshot}' does not match cryptographically verified payload identity`,
      );
    }

    // 3. Sanitize non-authenticated metadata only (bytes preserved verbatim, fail-closed on malformed arrays)
    let snap;
    try {
      snap = cloneAndSanitizeForCache(kind, JSON.parse(origSnap.serialized));
    } catch (err) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_PROOF,
        `Cache payload for ${kind} failed sanitization: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    const serialized = snap.serialized;
    const contentHash = sha256Hex(serialized);
    const byteSize = Buffer.byteLength(serialized, 'utf8');
    if (byteSize > this.maxBytes) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.PAYLOAD_TOO_LARGE,
        `Cache entry (${byteSize} bytes) exceeds maxBytes (${this.maxBytes})`,
      );
    }

    // 4. Independently re-verify SANITIZED immutable snapshot before cache admission
    let validated;
    try {
      validated = await validatePayloadForCache(kind, snap.frozen, {
        expectedTxHash,
        expectedBlockNumber,
        expectedAddress,
        expectedBlockHash,
      });
    } catch (err) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw err;
    }

    if (aliasSnapshot !== null && !validated.allowedAliases.has(aliasSnapshot)) {
      this.statsCounters.invalid_proof_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_INPUT,
        `Cache aliasKey '${aliasSnapshot}' does not match cryptographically verified payload identity`,
      );
    }

    const key = computeCacheKey({
      kind,
      payload: serialized,
      protocol: this.protocol,
      genesisSha256: this.genesisSha256,
      pkSha256: this.pkSha256,
    });

    if (this.entries.has(key)) {
      const existing = this.entries.get(key);
      this.entries.delete(key);
      existing.last_accessed_at = Date.now();
      if (aliasSnapshot !== null) existing.alias_key = aliasSnapshot;
      this.entries.set(key, existing);
      this.statsCounters.deduped += 1;
      return { key, deduplicated: true, content_sha256: contentHash };
    }

    const now = Date.now();
    const record = {
      key,
      schema_version: CACHE_SCHEMA_VERSION,
      kind,
      protocol: this.protocol,
      trust_anchor_genesis_sha256: this.genesisSha256,
      trust_anchor_pk_sha256: this.pkSha256,
      content_sha256: contentHash,
      payload_json: serialized,
      byte_size: byteSize,
      stored_at: now,
      last_accessed_at: now,
      alias_key: aliasSnapshot,
      metadata: { ...metadataSnapshot, ...validated.derivedMetadata },
      historical_cached: true,
      implies_current_head: false,
    };

    this.entries.set(key, record);
    this.totalBytes += byteSize;
    this.statsCounters.sets += 1;
    this._evictIfNeeded();
    return { key, deduplicated: false, content_sha256: contentHash };
  }

  get(key) {
    const record = this.entries.get(key);
    if (!record) {
      this.statsCounters.misses += 1;
      return null;
    }

    if (
      record.schema_version !== CACHE_SCHEMA_VERSION ||
      record.trust_anchor_genesis_sha256 !== this.genesisSha256 ||
      record.trust_anchor_pk_sha256 !== this.pkSha256 ||
      record.protocol !== this.protocol
    ) {
      this.entries.delete(key);
      this.totalBytes -= record.byte_size;
      this.statsCounters.incompatible_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.CACHE_INCOMPATIBLE,
        'Rejected cache entry due to incompatible schema version or trust anchor',
      );
    }

    if (this.ttlMs > 0 && Date.now() - record.stored_at > this.ttlMs) {
      this.entries.delete(key);
      this.totalBytes -= record.byte_size;
      this.statsCounters.expired_evictions += 1;
      this.statsCounters.misses += 1;
      return null;
    }

    const actualHash = sha256Hex(record.payload_json);
    if (actualHash !== record.content_sha256) {
      this.entries.delete(key);
      this.totalBytes -= record.byte_size;
      this.statsCounters.corrupt_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.CACHE_CORRUPT,
        'Rejected cache entry due to content SHA-256 integrity mismatch',
      );
    }

    this.entries.delete(key);
    record.last_accessed_at = Date.now();
    this.entries.set(key, record);
    this.statsCounters.hits += 1;

    return {
      key: record.key,
      kind: record.kind,
      content_sha256: record.content_sha256,
      stored_at: record.stored_at,
      byte_size: record.byte_size,
      historical_cached: true,
      implies_current_head: false,
      metadata: structuredClone(record.metadata),
      payload: JSON.parse(record.payload_json),
    };
  }

  getByAlias(kind, aliasKey) {
    const target = String(aliasKey ?? '').toLowerCase();
    for (const [k, rec] of this.entries) {
      if (rec.kind === kind && rec.alias_key === target) {
        return this.get(k);
      }
    }
    this.statsCounters.misses += 1;
    return null;
  }

  stats() {
    return {
      schema_version: CACHE_SCHEMA_VERSION,
      entry_count: this.entries.size,
      max_entries: this.maxEntries,
      total_bytes: this.totalBytes,
      max_bytes: this.maxBytes,
      utilization_ratio: this.maxBytes > 0 ? Number((this.totalBytes / this.maxBytes).toFixed(4)) : 0,
      trust_anchor_genesis_sha256: this.genesisSha256,
      ...this.statsCounters,
    };
  }

  exportSnapshot() {
    const items = Array.from(this.entries.values()).map((rec) => structuredClone(rec));
    const body = JSON.stringify({
      schema_version: CACHE_SCHEMA_VERSION,
      protocol: this.protocol,
      trust_anchor_genesis_sha256: this.genesisSha256,
      trust_anchor_pk_sha256: this.pkSha256,
      exported_at_iso: new Date().toISOString(),
      entries: items,
    });
    const checksum = sha256Hex(body);
    return {
      schema_version: CACHE_SCHEMA_VERSION,
      checksum_sha256: checksum,
      data: JSON.parse(body),
    };
  }

  /**
   * Atomically validates and imports a cache snapshot.
   * Recomputes keys, hashes, and byte sizes, and cryptographically reverifies
   * EVERY entry before mutating the existing cache.
   */
  async importSnapshot(snapshot) {
    let snapshotCopy;
    try {
      snapshotCopy = JSON.parse(JSON.stringify(snapshot));
    } catch {
      throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Malformed cache snapshot');
    }
    if (!snapshotCopy || typeof snapshotCopy !== 'object' || !snapshotCopy.data || typeof snapshotCopy.checksum_sha256 !== 'string') {
      throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Malformed cache snapshot');
    }
    const recomputed = sha256Hex(JSON.stringify(snapshotCopy.data));
    if (recomputed !== snapshotCopy.checksum_sha256) {
      this.statsCounters.corrupt_rejections += 1;
      throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Cache snapshot checksum mismatch');
    }
    const d = snapshotCopy.data;
    if (
      d.schema_version !== CACHE_SCHEMA_VERSION ||
      d.trust_anchor_genesis_sha256 !== this.genesisSha256 ||
      d.trust_anchor_pk_sha256 !== this.pkSha256 ||
      d.protocol !== this.protocol
    ) {
      this.statsCounters.incompatible_rejections += 1;
      throw new WitnessError(
        WITNESS_ERROR_CODES.CACHE_INCOMPATIBLE,
        'Cache snapshot trust anchor or schema version mismatch',
      );
    }
    if (!Array.isArray(d.entries)) {
      this.statsCounters.corrupt_rejections += 1;
      throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Cache snapshot entries must be an array');
    }

    // Stage all validated entries in a temporary list for atomic commit
    const staged = [];
    for (const rec of d.entries) {
      if (!rec || typeof rec !== 'object') {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Corrupt entry in cache snapshot');
      }
      if (typeof rec.payload_json !== 'string' || typeof rec.content_sha256 !== 'string') {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Corrupt entry payload or hash in cache snapshot');
      }
      if (
        rec.schema_version !== CACHE_SCHEMA_VERSION ||
        rec.protocol !== this.protocol ||
        rec.trust_anchor_genesis_sha256 !== this.genesisSha256 ||
        rec.trust_anchor_pk_sha256 !== this.pkSha256
      ) {
        this.statsCounters.incompatible_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_INCOMPATIBLE, 'Entry schema or trust anchor mismatch in snapshot');
      }
      const actualContentHash = sha256Hex(rec.payload_json);
      if (actualContentHash !== rec.content_sha256) {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Entry SHA-256 mismatch in cache snapshot');
      }
      const actualByteSize = Buffer.byteLength(rec.payload_json, 'utf8');
      if (rec.byte_size !== actualByteSize) {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(
          WITNESS_ERROR_CODES.CACHE_CORRUPT,
          `Entry byte_size mismatch in snapshot (${rec.byte_size} != ${actualByteSize})`,
        );
      }

      let parsedPayload;
      try {
        parsedPayload = JSON.parse(rec.payload_json);
      } catch {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Entry payload_json is not valid JSON');
      }

      const expectedKey = computeCacheKey({
        kind: rec.kind,
        payload: rec.payload_json,
        protocol: this.protocol,
        genesisSha256: this.genesisSha256,
        pkSha256: this.pkSha256,
      });
      if (rec.key !== expectedKey) {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(WITNESS_ERROR_CODES.CACHE_CORRUPT, 'Entry key does not match recomputed content key');
      }

      // Independent cryptographic re-verification before committing ANY entry
      let validated;
      try {
        validated = await validatePayloadForCache(rec.kind, parsedPayload);
      } catch (err) {
        this.statsCounters.invalid_proof_rejections += 1;
        throw err;
      }

      let aliasKey = null;
      if (rec.alias_key !== null && rec.alias_key !== undefined) {
        aliasKey = String(rec.alias_key).toLowerCase();
        if (!validated.allowedAliases.has(aliasKey)) {
          this.statsCounters.corrupt_rejections += 1;
          throw new WitnessError(
            WITNESS_ERROR_CODES.CACHE_CORRUPT,
            `Entry alias_key '${aliasKey}' does not match verified payload identity`,
          );
        }
      }

      let sanitizedSnap;
      try {
        sanitizedSnap = cloneAndSanitizeForCache(rec.kind, parsedPayload);
      } catch (err) {
        this.statsCounters.invalid_proof_rejections += 1;
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Snapshot entry failed sanitization: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      // Independently re-verify sanitized payload before staging
      let sanitizedValidated;
      try {
        sanitizedValidated = await validatePayloadForCache(rec.kind, sanitizedSnap.frozen);
      } catch (err) {
        this.statsCounters.invalid_proof_rejections += 1;
        throw err;
      }
      if (aliasKey !== null && !sanitizedValidated.allowedAliases.has(aliasKey)) {
        this.statsCounters.corrupt_rejections += 1;
        throw new WitnessError(
          WITNESS_ERROR_CODES.CACHE_CORRUPT,
          `Entry alias_key '${aliasKey}' does not match verified sanitized payload identity`,
        );
      }
      const sanitizedJson = sanitizedSnap.serialized;
      const finalHash = sha256Hex(sanitizedJson);
      const finalByteSize = Buffer.byteLength(sanitizedJson, 'utf8');
      const finalKey = computeCacheKey({
        kind: rec.kind,
        payload: sanitizedJson,
        protocol: this.protocol,
        genesisSha256: this.genesisSha256,
        pkSha256: this.pkSha256,
      });

      staged.push({
        key: finalKey,
        schema_version: CACHE_SCHEMA_VERSION,
        kind: rec.kind,
        protocol: this.protocol,
        trust_anchor_genesis_sha256: this.genesisSha256,
        trust_anchor_pk_sha256: this.pkSha256,
        content_sha256: finalHash,
        payload_json: sanitizedJson,
        byte_size: finalByteSize,
        stored_at: typeof rec.stored_at === 'number' && Number.isFinite(rec.stored_at) ? rec.stored_at : Date.now(),
        last_accessed_at: Date.now(),
        alias_key: aliasKey,
        metadata: { ...sanitizeMetadata(rec.metadata), ...sanitizedValidated.derivedMetadata },
        historical_cached: true,
        implies_current_head: false,
      });
    }

    // Atomic commit
    let imported = 0;
    for (const record of staged) {
      if (this.entries.has(record.key)) {
        this.statsCounters.deduped += 1;
        continue;
      }
      if (record.byte_size > this.maxBytes) {
        continue;
      }
      this.entries.set(record.key, record);
      this.totalBytes += record.byte_size;
      imported += 1;
    }
    this._evictIfNeeded();
    return { imported, total_entries: this.entries.size };
  }

  saveToFile(filePath) {
    writeFileAtomic(filePath, JSON.stringify(this.exportSnapshot(), null, 2));
  }

  async loadFromFile(filePath) {
    const raw = fs.readFileSync(filePath, 'utf8');
    return this.importSnapshot(JSON.parse(raw));
  }

  clear() {
    this.entries.clear();
    this.totalBytes = 0;
  }
}
