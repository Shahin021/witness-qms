import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { verifyProofBundle } from './verifier.js';
import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { extractProofBundleFromCasimir } from './extract.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_TIMEOUT_MS,
  sanitizeFinalityBundle,
  sanitizeProvenance,
  sanitizeTransactionEvidencePackage,
} from './http-utils.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';

export const INDEX_SCHEMA_VERSION = 'witness-index-v2';
export const DEFAULT_MAX_DB_BYTES = 64 * 1024 * 1024;
export const DEFAULT_MAX_CONFLICTS = 500;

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
  for (const val of Object.values(obj)) deepFreeze(val);
  return obj;
}

function mergeRanges(sortedNums) {
  if (sortedNums.length === 0) return [];
  const ranges = [];
  let start = sortedNums[0];
  let prev = sortedNums[0];
  let count = 1;
  for (let i = 1; i < sortedNums.length; i++) {
    const n = sortedNums[i];
    if (n === prev + 1n) {
      prev = n;
      count += 1;
    } else {
      ranges.push({ from: start.toString(10), to: prev.toString(10), count });
      start = n;
      prev = n;
      count = 1;
    }
  }
  ranges.push({ from: start.toString(10), to: prev.toString(10), count });
  return ranges;
}

function isDecimalUintString(val) {
  return typeof val === 'string' && /^(?:0|[1-9][0-9]*)$/.test(val);
}

/**
 * Hardened, incremental, resumable, persistent historical proof indexer.
 *
 * Security invariants (v0.4.0-rc.2):
 * - Re-verifies every persisted finality bundle cryptographically on `load()`.
 * - Derives indexed block facts exclusively from cryptographic verification results.
 * - Validates persisted transaction locations when `tx_evidence` is present; otherwise
 *   marks them strictly as `verified_location: false, trust_status: 'untrusted_hint'`.
 * - Rejects inconsistent roots, block numbers, hashes, cursors, and trust anchors.
 * - Returns cloned objects so callers cannot mutate internal verified records.
 * - Bounds conflict records, record count, tx locations, and database file size.
 * - Never silently overwrites conflicting finalized roots.
 */
export class ProofIndexer {
  constructor(options = {}) {
    this.filePath = options.filePath ?? null;
    this.maxRecords = Number.isInteger(options.maxRecords) && options.maxRecords > 0 ? options.maxRecords : 10_000;
    this.maxTxLocations =
      Number.isInteger(options.maxTxLocations) && options.maxTxLocations > 0 ? options.maxTxLocations : 50_000;
    this.maxConflicts =
      Number.isInteger(options.maxConflicts) && options.maxConflicts > 0 ? options.maxConflicts : DEFAULT_MAX_CONFLICTS;
    this.maxDbBytes =
      Number.isInteger(options.maxDbBytes) && options.maxDbBytes > 0 ? options.maxDbBytes : DEFAULT_MAX_DB_BYTES;
    this.trustAnchorGenesis = QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256;
    this.trustAnchorPk = QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256;
    this._resetState();
    if (this.filePath && fs.existsSync(this.filePath)) {
      this.load();
    }
  }

  _resetState() {
    this.cursor = {
      last_indexed_beacon_height: null,
      last_indexed_el_block: null,
      last_updated_iso: null,
    };
    /** @type {Record<string, object>} keyed by execution block number decimal string */
    this.byExecutionBlock = {};
    /** @type {Record<string, string>} execution block hash (lowercase) -> block number */
    this.blockHashToNumber = {};
    /** @type {Record<string, string>} beacon root (lowercase) -> block number */
    this.beaconRootToNumber = {};
    /** @type {Record<string, string>} beacon height -> block number */
    this.beaconHeightToNumber = {};
    /** @type {Record<string, object>} tx hash (lowercase) -> historical location record */
    this.txLocations = {};
    /** @type {Array<object>} bounded recorded conflict alerts */
    this.conflicts = [];
    /** @type {Array<object>} scanned carrier slot ranges (NEVER conflated with verified coverage) */
    this.scannedCarrierRanges = [];
    this.retentionStats = {
      evicted_blocks_count: 0,
      evicted_tx_locations_count: 0,
    };
    this._lockChain = Promise.resolve();
  }

  _withLock(fn) {
    const run = this._lockChain.then(fn, fn);
    this._lockChain = run.catch(() => {});
    return run;
  }

  _snapshotState() {
    return {
      cursor: structuredClone(this.cursor),
      byExecutionBlock: structuredClone(this.byExecutionBlock),
      txLocations: structuredClone(this.txLocations),
      conflicts: structuredClone(this.conflicts),
      scannedCarrierRanges: structuredClone(this.scannedCarrierRanges),
      retentionStats: structuredClone(this.retentionStats),
    };
  }

  _restoreState(snap) {
    this.cursor = snap.cursor;
    this.byExecutionBlock = snap.byExecutionBlock;
    this.txLocations = snap.txLocations;
    this.conflicts = snap.conflicts;
    this.scannedCarrierRanges = snap.scannedCarrierRanges;
    this.retentionStats = snap.retentionStats;
    this._rebuildLookups();
  }

  _recordConflict(conflict) {
    this.conflicts.push(conflict);
    if (this.conflicts.length > this.maxConflicts) {
      this.conflicts.splice(0, this.conflicts.length - this.maxConflicts);
    }
  }

  _serializeBody() {
    return JSON.stringify({
      schema_version: INDEX_SCHEMA_VERSION,
      retention_policy: 'cascade_evict_dependent_tx_locations',
      protocol: 'qms-cft-hybrid',
      network: QMS_TESTNET2_TRUST_ANCHOR.network,
      chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
      trust_anchor_genesis_sha256: this.trustAnchorGenesis,
      trust_anchor_pk_sha256: this.trustAnchorPk,
      cursor: this.cursor,
      retention_stats: this.retentionStats,
      scanned_carrier_ranges: this.scannedCarrierRanges,
      by_execution_block: this.byExecutionBlock,
      tx_locations: this.txLocations,
      conflicts: this.conflicts,
    });
  }

  _rebuildLookups() {
    this.blockHashToNumber = {};
    this.beaconRootToNumber = {};
    this.beaconHeightToNumber = {};
    for (const [blockNum, rec] of Object.entries(this.byExecutionBlock)) {
      this.blockHashToNumber[rec.execution_block_hash.toLowerCase()] = blockNum;
      this.beaconRootToNumber[rec.finalized_beacon_root.toLowerCase()] = blockNum;
      this.beaconHeightToNumber[String(rec.finalized_beacon_height)] = blockNum;
    }
  }

  save() {
    if (!this.filePath) return false;
    const bodyStr = this._serializeBody();
    const wrapper = {
      schema_version: INDEX_SCHEMA_VERSION,
      checksum_sha256: sha256Hex(bodyStr),
      data: JSON.parse(bodyStr),
    };
    const serialized = JSON.stringify(wrapper, null, 2);
    if (Buffer.byteLength(serialized, 'utf8') > this.maxDbBytes) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.PAYLOAD_TOO_LARGE,
        `Index database exceeds maxDbBytes (${this.maxDbBytes})`,
      );
    }
    writeFileAtomic(this.filePath, serialized);
    return true;
  }

  /**
   * Loads and cryptographically reverifies the persisted index database.
   * Rejects forged bundles, tampered block hashes/roots, invalid cursors,
   * trust anchor mismatches, and oversized database files.
   */
  load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) return false;
    const stat = fs.statSync(this.filePath);
    if (stat.size > this.maxDbBytes) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INDEX_CORRUPT,
        `Index file size (${stat.size} bytes) exceeds maxDbBytes (${this.maxDbBytes})`,
      );
    }
    const raw = fs.readFileSync(this.filePath, 'utf8');
    let wrapper;
    try {
      wrapper = JSON.parse(raw);
    } catch (err) {
      throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, `Index file is not valid JSON: ${err.message}`);
    }
    if (!wrapper?.data || typeof wrapper.checksum_sha256 !== 'string') {
      throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, 'Index file missing checksum wrapper');
    }
    const recomputed = sha256Hex(JSON.stringify(wrapper.data));
    if (recomputed !== wrapper.checksum_sha256) {
      throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, 'Index file checksum verification failed');
    }
    const d = wrapper.data;
    if (
      d.schema_version !== INDEX_SCHEMA_VERSION ||
      d.trust_anchor_genesis_sha256 !== this.trustAnchorGenesis ||
      d.trust_anchor_pk_sha256 !== this.trustAnchorPk ||
      d.protocol !== 'qms-cft-hybrid'
    ) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.TRUST_ANCHOR_MISMATCH,
        'Index file schema or trust anchor does not match pinned QMS Testnet 2 anchor',
      );
    }

    if (!d.by_execution_block || typeof d.by_execution_block !== 'object' || Array.isArray(d.by_execution_block)) {
      throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, 'Index file by_execution_block must be an object');
    }
    const rawEntries = Object.entries(d.by_execution_block);
    if (rawEntries.length > this.maxRecords) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INDEX_CORRUPT,
        `Index file contains ${rawEntries.length} records, exceeding maxRecords (${this.maxRecords})`,
      );
    }

    const validatedBlocks = {};
    const seenHeights = new Map();
    const seenRoots = new Map();

    for (const [keyNum, rec] of rawEntries) {
      if (!rec || typeof rec !== 'object' || !rec.finality_bundle) {
        throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, `Index record #${keyNum} missing finality_bundle`);
      }
      const res = verifyProofBundle(rec.finality_bundle, { requireExecutionBinding: true });
      if (!res.valid || res.status !== 'execution_bound') {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Index record #${keyNum} failed cryptographic re-verification on load: ${res.errors.join(', ') || res.status}`,
        );
      }
      // Every stored fact MUST match the cryptographically verified result
      if (
        String(keyNum) !== res.verified_execution_block_number ||
        String(rec.execution_block_number) !== res.verified_execution_block_number ||
        String(rec.execution_block_hash).toLowerCase() !== res.verified_execution_block_hash.toLowerCase() ||
        String(rec.finalized_beacon_root).toLowerCase() !== res.finalized_root.toLowerCase() ||
        String(rec.finalized_beacon_height) !== res.finalized_height ||
        rec.trust_anchor_genesis_sha256 !== this.trustAnchorGenesis ||
        rec.trust_anchor_pk_sha256 !== this.trustAnchorPk
      ) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CORRUPT,
          `Index record #${keyNum} stored fields do not match cryptographically verified finality bundle`,
        );
      }

      const hKey = String(res.finalized_height);
      const rKey = res.finalized_root.toLowerCase();
      if (seenHeights.has(hKey) && seenHeights.get(hKey) !== rKey) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CONFLICT,
          `Persisted index contains conflicting roots for beacon height ${hKey}`,
        );
      }
      if (seenRoots.has(rKey) && seenRoots.get(rKey) !== res.verified_execution_block_number) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CONFLICT,
          `Persisted index maps beacon root ${rKey} to multiple execution blocks`,
        );
      }
      seenHeights.set(hKey, rKey);
      seenRoots.set(rKey, res.verified_execution_block_number);

      validatedBlocks[res.verified_execution_block_number] = {
        execution_block_number: res.verified_execution_block_number,
        execution_block_hash: res.verified_execution_block_hash,
        finalized_beacon_root: res.finalized_root,
        finalized_beacon_height: res.finalized_height,
        protocol: res.protocol,
        trust_anchor_genesis_sha256: this.trustAnchorGenesis,
        trust_anchor_pk_sha256: this.trustAnchorPk,
        finality_bundle: sanitizeFinalityBundle(rec.finality_bundle),
        indexed_at_iso: typeof rec.indexed_at_iso === 'string' ? rec.indexed_at_iso : null,
        unverified_carrier_provenance: sanitizeProvenance(rec.unverified_carrier_provenance ?? res.provenance),
        historical_record: true,
        implies_current_head: false,
      };
    }

    // Validate cursor integrity
    const c = d.cursor ?? { last_indexed_beacon_height: null, last_indexed_el_block: null, last_updated_iso: null };
    if (
      (c.last_indexed_beacon_height !== null && !isDecimalUintString(String(c.last_indexed_beacon_height))) ||
      (c.last_indexed_el_block !== null && !isDecimalUintString(String(c.last_indexed_el_block)))
    ) {
      throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, 'Index cursor values must be canonical decimal integers or null');
    }

    // Validate tx_locations: persisted entries without embedded evidence are downgraded to untrusted hints
    const rawTxLocs = d.tx_locations && typeof d.tx_locations === 'object' && !Array.isArray(d.tx_locations) ? d.tx_locations : {};
    const txEntries = Object.entries(rawTxLocs);
    if (txEntries.length > this.maxTxLocations) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INDEX_CORRUPT,
        `Index file contains ${txEntries.length} tx locations, exceeding maxTxLocations (${this.maxTxLocations})`,
      );
    }

    const validatedTxLocs = {};
    for (const [k, loc] of txEntries) {
      if (!loc || typeof loc !== 'object' || typeof loc.tx_hash !== 'string') {
        throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, `Malformed tx location entry ${k}`);
      }
      if (k.toLowerCase() !== loc.tx_hash.toLowerCase()) {
        throw new WitnessError(WITNESS_ERROR_CODES.INDEX_CORRUPT, `tx_locations key ${k} mismatches tx_hash ${loc.tx_hash}`);
      }
      const hasEmbeddedEvidence = Boolean(loc.tx_evidence && typeof loc.tx_evidence === 'object');
      if (!hasEmbeddedEvidence) {
        // Explicit untrusted hint lifecycle: hints carry NO authenticated proof and MUST NOT
        // fail reload after eviction or revalidation clears authenticated references.
        validatedTxLocs[k.toLowerCase()] = {
          tx_hash: loc.tx_hash,
          tx_index: null,
          tx_block_number: null,
          tx_block_hash: null,
          finalized_block_number: null,
          finalized_block_hash: null,
          finality_mode: null,
          ancestry_length: null,
          execution_succeeded: null,
          location_ref: typeof loc.location_ref === 'string' ? loc.location_ref.slice(0, 256) : null,
          tx_evidence: null,
          verified_location: false,
          trust_status: 'untrusted_hint',
          indexed_at_iso: typeof loc.indexed_at_iso === 'string' ? loc.indexed_at_iso : null,
          historical_record: true,
          implies_current_head: false,
        };
        continue;
      }

      const finRec = validatedBlocks[String(loc.finalized_block_number)];
      if (!finRec || finRec.execution_block_hash.toLowerCase() !== String(loc.finalized_block_hash ?? '').toLowerCase()) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CORRUPT,
          `tx location ${k} references missing or mismatched finalized block #${loc.finalized_block_number}`,
        );
      }
      validatedTxLocs[k.toLowerCase()] = {
        ...structuredClone(loc),
        tx_evidence: sanitizeTransactionEvidencePackage(loc.tx_evidence),
        verified_location: false,
        trust_status: 'pending_async_reverification',
        historical_record: true,
        implies_current_head: false,
      };
    }

    const rawConflicts = Array.isArray(d.conflicts) ? d.conflicts.slice(-this.maxConflicts) : [];
    const rawScanned = Array.isArray(d.scanned_carrier_ranges) ? d.scanned_carrier_ranges.slice(-100) : [];
    const rawRetStats =
      d.retention_stats && typeof d.retention_stats === 'object'
        ? {
            evicted_blocks_count: Number(d.retention_stats.evicted_blocks_count) || 0,
            evicted_tx_locations_count: Number(d.retention_stats.evicted_tx_locations_count) || 0,
          }
        : { evicted_blocks_count: 0, evicted_tx_locations_count: 0 };

    // Atomic commit after full validation
    this.byExecutionBlock = validatedBlocks;
    this.txLocations = validatedTxLocs;
    this.conflicts = rawConflicts;
    this.scannedCarrierRanges = rawScanned;
    this.retentionStats = rawRetStats;
    this.cursor = {
      last_indexed_beacon_height:
        c.last_indexed_beacon_height !== null ? String(c.last_indexed_beacon_height) : null,
      last_indexed_el_block: c.last_indexed_el_block !== null ? String(c.last_indexed_el_block) : null,
      last_updated_iso: typeof c.last_updated_iso === 'string' ? c.last_updated_iso : null,
    };
    this._rebuildLookups();
    return true;
  }

  /**
   * Asynchronously re-verifies all embedded `tx_evidence` packages inside
   * loaded `txLocations`. Checks EVERY authenticated field against the
   * cryptographic verification result, fails closed on any mismatch, and
   * reconstructs the authenticated record exclusively from verified facts.
   */
  async revalidateTransactionLocations() {
    let verifiedCount = 0;
    let hintCount = 0;
    const rebuilt = {};
    for (const [k, loc] of Object.entries(this.txLocations)) {
      if (!loc.tx_evidence) {
        rebuilt[k] = {
          tx_hash: loc.tx_hash,
          tx_index: null,
          tx_block_number: null,
          tx_block_hash: null,
          finalized_block_number: null,
          finalized_block_hash: null,
          finality_mode: null,
          ancestry_length: null,
          execution_succeeded: null,
          location_ref: typeof loc.location_ref === 'string' ? loc.location_ref.slice(0, 256) : null,
          tx_evidence: null,
          verified_location: false,
          trust_status: 'untrusted_hint',
          indexed_at_iso: typeof loc.indexed_at_iso === 'string' ? loc.indexed_at_iso : null,
          historical_record: true,
          implies_current_head: false,
        };
        hintCount += 1;
        continue;
      }
      const res = await verifyTransactionFinalityStrict(loc.tx_evidence, loc.tx_hash);
      if (!res.valid) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Persisted transaction evidence for ${k} failed re-verification: ${res.errors.join(', ')}`,
        );
      }

      const mismatches = [];
      if (res.verified_transaction_hash.toLowerCase() !== String(loc.tx_hash).toLowerCase()) {
        mismatches.push('tx_hash');
      }
      if (res.verified_transaction_index !== loc.tx_index) {
        mismatches.push('tx_index');
      }
      if (res.verified_block_number !== String(loc.tx_block_number)) {
        mismatches.push('tx_block_number');
      }
      if (res.verified_block_hash.toLowerCase() !== String(loc.tx_block_hash ?? '').toLowerCase()) {
        mismatches.push('tx_block_hash');
      }
      if (res.verified_finalized_block_number !== String(loc.finalized_block_number)) {
        mismatches.push('finalized_block_number');
      }
      if (res.verified_finalized_block_hash.toLowerCase() !== String(loc.finalized_block_hash ?? '').toLowerCase()) {
        mismatches.push('finalized_block_hash');
      }
      if (res.finality_mode !== loc.finality_mode) {
        mismatches.push('finality_mode');
      }
      if (res.ancestry_length !== loc.ancestry_length) {
        mismatches.push('ancestry_length');
      }
      if (res.execution_succeeded !== loc.execution_succeeded) {
        mismatches.push('execution_succeeded');
      }
      if (mismatches.length > 0) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CORRUPT,
          `Persisted tx location metadata for ${k} disagrees with cryptographically verified evidence (${mismatches.join(', ')})`,
        );
      }

      // Cross-check against verified execution block record
      const finRec = this.byExecutionBlock[res.verified_finalized_block_number];
      if (!finRec || finRec.execution_block_hash.toLowerCase() !== res.verified_finalized_block_hash.toLowerCase()) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INDEX_CORRUPT,
          `Persisted tx location ${k} finalized block does not match indexed finalized block record`,
        );
      }

      // Reconstruct ALL authenticated fields exclusively from cryptographic verification results
      rebuilt[res.verified_transaction_hash.toLowerCase()] = {
        tx_hash: res.verified_transaction_hash,
        tx_index: res.verified_transaction_index,
        tx_block_number: res.verified_block_number,
        tx_block_hash: res.verified_block_hash,
        finalized_block_number: res.verified_finalized_block_number,
        finalized_block_hash: res.verified_finalized_block_hash,
        finality_mode: res.finality_mode,
        ancestry_length: res.ancestry_length,
        execution_succeeded: res.execution_succeeded,
        location_ref: typeof loc.location_ref === 'string' ? loc.location_ref.slice(0, 256) : null,
        tx_evidence: sanitizeTransactionEvidencePackage(loc.tx_evidence),
        verified_location: true,
        trust_status: 'verified',
        indexed_at_iso: typeof loc.indexed_at_iso === 'string' ? loc.indexed_at_iso : null,
        historical_record: true,
        implies_current_head: false,
      };
      verifiedCount += 1;
    }
    this.txLocations = rebuilt;
    return { verified: verifiedCount, untrusted_hints: hintCount };
  }

  _enforceRetention() {
    const nums = Object.keys(this.byExecutionBlock).sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
    const evictedBlocks = new Set();
    while (nums.length > this.maxRecords) {
      const oldest = nums.shift();
      delete this.byExecutionBlock[oldest];
      evictedBlocks.add(oldest);
      this.retentionStats.evicted_blocks_count += 1;
    }

    // Explicit referential-consistency retention policy:
    // Cascade-remove any txLocation carrying embedded evidence whose referenced
    // finalized execution block was evicted (or is otherwise absent).
    for (const [txKey, loc] of Object.entries(this.txLocations)) {
      if (loc.tx_evidence && loc.finalized_block_number !== null && loc.finalized_block_number !== undefined) {
        const refNum = String(loc.finalized_block_number);
        if (evictedBlocks.has(refNum) || !this.byExecutionBlock[refNum]) {
          delete this.txLocations[txKey];
          this.retentionStats.evicted_tx_locations_count += 1;
        }
      }
    }

    const txKeys = Object.keys(this.txLocations);
    if (txKeys.length > this.maxTxLocations) {
      const toRemove = txKeys.length - this.maxTxLocations;
      for (let i = 0; i < toRemove; i++) {
        delete this.txLocations[txKeys[i]];
        this.retentionStats.evicted_tx_locations_count += 1;
      }
    }
    this._rebuildLookups();
  }

  _advanceCursor(beaconHeight, elBlockNum) {
    if (
      this.cursor.last_indexed_beacon_height === null ||
      BigInt(beaconHeight) > BigInt(this.cursor.last_indexed_beacon_height)
    ) {
      this.cursor.last_indexed_beacon_height = String(beaconHeight);
    }
    if (this.cursor.last_indexed_el_block === null || BigInt(elBlockNum) > BigInt(this.cursor.last_indexed_el_block)) {
      this.cursor.last_indexed_el_block = String(elBlockNum);
    }
    this.cursor.last_updated_iso = new Date().toISOString();
  }

  /**
   * Cryptographically verifies and indexes a QMS execution-bound finality proof bundle.
   * Rejects unverified proofs and refuses to silently overwrite conflicting finalized roots.
   */
  indexFinalityBundle(bundle, { unverifiedProvenance = null, persist = true } = {}) {
    const res = verifyProofBundle(bundle, { requireExecutionBinding: true });
    if (!res.valid || res.status !== 'execution_bound') {
      throw new WitnessError(
        WITNESS_ERROR_CODES.INVALID_PROOF,
        `Refusing to index unverified finality bundle (${res.status}): ${res.errors.join(', ')}`,
      );
    }

    const elNum = res.verified_execution_block_number;
    const elHash = res.verified_execution_block_hash.toLowerCase();
    const bRoot = res.finalized_root.toLowerCase();
    const bHeight = res.finalized_height;

    const existing = this.byExecutionBlock[elNum];
    if (existing) {
      const sameRoot = existing.finalized_beacon_root.toLowerCase() === bRoot;
      const sameHash = existing.execution_block_hash.toLowerCase() === elHash;
      const sameHeight = String(existing.finalized_beacon_height) === String(bHeight);
      if (sameRoot && sameHash && sameHeight) {
        return { status: 'duplicate', execution_block_number: elNum, record: structuredClone(existing) };
      }
      const conflict = {
        detected_at_iso: new Date().toISOString(),
        execution_block_number: elNum,
        existing_beacon_root: existing.finalized_beacon_root,
        incoming_beacon_root: res.finalized_root,
        existing_block_hash: existing.execution_block_hash,
        incoming_block_hash: res.verified_execution_block_hash,
      };
      this._recordConflict(conflict);
      if (persist) this.save();
      throw new WitnessError(
        WITNESS_ERROR_CODES.INDEX_CONFLICT,
        `Conflicting finalized root detected for execution block #${elNum}; existing record preserved`,
        conflict,
        409,
      );
    }

    const existingByHeight = this.beaconHeightToNumber[String(bHeight)];
    if (existingByHeight && this.byExecutionBlock[existingByHeight].finalized_beacon_root.toLowerCase() !== bRoot) {
      const conflict = {
        detected_at_iso: new Date().toISOString(),
        beacon_height: String(bHeight),
        existing_beacon_root: this.byExecutionBlock[existingByHeight].finalized_beacon_root,
        incoming_beacon_root: res.finalized_root,
      };
      this._recordConflict(conflict);
      if (persist) this.save();
      throw new WitnessError(
        WITNESS_ERROR_CODES.INDEX_CONFLICT,
        `Conflicting finalized root detected for beacon height ${bHeight}; existing record preserved`,
        conflict,
        409,
      );
    }

    const record = {
      execution_block_number: elNum,
      execution_block_hash: res.verified_execution_block_hash,
      finalized_beacon_root: res.finalized_root,
      finalized_beacon_height: bHeight,
      protocol: res.protocol,
      trust_anchor_genesis_sha256: this.trustAnchorGenesis,
      trust_anchor_pk_sha256: this.trustAnchorPk,
      finality_bundle: sanitizeFinalityBundle(bundle),
      indexed_at_iso: new Date().toISOString(),
      unverified_carrier_provenance: sanitizeProvenance(unverifiedProvenance ?? res.provenance),
      historical_record: true,
      implies_current_head: false,
    };

    const prevState = persist ? this._snapshotState() : null;
    this.byExecutionBlock[elNum] = record;
    this._enforceRetention();
    this._advanceCursor(bHeight, elNum);
    if (persist) {
      try {
        this.save();
      } catch (err) {
        this._restoreState(prevState);
        throw err;
      }
    }
    return { status: 'indexed', execution_block_number: elNum, record: structuredClone(record) };
  }

  /**
   * Cryptographically verifies and indexes a complete transaction evidence package,
   * snapshotting and freezing the ORIGINAL caller-owned object synchronously BEFORE
   * any async verification (prevents TOCTOU), verifying the original input BEFORE
   * sanitization, sanitizing non-authenticated metadata only, and independently
   * re-verifying the sanitized snapshot before atomic indexing and persistence.
   */
  async indexTransactionEvidence(
    pkg,
    { expectedTxHash = null, locationRef = null, persistEvidence = true, persist = true } = {},
  ) {
    // 1. Synchronous immutable snapshot of ORIGINAL input BEFORE any await (prevents TOCTOU)
    let originalSerialized;
    let originalFrozen;
    try {
      originalSerialized = JSON.stringify(pkg);
      originalFrozen = deepFreeze(JSON.parse(originalSerialized));
    } catch {
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_PROOF, 'Transaction evidence package could not be serialized');
    }
    if (!originalFrozen || typeof originalFrozen !== 'object' || Array.isArray(originalFrozen)) {
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_PROOF, 'Transaction evidence package must be a plain object');
    }
    const txHashToCheck = expectedTxHash ?? originalFrozen?.tx_hash;
    const locRefSnapshot = typeof locationRef === 'string' ? locationRef.slice(0, 256) : null;

    return this._withLock(async () => {
      // 2. Verify ORIGINAL immutable snapshot BEFORE any sanitization
      const origRes = await verifyTransactionFinalityStrict(originalFrozen, txHashToCheck);
      if (!origRes.valid) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Refusing to index unverified transaction evidence: ${origRes.errors.join(', ')}`,
        );
      }

      // 3. Sanitize non-authenticated metadata only (fail-closed on malformed arrays)
      let sanitizedSnapshot;
      try {
        sanitizedSnapshot = sanitizeTransactionEvidencePackage(JSON.parse(originalSerialized));
      } catch (err) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Transaction evidence package failed sanitization: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      const frozenSnapshot = deepFreeze(sanitizedSnapshot);

      // 4. Independently re-verify SANITIZED immutable snapshot before indexing
      const res = await verifyTransactionFinalityStrict(frozenSnapshot, txHashToCheck);
      if (!res.valid) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.INVALID_PROOF,
          `Refusing to index transaction evidence after sanitization failed verification: ${res.errors.join(', ')}`,
        );
      }

      const prevState = persist ? this._snapshotState() : null;
      try {
        const bundleToIndex = frozenSnapshot.checkpoint?.finality_bundle ?? frozenSnapshot.finality_bundle;
        const blockIndexRes = this.indexFinalityBundle(bundleToIndex, {
          unverifiedProvenance: frozenSnapshot.unverified_provenance?.data ?? frozenSnapshot.unverified_provenance ?? null,
          persist: false,
        });

        const txHashKey = res.verified_transaction_hash.toLowerCase();
        const txLoc = persistEvidence
          ? {
              tx_hash: res.verified_transaction_hash,
              tx_index: res.verified_transaction_index,
              tx_block_number: res.verified_block_number,
              tx_block_hash: res.verified_block_hash,
              finalized_block_number: res.verified_finalized_block_number,
              finalized_block_hash: res.verified_finalized_block_hash,
              finality_mode: res.finality_mode,
              ancestry_length: res.ancestry_length,
              execution_succeeded: res.execution_succeeded,
              location_ref: locRefSnapshot,
              tx_evidence: JSON.parse(JSON.stringify(frozenSnapshot)),
              verified_location: true,
              trust_status: 'verified',
              indexed_at_iso: new Date().toISOString(),
              historical_record: true,
              implies_current_head: false,
            }
          : {
              // Explicitly persisted untrusted hint schema (no authenticated fields stored)
              tx_hash: res.verified_transaction_hash,
              tx_index: null,
              tx_block_number: null,
              tx_block_hash: null,
              finalized_block_number: null,
              finalized_block_hash: null,
              finality_mode: null,
              ancestry_length: null,
              execution_succeeded: null,
              location_ref: locRefSnapshot,
              tx_evidence: null,
              verified_location: false,
              trust_status: 'untrusted_hint',
              indexed_at_iso: new Date().toISOString(),
              historical_record: true,
              implies_current_head: false,
            };

        this.txLocations[txHashKey] = txLoc;
        this._enforceRetention();
        if (persist) this.save();
        return {
          status: blockIndexRes.status === 'duplicate' ? 'tx_location_indexed' : 'indexed',
          tx_location: structuredClone(txLoc),
          finality_record: blockIndexRes.record,
        };
      } catch (err) {
        if (prevState) this._restoreState(prevState);
        throw err;
      }
    });
  }

  /**
   * Resumable, bounded historical indexing workflow over Casimir carrier slots.
   * Supports progress reporting and AbortSignal cancellation.
   */
  async indexHistoricalRange({
    beaconUrl,
    fromSlot,
    toSlot,
    maxSlots = 64,
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
    signal = null,
    onProgress = null,
    persist = true,
  } = {}) {
    if (!beaconUrl) throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'beaconUrl is required');
    const start = BigInt(fromSlot);
    const end = BigInt(toSlot);
    if (start < 0n || end < start) {
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Invalid slot range: require 0 <= fromSlot <= toSlot');
    }
    const boundedMax = Math.min(Math.max(Number(maxSlots) || 64, 1), 1000);
    const summary = {
      from_slot: start.toString(10),
      to_slot: end.toString(10),
      scanned: 0,
      indexed: 0,
      duplicates: 0,
      skipped: 0,
      conflicts: 0,
      cancelled: false,
      last_processed_slot: null,
    };

    for (let slot = start; slot <= end && summary.scanned < boundedMax; slot += 1n) {
      if (signal?.aborted) {
        summary.cancelled = true;
        break;
      }
      summary.scanned += 1;
      summary.last_processed_slot = slot.toString(10);
      try {
        const bundle = await extractProofBundleFromCasimir({
          beaconUrl,
          carrierBlockId: slot.toString(10),
          fetchImpl,
          timeoutMs,
          maxRetries: 0,
          maxResponseBytes,
        });
        const idxRes = this.indexFinalityBundle(bundle, { persist: false });
        if (idxRes.status === 'indexed') summary.indexed += 1;
        else summary.duplicates += 1;
      } catch (err) {
        if (err instanceof WitnessError && err.code === WITNESS_ERROR_CODES.INDEX_CONFLICT) {
          summary.conflicts += 1;
        } else {
          summary.skipped += 1;
        }
      }
      if (typeof onProgress === 'function') {
        onProgress({ ...summary });
      }
    }

    if (summary.scanned > 0 && summary.last_processed_slot !== null) {
      this.scannedCarrierRanges.push({
        from_slot: start.toString(10),
        to_slot: summary.last_processed_slot,
        scanned: summary.scanned,
        indexed: summary.indexed,
        duplicates: summary.duplicates,
        skipped: summary.skipped,
        conflicts: summary.conflicts,
        cancelled: summary.cancelled,
        recorded_at_iso: new Date().toISOString(),
        note: 'Scanned carrier slots do NOT guarantee finality proof availability or verified coverage.',
      });
      if (this.scannedCarrierRanges.length > 100) {
        this.scannedCarrierRanges.splice(0, this.scannedCarrierRanges.length - 100);
      }
    }

    if (persist && this.filePath) this.save();
    return summary;
  }

  findByExecutionBlockNumber(num) {
    const rec = this.byExecutionBlock[String(num)];
    return rec ? structuredClone(rec) : null;
  }

  findByExecutionBlockHash(hash) {
    const num = this.blockHashToNumber[String(hash).toLowerCase()];
    return num && this.byExecutionBlock[num] ? structuredClone(this.byExecutionBlock[num]) : null;
  }

  findByBeaconRoot(root) {
    const num = this.beaconRootToNumber[String(root).toLowerCase()];
    return num && this.byExecutionBlock[num] ? structuredClone(this.byExecutionBlock[num]) : null;
  }

  findByTransactionHash(txHash) {
    const loc = this.txLocations[String(txHash).toLowerCase()];
    return loc ? structuredClone(loc) : null;
  }

  findCoveringFinality(targetBlockNum, maxAncestryLength = 64) {
    const target = BigInt(targetBlockNum);
    const direct = this.byExecutionBlock[target.toString(10)];
    if (direct) return { mode: 'direct', distance: 0, record: structuredClone(direct) };

    let best = null;
    for (const [numStr, rec] of Object.entries(this.byExecutionBlock)) {
      const n = BigInt(numStr);
      if (n <= target) continue;
      const dist = Number(n - target);
      if (dist <= maxAncestryLength && (!best || dist < best.distance)) {
        best = { mode: 'descendant_ancestry', distance: dist, record: structuredClone(rec) };
      }
    }
    return best;
  }

  search({ query = '', limit = 50 } = {}) {
    const q = String(query).trim().toLowerCase();
    const boundedLimit = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const blocks = Object.values(this.byExecutionBlock)
      .filter(
        (r) =>
          !q ||
          r.execution_block_number === q ||
          r.execution_block_hash.toLowerCase().includes(q) ||
          r.finalized_beacon_root.toLowerCase().includes(q) ||
          String(r.finalized_beacon_height) === q,
      )
      .sort((a, b) => (BigInt(b.execution_block_number) > BigInt(a.execution_block_number) ? 1 : -1))
      .slice(0, boundedLimit)
      .map((r) => structuredClone(r));

    const transactions = Object.values(this.txLocations)
      .filter(
        (t) =>
          !q ||
          t.tx_hash.toLowerCase().includes(q) ||
          t.tx_block_number === q ||
          t.tx_block_hash.toLowerCase().includes(q),
      )
      .slice(0, boundedLimit)
      .map((t) => structuredClone(t));

    return { blocks, transactions, conflicts: this.conflicts.length, conflict_records: structuredClone(this.conflicts.slice(-20)) };
  }

  getLatestRecord() {
    const nums = Object.keys(this.byExecutionBlock).sort((a, b) => (BigInt(b) > BigInt(a) ? 1 : -1));
    return nums.length > 0 ? structuredClone(this.byExecutionBlock[nums[0]]) : null;
  }

  getCoverage() {
    const sortedNums = Object.keys(this.byExecutionBlock)
      .map((s) => BigInt(s))
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const verifiedRanges = mergeRanges(sortedNums);
    const gaps = [];
    for (let i = 1; i < verifiedRanges.length && gaps.length < 50; i++) {
      const prevEnd = BigInt(verifiedRanges[i - 1].to);
      const nextStart = BigInt(verifiedRanges[i].from);
      if (nextStart > prevEnd + 1n) {
        gaps.push({
          from: (prevEnd + 1n).toString(10),
          to: (nextStart - 1n).toString(10),
          missing_blocks: (nextStart - prevEnd - 1n).toString(10),
        });
      }
    }
    const latest = this.getLatestRecord();
    let verifiedTxEvidenceCount = 0;
    let untrustedHintCount = 0;
    let pendingReverifyCount = 0;
    for (const loc of Object.values(this.txLocations)) {
      if (loc.trust_status === 'verified' && loc.tx_evidence) verifiedTxEvidenceCount += 1;
      else if (loc.trust_status === 'pending_async_reverification') pendingReverifyCount += 1;
      else untrustedHintCount += 1;
    }

    return {
      schema_version: INDEX_SCHEMA_VERSION,
      retention_policy: 'cascade_evict_dependent_tx_locations',
      authenticated_indexed_ranges: verifiedRanges,
      gaps,
      scanned_carrier_ranges: structuredClone(this.scannedCarrierRanges),
      newest_verified_checkpoint: latest
        ? {
            execution_block_number: latest.execution_block_number,
            execution_block_hash: latest.execution_block_hash,
            finalized_beacon_height: latest.finalized_beacon_height,
            finalized_beacon_root: latest.finalized_beacon_root,
            historical_record: true,
            implies_current_head: false,
          }
        : null,
      historical_proof_availability: {
        verified_block_count: sortedNums.length,
        verified_tx_evidence_count: verifiedTxEvidenceCount,
        pending_reverification_count: pendingReverifyCount,
        untrusted_hint_count: untrustedHintCount,
        evicted_blocks_count: this.retentionStats.evicted_blocks_count,
        evicted_tx_locations_count: this.retentionStats.evicted_tx_locations_count,
        missing_proof_implies_unfinalized: false,
        note: 'Absence of a historical proof in this index means unavailable locally, NOT lack of finality.',
      },
      historical_only: true,
      implies_current_head: false,
    };
  }

  stats() {
    const diskBytes = this.filePath && fs.existsSync(this.filePath) ? fs.statSync(this.filePath).size : 0;
    return {
      schema_version: INDEX_SCHEMA_VERSION,
      retention_policy: 'cascade_evict_dependent_tx_locations',
      indexed_blocks: Object.keys(this.byExecutionBlock).length,
      max_records: this.maxRecords,
      indexed_transactions: Object.keys(this.txLocations).length,
      conflicts_count: this.conflicts.length,
      max_conflicts: this.maxConflicts,
      max_db_bytes: this.maxDbBytes,
      evicted_blocks_count: this.retentionStats.evicted_blocks_count,
      evicted_tx_locations_count: this.retentionStats.evicted_tx_locations_count,
      cursor: { ...this.cursor },
      disk_bytes: diskBytes,
      trust_anchor_genesis_sha256: this.trustAnchorGenesis,
      coverage: this.getCoverage(),
    };
  }
}
