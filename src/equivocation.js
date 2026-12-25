import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { verifyProofBundle } from './verifier.js';
import { buildContext, messageRepresentative } from './adapters/qms-cft-hybrid.js';
import { hashTreeRootFinalizedRoot } from './ssz.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { sanitizeFinalityBundle } from './http-utils.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';
import { assertPlainObject, bytesToHex, hexToBytesStrict, parseCanonicalUint64 } from './validation.js';

export const EQUIVOCATION_EVIDENCE_VERSION = '0.4.0-rc.5';
export const EQUIVOCATION_STORE_SCHEMA = 'witness-equivocation-store-v1';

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
        // ignore
      }
    }
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // ignore
    }
    throw err;
  }
}

function computeCanonicalEvidenceHash(evidenceBody) {
  return sha256Hex(JSON.stringify(evidenceBody));
}

function extractDomainMetadata(bundle) {
  return {
    context_type: bundle.context_type ?? QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization,
    fork_version: (bundle.fork_version ?? QMS_TESTNET2_TRUST_ANCHOR.forkVersion).toLowerCase(),
    genesis_state_root: (bundle.genesis_state_root ?? QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot).toLowerCase(),
    genesis_ssz_sha256: (bundle.genesis_ssz_sha256 ?? QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256).toLowerCase(),
  };
}

/**
 * Detects cryptographically proven QMS finalizer equivocation between two
 * independently verified finality proof bundles against the IMMUTABLE pinned
 * QMS Testnet 2 trust anchor.
 *
 * Security invariants:
 * - NEVER accepts any trust-anchor or public-key override.
 * - Requires BOTH bundles to be validly signed by the pinned authorized signer
 *   at the exact same finalized height and network domain with conflicting roots.
 * - Distinguishes execution-layer inconsistencies from consensus finalizer equivocation.
 */
export function detectEquivocation(bundleA, bundleB) {
  let cleanA;
  let cleanB;
  try {
    cleanA = sanitizeFinalityBundle(JSON.parse(JSON.stringify(bundleA)));
    cleanB = sanitizeFinalityBundle(JSON.parse(JSON.stringify(bundleB)));
  } catch {
    return {
      equivocation_detected: false,
      classification: 'malformed_input',
      errors: ['bundles_could_not_be_serialized'],
      evidence: null,
    };
  }

  const resA = verifyProofBundle(cleanA, { requireExecutionBinding: false });
  const resB = verifyProofBundle(cleanB, { requireExecutionBinding: false });

  if (!resA.consensus_verified || !resB.consensus_verified) {
    return {
      equivocation_detected: false,
      classification: 'unverified_or_unauthorized_proof',
      errors: [
        ...(!resA.consensus_verified ? ['bundle_a_not_consensus_verified', ...resA.errors.map((e) => `a:${e}`)] : []),
        ...(!resB.consensus_verified ? ['bundle_b_not_consensus_verified', ...resB.errors.map((e) => `b:${e}`)] : []),
      ],
      evidence: null,
    };
  }

  if (resA.finalized_height !== resB.finalized_height) {
    return {
      equivocation_detected: false,
      classification: 'different_heights',
      errors: ['proofs_have_different_finalized_heights'],
      evidence: null,
    };
  }

  const rootA = resA.finalized_root.toLowerCase();
  const rootB = resB.finalized_root.toLowerCase();

  if (rootA === rootB) {
    const execA = resA.diagnostics?.inclusion_block_hash?.toLowerCase() ?? null;
    const execB = resB.diagnostics?.inclusion_block_hash?.toLowerCase() ?? null;
    if (resA.execution_bound !== resB.execution_bound || (execA && execB && execA !== execB)) {
      return {
        equivocation_detected: false,
        classification: 'execution_inconsistency_not_equivocation',
        errors: ['same_consensus_root_execution_layer_mismatch'],
        evidence: null,
      };
    }
    return {
      equivocation_detected: false,
      classification: 'identical_signed_root',
      errors: [],
      evidence: null,
    };
  }

  // Canonical deterministic ordering by finalized root
  const [firstBundle, secondBundle, firstRoot, secondRoot] =
    rootA < rootB ? [cleanA, cleanB, rootA, rootB] : [cleanB, cleanA, rootB, rootA];

  const firstJson = JSON.stringify(firstBundle);
  const secondJson = JSON.stringify(secondBundle);
  const body = {
    evidence_version: EQUIVOCATION_EVIDENCE_VERSION,
    synthetic: false,
    incident_class: 'finalizer_equivocation',
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    protocol: 'qms-cft-hybrid',
    trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
    domain: extractDomainMetadata(firstBundle),
    trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    authorized_signer_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
    finalized_height: resA.finalized_height,
    root_a: firstRoot,
    root_b: secondRoot,
    signature_a: firstBundle.finalization_message.signature.toLowerCase(),
    signature_b: secondBundle.finalization_message.signature.toLowerCase(),
    bundle_a_sha256: sha256Hex(firstJson),
    bundle_b_sha256: sha256Hex(secondJson),
    bundle_a: firstBundle,
    bundle_b: secondBundle,
  };

  return {
    equivocation_detected: true,
    classification: 'finalizer_equivocation',
    errors: [],
    evidence: {
      ...body,
      evidence_sha256: computeCanonicalEvidenceHash(body),
    },
  };
}

/**
 * Independently re-verifies an exported portable equivocation evidence bundle
 * against the IMMUTABLE pinned QMS Testnet 2 trust anchor.
 * Rejects synthetic, malformed, tampered, or unauthorized evidence.
 */
export function verifyEquivocationEvidence(input) {
  const errors = [];
  let evidence = input;
  try {
    if (typeof input === 'string') {
      evidence = JSON.parse(input);
    } else {
      evidence = JSON.parse(JSON.stringify(input));
    }
    assertPlainObject(evidence, 'equivocation_evidence');
  } catch (err) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: 'malformed_input',
      evidence_sha256: null,
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  if (evidence.synthetic === true) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: 'synthetic_evidence_rejected_as_qms_incident',
      evidence_sha256: null,
      errors: ['synthetic_equivocation_cannot_verify_against_pinned_qms_anchor'],
    };
  }

  if (
    evidence.incident_class !== 'finalizer_equivocation' ||
    evidence.network !== QMS_TESTNET2_TRUST_ANCHOR.network ||
    evidence.chain_id !== QMS_TESTNET2_TRUST_ANCHOR.chainId ||
    evidence.protocol !== 'qms-cft-hybrid' ||
    evidence.trust_anchor_genesis_sha256 !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256 ||
    evidence.authorized_signer_pk_sha256 !== QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256
  ) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: 'trust_anchor_or_domain_mismatch',
      evidence_sha256: null,
      errors: ['evidence_metadata_does_not_match_pinned_qms_testnet2_anchor'],
    };
  }

  const { evidence_sha256: claimedHash, ...body } = evidence;
  if (typeof claimedHash !== 'string' || !/^[0-9a-f]{64}$/.test(claimedHash)) {
    errors.push('invalid_evidence_sha256');
  } else if (computeCanonicalEvidenceHash(body) !== claimedHash) {
    errors.push('evidence_sha256_mismatch');
  }

  if (!body.bundle_a || !body.bundle_b) {
    errors.push('missing_proof_bundles');
  } else {
    if (sha256Hex(JSON.stringify(body.bundle_a)) !== body.bundle_a_sha256) {
      errors.push('bundle_a_sha256_mismatch');
    }
    if (sha256Hex(JSON.stringify(body.bundle_b)) !== body.bundle_b_sha256) {
      errors.push('bundle_b_sha256_mismatch');
    }
  }

  if (errors.length > 0) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: 'corrupt_evidence',
      evidence_sha256: null,
      errors,
    };
  }

  const detected = detectEquivocation(body.bundle_a, body.bundle_b);
  if (!detected.equivocation_detected || !detected.evidence) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: detected.classification,
      evidence_sha256: null,
      errors: detected.errors.length > 0 ? detected.errors : ['underlying_bundles_do_not_prove_equivocation'],
    };
  }

  if (detected.evidence.evidence_sha256 !== claimedHash) {
    return {
      valid: false,
      genuine_qms_incident: false,
      classification: 'canonical_hash_mismatch',
      evidence_sha256: null,
      errors: ['reconstructed_canonical_evidence_hash_mismatch'],
    };
  }

  return {
    valid: true,
    genuine_qms_incident: true,
    classification: 'finalizer_equivocation',
    finalized_height: detected.evidence.finalized_height,
    root_a: detected.evidence.root_a,
    root_b: detected.evidence.root_b,
    authorized_signer_pk_sha256: detected.evidence.authorized_signer_pk_sha256,
    trust_anchor_genesis_sha256: detected.evidence.trust_anchor_genesis_sha256,
    evidence_sha256: detected.evidence.evidence_sha256,
    errors: [],
  };
}

/**
 * Isolated SYNTHETIC-ONLY equivocation verifier strictly for test/demo harnesses.
 * NEVER uses or overrides the pinned QMS Testnet 2 trust anchor and ALWAYS sets
 * `genuine_qms_incident: false`.
 */
export function verifySyntheticEquivocationFixture(input) {
  let ev;
  try {
    ev = typeof input === 'string' ? JSON.parse(input) : JSON.parse(JSON.stringify(input));
    assertPlainObject(ev, 'synthetic_equivocation_evidence');
  } catch (err) {
    return {
      valid: false,
      synthetic: true,
      genuine_qms_incident: false,
      incident_scope: 'synthetic_test_only',
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  if (ev.synthetic !== true) {
    return {
      valid: false,
      synthetic: false,
      genuine_qms_incident: false,
      incident_scope: 'rejected_missing_synthetic_flag',
      errors: ['use_verifyEquivocationEvidence_for_non_synthetic_evidence'],
    };
  }

  const { evidence_sha256: claimedHash, ...body } = ev;
  const errors = [];
  if (typeof claimedHash !== 'string' || computeCanonicalEvidenceHash(body) !== claimedHash) {
    errors.push('evidence_sha256_mismatch');
  }

  let pkBytes;
  let rootABytes;
  let rootBBytes;
  let sigABytes;
  let sigBBytes;
  let heightBig;
  let ctxBytes;
  try {
    pkBytes = hexToBytesStrict(body.synthetic_signer_public_key, 1344, 'synthetic_signer_public_key');
    rootABytes = hexToBytesStrict(body.root_a, 32, 'root_a');
    rootBBytes = hexToBytesStrict(body.root_b, 32, 'root_b');
    sigABytes = hexToBytesStrict(body.signature_a, 2484, 'signature_a');
    sigBBytes = hexToBytesStrict(body.signature_b, 2484, 'signature_b');
    heightBig = parseCanonicalUint64(body.finalized_height, 'finalized_height');
    ctxBytes = buildContext(
      body.domain.context_type,
      hexToBytesStrict(body.domain.fork_version, 4, 'domain.fork_version'),
      hexToBytesStrict(body.domain.genesis_state_root, 32, 'domain.genesis_state_root'),
    );
  } catch (err) {
    return {
      valid: false,
      synthetic: true,
      genuine_qms_incident: false,
      incident_scope: 'synthetic_test_only',
      errors: [err instanceof Error ? err.message : String(err)],
    };
  }

  if (body.root_a.toLowerCase() === body.root_b.toLowerCase()) {
    errors.push('roots_do_not_conflict');
  }

  const mldsaPk = pkBytes.subarray(0, 1312);
  const edPk = pkBytes.subarray(1312, 1344);
  const mA = messageRepresentative(hashTreeRootFinalizedRoot(rootABytes, heightBig), ctxBytes);
  const mB = messageRepresentative(hashTreeRootFinalizedRoot(rootBBytes, heightBig), ctxBytes);

  const okA =
    ml_dsa44.verify(sigABytes.subarray(0, 2420), mA, mldsaPk) === true &&
    ed25519.verify(sigABytes.subarray(2420, 2484), mA, edPk, { zip215: false }) === true;
  const okB =
    ml_dsa44.verify(sigBBytes.subarray(0, 2420), mB, mldsaPk) === true &&
    ed25519.verify(sigBBytes.subarray(2420, 2484), mB, edPk, { zip215: false }) === true;

  if (!okA) errors.push('invalid_synthetic_signature_a');
  if (!okB) errors.push('invalid_synthetic_signature_b');

  if (body.bundle_a_sha256 !== sha256Hex(JSON.stringify(body.bundle_a))) {
    errors.push('bundle_a_sha256_mismatch');
  }
  if (body.bundle_b_sha256 !== sha256Hex(JSON.stringify(body.bundle_b))) {
    errors.push('bundle_b_sha256_mismatch');
  }

  return {
    valid: errors.length === 0,
    synthetic: true,
    genuine_qms_incident: false,
    incident_scope: 'synthetic_test_only',
    finalized_height: errors.length === 0 ? heightBig.toString(10) : null,
    root_a: errors.length === 0 ? bytesToHex(rootABytes) : null,
    root_b: errors.length === 0 ? bytesToHex(rootBBytes) : null,
    evidence_sha256: errors.length === 0 ? claimedHash : null,
    errors,
  };
}

/**
 * Bounded, atomic persistent store for independently verified equivocation evidence.
 */
export class EquivocationStore {
  constructor({ filePath = null, maxRecords = 200, maxBytes = 16 * 1024 * 1024 } = {}) {
    this.filePath = filePath;
    this.maxRecords = Number.isInteger(maxRecords) && maxRecords > 0 ? maxRecords : 200;
    this.maxBytes = Number.isInteger(maxBytes) && maxBytes > 0 ? maxBytes : 16 * 1024 * 1024;
    /** @type {Map<string, object>} evidence_sha256 -> evidence */
    this.records = new Map();
    if (this.filePath && fs.existsSync(this.filePath)) {
      this.load();
    }
  }

  save() {
    if (!this.filePath) return false;
    const body = JSON.stringify({
      schema_version: EQUIVOCATION_STORE_SCHEMA,
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      entries: Array.from(this.records.values()),
    });
    const wrapper = JSON.stringify(
      {
        schema_version: EQUIVOCATION_STORE_SCHEMA,
        checksum_sha256: sha256Hex(body),
        data: JSON.parse(body),
      },
      null,
      2,
    );
    if (Buffer.byteLength(wrapper, 'utf8') > this.maxBytes) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.PAYLOAD_TOO_LARGE,
        `Equivocation store exceeds maxBytes (${this.maxBytes})`,
      );
    }
    writeFileAtomic(this.filePath, wrapper);
    return true;
  }

  load() {
    if (!this.filePath || !fs.existsSync(this.filePath)) return false;
    const raw = fs.readFileSync(this.filePath, 'utf8');
    const wrapper = JSON.parse(raw);
    if (!wrapper?.data || typeof wrapper.checksum_sha256 !== 'string') {
      throw new WitnessError(WITNESS_ERROR_CODES.EQUIVOCATION_INVALID, 'Equivocation store missing checksum');
    }
    if (sha256Hex(JSON.stringify(wrapper.data)) !== wrapper.checksum_sha256) {
      throw new WitnessError(WITNESS_ERROR_CODES.EQUIVOCATION_INVALID, 'Equivocation store checksum mismatch');
    }
    if (
      wrapper.data.schema_version !== EQUIVOCATION_STORE_SCHEMA ||
      wrapper.data.trust_anchor_genesis_sha256 !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256
    ) {
      throw new WitnessError(WITNESS_ERROR_CODES.TRUST_ANCHOR_MISMATCH, 'Equivocation store schema or anchor mismatch');
    }
    const next = new Map();
    for (const ev of wrapper.data.entries ?? []) {
      const check = verifyEquivocationEvidence(ev);
      if (!check.valid) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.EQUIVOCATION_INVALID,
          `Persisted equivocation record failed re-verification: ${check.errors.join(', ')}`,
        );
      }
      next.set(check.evidence_sha256, JSON.parse(JSON.stringify(ev)));
    }
    this.records = next;
    return true;
  }

  put(evidence, { persist = true } = {}) {
    const snap = JSON.parse(JSON.stringify(evidence));
    const check = verifyEquivocationEvidence(snap);
    if (!check.valid) {
      throw new WitnessError(
        WITNESS_ERROR_CODES.EQUIVOCATION_INVALID,
        `Refusing to store invalid equivocation evidence: ${check.errors.join(', ')}`,
      );
    }
    const prev = new Map(this.records);
    const duplicate = this.records.has(check.evidence_sha256);
    this.records.set(check.evidence_sha256, snap);
    while (this.records.size > this.maxRecords) {
      const oldest = this.records.keys().next().value;
      this.records.delete(oldest);
    }
    if (persist) {
      try {
        this.save();
      } catch (err) {
        this.records = prev;
        throw new WitnessError(
          WITNESS_ERROR_CODES.PERSISTENCE_FAILED,
          `Failed to persist equivocation store: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
    }
    return { stored: !duplicate, duplicate, evidence_sha256: check.evidence_sha256 };
  }

  get(evidenceSha256) {
    const rec = this.records.get(evidenceSha256);
    return rec ? JSON.parse(JSON.stringify(rec)) : null;
  }

  list() {
    return Array.from(this.records.values()).map((r) => JSON.parse(JSON.stringify(r)));
  }
}
