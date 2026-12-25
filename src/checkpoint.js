import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { verifyProofBundle } from './verifier.js';
import { assertPlainObject } from './validation.js';
import { sanitizeFinalityBundle } from './http-utils.js';

export const CHECKPOINT_VERSION = '0.3.0-rc.2';
export const SUPPORTED_CHECKPOINT_VERSIONS = new Set(['0.3.0-rc.1', '0.3.0-rc.2']);

/**
 * Builds a portable, independently verifiable QMS Trusted Checkpoint from a
 * genuine execution-bound finality proof bundle.
 * Always verifies the bundle against the pinned genesis anchor first.
 */
export function buildCheckpoint(finalityBundle) {
  const res = verifyProofBundle(finalityBundle, { requireExecutionBinding: true });
  if (!res.valid || res.status !== 'execution_bound') {
    throw new Error(
      `Cannot build checkpoint from unverified finality bundle (${res.status}): ${res.errors.join(', ')}`,
    );
  }

  return {
    checkpoint_version: CHECKPOINT_VERSION,
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    protocol: res.protocol,
    trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
    trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
    finalized_beacon_root: res.finalized_root,
    finalized_beacon_height: res.finalized_height,
    execution_block_hash: res.verified_execution_block_hash,
    execution_block_number: res.verified_execution_block_number,
    finality_bundle: sanitizeFinalityBundle(finalityBundle),
  };
}

/**
 * Independently verifies a portable checkpoint against the immutable pinned
 * QMS Testnet 2 genesis trust anchor. NEVER accepts an untrusted checkpoint
 * as a replacement for the pinned genesis anchor.
 */
export function verifyCheckpoint(checkpoint) {
  const errors = [];
  const checks = {
    schema: false,
    network_identity: false,
    trust_anchor_pinned: false,
    finality_evidence: false,
    checkpoint_fields_match_proof: false,
  };

  try {
    assertPlainObject(checkpoint, 'checkpoint');
    if (!SUPPORTED_CHECKPOINT_VERSIONS.has(checkpoint.checkpoint_version)) {
      errors.push(`unsupported_checkpoint_version:${String(checkpoint.checkpoint_version)}`);
    }
    if (
      !checkpoint.finality_bundle ||
      typeof checkpoint.finality_bundle !== 'object' ||
      typeof checkpoint.finalized_beacon_root !== 'string' ||
      checkpoint.finalized_beacon_height === undefined ||
      typeof checkpoint.execution_block_hash !== 'string' ||
      checkpoint.execution_block_number === undefined
    ) {
      throw new Error('Missing mandatory checkpoint fields');
    }
    checks.schema = true;

    checks.network_identity =
      checkpoint.network === QMS_TESTNET2_TRUST_ANCHOR.network &&
      checkpoint.chain_id === QMS_TESTNET2_TRUST_ANCHOR.chainId &&
      checkpoint.protocol === 'qms-cft-hybrid';
    if (!checks.network_identity) {
      errors.push('checkpoint_network_identity_mismatch');
    }

    checks.trust_anchor_pinned =
      checkpoint.trust_anchor_genesis_sha256 === QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256 &&
      checkpoint.trust_anchor_pk_sha256 === QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256;
    if (!checks.trust_anchor_pinned) {
      errors.push('checkpoint_trust_anchor_mismatch');
    }

    const finRes = verifyProofBundle(checkpoint.finality_bundle, {
      requireExecutionBinding: true,
      expectedExecutionBlockHash: checkpoint.execution_block_hash,
      expectedExecutionBlockNumber: checkpoint.execution_block_number,
    });
    checks.finality_evidence = finRes.valid && finRes.status === 'execution_bound';
    if (!checks.finality_evidence) {
      errors.push(...finRes.errors.map((e) => `finality:${e}`));
    }

    if (checks.finality_evidence) {
      checks.checkpoint_fields_match_proof =
        finRes.finalized_root.toLowerCase() === checkpoint.finalized_beacon_root.toLowerCase() &&
        finRes.finalized_height === String(checkpoint.finalized_beacon_height) &&
        finRes.verified_execution_block_hash.toLowerCase() === checkpoint.execution_block_hash.toLowerCase() &&
        finRes.verified_execution_block_number === String(checkpoint.execution_block_number);
      if (!checks.checkpoint_fields_match_proof) {
        errors.push('checkpoint_fields_mismatch_finality_proof');
      }
    }

    const valid =
      checks.schema &&
      checks.network_identity &&
      checks.trust_anchor_pinned &&
      checks.finality_evidence &&
      checks.checkpoint_fields_match_proof &&
      errors.length === 0;

    return {
      valid,
      network: QMS_TESTNET2_TRUST_ANCHOR.network,
      chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
      protocol: 'qms-cft-hybrid',
      trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
      finalized_beacon_root: valid ? finRes.finalized_root : null,
      finalized_beacon_height: valid ? finRes.finalized_height : null,
      execution_block_hash: valid ? finRes.verified_execution_block_hash : null,
      execution_block_number: valid ? finRes.verified_execution_block_number : null,
      finality_result: finRes,
      checks,
      errors,
    };
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return {
      valid: false,
      network: QMS_TESTNET2_TRUST_ANCHOR.network,
      chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
      protocol: 'qms-cft-hybrid',
      trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
      finalized_beacon_root: null,
      finalized_beacon_height: null,
      execution_block_hash: null,
      execution_block_number: null,
      finality_result: null,
      checks,
      errors,
    };
  }
}
