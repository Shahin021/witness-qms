import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';

export function createEmptyChecks() {
  return {
    input_limits: false,
    schema: false,
    encoding: false,
    network_domain: false,
    key_authorized: false,
    mldsa44_signature: false,
    ed25519_signature: false,
    hybrid_signature: false,
    header_binding: null,
    execution_block_hash_inclusion: null,
    execution_block_number_inclusion: null,
    expected_execution_block_hash: null,
    expected_execution_block_number: null,
  };
}

/**
 * Canonical runtime VerificationResult builder used by every adapter and verifier path
 * so runtime objects always conform to src/index.d.ts.
 */
export function createBaseVerificationResult(protocolId, overrides = {}) {
  return {
    status: 'invalid',
    valid: false,
    consensus_verified: false,
    execution_bound: false,
    protocol: String(protocolId),
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
    trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
    finalized_height: null,
    finalized_root: null,
    verified_execution_block_hash: null,
    verified_execution_block_number: null,
    carrier_slot: null,
    carrier_slot_verified: false,
    provenance: {
      carrier_slot: null,
      source: null,
      verified: false,
    },
    diagnostics: {
      inclusion_block_hash: null,
      inclusion_block_number: null,
    },
    context_hex: null,
    message_tree_hash: null,
    message_representative_len: null,
    checks: createEmptyChecks(),
    errors: [],
    warnings: [],
    ...overrides,
  };
}
