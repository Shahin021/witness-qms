import { AfgjortBftPlaceholderAdapter } from './adapters/protocol-adapter.js';
import { QmsCftHybridAdapter } from './adapters/qms-cft-hybrid.js';
import { createBaseVerificationResult } from './result.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { hexToBytesStrict } from './validation.js';

const ADAPTERS = new Map([
  ['qms-cft-hybrid', new QmsCftHybridAdapter()],
  ['qms-afgjort-bft', new AfgjortBftPlaceholderAdapter()],
]);

/**
 * Verifies a QMS finality proof bundle against the immutable Testnet 2 trust anchor.
 *
 * Status values:
 * - 'execution_bound': valid:true — consensus hybrid signature AND header + SSZ execution block_hash/block_number proofs verified.
 * - 'consensus_verified': valid:false — consensus hybrid signature verified, but execution Merkle inclusion proof was omitted.
 * - 'incomplete': valid:false — mandatory evidence missing under strict mode.
 * - 'invalid': valid:false — any encoding, schema, domain, authorization, signature, or Merkle check failed.
 *
 * Note: options.expectedExecutionBlockHash and options.expectedExecutionBlockNumber
 * are OPTIONAL in generic bundle verification. Use verifyExecutionBlockFinality()
 * when a valid expected execution block hash is mandatory.
 */
export function verifyProofBundle(bundle, options = {}) {
  const protocolId = options.protocol ?? bundle?.protocol ?? 'qms-cft-hybrid';
  const adapter = ADAPTERS.get(protocolId);
  if (!adapter) {
    return createBaseVerificationResult(protocolId, {
      error: 'unsupported_protocol',
      errors: [`unsupported_protocol:${protocolId}`],
      message: `Unsupported finality protocol: ${String(protocolId)}`,
    });
  }
  return adapter.verify(bundle, options);
}

/**
 * Strict helper requiring full execution-bound proof AND a valid 32-byte
 * expected execution block hash.
 */
export function verifyExecutionBlockFinality(
  bundle,
  expectedExecutionBlockHash,
  expectedExecutionBlockNumber = undefined,
) {
  if (typeof expectedExecutionBlockHash !== 'string' || expectedExecutionBlockHash.trim().length === 0) {
    const res = createBaseVerificationResult(bundle?.protocol ?? 'qms-cft-hybrid', {
      errors: ['missing_expected_execution_block_hash'],
      message: 'verifyExecutionBlockFinality requires a valid 32-byte 0x-prefixed expectedExecutionBlockHash.',
    });
    res.checks.expected_execution_block_hash = false;
    return res;
  }

  try {
    hexToBytesStrict(expectedExecutionBlockHash, 32, 'expectedExecutionBlockHash');
  } catch (err) {
    const res = createBaseVerificationResult(bundle?.protocol ?? 'qms-cft-hybrid', {
      errors: ['invalid_expected_execution_block_hash', err instanceof Error ? err.message : String(err)],
      message: 'verifyExecutionBlockFinality requires a valid 32-byte 0x-prefixed expectedExecutionBlockHash.',
    });
    res.checks.expected_execution_block_hash = false;
    return res;
  }

  return verifyProofBundle(bundle, {
    requireExecutionBinding: true,
    expectedExecutionBlockHash,
    expectedExecutionBlockNumber,
  });
}

export { QMS_TESTNET2_TRUST_ANCHOR };
