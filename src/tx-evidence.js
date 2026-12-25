import { verifyEvmHeader } from './evm/header.js';
import { decodeSignedTransaction } from './evm/transaction.js';
import { decodeReceipt } from './evm/receipt.js';
import { verifyIndexedMerkleProof } from './evm/mpt.js';
import { verifyCheckpoint } from './checkpoint.js';
import { verifyHeaderAncestry, MAX_ANCESTRY_HEADERS } from './ancestry.js';
import { verifyProofBundle } from './verifier.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import {
  assertPlainObject,
  constantTimeEqual,
  hexToBytesStrict,
  parseCanonicalUint64,
} from './validation.js';

export const TX_EVIDENCE_VERSION = '0.4.0-rc.5';
export const MAX_TX_EVIDENCE_BYTES = 10 * 1024 * 1024; // 10 MiB strict limit

function normalizeHexOrNull(val) {
  return typeof val === 'string' ? val.toLowerCase() : null;
}

function areFinalityBundlesConsistent(directBundle, checkpointBundle, directRes, checkpointRes) {
  if (!directRes?.valid || !checkpointRes?.valid) return false;
  if (
    normalizeHexOrNull(directRes.finalized_root) !== normalizeHexOrNull(checkpointRes.finalized_root) ||
    directRes.finalized_height !== checkpointRes.finalized_height ||
    normalizeHexOrNull(directRes.verified_execution_block_hash) !==
      normalizeHexOrNull(checkpointRes.verified_execution_block_hash) ||
    directRes.verified_execution_block_number !== checkpointRes.verified_execution_block_number
  ) {
    return false;
  }

  const sigA = normalizeHexOrNull(directBundle?.finalization_message?.signature);
  const sigB = normalizeHexOrNull(checkpointBundle?.finalization_message?.signature);
  if (!sigA || !sigB || sigA !== sigB) return false;

  const bodyA = normalizeHexOrNull(directBundle?.execution_inclusion?.body_root);
  const bodyB = normalizeHexOrNull(checkpointBundle?.execution_inclusion?.body_root);
  if (bodyA !== bodyB) return false;

  const forkA = normalizeHexOrNull(directBundle?.fork_version);
  const forkB = normalizeHexOrNull(checkpointBundle?.fork_version);
  if (forkA !== forkB) return false;

  const slotA = directBundle?.target_header?.slot !== undefined ? String(directBundle.target_header.slot) : null;
  const slotB = checkpointBundle?.target_header?.slot !== undefined ? String(checkpointBundle.target_header.slot) : null;
  if (slotA !== slotB) return false;

  const pkA = normalizeHexOrNull(directBundle?.finalizer_public_key);
  const pkB = normalizeHexOrNull(checkpointBundle?.finalizer_public_key);
  if (pkA !== pkB) return false;

  const bhLeafA = normalizeHexOrNull(directBundle?.execution_inclusion?.block_hash_proof?.leaf);
  const bhLeafB = normalizeHexOrNull(checkpointBundle?.execution_inclusion?.block_hash_proof?.leaf);
  const bnLeafA = directBundle?.execution_inclusion?.block_number_proof?.leaf !== undefined
    ? String(directBundle.execution_inclusion.block_number_proof.leaf)
    : null;
  const bnLeafB = checkpointBundle?.execution_inclusion?.block_number_proof?.leaf !== undefined
    ? String(checkpointBundle.execution_inclusion.block_number_proof.leaf)
    : null;
  if (bhLeafA !== bhLeafB || bnLeafA !== bnLeafB) return false;

  return true;
}

/**
 * Verifies a complete QMS Transaction Evidence Package offline against:
 * 1. Pinned genesis authorization + ML-DSA-44 & Ed25519 hybrid finality proof (or checkpoint).
 * 2. SSZ execution block hash (gindex 972) and block number (gindex 966) binding.
 * 3. Direct finality OR bounded descendant execution header ancestry.
 * 4. Canonical EVM block header RLP reconstruction & Keccak-256 hash.
 * 5. Transaction MPT inclusion proof against the authenticated transactionsRoot.
 * 6. Receipt MPT inclusion proof against the authenticated receiptsRoot.
 * 7. Envelope-type consistency between transaction and receipt.
 * 8. Strict separation of execution success (status 1 vs 0) from proof validity.
 *
 * Requires an independently supplied `expectedTxHash` for strict tx-specific verification.
 */
export async function verifyTransactionEvidence(input, options = {}) {
  const errors = [];
  const warnings = [];
  const checks = {
    input_limits: false,
    schema: false,
    expected_tx_hash: null,
    expected_block_number: null,
    min_finalized_height: null,
    finality_proof: false,
    checkpoint: null,
    finality_consistency: null,
    ancestry: null,
    evm_header: false,
    transaction_encoding: false,
    transaction_hash_match: false,
    transaction_inclusion: false,
    receipt_encoding: false,
    receipt_inclusion: false,
    envelope_type_match: false,
  };

  const baseResult = (overrides = {}) => ({
    status: 'invalid',
    valid: false,
    version: TX_EVIDENCE_VERSION,
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    protocol: 'qms-cft-hybrid',
    trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
    trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
    finality_mode: null,
    ancestry_length: 0,
    verified_transaction_hash: null,
    verified_transaction_index: null,
    verified_transaction_type: null,
    verified_block_hash: null,
    verified_block_number: null,
    verified_transactions_root: null,
    verified_receipts_root: null,
    verified_finalized_block_hash: null,
    verified_finalized_block_number: null,
    verified_beacon_root: null,
    verified_beacon_height: null,
    verified_receipt: null,
    execution_succeeded: null,
    eip7702_authorization_summary: null,
    unverified_provenance: {
      note: 'Informational RPC/collector metadata; NOT cryptographically authenticated by Witness.',
      data: null,
    },
    finality_result: null,
    checks,
    errors,
    warnings,
    ...overrides,
  });

  try {
    // 1. Input size guard
    let pkg = input;
    if (typeof input === 'string') {
      if (input.length > MAX_TX_EVIDENCE_BYTES) {
        throw new Error(`Evidence package exceeds max size of ${MAX_TX_EVIDENCE_BYTES} bytes`);
      }
      pkg = JSON.parse(input);
    } else {
      assertPlainObject(pkg, 'tx_evidence');
      const serialized = JSON.stringify(pkg);
      if (serialized.length > MAX_TX_EVIDENCE_BYTES) {
        throw new Error(`Evidence package exceeds max size of ${MAX_TX_EVIDENCE_BYTES} bytes`);
      }
    }
    assertPlainObject(pkg, 'tx_evidence');
    checks.input_limits = true;

    // 2. Validate strict caller-supplied expectedTxHash & expectedBlockNumber when provided or required
    const requireExpectedTxHash = options.requireExpectedTxHash === true;
    let expectedTxHashBytes = null;
    if (options.expectedTxHash !== undefined && options.expectedTxHash !== null) {
      if (typeof options.expectedTxHash !== 'string' || options.expectedTxHash.trim() === '') {
        checks.expected_tx_hash = false;
        throw new Error('invalid_expected_transaction_hash');
      }
      expectedTxHashBytes = hexToBytesStrict(options.expectedTxHash, 32, 'options.expectedTxHash');
    } else if (requireExpectedTxHash) {
      checks.expected_tx_hash = false;
      throw new Error('missing_expected_transaction_hash');
    }

    let expectedBlockNumBig = null;
    if (options.expectedBlockNumber !== undefined && options.expectedBlockNumber !== null) {
      try {
        expectedBlockNumBig = parseCanonicalUint64(options.expectedBlockNumber, 'options.expectedBlockNumber');
      } catch {
        checks.expected_block_number = false;
        throw new Error('invalid_expected_block_number');
      }
    }

    let minFinalizedHeightBig = null;
    if (options.minFinalizedHeight !== undefined && options.minFinalizedHeight !== null) {
      try {
        minFinalizedHeightBig = parseCanonicalUint64(options.minFinalizedHeight, 'options.minFinalizedHeight');
      } catch {
        checks.min_finalized_height = false;
        throw new Error('invalid_min_finalized_height');
      }
    }

    // 3. Schema presence checks
    if (pkg.protocol !== undefined && pkg.protocol !== 'qms-cft-hybrid') {
      throw new Error(`unsupported_protocol:${pkg.protocol}`);
    }
    if (pkg.chain_id !== undefined && pkg.chain_id !== QMS_TESTNET2_TRUST_ANCHOR.chainId) {
      throw new Error('chain_id_mismatch');
    }
    if (pkg.network !== undefined && pkg.network !== QMS_TESTNET2_TRUST_ANCHOR.network) {
      throw new Error('network_mismatch');
    }

    assertPlainObject(pkg.transaction, 'tx_evidence.transaction');
    assertPlainObject(pkg.receipt, 'tx_evidence.receipt');
    assertPlainObject(pkg.evm_header, 'tx_evidence.evm_header');

    if (typeof pkg.tx_hash !== 'string') throw new Error('Missing tx_evidence.tx_hash');
    const claimedTxHashBytes = hexToBytesStrict(pkg.tx_hash, 32, 'tx_evidence.tx_hash');
    const txIndexBig = parseCanonicalUint64(pkg.tx_index, 'tx_evidence.tx_index');
    if (txIndexBig > 0xffffffffn) throw new Error('tx_index exceeds uint32 range');
    const txIndex = Number(txIndexBig);

    if (pkg.receipt.index !== undefined && pkg.receipt.index !== null) {
      const rIdx = parseCanonicalUint64(pkg.receipt.index, 'receipt.index');
      if (rIdx !== txIndexBig) {
        throw new Error('receipt_index_mismatch_tx_index');
      }
    }

    checks.schema = true;

    // 4. Verify QMS hybrid finality (checkpoint, finality_bundle, or both with strict consistency)
    let finalityRes;
    const hasCheckpoint = pkg.checkpoint !== undefined && pkg.checkpoint !== null;
    const hasFinalityBundle = pkg.finality_bundle !== undefined && pkg.finality_bundle !== null;
    if (hasCheckpoint && hasFinalityBundle) {
      const cpRes = verifyCheckpoint(pkg.checkpoint);
      const directRes = verifyProofBundle(pkg.finality_bundle, { requireExecutionBinding: true });
      checks.checkpoint = cpRes.valid;
      const directOk = directRes.valid && directRes.status === 'execution_bound';
      if (!cpRes.valid) {
        errors.push(...cpRes.errors.map((e) => `checkpoint:${e}`));
      }
      if (!directOk) {
        errors.push(...directRes.errors.map((e) => `finality:${e}`));
      }
      const consistent =
        cpRes.valid &&
        directOk &&
        areFinalityBundlesConsistent(pkg.finality_bundle, pkg.checkpoint.finality_bundle, directRes, cpRes.finality_result);
      checks.finality_consistency = consistent;
      if (cpRes.valid && directOk && !consistent) {
        errors.push('duplicate_finality_evidence_mismatch');
      }
      checks.finality_proof = cpRes.valid && directOk && consistent;
      finalityRes = directOk ? directRes : cpRes.finality_result;
    } else if (hasCheckpoint) {
      const cpRes = verifyCheckpoint(pkg.checkpoint);
      checks.checkpoint = cpRes.valid;
      checks.finality_consistency = null;
      checks.finality_proof = cpRes.valid;
      finalityRes = cpRes.finality_result;
      if (!cpRes.valid) {
        errors.push(...cpRes.errors.map((e) => `checkpoint:${e}`));
      }
    } else if (hasFinalityBundle) {
      checks.finality_consistency = null;
      finalityRes = verifyProofBundle(pkg.finality_bundle, { requireExecutionBinding: true });
      checks.finality_proof = finalityRes.valid && finalityRes.status === 'execution_bound';
      if (!checks.finality_proof) {
        errors.push(...finalityRes.errors.map((e) => `finality:${e}`));
      }
    } else {
      throw new Error('Missing finality_bundle or checkpoint');
    }

    if (minFinalizedHeightBig !== null) {
      if (checks.finality_proof && finalityRes?.finalized_height !== null && finalityRes?.finalized_height !== undefined) {
        const meetsMin = BigInt(finalityRes.finalized_height) >= minFinalizedHeightBig;
        checks.min_finalized_height = meetsMin;
        if (!meetsMin) errors.push('finalized_height_below_minimum');
      } else {
        checks.min_finalized_height = false;
      }
    }

    // 5. Reconstruct & verify target EVM execution header (RLP + Keccak-256)
    const headerRes = verifyEvmHeader(pkg.evm_header);
    checks.evm_header = headerRes.valid;
    if (!headerRes.valid) {
      errors.push(...headerRes.errors.map((e) => `evm_header:${e}`));
    }

    if (expectedBlockNumBig !== null) {
      if (headerRes.valid) {
        const blockMatch = BigInt(headerRes.block_number) === expectedBlockNumBig;
        checks.expected_block_number = blockMatch;
        if (!blockMatch) {
          errors.push('expected_block_number_mismatch');
        }
      } else {
        checks.expected_block_number = false;
      }
    }

    // 6. Bind target EVM header to finalized execution block (direct OR bounded descendant ancestry)
    let finalityMode = null;
    let ancestryLen = 0;
    if (checks.finality_proof && checks.evm_header) {
      const ancestryRes = verifyHeaderAncestry({
        targetBlockHash: headerRes.block_hash,
        targetBlockNumber: headerRes.block_number,
        finalizedBlockHash: finalityRes.verified_execution_block_hash,
        finalizedBlockNumber: finalityRes.verified_execution_block_number,
        descendantHeaders: pkg.ancestry_headers === undefined ? [] : pkg.ancestry_headers,
        maxLength: options.maxAncestryLength ?? MAX_ANCESTRY_HEADERS,
      });
      checks.ancestry = ancestryRes.valid;
      finalityMode = ancestryRes.mode;
      ancestryLen = ancestryRes.chain_length;
      if (!ancestryRes.valid) {
        errors.push(...ancestryRes.errors.map((e) => `ancestry:${e}`));
      } else if (ancestryRes.mode === 'descendant_ancestry') {
        warnings.push(`finalized_via_descendant_ancestry_depth_${ancestryRes.chain_length}`);
      }
    } else {
      checks.ancestry = false;
    }

    // 7. Decode & authenticate exact signed transaction bytes + verify Keccak-256 hash
    let decodedTx = null;
    try {
      decodedTx = decodeSignedTransaction(pkg.transaction.raw);
      checks.transaction_encoding = true;
      checks.transaction_hash_match = constantTimeEqual(decodedTx.hashBytes, claimedTxHashBytes);
      if (!checks.transaction_hash_match) {
        errors.push('transaction_hash_mismatch_signed_bytes');
      }
      if (expectedTxHashBytes !== null) {
        const expMatch = constantTimeEqual(decodedTx.hashBytes, expectedTxHashBytes);
        checks.expected_tx_hash = expMatch;
        if (!expMatch) {
          errors.push('expected_transaction_hash_mismatch');
        }
      }
    } catch (err) {
      checks.transaction_encoding = false;
      errors.push(`tx_encoding:${err instanceof Error ? err.message : String(err)}`);
    }

    // 8. Verify Transaction MPT inclusion proof against authenticated transactionsRoot
    if (checks.evm_header && checks.transaction_encoding) {
      const txProofRes = await verifyIndexedMerkleProof({
        root: headerRes.transactions_root,
        index: txIndex,
        expectedValue: decodedTx.rawBytes,
        proof: pkg.transaction.proof,
      });
      checks.transaction_inclusion = txProofRes.valid;
      if (!txProofRes.valid) {
        errors.push(`tx_mpt:${txProofRes.error}`);
      }
    } else {
      checks.transaction_inclusion = false;
    }

    // 9. Decode canonical receipt & verify Receipt MPT inclusion proof against authenticated receiptsRoot
    let decodedReceipt = null;
    try {
      decodedReceipt = decodeReceipt(pkg.receipt.raw);
      checks.receipt_encoding = true;
    } catch (err) {
      checks.receipt_encoding = false;
      errors.push(`receipt_encoding:${err instanceof Error ? err.message : String(err)}`);
    }

    if (checks.evm_header && checks.receipt_encoding) {
      const rcptProofRes = await verifyIndexedMerkleProof({
        root: headerRes.receipts_root,
        index: txIndex,
        expectedValue: decodedReceipt.rawHex,
        proof: pkg.receipt.proof,
      });
      checks.receipt_inclusion = rcptProofRes.valid;
      if (!rcptProofRes.valid) {
        errors.push(`receipt_mpt:${rcptProofRes.error}`);
      }
    } else {
      checks.receipt_inclusion = false;
    }

    // 10. Envelope-type consistency check between transaction & receipt
    if (decodedTx && decodedReceipt) {
      checks.envelope_type_match = decodedTx.type === decodedReceipt.type;
      if (!checks.envelope_type_match) {
        errors.push(`envelope_type_mismatch:tx=${decodedTx.type},receipt=${decodedReceipt.type}`);
      }
      if (decodedTx.type === 4) {
        warnings.push('eip7702_inclusion_only_delegation_execution_not_proven');
      }
    } else {
      checks.envelope_type_match = false;
    }

    const valid =
      checks.input_limits &&
      checks.schema &&
      checks.finality_proof &&
      checks.checkpoint !== false &&
      checks.finality_consistency !== false &&
      checks.ancestry === true &&
      checks.evm_header &&
      checks.transaction_encoding &&
      checks.transaction_hash_match &&
      checks.transaction_inclusion &&
      checks.receipt_encoding &&
      checks.receipt_inclusion &&
      checks.envelope_type_match &&
      checks.expected_tx_hash !== false &&
      checks.expected_block_number !== false &&
      checks.min_finalized_height !== false &&
      errors.length === 0;

    return baseResult({
      status: valid ? 'verified_finalized_transaction' : 'invalid',
      valid,
      finality_mode: finalityMode,
      ancestry_length: ancestryLen,
      verified_transaction_hash: valid ? decodedTx.hashHex : null,
      verified_transaction_index: valid ? txIndex : null,
      verified_transaction_type: valid ? decodedTx.type : null,
      verified_block_hash: valid ? headerRes.block_hash : null,
      verified_block_number: valid ? headerRes.block_number : null,
      verified_transactions_root: valid ? headerRes.transactions_root : null,
      verified_receipts_root: valid ? headerRes.receipts_root : null,
      verified_finalized_block_hash: valid ? finalityRes.verified_execution_block_hash : null,
      verified_finalized_block_number: valid ? finalityRes.verified_execution_block_number : null,
      verified_beacon_root: valid ? finalityRes.finalized_root : null,
      verified_beacon_height: valid ? finalityRes.finalized_height : null,
      verified_receipt: valid
        ? {
            type: decodedReceipt.type,
            status: decodedReceipt.status,
            execution_succeeded: decodedReceipt.execution_succeeded,
            post_state_root: decodedReceipt.post_state_root,
            cumulative_gas_used: decodedReceipt.cumulative_gas_used,
            logs_bloom: decodedReceipt.logs_bloom,
            logs: decodedReceipt.logs,
          }
        : null,
      execution_succeeded: valid ? decodedReceipt.execution_succeeded : null,
      eip7702_authorization_summary:
        valid && decodedTx?.type === 4
          ? {
              authorization_count: decodedTx.authorization_details.length,
              authorizations: decodedTx.authorization_details,
              execution_verified: false,
              note:
                'EIP-7702 inclusion verifies transaction & receipt MPT proofs and authorization tuple format/recovery only; EVM state transitions and per-tuple execution success are NOT proven.',
            }
          : null,
      unverified_provenance: {
        note: 'Informational RPC/collector metadata; NOT cryptographically authenticated by Witness.',
        data: pkg.unverified_provenance ?? null,
      },
      finality_result: finalityRes ?? null,
    });
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return baseResult();
  }
}

/**
 * Strict transaction-specific verification helper requiring an independently
 * supplied 32-byte `expectedTxHash`.
 */
export function verifyTransactionFinalityStrict(input, expectedTxHash, options = {}) {
  return verifyTransactionEvidence(input, {
    ...options,
    expectedTxHash,
    requireExpectedTxHash: true,
  });
}
