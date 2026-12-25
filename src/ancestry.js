import { verifyEvmHeader } from './evm/header.js';

export const MAX_ANCESTRY_HEADERS = 256;

/**
 * Verifies a bounded descendant ancestry chain of EVM execution headers from
 * `targetHeader` (older, containing the transaction) forward to the
 * `finalizedBlockHash` / `finalizedBlockNumber` authenticated by QMS finality.
 *
 * `descendantHeaders` must be ordered strictly oldest-to-newest:
 *   [target+1, target+2, ..., finalizedDescendant]
 *
 * Every header is independently RLP-encoded and Keccak-256 hashed.
 * Consecutive block numbers and parentHash linkage are strictly enforced.
 */
export function verifyHeaderAncestry({
  targetBlockHash,
  targetBlockNumber,
  finalizedBlockHash,
  finalizedBlockNumber,
  descendantHeaders = [],
  maxLength = MAX_ANCESTRY_HEADERS,
}) {
  const errors = [];

  if (!Array.isArray(descendantHeaders)) {
    return {
      valid: false,
      mode: 'invalid',
      chain_length: 0,
      errors: ['descendant_headers_must_be_array'],
    };
  }

  // Direct finality: target execution block IS the finalized execution block
  if (descendantHeaders.length === 0) {
    const direct =
      typeof targetBlockHash === 'string' &&
      typeof finalizedBlockHash === 'string' &&
      targetBlockHash.toLowerCase() === finalizedBlockHash.toLowerCase() &&
      String(targetBlockNumber) === String(finalizedBlockNumber);

    return {
      valid: direct,
      mode: 'direct',
      chain_length: 0,
      errors: direct ? [] : ['direct_finality_target_mismatch'],
    };
  }

  if (descendantHeaders.length > maxLength) {
    return {
      valid: false,
      mode: 'descendant_ancestry',
      chain_length: descendantHeaders.length,
      errors: [`ancestry_chain_exceeds_limit:${descendantHeaders.length}>${maxLength}`],
    };
  }

  let prevHash = String(targetBlockHash).toLowerCase();
  let prevNum = BigInt(String(targetBlockNumber));
  const verifiedHashes = [];

  for (let i = 0; i < descendantHeaders.length; i++) {
    const h = descendantHeaders[i];
    const expectedNum = (prevNum + 1n).toString(10);
    const res = verifyEvmHeader(h, {
      expectedBlockNumber: expectedNum,
      expectedParentHash: prevHash,
    });
    if (!res.valid) {
      errors.push(`ancestry_header[${i}]_invalid:${res.errors.join('|')}`);
      return {
        valid: false,
        mode: 'descendant_ancestry',
        chain_length: descendantHeaders.length,
        errors,
      };
    }
    verifiedHashes.push(res.block_hash);
    prevHash = res.block_hash.toLowerCase();
    prevNum += 1n;
  }

  const tipMatchesHash = prevHash === String(finalizedBlockHash).toLowerCase();
  const tipMatchesNum = prevNum.toString(10) === String(finalizedBlockNumber);
  if (!tipMatchesHash) errors.push('ancestry_tip_hash_mismatch_finalized');
  if (!tipMatchesNum) errors.push('ancestry_tip_number_mismatch_finalized');

  return {
    valid: errors.length === 0,
    mode: 'descendant_ancestry',
    chain_length: descendantHeaders.length,
    tip_block_hash: errors.length === 0 ? prevHash : null,
    tip_block_number: errors.length === 0 ? prevNum.toString(10) : null,
    verified_descendant_hashes: errors.length === 0 ? verifiedHashes : [],
    errors,
  };
}
