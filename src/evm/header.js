import { RLP } from '@ethereumjs/rlp';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  assertPlainObject,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrict,
} from '../validation.js';

export const QMS_EVM_HEADER_SCHEMA = 'qms-testnet2-prague-21';

/**
 * Exact 21-field canonical RLP layout observed on QMS Testnet 2 (bundle-2)
 * execution blocks (verified against live captured blocks 1721, 3979, and 155407).
 * Rejects unsupported or ambiguous layouts rather than guessing.
 */
export const QMS_EVM_HEADER_FIELDS = Object.freeze([
  'parentHash',
  'sha3Uncles',
  'miner',
  'stateRoot',
  'transactionsRoot',
  'receiptsRoot',
  'logsBloom',
  'difficulty',
  'number',
  'gasLimit',
  'gasUsed',
  'timestamp',
  'extraData',
  'mixHash',
  'nonce',
  'baseFeePerGas',
  'withdrawalsRoot',
  'blobGasUsed',
  'excessBlobGas',
  'parentBeaconBlockRoot',
  'requestsHash',
]);

const OPTIONAL_OR_EXTRA_BLOCK_KEYS = new Set([
  ...QMS_EVM_HEADER_FIELDS,
  'hash',
  'size',
  'totalDifficulty',
  'uncles',
  'transactions',
  'withdrawals',
]);

const UNSUPPORTED_FORK_HEADER_KEYS = new Set([
  'targetBlobsPerBlock',
  'balHash',
  'blockAccessListHash',
  'slotNumber',
]);

function quantityToCanonicalBytes(val, fieldName) {
  let n;
  if (typeof val === 'bigint') {
    if (val < 0n) throw new Error(`Negative quantity for header.${fieldName}`);
    n = val;
  } else if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`Unsafe or invalid number for header.${fieldName}`);
    }
    n = BigInt(val);
  } else if (typeof val === 'string') {
    if (/^0x[0-9a-fA-F]+$/.test(val)) {
      if (val.length > 3 && val.startsWith('0x0')) {
        throw new Error(`Non-canonical hex quantity (leading zero) for header.${fieldName}: ${val}`);
      }
      n = BigInt(val);
    } else if (/^(0|[1-9][0-9]*)$/.test(val)) {
      n = BigInt(val);
    } else {
      throw new Error(`Invalid quantity encoding for header.${fieldName}: ${val}`);
    }
  } else {
    throw new Error(`Missing or invalid type for header.${fieldName}`);
  }

  if (n === 0n) return new Uint8Array(0);
  let hex = n.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function quantityToDecimalString(val, fieldName) {
  const bytes = quantityToCanonicalBytes(val, fieldName);
  let n = 0n;
  for (const b of bytes) {
    n = (n << 8n) | BigInt(b);
  }
  return n.toString(10);
}

/**
 * Normalizes a captured RPC or bundle EVM header object to the strict 21-field
 * QMS Testnet 2 Prague/Pectra schema and rejects unsupported fork fields.
 */
export function normalizeEvmHeader(header) {
  assertPlainObject(header, 'evm_header');

  for (const key of Object.keys(header)) {
    if (UNSUPPORTED_FORK_HEADER_KEYS.has(key)) {
      throw new Error(`Unsupported fork-specific header field: ${key}`);
    }
    if (!OPTIONAL_OR_EXTRA_BLOCK_KEYS.has(key)) {
      throw new Error(`Unknown or ambiguous header field: ${key}`);
    }
  }

  for (const field of QMS_EVM_HEADER_FIELDS) {
    if (header[field] === undefined || header[field] === null) {
      throw new Error(`Missing mandatory header field: ${field}`);
    }
  }

  return {
    parentHash: bytesToHex(hexToBytesStrict(header.parentHash, 32, 'header.parentHash')),
    sha3Uncles: bytesToHex(hexToBytesStrict(header.sha3Uncles, 32, 'header.sha3Uncles')),
    miner: bytesToHex(hexToBytesStrict(header.miner, 20, 'header.miner')),
    stateRoot: bytesToHex(hexToBytesStrict(header.stateRoot, 32, 'header.stateRoot')),
    transactionsRoot: bytesToHex(hexToBytesStrict(header.transactionsRoot, 32, 'header.transactionsRoot')),
    receiptsRoot: bytesToHex(hexToBytesStrict(header.receiptsRoot, 32, 'header.receiptsRoot')),
    logsBloom: bytesToHex(hexToBytesStrict(header.logsBloom, 256, 'header.logsBloom')),
    difficulty: '0x' + quantityToBigIntHex(header.difficulty, 'difficulty'),
    number: '0x' + quantityToBigIntHex(header.number, 'number'),
    gasLimit: '0x' + quantityToBigIntHex(header.gasLimit, 'gasLimit'),
    gasUsed: '0x' + quantityToBigIntHex(header.gasUsed, 'gasUsed'),
    timestamp: '0x' + quantityToBigIntHex(header.timestamp, 'timestamp'),
    extraData: bytesToHex(hexToBytesStrict(header.extraData, null, 'header.extraData')),
    mixHash: bytesToHex(hexToBytesStrict(header.mixHash, 32, 'header.mixHash')),
    nonce: bytesToHex(hexToBytesStrict(header.nonce, 8, 'header.nonce')),
    baseFeePerGas: '0x' + quantityToBigIntHex(header.baseFeePerGas, 'baseFeePerGas'),
    withdrawalsRoot: bytesToHex(hexToBytesStrict(header.withdrawalsRoot, 32, 'header.withdrawalsRoot')),
    blobGasUsed: '0x' + quantityToBigIntHex(header.blobGasUsed, 'blobGasUsed'),
    excessBlobGas: '0x' + quantityToBigIntHex(header.excessBlobGas, 'excessBlobGas'),
    parentBeaconBlockRoot: bytesToHex(
      hexToBytesStrict(header.parentBeaconBlockRoot, 32, 'header.parentBeaconBlockRoot'),
    ),
    requestsHash: bytesToHex(hexToBytesStrict(header.requestsHash, 32, 'header.requestsHash')),
  };
}

function quantityToBigIntHex(val, fieldName) {
  const bytes = quantityToCanonicalBytes(val, fieldName);
  if (bytes.length === 0) return '0';
  let h = '';
  for (const b of bytes) h += b.toString(16).padStart(2, '0');
  return h.replace(/^0+/, '') || '0';
}

export function encodeEvmHeaderRlp(header) {
  const norm = normalizeEvmHeader(header);
  const fields = [
    hexToBytesStrict(norm.parentHash, 32, 'header.parentHash'),
    hexToBytesStrict(norm.sha3Uncles, 32, 'header.sha3Uncles'),
    hexToBytesStrict(norm.miner, 20, 'header.miner'),
    hexToBytesStrict(norm.stateRoot, 32, 'header.stateRoot'),
    hexToBytesStrict(norm.transactionsRoot, 32, 'header.transactionsRoot'),
    hexToBytesStrict(norm.receiptsRoot, 32, 'header.receiptsRoot'),
    hexToBytesStrict(norm.logsBloom, 256, 'header.logsBloom'),
    quantityToCanonicalBytes(norm.difficulty, 'difficulty'),
    quantityToCanonicalBytes(norm.number, 'number'),
    quantityToCanonicalBytes(norm.gasLimit, 'gasLimit'),
    quantityToCanonicalBytes(norm.gasUsed, 'gasUsed'),
    quantityToCanonicalBytes(norm.timestamp, 'timestamp'),
    hexToBytesStrict(norm.extraData, null, 'header.extraData'),
    hexToBytesStrict(norm.mixHash, 32, 'header.mixHash'),
    hexToBytesStrict(norm.nonce, 8, 'header.nonce'),
    quantityToCanonicalBytes(norm.baseFeePerGas, 'baseFeePerGas'),
    hexToBytesStrict(norm.withdrawalsRoot, 32, 'header.withdrawalsRoot'),
    quantityToCanonicalBytes(norm.blobGasUsed, 'blobGasUsed'),
    quantityToCanonicalBytes(norm.excessBlobGas, 'excessBlobGas'),
    hexToBytesStrict(norm.parentBeaconBlockRoot, 32, 'header.parentBeaconBlockRoot'),
    hexToBytesStrict(norm.requestsHash, 32, 'header.requestsHash'),
  ];
  return RLP.encode(fields);
}

/**
 * Independently reconstructs the canonical EVM header RLP and Keccak-256 block hash,
 * verifying against optional expected block hash, number, and parent hash.
 */
export function verifyEvmHeader(header, expectations = {}) {
  const errors = [];
  const checks = {
    schema: false,
    rlp_encoded: false,
    hash_matches_claimed: null,
    expected_block_hash: null,
    expected_block_number: null,
    expected_parent_hash: null,
  };

  try {
    const normalized = normalizeEvmHeader(header);
    checks.schema = true;

    const rlpBytes = encodeEvmHeaderRlp(normalized);
    checks.rlp_encoded = true;

    const hashBytes = keccak_256(rlpBytes);
    const computedHash = bytesToHex(hashBytes);
    const computedNumber = quantityToDecimalString(normalized.number, 'number');

    if (header.hash !== undefined && header.hash !== null) {
      const claimedBytes = hexToBytesStrict(header.hash, 32, 'header.hash');
      checks.hash_matches_claimed = constantTimeEqual(hashBytes, claimedBytes);
      if (!checks.hash_matches_claimed) errors.push('header_hash_mismatch_claimed');
    }

    if (expectations.expectedBlockHash !== undefined && expectations.expectedBlockHash !== null) {
      const expBytes = hexToBytesStrict(expectations.expectedBlockHash, 32, 'expectations.expectedBlockHash');
      checks.expected_block_hash = constantTimeEqual(hashBytes, expBytes);
      if (!checks.expected_block_hash) errors.push('header_block_hash_mismatch');
    }

    if (expectations.expectedBlockNumber !== undefined && expectations.expectedBlockNumber !== null) {
      const expNum = quantityToDecimalString(expectations.expectedBlockNumber, 'expectations.expectedBlockNumber');
      checks.expected_block_number = computedNumber === expNum;
      if (!checks.expected_block_number) errors.push('header_block_number_mismatch');
    }

    if (expectations.expectedParentHash !== undefined && expectations.expectedParentHash !== null) {
      const expParent = hexToBytesStrict(expectations.expectedParentHash, 32, 'expectations.expectedParentHash');
      const actualParent = hexToBytesStrict(normalized.parentHash, 32, 'header.parentHash');
      checks.expected_parent_hash = constantTimeEqual(actualParent, expParent);
      if (!checks.expected_parent_hash) errors.push('header_parent_hash_mismatch');
    }

    const valid = errors.length === 0;
    return {
      valid,
      schema: QMS_EVM_HEADER_SCHEMA,
      block_hash: valid ? computedHash : null,
      block_number: valid ? computedNumber : null,
      parent_hash: valid ? normalized.parentHash : null,
      transactions_root: valid ? normalized.transactionsRoot : null,
      receipts_root: valid ? normalized.receiptsRoot : null,
      state_root: valid ? normalized.stateRoot : null,
      withdrawals_root: valid ? normalized.withdrawalsRoot : null,
      computed_hash_diagnostic: computedHash,
      normalized_header: normalized,
      header_rlp_bytes_len: rlpBytes.length,
      checks,
      errors,
    };
  } catch (err) {
    errors.push(err instanceof Error ? err.message : String(err));
    return {
      valid: false,
      schema: QMS_EVM_HEADER_SCHEMA,
      block_hash: null,
      block_number: null,
      parent_hash: null,
      transactions_root: null,
      receipts_root: null,
      state_root: null,
      withdrawals_root: null,
      computed_hash_diagnostic: null,
      normalized_header: null,
      header_rlp_bytes_len: null,
      checks,
      errors,
    };
  }
}
