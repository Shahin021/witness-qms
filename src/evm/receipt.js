import { RLP } from '@ethereumjs/rlp';
import {
  assertPlainObject,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hexToBytesStrict,
} from '../validation.js';
import { SUPPORTED_TX_TYPES, parseTxTypeNumber } from './transaction.js';

function uintToMinimalBytes(val, fieldName) {
  let n;
  if (typeof val === 'bigint') {
    if (val < 0n) throw new Error(`Negative value for ${fieldName}`);
    n = val;
  } else if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`Unsafe or invalid number for ${fieldName}`);
    }
    n = BigInt(val);
  } else if (typeof val === 'string') {
    if (/^0x[0-9a-fA-F]+$/.test(val)) {
      if (val.length > 3 && val.startsWith('0x0')) {
        throw new Error(`Non-canonical hex quantity for ${fieldName}: ${val}`);
      }
      n = BigInt(val);
    } else if (/^(0|[1-9][0-9]*)$/.test(val)) {
      n = BigInt(val);
    } else {
      throw new Error(`Invalid quantity for ${fieldName}: ${val}`);
    }
  } else {
    throw new Error(`Missing or invalid type for ${fieldName}`);
  }
  if (n === 0n) return new Uint8Array(0);
  let h = n.toString(16);
  if (h.length % 2 !== 0) h = '0' + h;
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBigIntString(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n.toString(10);
}

/**
 * Encodes an Ethereum receipt (legacy type 0 or EIP-2718 typed 1/2/4) into canonical
 * trie value bytes:
 *   - Legacy (type 0): RLP([statusOrRoot, cumulativeGasUsed, logsBloom, logs])
 *   - Typed (type t):  byte(t) || RLP([statusOrRoot, cumulativeGasUsed, logsBloom, logs])
 *
 * Each log is encoded canonically as [address(20), topics(32[]), data].
 * Rejects unsupported receipt types (including blob type 3) without guessing.
 */
export function encodeReceipt(receipt) {
  assertPlainObject(receipt, 'receipt');
  const receiptType = parseTxTypeNumber(receipt.type);
  if (!SUPPORTED_TX_TYPES.has(receiptType)) {
    throw new Error(`unsupported_receipt_type:${receiptType}`);
  }

  let statusOrRoot;
  let statusNum = null;
  if (receipt.status !== undefined && receipt.status !== null) {
    const s = parseTxTypeNumber(receipt.status);
    if (s !== 0 && s !== 1) {
      throw new Error(`Invalid receipt status (expected 0 or 1): ${s}`);
    }
    statusNum = s;
    statusOrRoot = s === 0 ? new Uint8Array(0) : new Uint8Array([1]);
  } else if (receipt.root !== undefined && receipt.root !== null) {
    statusOrRoot = hexToBytesStrict(receipt.root, 32, 'receipt.root');
  } else {
    throw new Error('Receipt must specify either status or post-state root');
  }

  const cumGasBytes = uintToMinimalBytes(receipt.cumulativeGasUsed, 'receipt.cumulativeGasUsed');
  const logsBloomBytes = hexToBytesStrict(receipt.logsBloom, 256, 'receipt.logsBloom');

  if (!Array.isArray(receipt.logs)) {
    throw new Error('receipt.logs must be an array');
  }
  const encodedLogs = receipt.logs.map((log, i) => {
    assertPlainObject(log, `receipt.logs[${i}]`);
    const address = hexToBytesStrict(log.address, 20, `receipt.logs[${i}].address`);
    if (!Array.isArray(log.topics)) {
      throw new Error(`receipt.logs[${i}].topics must be an array`);
    }
    const topics = log.topics.map((t, j) => hexToBytesStrict(t, 32, `receipt.logs[${i}].topics[${j}]`));
    const data = hexToBytesStrict(log.data, null, `receipt.logs[${i}].data`);
    return [address, topics, data];
  });

  const rlpPayload = RLP.encode([statusOrRoot, cumGasBytes, logsBloomBytes, encodedLogs]);
  const bytes = receiptType === 0 ? rlpPayload : concatBytes(new Uint8Array([receiptType]), rlpPayload);

  return {
    type: receiptType,
    status: statusNum,
    rawBytes: bytes,
    rawHex: bytesToHex(bytes),
  };
}

/**
 * Decodes and strictly validates canonical receipt trie value bytes (legacy or typed).
 * Returns ONLY cryptographically authenticated fields committed inside the receipt trie.
 */
export function decodeReceipt(rawHexOrBytes) {
  const bytes =
    rawHexOrBytes instanceof Uint8Array
      ? rawHexOrBytes
      : hexToBytesStrict(rawHexOrBytes, null, 'receipt_bytes');
  if (bytes.length === 0) {
    throw new Error('Empty receipt bytes');
  }

  let receiptType;
  let rlpPart;
  if (bytes[0] >= 0xc0) {
    receiptType = 0;
    rlpPart = bytes;
  } else {
    receiptType = bytes[0];
    if (!SUPPORTED_TX_TYPES.has(receiptType)) {
      throw new Error(`unsupported_receipt_type:${receiptType}`);
    }
    rlpPart = bytes.subarray(1);
  }

  const decoded = RLP.decode(rlpPart);
  if (!Array.isArray(decoded) || decoded.length !== 4) {
    throw new Error('Invalid receipt RLP tuple length (expected 4)');
  }

  const [statusOrRoot, cumGas, logsBloom, logsRaw] = decoded;
  if (!(statusOrRoot instanceof Uint8Array) || !(cumGas instanceof Uint8Array) || !(logsBloom instanceof Uint8Array)) {
    throw new Error('Invalid receipt RLP field types');
  }
  if (logsBloom.length !== 256) {
    throw new Error(`Invalid receipt logsBloom length: expected 256, got ${logsBloom.length}`);
  }
  if (!Array.isArray(logsRaw)) {
    throw new Error('Invalid receipt logs RLP structure');
  }

  let status = null;
  let postStateRoot = null;
  if (statusOrRoot.length === 0) {
    status = 0;
  } else if (statusOrRoot.length === 1 && statusOrRoot[0] === 1) {
    status = 1;
  } else if (statusOrRoot.length === 32) {
    postStateRoot = bytesToHex(statusOrRoot);
  } else {
    throw new Error(`Invalid receipt status/root byte length: ${statusOrRoot.length}`);
  }

  const logs = logsRaw.map((entry, idx) => {
    if (!Array.isArray(entry) || entry.length !== 3) {
      throw new Error(`Invalid log tuple at index ${idx}`);
    }
    const [addr, topics, data] = entry;
    if (!(addr instanceof Uint8Array) || addr.length !== 20) {
      throw new Error(`Invalid log address at index ${idx}`);
    }
    if (!Array.isArray(topics)) {
      throw new Error(`Invalid log topics at index ${idx}`);
    }
    if (!(data instanceof Uint8Array)) {
      throw new Error(`Invalid log data at index ${idx}`);
    }
    return {
      address: bytesToHex(addr),
      topics: topics.map((t, j) => {
        if (!(t instanceof Uint8Array) || t.length !== 32) {
          throw new Error(`Invalid log topic at index ${idx}:${j}`);
        }
        return bytesToHex(t);
      }),
      data: bytesToHex(data),
    };
  });

  // Canonical round-trip check
  const reEncoded = RLP.encode(decoded);
  if (!constantTimeEqual(rlpPart, reEncoded)) {
    throw new Error('Non-canonical receipt RLP encoding');
  }

  return {
    type: receiptType,
    status,
    execution_succeeded: status === null ? null : status === 1,
    post_state_root: postStateRoot,
    cumulative_gas_used: bytesToBigIntString(cumGas),
    logs_bloom: bytesToHex(logsBloom),
    logs,
    rawHex: bytesToHex(bytes),
  };
}
