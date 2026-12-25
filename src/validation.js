export const MAX_UINT64 = 18446744073709551615n; // 2^64 - 1
export const MAX_BUNDLE_BYTES = 1024 * 1024; // 1 MiB strict limit for portable proof bundles
export const MAX_HEADER_DEPTH = 9;

export function assertPlainObject(value, name) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${name} must be a plain JSON object`);
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) {
    throw new Error(`${name} must be a plain object`);
  }
}

export function assertNoUnknownKeys(obj, allowedKeys, name) {
  const allowed = new Set(allowedKeys);
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) {
      throw new Error(`Unexpected field '${k}' in ${name}`);
    }
  }
}

/**
 * Strict canonical unsigned 64-bit integer parser.
 * Rejects overflow (> 2^64-1), negative values, whitespace, hex, floats,
 * leading zeros (except "0"), and unsafe JS numbers (> Number.MAX_SAFE_INTEGER).
 */
export function parseCanonicalUint64(value, fieldName = 'uint64') {
  let str;
  if (typeof value === 'string') {
    str = value;
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error(`Invalid numeric encoding for ${fieldName}: unsafe or non-integer number`);
    }
    str = String(value);
  } else if (typeof value === 'bigint') {
    if (value < 0n || value > MAX_UINT64) {
      throw new Error(`uint64 out of range for ${fieldName}`);
    }
    return value;
  } else {
    throw new Error(`Invalid type for ${fieldName}: expected canonical decimal string or safe integer`);
  }

  if (!/^(0|[1-9][0-9]{0,19})$/.test(str)) {
    throw new Error(`Non-canonical uint64 encoding for ${fieldName}: '${str}'`);
  }
  const n = BigInt(str);
  if (n < 0n || n > MAX_UINT64) {
    throw new Error(`uint64 overflow for ${fieldName}: ${str} > ${MAX_UINT64}`);
  }
  return n;
}

/**
 * Strict canonical uint256 parser (for base_fee_per_gas).
 */
export function parseCanonicalUint256(value, fieldName = 'uint256') {
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(value)) {
    throw new Error(`Non-canonical uint256 encoding for ${fieldName}`);
  }
  const n = BigInt(value);
  if (n < 0n || n > (1n << 256n) - 1n) {
    throw new Error(`uint256 overflow for ${fieldName}`);
  }
  return n;
}

export function hexToBytesStrict(hex, expectedBytes, fieldName = 'hex') {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`Invalid hex encoding for ${fieldName}`);
  }
  const clean = hex.slice(2);
  if (clean.length % 2 !== 0) {
    throw new Error(`Odd hex length for ${fieldName}`);
  }
  const byteLen = clean.length / 2;
  if (expectedBytes !== null && byteLen !== expectedBytes) {
    throw new Error(`Invalid byte length for ${fieldName}: expected ${expectedBytes}, got ${byteLen}`);
  }
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return '0x' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function u64LePadded32(value, fieldName = 'uint64') {
  let v = parseCanonicalUint64(value, fieldName);
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

export function u256Le32(value, fieldName = 'uint256') {
  let v = parseCanonicalUint256(value, fieldName);
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
