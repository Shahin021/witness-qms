import { createCustomCommon, Hardfork, Mainnet } from '@ethereumjs/common';
import { RLP } from '@ethereumjs/rlp';
import { createEOACode7702Tx, createTxFromRLP, createTxFromRPC } from '@ethereumjs/tx';
import {
  eoaCode7702AuthorizationHashedMessageToSign,
  eoaCode7702RecoverAuthority,
} from '@ethereumjs/util';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from '../trust-anchor.js';
import {
  assertPlainObject,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrict,
} from '../validation.js';

export const QMS_TESTNET2_COMMON = createCustomCommon(
  {
    chainId: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    defaultHardfork: Hardfork.Prague,
  },
  Mainnet,
);

export const EIP7702_TX_TYPE = 0x04;
export const EIP7702_AUTH_MAGIC = 0x05;
export const EIP7702_DELEGATION_PREFIX = '0xef0100';
export const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';
export const SECP256K1_ORDER_DIV_2 =
  0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
export const MAX_UINT64 = (1n << 64n) - 1n;
export const MAX_UINT256 = (1n << 256n) - 1n;

/**
 * Supported Ethereum transaction envelope types for Witness v0.4.0-rc.4:
 * - 0 (0x0): Legacy (pre-EIP-2718, including EIP-155)
 * - 1 (0x1): EIP-2930 AccessList
 * - 2 (0x2): EIP-1559 FeeMarket
 * - 4 (0x4): EIP-7702 SetCode (Prague/Osaka; official QMS docs confirm support)
 *
 * Blob type 3 (0x3 / EIP-4844) is expressly UNSUPPORTED on QMS Testnet 2
 * and remains rejected fail-closed.
 */
export const SUPPORTED_TX_TYPES = new Set([0, 1, 2, 4]);

export function parseTxTypeNumber(rawType) {
  if (rawType === undefined || rawType === null) return 0;
  if (typeof rawType === 'number') {
    if (!Number.isSafeInteger(rawType) || rawType < 0) {
      throw new Error(`Invalid transaction type number: ${rawType}`);
    }
    return rawType;
  }
  if (typeof rawType === 'string') {
    if (/^0x[0-9a-fA-F]+$/.test(rawType)) return parseInt(rawType, 16);
    if (/^(0|[1-9][0-9]*)$/.test(rawType)) return parseInt(rawType, 10);
  }
  throw new Error(`Invalid transaction type encoding: ${String(rawType)}`);
}

function parseStrictQuantityBigInt(val, fieldName, max = MAX_UINT256) {
  let n;
  if (typeof val === 'bigint') {
    if (val < 0n) throw new Error(`${fieldName} must be non-negative`);
    n = val;
  } else if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) {
      throw new Error(`${fieldName} must be a safe non-negative integer`);
    }
    n = BigInt(val);
  } else if (typeof val === 'string') {
    if (/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(val)) {
      n = BigInt(val);
    } else if (/^(0|[1-9][0-9]*)$/.test(val)) {
      n = BigInt(val);
    } else {
      throw new Error(`Invalid canonical quantity for ${fieldName}: ${val}`);
    }
  } else {
    throw new Error(`Missing or invalid quantity for ${fieldName}`);
  }
  if (n > max) {
    throw new Error(`${fieldName} exceeds maximum allowed bound`);
  }
  return n;
}

function bigIntToMinimalBytes(n) {
  if (n === 0n) return new Uint8Array(0);
  let hex = n.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBigIntStrict(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new Error('Expected Uint8Array');
  if (bytes.length > 0 && bytes[0] === 0) {
    throw new Error('Non-canonical integer encoding (leading zero byte)');
  }
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

function normalizeVariableHex(val, fieldName) {
  if (val === undefined || val === null || val === '0x') return new Uint8Array(0);
  if (typeof val !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(val)) {
    throw new Error(`${fieldName} must be even-length 0x hex`);
  }
  const clean = val.slice(2);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function normalizeAccessList(accessList) {
  if (accessList === undefined || accessList === null) return [];
  if (!Array.isArray(accessList)) {
    throw new Error('accessList must be an array');
  }
  return accessList.map((entry, i) => {
    assertPlainObject(entry, `accessList[${i}]`);
    const address = hexToBytesStrict(entry.address, 20, `accessList[${i}].address`);
    if (!Array.isArray(entry.storageKeys)) {
      throw new Error(`accessList[${i}].storageKeys must be an array`);
    }
    const storageKeys = entry.storageKeys.map((k, j) =>
      hexToBytesStrict(k, 32, `accessList[${i}].storageKeys[${j}]`),
    );
    return [address, storageKeys];
  });
}

/**
 * Validates one EIP-7702 authorization tuple object (JSON-RPC shape) and
 * returns canonical byte tuple `[chainId, address, nonce, yParity, r, s]`.
 */
export function normalizeAuthorizationTuple(item, idx = 0) {
  assertPlainObject(item, `authorizationList[${idx}]`);
  const chainIdBig = parseStrictQuantityBigInt(item.chainId, `authorizationList[${idx}].chainId`, MAX_UINT256);
  const addressBytes = hexToBytesStrict(item.address, 20, `authorizationList[${idx}].address`);
  const nonceBig = parseStrictQuantityBigInt(item.nonce, `authorizationList[${idx}].nonce`, MAX_UINT64);

  const hasYParity = item.yParity !== undefined && item.yParity !== null;
  const hasV = item.v !== undefined && item.v !== null;
  if (!hasYParity && !hasV) {
    throw new Error(`authorizationList[${idx}] missing yParity`);
  }
  const yParityBig = parseStrictQuantityBigInt(
    hasYParity ? item.yParity : item.v,
    `authorizationList[${idx}].yParity`,
    255n,
  );
  if (hasYParity && hasV) {
    const vBig = parseStrictQuantityBigInt(item.v, `authorizationList[${idx}].v`, 255n);
    if (vBig !== yParityBig) {
      throw new Error(`authorizationList[${idx}] conflicting yParity and v values`);
    }
  }

  const rBig = parseStrictQuantityBigInt(item.r, `authorizationList[${idx}].r`, MAX_UINT256);
  const sBig = parseStrictQuantityBigInt(item.s, `authorizationList[${idx}].s`, MAX_UINT256);

  return [
    bigIntToMinimalBytes(chainIdBig),
    addressBytes,
    bigIntToMinimalBytes(nonceBig),
    bigIntToMinimalBytes(yParityBig),
    bigIntToMinimalBytes(rBig),
    bigIntToMinimalBytes(sBig),
  ];
}

/**
 * Computes the EIP-7702 authorization signing digest:
 *   keccak256(0x05 || rlp([chain_id, address, nonce]))
 */
export function computeEip7702AuthorizationDigest({ chainId, address, nonce }) {
  const chainIdBytes = bigIntToMinimalBytes(parseStrictQuantityBigInt(chainId, 'auth.chainId', MAX_UINT256));
  const addressBytes = hexToBytesStrict(address, 20, 'auth.address');
  const nonceBytes = bigIntToMinimalBytes(parseStrictQuantityBigInt(nonce, 'auth.nonce', MAX_UINT64));
  return eoaCode7702AuthorizationHashedMessageToSign([chainIdBytes, addressBytes, nonceBytes]);
}

/**
 * Inspects an EIP-7702 authorization list (array of 6-element canonical byte tuples)
 * against the EIP-7702 behavior rules without claiming EVM execution success.
 *
 * NOTE: Per EIP-7702, an included type-4 transaction remains consensus-valid
 * even if an individual authorization tuple fails runtime checks (wrong chainId,
 * nonce == 2^64-1, high s, invalid yParity/ecrecover, or runtime nonce/code mismatch).
 * Those tuples are skipped by the EVM, while earlier/later valid tuples still apply.
 */
export function inspectEip7702AuthorizationList(
  authorizationListBytes,
  expectedChainId = QMS_TESTNET2_TRUST_ANCHOR.chainId,
) {
  if (!Array.isArray(authorizationListBytes) || authorizationListBytes.length === 0) {
    throw new Error('Invalid EIP-7702 transaction: authorization_list must be non-empty');
  }
  const expChainBig = BigInt(expectedChainId);

  return authorizationListBytes.map((tuple, index) => {
    if (!Array.isArray(tuple) || tuple.length !== 6) {
      throw new Error(`Invalid EIP-7702 authorization tuple at index ${index}`);
    }
    const [chainIdBytes, addressBytes, nonceBytes, yParityBytes, rBytes, sBytes] = tuple;
    if (!(addressBytes instanceof Uint8Array) || addressBytes.length !== 20) {
      throw new Error(`Invalid EIP-7702 authorization address length at index ${index}`);
    }
    const chainIdBig = bytesToBigIntStrict(chainIdBytes);
    const nonceBig = bytesToBigIntStrict(nonceBytes);
    const yParityBig = bytesToBigIntStrict(yParityBytes);
    const rBig = bytesToBigIntStrict(rBytes);
    const sBig = bytesToBigIntStrict(sBytes);
    if (chainIdBig > MAX_UINT256) throw new Error(`auth[${index}].chainId exceeds uint256`);
    if (nonceBig > MAX_UINT64) throw new Error(`auth[${index}].nonce exceeds uint64`);
    if (yParityBig > 255n) throw new Error(`auth[${index}].yParity exceeds uint8`);
    if (rBig > MAX_UINT256) throw new Error(`auth[${index}].r exceeds uint256`);
    if (sBig > MAX_UINT256) throw new Error(`auth[${index}].s exceeds uint256`);

    const addressHex = bytesToHex(addressBytes).toLowerCase();
    const clearsDelegation = addressHex === ZERO_ADDRESS;
    const digestBytes = eoaCode7702AuthorizationHashedMessageToSign([chainIdBytes, addressBytes, nonceBytes]);

    const chainIdMatchesQms = chainIdBig === 0n || chainIdBig === expChainBig;
    const nonceBelowLimit = nonceBig < MAX_UINT64;
    const yParityValid = yParityBig === 0n || yParityBig === 1n;
    const signatureLowS = sBig > 0n && sBig <= SECP256K1_ORDER_DIV_2;
    const rValid = rBig > 0n && rBig < 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

    let recoveredAuthority = null;
    let recoveryError = null;
    if (yParityValid && signatureLowS && rValid) {
      try {
        recoveredAuthority = eoaCode7702RecoverAuthority(tuple).toString().toLowerCase();
      } catch (err) {
        recoveryError = err instanceof Error ? err.message : String(err);
      }
    } else if (!yParityValid) {
      recoveryError = 'y_parity_must_be_0_or_1';
    } else if (!signatureLowS) {
      recoveryError = 'signature_s_not_low_or_zero';
    } else if (!rValid) {
      recoveryError = 'signature_r_out_of_range';
    }

    const skipReasons = [];
    if (!chainIdMatchesQms) skipReasons.push('chain_id_mismatch');
    if (!nonceBelowLimit) skipReasons.push('nonce_equals_uint64_max');
    if (!yParityValid) skipReasons.push('invalid_y_parity');
    if (!signatureLowS) skipReasons.push('invalid_low_s');
    if (!rValid) skipReasons.push('invalid_r');
    if (!recoveredAuthority) skipReasons.push('authority_recovery_failed');

    return {
      index,
      chain_id: chainIdBig.toString(10),
      chain_id_matches_qms: chainIdMatchesQms,
      address: addressHex,
      clears_delegation: clearsDelegation,
      delegation_indicator: clearsDelegation ? null : `${EIP7702_DELEGATION_PREFIX}${addressHex.slice(2)}`,
      nonce: nonceBig.toString(10),
      nonce_below_max_minus_one: nonceBelowLimit,
      y_parity: Number(yParityBig),
      signature_low_s: signatureLowS,
      authorization_digest: bytesToHex(digestBytes).toLowerCase(),
      recovered_authority: recoveredAuthority,
      recovery_error: recoveryError,
      structurally_eligible_for_execution: skipReasons.length === 0,
      skip_reasons: skipReasons,
      execution_verified: false,
      execution_note:
        'Inclusion verifies outer tx & authorization tuple format/recovery only; EVM nonce/code checks and state transitions are NOT verified by Witness.',
    };
  });
}

function buildRpcType4Transaction(rpcTx) {
  const chainIdBig = parseStrictQuantityBigInt(
    rpcTx.chainId ?? QMS_TESTNET2_TRUST_ANCHOR.chainId,
    'rpc_transaction.chainId',
    MAX_UINT256,
  );
  if (chainIdBig !== BigInt(QMS_TESTNET2_TRUST_ANCHOR.chainId)) {
    throw new Error(`chain_id_mismatch:${chainIdBig}`);
  }
  if (rpcTx.to === undefined || rpcTx.to === null || rpcTx.to === '' || rpcTx.to === '0x') {
    throw new Error('Invalid EIP-7702 transaction: null destination (to) is not permitted');
  }
  const toBytes = hexToBytesStrict(rpcTx.to, 20, 'rpc_transaction.to');
  const nonceBig = parseStrictQuantityBigInt(rpcTx.nonce, 'rpc_transaction.nonce', MAX_UINT64);
  const maxPriorityFeePerGas = parseStrictQuantityBigInt(
    rpcTx.maxPriorityFeePerGas,
    'rpc_transaction.maxPriorityFeePerGas',
  );
  const maxFeePerGas = parseStrictQuantityBigInt(
    rpcTx.maxFeePerGas,
    'rpc_transaction.maxFeePerGas',
  );
  const gasLimit = parseStrictQuantityBigInt(
    rpcTx.gasLimit ?? rpcTx.gas,
    'rpc_transaction.gasLimit',
  );
  const value = parseStrictQuantityBigInt(rpcTx.value ?? '0x0', 'rpc_transaction.value');
  const data = normalizeVariableHex(rpcTx.data ?? rpcTx.input, 'rpc_transaction.data');
  const accessList = normalizeAccessList(rpcTx.accessList);

  if (!Array.isArray(rpcTx.authorizationList) || rpcTx.authorizationList.length === 0) {
    throw new Error('Invalid EIP-7702 transaction: authorizationList must be a non-empty array');
  }
  const authorizationList = rpcTx.authorizationList.map((item, idx) =>
    normalizeAuthorizationTuple(item, idx),
  );

  const hasYParity = rpcTx.yParity !== undefined && rpcTx.yParity !== null;
  const hasV = rpcTx.v !== undefined && rpcTx.v !== null;
  if (!hasYParity && !hasV) {
    throw new Error('Invalid EIP-7702 transaction: missing signature yParity/v');
  }
  const yParityBig = parseStrictQuantityBigInt(
    hasYParity ? rpcTx.yParity : rpcTx.v,
    'rpc_transaction.yParity',
    1n,
  );
  if (hasYParity && hasV) {
    const vBig = parseStrictQuantityBigInt(rpcTx.v, 'rpc_transaction.v', 1n);
    if (vBig !== yParityBig) {
      throw new Error('Invalid EIP-7702 transaction: conflicting yParity and v');
    }
  }

  const rBig = parseStrictQuantityBigInt(rpcTx.r, 'rpc_transaction.r', MAX_UINT256);
  const sBig = parseStrictQuantityBigInt(rpcTx.s, 'rpc_transaction.s', MAX_UINT256);

  return createEOACode7702Tx(
    {
      chainId: chainIdBig,
      nonce: nonceBig,
      maxPriorityFeePerGas,
      maxFeePerGas,
      gasLimit,
      to: toBytes,
      value,
      data,
      accessList,
      authorizationList,
      v: yParityBig,
      r: rBig,
      s: sBig,
    },
    { common: QMS_TESTNET2_COMMON },
  );
}

/**
 * Reconstructs canonical signed transaction bytes from an RPC transaction object
 * using @ethereumjs/tx configured for QMS Testnet 2 (chainId 19480, Prague/Osaka),
 * verifying that Keccak-256 matches the claimed hash when present.
 * Supports types 0, 1, 2, and EIP-7702 type 4; rejects blob type 3 fail-closed.
 */
export async function serializeRpcTransaction(rpcTx) {
  assertPlainObject(rpcTx, 'rpc_transaction');
  const txType = parseTxTypeNumber(rpcTx.type);
  if (!SUPPORTED_TX_TYPES.has(txType)) {
    throw new Error(`unsupported_transaction_type:${txType}`);
  }

  const tx =
    txType === EIP7702_TX_TYPE
      ? buildRpcType4Transaction(rpcTx)
      : await createTxFromRPC(rpcTx, { common: QMS_TESTNET2_COMMON });

  const serialized = tx.serialize();
  const computedHashBytes = keccak_256(serialized);
  const computedHash = bytesToHex(computedHashBytes);

  if (rpcTx.hash !== undefined && rpcTx.hash !== null) {
    const claimedBytes = hexToBytesStrict(rpcTx.hash, 32, 'rpc_transaction.hash');
    if (!constantTimeEqual(computedHashBytes, claimedBytes)) {
      throw new Error(
        `reconstructed_tx_hash_mismatch: expected ${bytesToHex(claimedBytes)}, got ${computedHash}`,
      );
    }
  }

  const result = {
    type: txType,
    rawBytes: serialized,
    rawHex: bytesToHex(serialized),
    hashBytes: computedHashBytes,
    hashHex: computedHash,
  };

  if (txType === EIP7702_TX_TYPE) {
    result.authorization_details = inspectEip7702AuthorizationList(
      tx.authorizationList,
      QMS_TESTNET2_TRUST_ANCHOR.chainId,
    );
  }

  return result;
}

/**
 * Decodes and validates raw signed transaction bytes (legacy or typed EIP-2718 envelope).
 * Supports types 0, 1, 2, and EIP-7702 type 4.
 * Rejects blob type 3, unsupported transaction types, and non-canonical RLP fail-closed.
 */
export function decodeSignedTransaction(rawHexOrBytes) {
  const bytes =
    rawHexOrBytes instanceof Uint8Array
      ? rawHexOrBytes
      : hexToBytesStrict(rawHexOrBytes, null, 'signed_transaction_bytes');
  if (bytes.length === 0) {
    throw new Error('Empty signed transaction bytes');
  }

  // EIP-2718: first byte in 0x00..0x7f is the transaction type; >= 0xc0 is legacy RLP list
  const firstByte = bytes[0];
  let txType;
  if (firstByte >= 0xc0) {
    txType = 0;
  } else {
    txType = firstByte;
    if (!SUPPORTED_TX_TYPES.has(txType)) {
      throw new Error(`unsupported_transaction_type:${txType}`);
    }
  }

  if (txType === EIP7702_TX_TYPE) {
    const payload = RLP.decode(bytes.subarray(1));
    if (!Array.isArray(payload) || payload.length !== 13) {
      throw new Error('Invalid signed EIP-7702 transaction: expected 13 RLP fields');
    }
    if (!(payload[5] instanceof Uint8Array) || payload[5].length !== 20) {
      throw new Error('Invalid EIP-7702 transaction: destination (to) must be 20 bytes');
    }
    if (!Array.isArray(payload[9]) || payload[9].length === 0) {
      throw new Error('Invalid EIP-7702 transaction: authorization_list must be non-empty');
    }
  }

  const tx = createTxFromRLP(bytes, { common: QMS_TESTNET2_COMMON });
  const canonical = tx.serialize();
  if (!constantTimeEqual(bytes, canonical)) {
    throw new Error('Non-canonical signed transaction encoding');
  }

  const hashBytes = keccak_256(canonical);
  const out = {
    type: txType,
    tx,
    rawBytes: canonical,
    rawHex: bytesToHex(canonical),
    hashBytes,
    hashHex: bytesToHex(hashBytes),
  };

  if (txType === EIP7702_TX_TYPE) {
    out.authorization_details = inspectEip7702AuthorizationList(
      tx.authorizationList,
      QMS_TESTNET2_TRUST_ANCHOR.chainId,
    );
  }

  return out;
}
