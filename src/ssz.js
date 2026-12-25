import { sha256 } from '@noble/hashes/sha2.js';
import {
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hexToBytesStrict,
  parseCanonicalUint64,
  u64LePadded32,
  u256Le32,
} from './validation.js';

export const ZERO_CHUNK = new Uint8Array(32);

// Fixed SSZ protocol limits for QMS Testnet 2 (bundle-2)
export const SSZ_LIMITS = Object.freeze({
  EXTRA_DATA_MAX_BYTES: 32,
  MAX_BYTES_PER_TRANSACTION: 1n << 30n, // 2^30
  MAX_TRANSACTIONS_PER_PAYLOAD: 1n << 20n, // 2^20
  MAX_WITHDRAWALS_PER_PAYLOAD: 16n, // 16
});

// Fixed generalized indices from BeaconBlockHeader down into ExecutionPayload
export const SSZ_GINDEX = Object.freeze({
  HEADER_BODY_ROOT: 7,
  BODY_EXECUTION_PAYLOAD: 6, // field 2 in padded 4-leaf BeaconBlockBody
  EP_BLOCK_NUMBER: 38, // 32 + 6
  EP_BLOCK_HASH: 44, // 32 + 12
  BLOCK_NUMBER_IN_HEADER: 966, // (7 * 4 + 2) * 32 + 6
  BLOCK_HASH_IN_HEADER: 972, // (7 * 4 + 2) * 32 + 12
  INCLUSION_BRANCH_LEN: 9,
});

// Precompute zero hashes for depths 0..32 (zeroHashes[d] = root of subtree of 2^d zero chunks)
const ZERO_HASHES = (() => {
  const arr = [new Uint8Array(32)];
  for (let i = 1; i <= 32; i++) {
    arr.push(sha256(concatBytes(arr[i - 1], arr[i - 1])));
  }
  return arr;
})();

export function zeroHash(depth) {
  if (depth < 0 || depth >= ZERO_HASHES.length) {
    throw new Error(`Zero hash depth out of range: ${depth}`);
  }
  return ZERO_HASHES[depth];
}

export function hashPair(left32, right32) {
  return sha256(concatBytes(left32, right32));
}

export function packBytesToChunks(bytes) {
  if (bytes.length === 0) return [new Uint8Array(32)];
  const numChunks = Math.ceil(bytes.length / 32);
  const chunks = [];
  for (let i = 0; i < numChunks; i++) {
    const chunk = new Uint8Array(32);
    chunk.set(bytes.subarray(i * 32, Math.min((i + 1) * 32, bytes.length)));
    chunks.push(chunk);
  }
  return chunks;
}

export function nextPowerOfTwo(n) {
  if (n <= 1) return 1;
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

export function merkleizeChunks(chunks, limit = null) {
  const leafCount = limit !== null ? Number(limit) : chunks.length;
  if (limit !== null && chunks.length > Number(limit)) {
    throw new Error(`SSZ chunk count ${chunks.length} exceeds limit ${limit}`);
  }
  if (leafCount === 0) return new Uint8Array(32);
  const width = nextPowerOfTwo(leafCount);
  const depth = Math.log2(width);

  if (chunks.length === 0) return zeroHash(depth);

  // Use sparse level-by-level merkleization so huge limits (like 2^20 or 2^25) are O(len * depth)
  let level = chunks.slice();
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : zeroHash(d);
      next.push(hashPair(left, right));
    }
    level = next;
  }
  return level[0];
}

export function mixInLength(root32, length) {
  return hashPair(root32, u64LePadded32(length, 'ssz.length'));
}

export function mixInSelector(root32, selector) {
  if (selector !== 0 && selector !== 1) {
    throw new Error(`Invalid SSZ union selector: ${selector}`);
  }
  const selChunk = new Uint8Array(32);
  selChunk[0] = selector;
  return hashPair(root32, selChunk);
}

/**
 * SSZ hash_tree_root for ByteList[maxBytes]
 */
export function hashTreeRootByteList(bytes, maxBytes) {
  const maxBig = BigInt(maxBytes);
  if (BigInt(bytes.length) > maxBig) {
    throw new Error(`ByteList length ${bytes.length} exceeds limit ${maxBig}`);
  }
  const maxChunks = (maxBig + 31n) / 32n;
  const width = 1n << BigInt(Math.ceil(Math.log2(Number(maxChunks <= 1n ? 1n : maxChunks))));
  const depth = Math.log2(Number(width));
  const chunks = packBytesToChunks(bytes);
  let level = chunks;
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : zeroHash(d);
      next.push(hashPair(left, right));
    }
    level = next;
  }
  return mixInLength(level[0], BigInt(bytes.length));
}

export function hashTreeRootByteVector(bytes) {
  return merkleizeChunks(packBytesToChunks(bytes));
}

export function hashTreeRootFinalizedRoot(rootBytes32, height) {
  if (rootBytes32.length !== 32) {
    throw new Error(`finalized_root.root must be 32 bytes, got ${rootBytes32.length}`);
  }
  return hashPair(rootBytes32, u64LePadded32(height, 'finalized_root.height'));
}

export function hashTreeRootFinalizationMessage(message) {
  const rootBytes = hexToBytesStrict(message.finalized_root.root, 32, 'finalized_root.root');
  const frRoot = hashTreeRootFinalizedRoot(rootBytes, message.finalized_root.height);
  // Single-field container
  return frRoot;
}

export function hashTreeRootSignedFinalizationMessage(sfm) {
  const msgRoot = hashTreeRootFinalizationMessage(sfm.message);
  const sigBytes = hexToBytesStrict(sfm.signature, 2484, 'finalization_message.signature');
  const sigRoot = hashTreeRootByteVector(sigBytes);
  return hashPair(msgRoot, sigRoot);
}

/**
 * Optional finalization_message SSZ union:
 *   None = mix_in_selector(zero_root, 0)
 *   Some = mix_in_selector(SignedFinalizationMessage_root, 1)
 */
export function hashTreeRootOptionalFinalizationMessage(sfm) {
  if (sfm === null || sfm === undefined) {
    return mixInSelector(ZERO_CHUNK, 0);
  }
  return mixInSelector(hashTreeRootSignedFinalizationMessage(sfm), 1);
}

export function hashTreeRootWithdrawal(w) {
  const index = u64LePadded32(w.index, 'withdrawal.index');
  const validatorIndex = u64LePadded32(w.validator_index, 'withdrawal.validator_index');
  const addressBytes = hexToBytesStrict(w.address, 20, 'withdrawal.address');
  const addressChunk = new Uint8Array(32);
  addressChunk.set(addressBytes);
  const amount = u64LePadded32(w.amount, 'withdrawal.amount');
  return hashPair(hashPair(index, validatorIndex), hashPair(addressChunk, amount));
}

export function hashTreeRootTransactions(transactions) {
  if (!Array.isArray(transactions)) {
    throw new Error('execution_payload.transactions must be an array');
  }
  if (BigInt(transactions.length) > SSZ_LIMITS.MAX_TRANSACTIONS_PER_PAYLOAD) {
    throw new Error('execution_payload.transactions exceeds limit');
  }
  const depth = 20; // log2(2^20)
  if (transactions.length === 0) {
    return mixInLength(zeroHash(depth), 0n);
  }
  let level = transactions.map((txHex, idx) => {
    const txBytes = hexToBytesStrict(txHex, null, `transactions[${idx}]`);
    return hashTreeRootByteList(txBytes, SSZ_LIMITS.MAX_BYTES_PER_TRANSACTION);
  });
  for (let d = 0; d < depth; d++) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = i + 1 < level.length ? level[i + 1] : zeroHash(d);
      next.push(hashPair(left, right));
    }
    level = next;
  }
  return mixInLength(level[0], BigInt(transactions.length));
}

export function hashTreeRootWithdrawals(withdrawals) {
  if (!Array.isArray(withdrawals)) {
    throw new Error('execution_payload.withdrawals must be an array');
  }
  if (BigInt(withdrawals.length) > SSZ_LIMITS.MAX_WITHDRAWALS_PER_PAYLOAD) {
    throw new Error('execution_payload.withdrawals exceeds limit 16');
  }
  const leaves = withdrawals.map((w) => hashTreeRootWithdrawal(w));
  const treeRoot = merkleizeChunks(leaves, 16);
  return mixInLength(treeRoot, BigInt(withdrawals.length));
}

export function executionPayloadLeaves(ep) {
  const parentHash = hexToBytesStrict(ep.parent_hash, 32, 'execution_payload.parent_hash');
  const feeRecipientBytes = hexToBytesStrict(ep.fee_recipient, 20, 'execution_payload.fee_recipient');
  const feeRecipient = new Uint8Array(32);
  feeRecipient.set(feeRecipientBytes);
  const stateRoot = hexToBytesStrict(ep.state_root, 32, 'execution_payload.state_root');
  const receiptsRoot = hexToBytesStrict(ep.receipts_root, 32, 'execution_payload.receipts_root');
  const logsBloom = hashTreeRootByteVector(hexToBytesStrict(ep.logs_bloom, 256, 'execution_payload.logs_bloom'));
  const prevRandao = hexToBytesStrict(ep.prev_randao, 32, 'execution_payload.prev_randao');
  const blockNumber = u64LePadded32(ep.block_number, 'execution_payload.block_number');
  const gasLimit = u64LePadded32(ep.gas_limit, 'execution_payload.gas_limit');
  const gasUsed = u64LePadded32(ep.gas_used, 'execution_payload.gas_used');
  const timestamp = u64LePadded32(ep.timestamp, 'execution_payload.timestamp');
  const extraDataBytes = hexToBytesStrict(ep.extra_data, null, 'execution_payload.extra_data');
  const extraData = hashTreeRootByteList(extraDataBytes, SSZ_LIMITS.EXTRA_DATA_MAX_BYTES);
  const baseFeePerGas = u256Le32(ep.base_fee_per_gas, 'execution_payload.base_fee_per_gas');
  const blockHash = hexToBytesStrict(ep.block_hash, 32, 'execution_payload.block_hash');
  const transactions = hashTreeRootTransactions(ep.transactions);
  const withdrawals = hashTreeRootWithdrawals(ep.withdrawals);
  const blobGasUsed = u64LePadded32(ep.blob_gas_used, 'execution_payload.blob_gas_used');
  const excessBlobGas = u64LePadded32(ep.excess_blob_gas, 'execution_payload.excess_blob_gas');

  return [
    parentHash,
    feeRecipient,
    stateRoot,
    receiptsRoot,
    logsBloom,
    prevRandao,
    blockNumber,
    gasLimit,
    gasUsed,
    timestamp,
    extraData,
    baseFeePerGas,
    blockHash,
    transactions,
    withdrawals,
    blobGasUsed,
    excessBlobGas,
  ];
}

export function buildBinaryTree(leaves) {
  const width = nextPowerOfTwo(leaves.length);
  const padded = leaves.slice();
  while (padded.length < width) padded.push(new Uint8Array(32));
  const levels = [padded];
  let cur = padded;
  while (cur.length > 1) {
    const next = [];
    for (let i = 0; i < cur.length; i += 2) {
      next.push(hashPair(cur[i], cur[i + 1]));
    }
    levels.push(next);
    cur = next;
  }
  return levels;
}

export function extractBranch(levels, leafIndex) {
  const branch = [];
  let idx = leafIndex;
  for (let d = 0; d < levels.length - 1; d++) {
    const siblingIdx = idx ^ 1;
    branch.push(levels[d][siblingIdx]);
    idx >>= 1;
  }
  return branch;
}

export function hashTreeRootExecutionPayload(ep) {
  const leaves = executionPayloadLeaves(ep);
  const levels = buildBinaryTree(leaves);
  return { root: levels[levels.length - 1][0], leaves, levels };
}

export function hashTreeRootBeaconBlockBody(body) {
  const graffiti = hexToBytesStrict(body.graffiti, 32, 'body.graffiti');
  const finMsgRoot = hashTreeRootOptionalFinalizationMessage(body.finalization_message ?? null);
  const epRes = hashTreeRootExecutionPayload(body.execution_payload);
  const leaves = [graffiti, finMsgRoot, epRes.root];
  const levels = buildBinaryTree(leaves);
  return {
    root: levels[levels.length - 1][0],
    leaves,
    levels,
    executionPayload: epRes,
  };
}

export function hashTreeRootBeaconBlockHeader(header) {
  const slot = u64LePadded32(header.slot, 'header.slot');
  const parentRoot = hexToBytesStrict(header.parent_root, 32, 'header.parent_root');
  const stateRoot = hexToBytesStrict(header.state_root, 32, 'header.state_root');
  const bodyRoot = hexToBytesStrict(header.body_root, 32, 'header.body_root');
  const levels = buildBinaryTree([slot, parentRoot, stateRoot, bodyRoot]);
  return { root: levels[levels.length - 1][0], levels };
}

/**
 * Generates compact Merkle inclusion proofs from execution_payload.block_hash (gindex 972)
 * and execution_payload.block_number (gindex 966) up to the signed BeaconBlockHeader root.
 */
export function buildExecutionInclusionProofs(beaconBlockMessage) {
  const bodyRes = hashTreeRootBeaconBlockBody(beaconBlockMessage.body);
  const bodyRootHex = bytesToHex(bodyRes.root);
  const header = {
    slot: String(parseCanonicalUint64(beaconBlockMessage.slot, 'message.slot')),
    parent_root: beaconBlockMessage.parent_root,
    state_root: beaconBlockMessage.state_root,
    body_root: bodyRootHex,
  };
  const headerRes = hashTreeRootBeaconBlockHeader(header);

  const epBranchToHeader = [
    ...extractBranch(bodyRes.levels, 2), // index 2 = execution_payload (depth 2)
    ...extractBranch(headerRes.levels, 3), // index 3 = body_root (depth 2)
  ];

  const blockHashBranch = [
    ...extractBranch(bodyRes.executionPayload.levels, 12), // index 12 = block_hash (depth 5)
    ...epBranchToHeader,
  ];

  const blockNumberBranch = [
    ...extractBranch(bodyRes.executionPayload.levels, 6), // index 6 = block_number (depth 5)
    ...epBranchToHeader,
  ];

  return {
    beacon_root: bytesToHex(headerRes.root),
    body_root: bodyRootHex,
    header,
    block_hash_proof: {
      gindex: SSZ_GINDEX.BLOCK_HASH_IN_HEADER,
      leaf: bytesToHex(bodyRes.executionPayload.leaves[12]),
      branch: blockHashBranch.map(bytesToHex),
    },
    block_number_proof: {
      gindex: SSZ_GINDEX.BLOCK_NUMBER_IN_HEADER,
      leaf: String(parseCanonicalUint64(beaconBlockMessage.body.execution_payload.block_number, 'block_number')),
      branch: blockNumberBranch.map(bytesToHex),
    },
  };
}

/**
 * Verifies a Merkle branch against a HARDCODED expected generalized index and depth.
 * Untrusted input CANNOT choose its own gindex or depth.
 */
export function verifyFixedMerkleBranch(leaf32, branchHex, expectedGindex, expectedDepth, expectedRoot32) {
  if (!Array.isArray(branchHex) || branchHex.length !== expectedDepth) {
    return false;
  }
  if (leaf32.length !== 32 || expectedRoot32.length !== 32) {
    return false;
  }
  let node = leaf32;
  let index = expectedGindex;
  for (let i = 0; i < expectedDepth; i++) {
    const sibling = hexToBytesStrict(branchHex[i], 32, `branch[${i}]`);
    if ((index & 1) === 0) {
      node = hashPair(node, sibling);
    } else {
      node = hashPair(sibling, node);
    }
    index >>= 1;
  }
  if (index !== 1) {
    return false;
  }
  return constantTimeEqual(node, expectedRoot32);
}
