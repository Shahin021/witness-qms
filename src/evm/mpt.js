import { RLP } from '@ethereumjs/rlp';
import { MerklePatriciaTrie, createMerkleProof, verifyMerkleProof } from '@ethereumjs/mpt';
import { bytesToHex, constantTimeEqual, hexToBytesStrict } from '../validation.js';

export const EMPTY_TRIE_ROOT = '0x56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421';

/**
 * Canonical RLP-encoded transaction/receipt index key used by Ethereum MPT.
 * Index 0 encodes as RLP(0) = 0x80.
 */
export function encodeTrieIndexKey(index) {
  let n;
  if (typeof index === 'number') {
    if (!Number.isSafeInteger(index) || index < 0) {
      throw new Error(`Invalid trie index: ${index}`);
    }
    n = index;
  } else if (typeof index === 'bigint') {
    if (index < 0n || index > 0xffffffffn) {
      throw new Error(`Trie index out of range: ${index}`);
    }
    n = Number(index);
  } else if (typeof index === 'string') {
    if (!/^(0|[1-9][0-9]*)$/.test(index)) {
      throw new Error(`Non-canonical trie index string: ${index}`);
    }
    n = parseInt(index, 10);
  } else {
    throw new Error(`Invalid trie index type: ${typeof index}`);
  }
  return RLP.encode(n);
}

/**
 * Builds an Ethereum Merkle Patricia Trie from an ordered list of canonical
 * byte values (keyed by RLP(index)) and optionally generates a Merkle proof
 * for `targetIndex`.
 */
export async function buildIndexedTrie(values, targetIndex = null) {
  if (!Array.isArray(values)) {
    throw new Error('values must be an array');
  }
  const trie = new MerklePatriciaTrie();
  for (let i = 0; i < values.length; i++) {
    const val = values[i] instanceof Uint8Array ? values[i] : hexToBytesStrict(values[i], null, `values[${i}]`);
    const key = encodeTrieIndexKey(i);
    await trie.put(key, val);
  }

  const rootBytes = trie.root();
  const rootHex = bytesToHex(rootBytes);

  let proof = null;
  if (targetIndex !== null) {
    if (targetIndex < 0 || targetIndex >= values.length) {
      throw new Error(`Target index ${targetIndex} out of bounds for length ${values.length}`);
    }
    const key = encodeTrieIndexKey(targetIndex);
    const nodes = await createMerkleProof(trie, key);
    proof = nodes.map((n) => bytesToHex(n));
  }

  return {
    root: rootHex,
    count: values.length,
    proof,
  };
}

/**
 * Independently verifies an Ethereum MPT inclusion proof against `expectedRoot`
 * for canonical key RLP(index) and exact `expectedValueBytes`.
 */
export async function verifyIndexedMerkleProof({
  root,
  index,
  expectedValue,
  proof,
}) {
  const rootBytes = hexToBytesStrict(root, 32, 'mpt.root');
  const key = encodeTrieIndexKey(index);
  const expectedBytes =
    expectedValue instanceof Uint8Array
      ? expectedValue
      : hexToBytesStrict(expectedValue, null, 'mpt.expectedValue');

  if (!Array.isArray(proof) || proof.length === 0) {
    return { valid: false, error: 'missing_mpt_proof_nodes' };
  }
  if (proof.length > 128) {
    return { valid: false, error: 'mpt_proof_exceeds_depth_limit' };
  }

  const nodeBytes = proof.map((p, i) => hexToBytesStrict(p, null, `mpt.proof[${i}]`));

  try {
    const provenValue = await verifyMerkleProof(key, nodeBytes, { root: rootBytes });
    if (provenValue === null) {
      return { valid: false, error: 'mpt_proof_excluded_or_missing' };
    }
    const match = constantTimeEqual(provenValue, expectedBytes);
    return {
      valid: match,
      error: match ? null : 'mpt_proven_value_mismatch',
    };
  } catch (err) {
    return {
      valid: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
