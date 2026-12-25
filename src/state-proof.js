import { RLP } from '@ethereumjs/rlp';
import { MerklePatriciaTrie, createMerkleProof, verifyMerkleProof } from '@ethereumjs/mpt';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { verifyEvmHeader } from './evm/header.js';
import { EMPTY_TRIE_ROOT } from './evm/mpt.js';
import { verifyCheckpoint } from './checkpoint.js';
import { verifyProofBundle } from './verifier.js';
import { verifyHeaderAncestry, MAX_ANCESTRY_HEADERS } from './ancestry.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import {
  assertPlainObject,
  bytesToHex,
  constantTimeEqual,
  hexToBytesStrict,
  parseCanonicalUint64,
} from './validation.js';

export const STATE_PROOF_VERSION = '0.4.0-rc.5';
export const MAX_STATE_PROOF_BYTES = 4 * 1024 * 1024;
export const EMPTY_CODE_HASH = '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470';

const utf8Encoder = new TextEncoder();

function utf8ByteLength(str) {
  return utf8Encoder.encode(str).byteLength;
}

function isStrictPlainObject(val) {
  if (val === null || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function parseExpectedStorageSlots(raw) {
  if (raw === undefined || raw === null) return null;
  if (!isStrictPlainObject(raw)) {
    throw new Error('expectedStorageSlots must be a plain object mapping slot hex keys to expected quantities');
  }
  const map = new Map();
  for (const [k, expVal] of Object.entries(raw)) {
    const normKey = bytesToHex(normalizeSlotBytes(k)).toLowerCase();
    if (map.has(normKey)) {
      throw new Error(`duplicate_expected_storage_slot:${normKey}`);
    }
    const expBig = parseHexQuantity(expVal, `expectedStorageSlots[${k}]`);
    map.set(normKey, expBig);
  }
  return map;
}

function parseRequiredStorageKeys(raw) {
  if (raw === undefined || raw === null) return null;
  if (!Array.isArray(raw)) {
    throw new Error('requiredStorageKeys must be an array of slot hex keys');
  }
  const set = new Set();
  for (let i = 0; i < raw.length; i++) {
    const normKey = bytesToHex(normalizeSlotBytes(raw[i])).toLowerCase();
    if (set.has(normKey)) {
      throw new Error(`duplicate_required_storage_key:${normKey}`);
    }
    set.add(normKey);
  }
  return set;
}

function bigIntToMinimalBytes(val) {
  if (val === 0n) return new Uint8Array(0);
  let hex = val.toString(16);
  if (hex.length % 2 === 1) hex = '0' + hex;
  return hexToBytesStrict('0x' + hex, hex.length / 2, 'uint');
}

function parseHexQuantity(val, fieldName) {
  if (typeof val === 'bigint') {
    if (val < 0n || val > (1n << 256n) - 1n) throw new Error(`${fieldName} must be an unsigned 256-bit integer`);
    return val;
  }
  if (typeof val === 'number') {
    if (!Number.isSafeInteger(val) || val < 0) throw new Error(`${fieldName} must be safe non-negative integer`);
    return BigInt(val);
  }
  if (typeof val !== 'string' || !/^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/.test(val)) {
    throw new Error(`${fieldName} must be a canonical 0x-prefixed hex quantity`);
  }
  const out = BigInt(val);
  if (out > (1n << 256n) - 1n) throw new Error(`${fieldName} exceeds uint256 range`);
  return out;
}

function normalizeSlotBytes(slot) {
  if (typeof slot !== 'string' || !/^0x[0-9a-fA-F]{1,64}$/.test(slot)) {
    throw new Error('storage slot key must be 0x-prefixed hex up to 32 bytes');
  }
  const padded = '0x' + slot.slice(2).padStart(64, '0');
  return hexToBytesStrict(padded, 32, 'storage.key');
}

function normalizeVariableHex(hex, fieldName) {
  if (typeof hex !== 'string' || !/^0x(?:[0-9a-fA-F]{2})*$/.test(hex)) {
    throw new Error(`${fieldName} must be valid even-length 0x hex`);
  }
  const clean = hex.slice(2);
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeAccountRlp({ nonce, balance, storageHash, codeHash }) {
  return RLP.encode([
    bigIntToMinimalBytes(nonce),
    bigIntToMinimalBytes(balance),
    storageHash,
    codeHash,
  ]);
}

function decodeAccountRlp(rawBytes) {
  const fields = RLP.decode(rawBytes);
  if (!Array.isArray(fields) || fields.length !== 4) {
    throw new Error('Account RLP must have exactly 4 elements');
  }
  const toBig = (b) => (b.length === 0 ? 0n : BigInt(bytesToHex(b)));
  return {
    nonce: toBig(fields[0]),
    balance: toBig(fields[1]),
    storageHash: bytesToHex(fields[2]),
    codeHash: bytesToHex(fields[3]),
  };
}

function parseProofNodes(proofArray, label) {
  if (!Array.isArray(proofArray) || proofArray.length === 0) {
    throw new Error(`${label} must be a non-empty array of RLP proof nodes`);
  }
  if (proofArray.length > 64) {
    throw new Error(`${label} exceeds maximum proof depth (64)`);
  }
  return proofArray.map((n, i) => normalizeVariableHex(n, `${label}[${i}]`));
}

/**
 * Verifies a complete EIP-1186 account & contract-storage proof package against
 * a QMS hybrid finality proof (or checkpoint) and canonical EVM header.
 *
 * Chain:
 *   QMS hybrid finality -> authenticated header -> stateRoot
 *   -> secure-trie keccak256(address) account MPT proof (inclusion OR exclusion)
 *   -> canonical RLP [nonce, balance, storageRoot, codeHash]
 *   -> optional storage MPT proof(s) (inclusion OR exclusion)
 *   -> optional bytecode check against authenticated codeHash
 *
 * Explicitly labels results as `state_scope: 'end_of_block_state'`, never per-tx state.
 */
export async function verifyStateProofPackage(input, options = {}) {
  const errors = [];
  const warnings = [];
  const checks = {
    input_limits: false,
    schema: false,
    expected_address: null,
    expected_block_hash: null,
    expected_block_number: null,
    min_finalized_height: null,
    finality_proof: false,
    ancestry: null,
    evm_header: false,
    account_proof: false,
    storage_proofs: null,
    bytecode_hash: null,
  };

  const baseResult = (overrides = {}) => ({
    status: 'invalid',
    valid: false,
    version: STATE_PROOF_VERSION,
    state_scope: 'end_of_block_state',
    state_scope_note: 'Verified values reflect END-OF-BLOCK execution state, NOT intermediate per-transaction state.',
    verification_scope: 'account_only',
    requested_storage_count: 0,
    verified_storage_count: 0,
    require_bytecode: false,
    bytecode_verified: false,
    historical_only: true,
    implies_current_head: false,
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    protocol: 'qms-cft-hybrid',
    trust_model: QMS_TESTNET2_TRUST_ANCHOR.trustModel,
    trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    trust_anchor_pk_sha256: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256,
    account_status: 'unavailable', // 'present' | 'absent' | 'unavailable'
    verified_address: null,
    verified_block_hash: null,
    verified_block_number: null,
    verified_state_root: null,
    verified_account: null,
    verified_storage: [],
    verified_bytecode_hash: null,
    finality_mode: null,
    ancestry_length: 0,
    checks,
    errors,
    warnings,
    ...overrides,
  });

  try {
    if (!isStrictPlainObject(options)) {
      throw new Error('options must be a plain object');
    }
    const requireBytecode = options.requireBytecode === true;
    if (options.requireBytecode !== undefined && typeof options.requireBytecode !== 'boolean') {
      throw new Error('options.requireBytecode must be a boolean');
    }
    const strictStorageMatch = options.strictStorageMatch === true;
    const expectedStorageMap = parseExpectedStorageSlots(options.expectedStorageSlots);
    const requiredStorageSet = parseRequiredStorageKeys(options.requiredStorageKeys);
    let minFinalizedHeightBig = null;
    if (options.minFinalizedHeight !== undefined && options.minFinalizedHeight !== null) {
      minFinalizedHeightBig = parseCanonicalUint64(options.minFinalizedHeight, 'options.minFinalizedHeight');
    }

    let pkg = input;
    if (typeof input === 'string') {
      if (utf8ByteLength(input) > MAX_STATE_PROOF_BYTES) {
        throw new Error(`State proof package exceeds ${MAX_STATE_PROOF_BYTES} bytes`);
      }
      pkg = JSON.parse(input);
    } else {
      assertPlainObject(pkg, 'state_proof');
      if (utf8ByteLength(JSON.stringify(pkg)) > MAX_STATE_PROOF_BYTES) {
        throw new Error(`State proof package exceeds ${MAX_STATE_PROOF_BYTES} bytes`);
      }
    }
    assertPlainObject(pkg, 'state_proof');
    checks.input_limits = true;

    if (pkg.protocol !== undefined && pkg.protocol !== 'qms-cft-hybrid') {
      throw new Error(`unsupported_protocol:${pkg.protocol}`);
    }
    if (pkg.chain_id !== undefined && pkg.chain_id !== QMS_TESTNET2_TRUST_ANCHOR.chainId) {
      throw new Error('chain_id_mismatch');
    }
    if (pkg.network !== undefined && pkg.network !== QMS_TESTNET2_TRUST_ANCHOR.network) {
      throw new Error('network_mismatch');
    }
    assertPlainObject(pkg.evm_header, 'state_proof.evm_header');
    assertPlainObject(pkg.account_proof, 'state_proof.account_proof');

    const addressBytes = hexToBytesStrict(pkg.account_proof.address, 20, 'account_proof.address');
    const addressHex = bytesToHex(addressBytes).toLowerCase();

    // Validate caller expectations
    if (options.expectedAddress !== undefined && options.expectedAddress !== null) {
      const expAddrBytes = hexToBytesStrict(options.expectedAddress, 20, 'options.expectedAddress');
      const match = constantTimeEqual(expAddrBytes, addressBytes);
      checks.expected_address = match;
      if (!match) errors.push('expected_address_mismatch');
    }

    let expectedBlockHashBytes = null;
    if (options.expectedBlockHash !== undefined && options.expectedBlockHash !== null) {
      expectedBlockHashBytes = hexToBytesStrict(options.expectedBlockHash, 32, 'options.expectedBlockHash');
    }
    let expectedBlockNumBig = null;
    if (options.expectedBlockNumber !== undefined && options.expectedBlockNumber !== null) {
      expectedBlockNumBig = parseCanonicalUint64(options.expectedBlockNumber, 'options.expectedBlockNumber');
    }

    // Validate storageProof shape before cryptographic checks
    const rawStorageProof = pkg.account_proof.storageProof;
    if (rawStorageProof !== undefined && rawStorageProof !== null && !Array.isArray(rawStorageProof)) {
      throw new Error('account_proof.storageProof must be an array when provided');
    }
    const storageList = Array.isArray(rawStorageProof) ? rawStorageProof : [];

    checks.schema = true;

    // 1. Verify finality proof (checkpoint, direct finality_bundle, or both with consistency check)
    let finalityRes = null;
    if (pkg.checkpoint && pkg.finality_bundle) {
      const cpRes = verifyCheckpoint(pkg.checkpoint);
      const directRes = verifyProofBundle(pkg.finality_bundle, { requireExecutionBinding: true });
      const consistent =
        cpRes.valid &&
        directRes.valid &&
        directRes.status === 'execution_bound' &&
        cpRes.finality_result.finalized_root.toLowerCase() === directRes.finalized_root.toLowerCase() &&
        cpRes.finality_result.finalized_height === directRes.finalized_height &&
        cpRes.finality_result.verified_execution_block_hash.toLowerCase() ===
          directRes.verified_execution_block_hash.toLowerCase() &&
        cpRes.finality_result.verified_execution_block_number === directRes.verified_execution_block_number;
      checks.finality_proof = consistent;
      finalityRes = consistent ? directRes : cpRes.finality_result ?? directRes;
      if (!cpRes.valid) errors.push(...cpRes.errors.map((e) => `checkpoint:${e}`));
      if (!directRes.valid || directRes.status !== 'execution_bound') {
        errors.push(...directRes.errors.map((e) => `finality:${e}`));
      }
      if (cpRes.valid && directRes.valid && !consistent) {
        errors.push('duplicate_finality_mismatch_checkpoint_vs_bundle');
      }
    } else if (pkg.checkpoint) {
      const cpRes = verifyCheckpoint(pkg.checkpoint);
      checks.finality_proof = cpRes.valid;
      finalityRes = cpRes.finality_result;
      if (!cpRes.valid) errors.push(...cpRes.errors.map((e) => `checkpoint:${e}`));
    } else if (pkg.finality_bundle) {
      finalityRes = verifyProofBundle(pkg.finality_bundle, { requireExecutionBinding: true });
      checks.finality_proof = finalityRes.valid && finalityRes.status === 'execution_bound';
      if (!checks.finality_proof) errors.push(...finalityRes.errors.map((e) => `finality:${e}`));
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

    // 2. Verify EVM header (RLP + Keccak-256)
    const headerRes = verifyEvmHeader(pkg.evm_header);
    checks.evm_header = headerRes.valid;
    if (!headerRes.valid) errors.push(...headerRes.errors.map((e) => `evm_header:${e}`));

    if (expectedBlockHashBytes && headerRes.valid) {
      const m = constantTimeEqual(hexToBytesStrict(headerRes.block_hash, 32, 'header.block_hash'), expectedBlockHashBytes);
      checks.expected_block_hash = m;
      if (!m) errors.push('expected_block_hash_mismatch');
    } else if (expectedBlockHashBytes) {
      checks.expected_block_hash = false;
    }

    if (expectedBlockNumBig !== null && headerRes.valid) {
      const m = BigInt(headerRes.block_number) === expectedBlockNumBig;
      checks.expected_block_number = m;
      if (!m) errors.push('expected_block_number_mismatch');
    } else if (expectedBlockNumBig !== null) {
      checks.expected_block_number = false;
    }

    // 3. Verify header ancestry against finalized execution block
    let finalityMode = null;
    let ancestryLen = 0;
    if (checks.finality_proof && checks.evm_header) {
      const anc = verifyHeaderAncestry({
        targetBlockHash: headerRes.block_hash,
        targetBlockNumber: headerRes.block_number,
        finalizedBlockHash: finalityRes.verified_execution_block_hash,
        finalizedBlockNumber: finalityRes.verified_execution_block_number,
        descendantHeaders: pkg.ancestry_headers === undefined ? [] : pkg.ancestry_headers,
        maxLength: options.maxAncestryLength ?? MAX_ANCESTRY_HEADERS,
      });
      checks.ancestry = anc.valid;
      finalityMode = anc.mode;
      ancestryLen = anc.chain_length;
      if (!anc.valid) errors.push(...anc.errors.map((e) => `ancestry:${e}`));
    } else {
      checks.ancestry = false;
    }

    // 4. Verify EIP-1186 secure-trie account MPT proof against authenticated stateRoot
    let accountStatus = 'unavailable';
    let verifiedAccount = null;
    const verifiedStorage = [];

    if (checks.evm_header) {
      const stateRootBytes = hexToBytesStrict(headerRes.state_root, 32, 'header.stateRoot');
      const accountKey = keccak_256(addressBytes);
      const proofNodes = parseProofNodes(pkg.account_proof.accountProof, 'account_proof.accountProof');
      const provenRaw = await verifyMerkleProof(accountKey, proofNodes, { root: stateRootBytes });

      const claimedNonce = pkg.account_proof.nonce !== undefined ? parseHexQuantity(pkg.account_proof.nonce, 'account_proof.nonce') : 0n;
      const claimedBalance = pkg.account_proof.balance !== undefined ? parseHexQuantity(pkg.account_proof.balance, 'account_proof.balance') : 0n;
      const claimedStorageHash = pkg.account_proof.storageHash ?? EMPTY_TRIE_ROOT;
      const claimedCodeHash = pkg.account_proof.codeHash ?? EMPTY_CODE_HASH;

      if (provenRaw === null) {
        // Authenticated exclusion proof (account does not exist at end of block)
        accountStatus = 'absent';
        if (claimedNonce !== 0n || claimedBalance !== 0n) {
          errors.push('absent_account_claimed_nonzero_state');
        } else {
          checks.account_proof = true;
          verifiedAccount = {
            exists: false,
            nonce: '0',
            balance_wei: '0',
            storage_root: EMPTY_TRIE_ROOT,
            code_hash: EMPTY_CODE_HASH,
          };
        }
      } else {
        accountStatus = 'present';
        const decoded = decodeAccountRlp(provenRaw);
        const expectedClaimed = encodeAccountRlp({
          nonce: claimedNonce,
          balance: claimedBalance,
          storageHash: hexToBytesStrict(claimedStorageHash, 32, 'account_proof.storageHash'),
          codeHash: hexToBytesStrict(claimedCodeHash, 32, 'account_proof.codeHash'),
        });
        if (!constantTimeEqual(provenRaw, expectedClaimed)) {
          errors.push('account_claimed_fields_mismatch_proven_rlp');
        } else {
          checks.account_proof = true;
          verifiedAccount = {
            exists: true,
            nonce: decoded.nonce.toString(10),
            balance_wei: decoded.balance.toString(10),
            storage_root: decoded.storageHash.toLowerCase(),
            code_hash: decoded.codeHash.toLowerCase(),
          };
        }
      }

      // 5. Verify optional/required contract storage MPT proof(s)
      const requestedKeysAll = new Set([
        ...(expectedStorageMap ? expectedStorageMap.keys() : []),
        ...(requiredStorageSet ? requiredStorageSet.values() : []),
      ]);
      const seenSlots = new Set();

      if (storageList.length > 0) {
        if (verifiedAccount) {
          const storageRootBytes = hexToBytesStrict(verifiedAccount.storage_root, 32, 'storage_root');
          let allStorageOk = true;
          for (let i = 0; i < storageList.length; i++) {
            const sp = storageList[i];
            if (!isStrictPlainObject(sp)) {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_malformed_entry`);
              continue;
            }
            let slotBytes;
            try {
              slotBytes = normalizeSlotBytes(sp.key);
            } catch {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_invalid_key`);
              continue;
            }
            const slotHex = bytesToHex(slotBytes).toLowerCase();
            if (seenSlots.has(slotHex)) {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_duplicate_slot:${slotHex}`);
              continue;
            }
            seenSlots.add(slotHex);

            if (sp.value === undefined || sp.value === null) {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_missing_value`);
              continue;
            }
            let claimedVal;
            try {
              claimedVal = parseHexQuantity(sp.value, `storageProof[${i}].value`);
            } catch {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_invalid_value`);
              continue;
            }

            if (strictStorageMatch && requestedKeysAll.size > 0 && !requestedKeysAll.has(slotHex)) {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_unexpected_substituted_slot:${slotHex}`);
              continue;
            }

            if (verifiedAccount.storage_root === EMPTY_TRIE_ROOT) {
              if (sp.proof !== undefined && sp.proof !== null) {
                if (!Array.isArray(sp.proof)) {
                  allStorageOk = false;
                  errors.push(`storage_proof_${i}_malformed_proof`);
                  continue;
                }
                if (sp.proof.length > 0) {
                  try {
                    const spNodes = parseProofNodes(sp.proof, `storageProof[${i}].proof`);
                    const provenEmpty = await verifyMerkleProof(keccak_256(slotBytes), spNodes, { root: storageRootBytes });
                    if (provenEmpty !== null) {
                      allStorageOk = false;
                      errors.push(`storage_proof_${i}_empty_root_inconsistency`);
                      continue;
                    }
                  } catch {
                    allStorageOk = false;
                    errors.push(`storage_proof_${i}_invalid_empty_root_proof`);
                    continue;
                  }
                }
              }
              if (claimedVal !== 0n) {
                allStorageOk = false;
                errors.push(`storage_proof_${i}_nonzero_on_empty_storage_root`);
              } else {
                verifiedStorage.push({ key: slotHex, value_hex: '0x0', exists: false });
              }
              continue;
            }

            let spNodes;
            try {
              spNodes = parseProofNodes(sp.proof, `storageProof[${i}].proof`);
            } catch {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_malformed_proof`);
              continue;
            }
            const sKey = keccak_256(slotBytes);
            let provenSlotRaw;
            try {
              provenSlotRaw = await verifyMerkleProof(sKey, spNodes, { root: storageRootBytes });
            } catch {
              allStorageOk = false;
              errors.push(`storage_proof_${i}_mpt_verification_failed`);
              continue;
            }
            if (provenSlotRaw === null) {
              if (claimedVal !== 0n) {
                allStorageOk = false;
                errors.push(`storage_proof_${i}_absent_slot_nonzero_claim`);
              } else {
                verifiedStorage.push({ key: slotHex, value_hex: '0x0', exists: false });
              }
            } else {
              let decodedSlot;
              try {
                decodedSlot = RLP.decode(provenSlotRaw);
                if (!(decodedSlot instanceof Uint8Array)) {
                  throw new Error('storage slot RLP must be bytes');
                }
              } catch {
                allStorageOk = false;
                errors.push(`storage_proof_${i}_invalid_slot_rlp`);
                continue;
              }
              const provenVal = decodedSlot.length === 0 ? 0n : BigInt(bytesToHex(decodedSlot));
              if (provenVal !== claimedVal) {
                allStorageOk = false;
                errors.push(`storage_proof_${i}_value_mismatch`);
              } else {
                verifiedStorage.push({
                  key: slotHex,
                  value_hex: '0x' + provenVal.toString(16),
                  exists: true,
                });
              }
            }
          }
          checks.storage_proofs = allStorageOk;
        } else {
          checks.storage_proofs = false;
        }
      }

      // Check requiredStorageKeys (every requested slot must be returned and independently authenticated)
      if (requiredStorageSet && requiredStorageSet.size > 0) {
        if (checks.storage_proofs === null) checks.storage_proofs = true;
        for (const reqKey of requiredStorageSet) {
          const found = verifiedStorage.find((s) => s.key === reqKey);
          if (!found) {
            errors.push(`missing_required_storage_slot:${reqKey}`);
            checks.storage_proofs = false;
          }
        }
      }

      // Check expected storage slots if caller supplied them
      if (expectedStorageMap && expectedStorageMap.size > 0) {
        if (checks.storage_proofs === null) checks.storage_proofs = true;
        for (const [normKey, expBig] of expectedStorageMap.entries()) {
          const found = verifiedStorage.find((s) => s.key === normKey);
          if (!found) {
            errors.push(`missing_expected_storage_slot:${normKey}`);
            checks.storage_proofs = false;
          } else if (BigInt(found.value_hex) !== expBig) {
            errors.push(`expected_storage_slot_mismatch:${normKey}`);
            checks.storage_proofs = false;
          }
        }
      }

      if (strictStorageMatch && requestedKeysAll.size === 0 && storageList.length > 0) {
        errors.push('unexpected_storage_proof_entries');
        checks.storage_proofs = false;
      }

      // 6. Optional or required bytecode verification against authenticated codeHash
      const bytecodeSupplied = pkg.bytecode !== undefined && pkg.bytecode !== null;
      if (bytecodeSupplied) {
        if (!verifiedAccount) {
          checks.bytecode_hash = false;
        } else {
          const codeBytes = normalizeVariableHex(pkg.bytecode, 'state_proof.bytecode');
          const actualCodeHash = bytesToHex(keccak_256(codeBytes)).toLowerCase();
          const match = actualCodeHash === verifiedAccount.code_hash;
          checks.bytecode_hash = match;
          if (!match) errors.push('bytecode_hash_mismatch_authenticated_code_hash');
        }
      } else if (requireBytecode) {
        if (!verifiedAccount) {
          checks.bytecode_hash = false;
        } else if (verifiedAccount.exists && verifiedAccount.code_hash !== EMPTY_CODE_HASH) {
          checks.bytecode_hash = false;
          errors.push('missing_required_bytecode');
        } else {
          checks.bytecode_hash = true;
        }
      }
    }

    const requestedStorageCount = new Set([
      ...(expectedStorageMap ? expectedStorageMap.keys() : []),
      ...(requiredStorageSet ? requiredStorageSet.values() : []),
    ]).size;
    const hasStorageEvidence = verifiedStorage.length > 0 || requestedStorageCount > 0;
    const hasBytecodeVerified = checks.bytecode_hash === true;
    const verificationScope =
      hasStorageEvidence && hasBytecodeVerified
        ? 'complete_requested_state'
        : hasStorageEvidence
          ? 'account_and_storage'
          : hasBytecodeVerified
            ? 'account_and_bytecode'
            : 'account_only';

    const valid =
      checks.input_limits &&
      checks.schema &&
      checks.finality_proof &&
      checks.ancestry === true &&
      checks.evm_header &&
      checks.account_proof &&
      checks.storage_proofs !== false &&
      checks.bytecode_hash !== false &&
      checks.expected_address !== false &&
      checks.expected_block_hash !== false &&
      checks.expected_block_number !== false &&
      checks.min_finalized_height !== false &&
      errors.length === 0;

    return baseResult({
      status: valid ? (accountStatus === 'absent' ? 'verified_absent_account' : 'verified_account_state') : 'invalid',
      valid,
      verification_scope: valid ? verificationScope : 'account_only',
      requested_storage_count: requestedStorageCount,
      verified_storage_count: valid ? verifiedStorage.length : 0,
      require_bytecode: requireBytecode,
      bytecode_verified: valid && hasBytecodeVerified,
      account_status: valid ? accountStatus : 'unavailable',
      verified_address: valid ? addressHex : null,
      verified_block_hash: valid ? headerRes.block_hash : null,
      verified_block_number: valid ? headerRes.block_number : null,
      verified_state_root: valid ? headerRes.state_root : null,
      verified_account: valid ? verifiedAccount : null,
      verified_storage: valid ? verifiedStorage : [],
      verified_bytecode_hash: valid && checks.bytecode_hash === true ? verifiedAccount.code_hash : null,
      finality_mode: finalityMode,
      ancestry_length: ancestryLen,
    });
  } catch (err) {
    errors.push(sanitizeErrorMessage(err));
    return baseResult();
  }
}

import { extractProofBundleFromCasimir } from './extract.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  fetchJsonWithGuards,
  sanitizeCarrierBlockId,
  sanitizeEndpointUrl,
  sanitizeErrorMessage,
  sanitizeFinalityBundle,
} from './http-utils.js';

/**
 * Strict state-proof verification requiring caller-supplied expected account
 * address AND pinned block identity (blockHash and/or blockNumber).
 * When expectedStorageSlots or requiredStorageKeys is provided, every requested
 * slot must be returned, non-duplicated, and match the authenticated storage trie proof.
 */
export async function verifyStateProofStrict(
  input,
  {
    expectedAddress,
    expectedBlockHash = null,
    expectedBlockNumber = null,
    expectedStorageSlots = null,
    requiredStorageKeys = null,
    strictStorageMatch = false,
    requireBytecode = false,
    minFinalizedHeight = null,
    maxAncestryLength = MAX_ANCESTRY_HEADERS,
  } = {},
) {
  if (!expectedAddress || typeof expectedAddress !== 'string' || expectedAddress.trim() === '') {
    throw new Error('expectedAddress is required for strict state proof verification');
  }
  if ((expectedBlockHash === null || expectedBlockHash === undefined) && (expectedBlockNumber === null || expectedBlockNumber === undefined)) {
    throw new Error('At least one of expectedBlockHash or expectedBlockNumber is required for strict state proof verification');
  }
  return verifyStateProofPackage(input, {
    expectedAddress,
    expectedBlockHash,
    expectedBlockNumber,
    expectedStorageSlots,
    requiredStorageKeys,
    strictStorageMatch,
    requireBytecode,
    minFinalizedHeight,
    maxAncestryLength,
  });
}

/**
 * Collects a genuine finalized EIP-1186 state proof package from a QMS Reth
 * execution RPC (configured with --rpc.eth-proof-window >= finality lag) and a
 * Casimir beacon REST API. Pins the target execution block hash throughout
 * header, account/storage proof, and optional bytecode collection, then
 * self-verifies offline before returning.
 */
export async function collectStateProofPackage({
  address,
  storageKeys = [],
  includeBytecode = true,
  rpcUrl,
  beaconUrl,
  carrierBlockId = 'finalized',
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
}) {
  if (!rpcUrl || !beaconUrl) {
    throw new Error('Both rpcUrl and beaconUrl are required for live state proof collection');
  }
  const addrBytes = hexToBytesStrict(address, 20, 'address');
  const normAddr = bytesToHex(addrBytes).toLowerCase();
  if (!Array.isArray(storageKeys)) {
    throw new Error('storageKeys must be an array');
  }
  const normSlots = [];
  const normSlotSet = new Set();
  for (const k of storageKeys) {
    const sk = bytesToHex(normalizeSlotBytes(k)).toLowerCase();
    if (normSlotSet.has(sk)) {
      throw new Error(`Duplicate storage key requested: ${sk}`);
    }
    normSlotSet.add(sk);
    normSlots.push(sk);
  }

  let nextId = 1;
  const rpcCall = async (method, params = []) => {
    let payload;
    try {
      payload = await fetchJsonWithGuards(rpcUrl, {
        method: 'POST',
        body: { jsonrpc: '2.0', id: nextId++, method, params },
        fetchImpl,
        timeoutMs,
        maxRetries,
        maxResponseBytes,
      });
    } catch (err) {
      throw new Error(`RPC ${method} failed: ${sanitizeErrorMessage(err)}`);
    }
    if (payload?.error) {
      if (payload.error.code === 4444) {
        throw new Error(
          `RPC ${method} error (4444): distance to target block exceeds maximum proof window. Configure Reth with --rpc.eth-proof-window=<N> (e.g. 64).`,
        );
      }
      throw new Error(`RPC ${method} error (${payload.error.code}): ${sanitizeErrorMessage(payload.error.message)}`);
    }
    return payload?.result ?? null;
  };

  // 1. Extract & self-verify finality bundle first to pin target block identity
  let rawFinality;
  try {
    rawFinality = await extractProofBundleFromCasimir({
      beaconUrl,
      carrierBlockId: sanitizeCarrierBlockId(carrierBlockId),
      fetchImpl,
      timeoutMs,
      maxRetries,
      maxResponseBytes,
    });
  } catch (err) {
    throw new Error(`Casimir finality extraction failed: ${sanitizeErrorMessage(err)}`);
  }
  const finalityBundle = sanitizeFinalityBundle(rawFinality);
  const finVer = verifyProofBundle(finalityBundle, { requireExecutionBinding: true });
  if (!finVer.valid || finVer.status !== 'execution_bound') {
    throw new Error(`Extracted finality bundle failed verification: ${finVer.errors.join(', ')}`);
  }

  const pinnedHash = finVer.verified_execution_block_hash.toLowerCase();
  const pinnedNum = finVer.verified_execution_block_number;

  // 2. Fetch header strictly by pinned hash
  const block = await rpcCall('eth_getBlockByHash', [pinnedHash, false]);
  if (!block || typeof block.hash !== 'string' || block.hash.toLowerCase() !== pinnedHash) {
    throw new Error(`Pinned finalized block ${pinnedHash} not found or hash mismatch`);
  }

  const cleanHeader = {
    parentHash: block.parentHash,
    sha3Uncles: block.sha3Uncles,
    miner: block.miner,
    stateRoot: block.stateRoot,
    transactionsRoot: block.transactionsRoot,
    receiptsRoot: block.receiptsRoot,
    logsBloom: block.logsBloom,
    difficulty: block.difficulty,
    number: block.number,
    gasLimit: block.gasLimit,
    gasUsed: block.gasUsed,
    timestamp: block.timestamp,
    extraData: block.extraData,
    mixHash: block.mixHash,
    nonce: block.nonce,
    baseFeePerGas: block.baseFeePerGas,
    withdrawalsRoot: block.withdrawalsRoot,
    blobGasUsed: block.blobGasUsed,
    excessBlobGas: block.excessBlobGas,
    parentBeaconBlockRoot: block.parentBeaconBlockRoot,
    requestsHash: block.requestsHash,
  };

  // 3. Fetch EIP-1186 proof strictly at pinned block hash
  const proofResp = await rpcCall('eth_getProof', [normAddr, normSlots, pinnedHash]);
  if (!proofResp || typeof proofResp.address !== 'string' || proofResp.address.toLowerCase() !== normAddr) {
    throw new Error('RPC eth_getProof returned mismatched or missing account address');
  }
  const respStorage = proofResp.storageProof ?? [];
  if (!Array.isArray(respStorage)) {
    throw new Error('RPC eth_getProof returned malformed storageProof (expected array)');
  }
  const returnedSlotSet = new Set();
  for (let i = 0; i < respStorage.length; i++) {
    const sp = respStorage[i];
    if (!isStrictPlainObject(sp)) {
      throw new Error(`RPC eth_getProof returned malformed storageProof[${i}] entry`);
    }
    const sk = bytesToHex(normalizeSlotBytes(sp.key)).toLowerCase();
    if (returnedSlotSet.has(sk)) {
      throw new Error(`RPC eth_getProof returned duplicate storage slot ${sk}`);
    }
    if (!normSlotSet.has(sk)) {
      throw new Error(`RPC eth_getProof returned unexpected/substituted storage slot ${sk}`);
    }
    returnedSlotSet.add(sk);
  }
  for (const reqKey of normSlotSet) {
    if (!returnedSlotSet.has(reqKey)) {
      throw new Error(`RPC eth_getProof omitted requested storage slot ${reqKey}`);
    }
  }

  // 4. Required bytecode fetch when includeBytecode is true and codeHash is non-empty
  let bytecode = undefined;
  if (includeBytecode) {
    if (typeof proofResp.codeHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(proofResp.codeHash)) {
      throw new Error('RPC eth_getProof missing valid codeHash required for bytecode verification');
    }
    if (proofResp.codeHash.toLowerCase() !== EMPTY_CODE_HASH) {
      const code = await rpcCall('eth_getCode', [normAddr, pinnedHash]);
      if (typeof code !== 'string' || !/^0x(?:[0-9a-fA-F]{2})+$/.test(code)) {
        throw new Error('RPC eth_getCode omitted or returned malformed bytecode for non-empty codeHash');
      }
      bytecode = code;
    }
  }

  const pkg = {
    synthetic: false,
    source: `${sanitizeEndpointUrl(rpcUrl)}@${pinnedHash}`,
    state_proof_version: STATE_PROOF_VERSION,
    protocol: 'qms-cft-hybrid',
    evm_header: cleanHeader,
    ancestry_headers: [],
    finality_bundle: finalityBundle,
    account_proof: {
      address: proofResp.address.toLowerCase(),
      nonce: proofResp.nonce,
      balance: proofResp.balance,
      storageHash: proofResp.storageHash,
      codeHash: proofResp.codeHash,
      accountProof: proofResp.accountProof,
      storageProof: respStorage,
    },
    ...(bytecode !== undefined ? { bytecode } : {}),
  };

  const verification = await verifyStateProofStrict(pkg, {
    expectedAddress: normAddr,
    expectedBlockHash: pinnedHash,
    expectedBlockNumber: pinnedNum,
    requiredStorageKeys: normSlots,
    strictStorageMatch: true,
    requireBytecode: includeBytecode,
  });
  if (!verification.valid) {
    throw new Error(`Collected state proof failed self-verification: ${verification.errors.join(', ')}`);
  }

  return { package: pkg, verification };
}

/**
 * Helper to create a clearly labelled synthetic EIP-1186 state proof fixture
 * for testing/validation when live QMS node proof windows are unavailable.
 */
export async function buildSyntheticStateProofFixture({
  address,
  nonce = 0n,
  balance = 0n,
  storageEntries = {},
  bytecodeHex = '0x',
  absent = false,
  baseHeader,
  finalityBundle,
  ancestryHeaders = [],
}) {
  const addrBytes = hexToBytesStrict(address, 20, 'address');
  const codeBytes = normalizeVariableHex(bytecodeHex, 'bytecodeHex');
  const codeHash = codeBytes.length === 0 ? EMPTY_CODE_HASH : bytesToHex(keccak_256(codeBytes)).toLowerCase();

  const storageTrie = new MerklePatriciaTrie();
  const slotKeys = Object.keys(storageEntries);
  for (const k of slotKeys) {
    const slotBytes = normalizeSlotBytes(k);
    const valBig = parseHexQuantity(storageEntries[k], `storageEntries[${k}]`);
    if (valBig !== 0n) {
      await storageTrie.put(keccak_256(slotBytes), RLP.encode(bigIntToMinimalBytes(valBig)));
    }
  }
  const storageRootBytes = slotKeys.length > 0 ? storageTrie.root() : hexToBytesStrict(EMPTY_TRIE_ROOT, 32, 'empty');
  const storageRootHex = bytesToHex(storageRootBytes).toLowerCase();

  const stateTrie = new MerklePatriciaTrie();
  // Insert a sibling account so exclusion proofs have realistic branch depth
  const siblingAddr = hexToBytesStrict('0x1111111111111111111111111111111111111111', 20, 'sibling');
  await stateTrie.put(
    keccak_256(siblingAddr),
    encodeAccountRlp({
      nonce: 1n,
      balance: 100n,
      storageHash: hexToBytesStrict(EMPTY_TRIE_ROOT, 32, 'empty'),
      codeHash: hexToBytesStrict(EMPTY_CODE_HASH, 32, 'emptyCode'),
    }),
  );

  if (!absent) {
    await stateTrie.put(
      keccak_256(addrBytes),
      encodeAccountRlp({
        nonce: BigInt(nonce),
        balance: BigInt(balance),
        storageHash: storageRootBytes,
        codeHash: hexToBytesStrict(codeHash, 32, 'codeHash'),
      }),
    );
  }

  const accProofNodes = await createMerkleProof(stateTrie, keccak_256(addrBytes));
  const storageProof = [];
  for (const k of slotKeys) {
    const slotBytes = normalizeSlotBytes(k);
    const spNodes = await createMerkleProof(storageTrie, keccak_256(slotBytes));
    const valBig = parseHexQuantity(storageEntries[k], `storageEntries[${k}]`);
    storageProof.push({
      key: bytesToHex(slotBytes).toLowerCase(),
      value: '0x' + valBig.toString(16),
      proof: spNodes.map((n) => bytesToHex(n)),
    });
  }

  const newStateRoot = bytesToHex(stateTrie.root()).toLowerCase();
  const patchedHeader = { ...baseHeader, stateRoot: newStateRoot };
  delete patchedHeader.hash;

  return {
    synthetic: true,
    state_proof_version: STATE_PROOF_VERSION,
    protocol: 'qms-cft-hybrid',
    evm_header: patchedHeader,
    ancestry_headers: ancestryHeaders,
    finality_bundle: finalityBundle,
    account_proof: {
      address: bytesToHex(addrBytes).toLowerCase(),
      nonce: '0x' + BigInt(absent ? 0n : nonce).toString(16),
      balance: '0x' + BigInt(absent ? 0n : balance).toString(16),
      storageHash: absent ? EMPTY_TRIE_ROOT : storageRootHex,
      codeHash: absent ? EMPTY_CODE_HASH : codeHash,
      accountProof: accProofNodes.map((n) => bytesToHex(n)),
      storageProof,
    },
    ...(bytecodeHex !== '0x' ? { bytecode: bytecodeHex } : {}),
  };
}
