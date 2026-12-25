import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { ProtocolAdapter } from './protocol-adapter.js';
import { createBaseVerificationResult } from '../result.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from '../trust-anchor.js';
import {
  SSZ_GINDEX,
  hashTreeRootBeaconBlockHeader,
  hashTreeRootFinalizedRoot,
  verifyFixedMerkleBranch,
} from '../ssz.js';
import {
  assertPlainObject,
  bytesToHex,
  concatBytes,
  constantTimeEqual,
  hexToBytesStrict,
  MAX_BUNDLE_BYTES,
  parseCanonicalUint64,
  u64LePadded32,
} from '../validation.js';

const PREFIX_BYTES = new TextEncoder().encode(QMS_TESTNET2_TRUST_ANCHOR.compositePrefix);
const LABEL_BYTES = new TextEncoder().encode(QMS_TESTNET2_TRUST_ANCHOR.compositeLabel);
const PINNED_PK_BYTES = hexToBytesStrict(
  QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKey,
  QMS_TESTNET2_TRUST_ANCHOR.finalizerPkLen,
  'trustAnchor.finalizerPublicKey',
);

export function buildContext(contextTypeU32, forkVersionBytes4, genesisStateRootBytes32) {
  if (contextTypeU32 !== 0) {
    throw new Error(`Unsupported context_type: ${contextTypeU32}`);
  }
  if (forkVersionBytes4.length !== 4) {
    throw new Error(`fork_version must be 4 bytes, got ${forkVersionBytes4.length}`);
  }
  if (genesisStateRootBytes32.length !== 32) {
    throw new Error(`genesis_state_root must be 32 bytes, got ${genesisStateRootBytes32.length}`);
  }
  const buf = new Uint8Array(40);
  new DataView(buf.buffer).setUint32(0, contextTypeU32, true);
  buf.set(forkVersionBytes4, 4);
  buf.set(genesisStateRootBytes32, 8);
  return buf;
}

export function messageRepresentative(msgBytes32, ctxBytes40) {
  if (msgBytes32.length !== 32) {
    throw new Error(`signing message must be 32 bytes, got ${msgBytes32.length}`);
  }
  if (ctxBytes40.length !== 40) {
    throw new Error(`context must be 40 bytes, got ${ctxBytes40.length}`);
  }
  const ph = sha512(msgBytes32);
  return concatBytes(PREFIX_BYTES, LABEL_BYTES, new Uint8Array([ctxBytes40.length]), ctxBytes40, ph);
}

/**
 * Hardened QMS Testnet 2 CFT Hybrid Finality Adapter.
 *
 * Security invariants:
 * - ALWAYS verifies signatures against the immutable pinned trust anchor key.
 * - NEVER trusts a public key supplied inside an untrusted proof bundle.
 * - Fails closed on missing mandatory evidence.
 * - Distinguishes: 'invalid' | 'incomplete' | 'consensus_verified' | 'execution_bound'.
 * - Never treats public RPC hash equality as cryptographic execution binding.
 */
export class QmsCftHybridAdapter extends ProtocolAdapter {
  constructor() {
    super('qms-cft-hybrid');
  }

  verify(input, options = {}) {
    const errors = [];
    const warnings = [];
    const base = createBaseVerificationResult(this.id, { errors, warnings });
    const checks = base.checks;

    try {
      // 1. Input size guard (accept raw JSON string or object)
      let bundle = input;
      if (typeof input === 'string') {
        if (input.length > MAX_BUNDLE_BYTES) {
          throw new Error(`Input bundle exceeds max size of ${MAX_BUNDLE_BYTES} bytes`);
        }
        bundle = JSON.parse(input);
      } else {
        assertPlainObject(bundle, 'bundle');
        const serializedLen = JSON.stringify(bundle).length;
        if (serializedLen > MAX_BUNDLE_BYTES) {
          throw new Error(`Input bundle exceeds max size of ${MAX_BUNDLE_BYTES} bytes`);
        }
      }
      assertPlainObject(bundle, 'bundle');
      checks.input_limits = true;

      // 2. Reject unsupported protocol or rotation requests explicitly
      if (bundle.protocol !== undefined && bundle.protocol !== this.id) {
        throw new Error(`unsupported_protocol:${bundle.protocol}`);
      }
      if (bundle.key_rotation !== undefined && bundle.key_rotation !== null) {
        throw new Error('unsupported_key_rotation');
      }
      if (options.expectedPublicKey !== undefined || options.authorizedPublicKey !== undefined) {
        // Only allow asserting the pinned key; never allow swapping to a custom untrusted key
        const suppliedOptPk = options.expectedPublicKey ?? options.authorizedPublicKey;
        const optPkBytes = hexToBytesStrict(suppliedOptPk, QMS_TESTNET2_TRUST_ANCHOR.finalizerPkLen, 'options.expectedPublicKey');
        if (!constantTimeEqual(optPkBytes, PINNED_PK_BYTES)) {
          checks.key_authorized = false;
          throw new Error('unauthorized_public_key_override_rejected');
        }
      }

      // 3. Strict schema presence check for mandatory consensus fields
      const fm = bundle.finalization_message;
      assertPlainObject(fm, 'finalization_message');
      assertPlainObject(fm.message, 'finalization_message.message');
      assertPlainObject(fm.message.finalized_root, 'finalization_message.message.finalized_root');
      if (typeof fm.signature !== 'string') {
        throw new Error('Missing finalization_message.signature');
      }
      checks.schema = true;

      // 4. Canonical uint64 height & strict hex/byte lengths
      const heightBig = parseCanonicalUint64(fm.message.finalized_root.height, 'finalized_root.height');
      const heightStr = heightBig.toString(10);
      const rootHex = fm.message.finalized_root.root;
      const rootBytes = hexToBytesStrict(rootHex, 32, 'finalized_root.root');
      const sigBytes = hexToBytesStrict(fm.signature, QMS_TESTNET2_TRUST_ANCHOR.finalizerSigLen, 'finalization_message.signature');

      let carrierSlotStr = null;
      if (bundle.carrier_slot !== undefined && bundle.carrier_slot !== null) {
        carrierSlotStr = parseCanonicalUint64(bundle.carrier_slot, 'carrier_slot').toString(10);
      }
      checks.encoding = true;

      // 5. Network / domain / genesis pinning (strict match)
      const contextType = bundle.context_type ?? QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization;
      const forkVersionHex = bundle.fork_version ?? QMS_TESTNET2_TRUST_ANCHOR.forkVersion;
      const genesisStateRootHex = bundle.genesis_state_root ?? QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot;
      const genesisShaHex = bundle.genesis_ssz_sha256 ?? QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256;

      if (bundle.chain_id !== undefined && bundle.chain_id !== QMS_TESTNET2_TRUST_ANCHOR.chainId) {
        errors.push('chain_id_mismatch');
      }
      if (bundle.network !== undefined && bundle.network !== QMS_TESTNET2_TRUST_ANCHOR.network) {
        errors.push('network_mismatch');
      }
      if (genesisShaHex.toLowerCase() !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256) {
        errors.push('genesis_sha256_mismatch');
      }

      const forkVersionBytes = hexToBytesStrict(forkVersionHex, 4, 'fork_version');
      const genesisStateRootBytes = hexToBytesStrict(genesisStateRootHex, 32, 'genesis_state_root');

      const domainOk =
        contextType === QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization &&
        forkVersionHex.toLowerCase() === QMS_TESTNET2_TRUST_ANCHOR.forkVersion &&
        genesisStateRootHex.toLowerCase() === QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot &&
        genesisShaHex.toLowerCase() === QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256 &&
        (bundle.chain_id === undefined || bundle.chain_id === QMS_TESTNET2_TRUST_ANCHOR.chainId) &&
        (bundle.network === undefined || bundle.network === QMS_TESTNET2_TRUST_ANCHOR.network);

      checks.network_domain = domainOk;
      if (!domainOk && !errors.includes('unexpected_network_domain')) {
        errors.push('unexpected_network_domain');
      }

      // 6. Authorized key verification:
      //    If bundle includes finalizer_public_key, it MUST equal the immutable pinned key.
      //    Verification ALWAYS runs against PINNED_PK_BYTES regardless.
      if (bundle.finalizer_public_key !== undefined && bundle.finalizer_public_key !== null) {
        const bundlePkBytes = hexToBytesStrict(
          bundle.finalizer_public_key,
          QMS_TESTNET2_TRUST_ANCHOR.finalizerPkLen,
          'finalizer_public_key',
        );
        const bundlePkSha = bytesToHex(sha256(bundlePkBytes)).slice(2);
        const pkOk =
          constantTimeEqual(bundlePkBytes, PINNED_PK_BYTES) &&
          bundlePkSha === QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256;
        checks.key_authorized = pkOk;
        if (!pkOk) {
          errors.push('unauthorized_public_key');
        }
      } else {
        // Verified strictly against immutable pinned trust anchor key
        checks.key_authorized = true;
        warnings.push('bundle_omitted_public_key_used_pinned_trust_anchor');
      }

      // 7. Reconstruct exact signed message & verify BOTH signatures using pinned key
      const ctxBytes = buildContext(
        QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization,
        hexToBytesStrict(QMS_TESTNET2_TRUST_ANCHOR.forkVersion, 4, 'pinned.forkVersion'),
        hexToBytesStrict(QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot, 32, 'pinned.genesisStateRoot'),
      );
      const signingMessage = hashTreeRootFinalizedRoot(rootBytes, heightBig);
      const mPrime = messageRepresentative(signingMessage, ctxBytes);

      const mldsaPk = PINNED_PK_BYTES.subarray(0, QMS_TESTNET2_TRUST_ANCHOR.mldsa44PkLen);
      const edPk = PINNED_PK_BYTES.subarray(
        QMS_TESTNET2_TRUST_ANCHOR.mldsa44PkLen,
        QMS_TESTNET2_TRUST_ANCHOR.finalizerPkLen,
      );
      const mldsaSig = sigBytes.subarray(0, QMS_TESTNET2_TRUST_ANCHOR.mldsa44SigLen);
      const edSig = sigBytes.subarray(
        QMS_TESTNET2_TRUST_ANCHOR.mldsa44SigLen,
        QMS_TESTNET2_TRUST_ANCHOR.finalizerSigLen,
      );

      // If network/domain didn't match, crypto MUST still fail closed (we never sign over bad domain)
      if (domainOk && checks.key_authorized) {
        try {
          checks.mldsa44_signature = ml_dsa44.verify(mldsaSig, mPrime, mldsaPk) === true;
        } catch {
          checks.mldsa44_signature = false;
        }
        try {
          // Strict RFC 8032 / FIPS 186-5 Ed25519 rules (zip215: false); verified compatible with all genuine QMS Testnet 2 vectors.
          checks.ed25519_signature = ed25519.verify(edSig, mPrime, edPk, { zip215: false }) === true;
        } catch {
          checks.ed25519_signature = false;
        }
      } else {
        // Keep fail-closed when domain/key mismatch; never treat mismatched-domain signatures as valid.
        checks.mldsa44_signature = false;
        checks.ed25519_signature = false;
      }

      if (!checks.mldsa44_signature) errors.push('invalid_mldsa44_signature');
      if (!checks.ed25519_signature) errors.push('invalid_ed25519_signature');
      checks.hybrid_signature = checks.mldsa44_signature && checks.ed25519_signature;

      const consensusVerified =
        checks.input_limits &&
        checks.schema &&
        checks.encoding &&
        checks.network_domain &&
        checks.key_authorized &&
        checks.hybrid_signature;

      // 8. Cryptographic header binding (mandatory for consensus_verified if supplied; mandatory for execution_bound)
      const header = bundle.target_header ?? null;
      if (header !== null) {
        assertPlainObject(header, 'target_header');
        const headerSlotBig = parseCanonicalUint64(header.slot, 'target_header.slot');
        const headerRes = hashTreeRootBeaconBlockHeader(header);
        const headerMatchesRoot = constantTimeEqual(headerRes.root, rootBytes);
        const headerMatchesHeight = headerSlotBig === heightBig;
        checks.header_binding = headerMatchesRoot && headerMatchesHeight;
        if (!checks.header_binding) {
          errors.push('header_binding_mismatch');
        }
      }

      // 9. Full SSZ Merkle inclusion proofs into the signed beacon root (NEVER trust branch gindex/depth!)
      //    Keep raw inclusion leaves strictly under diagnostics until full executionBound holds.
      let inclusionElHash = null;
      let inclusionElNumber = null;

      const epProof = bundle.execution_inclusion ?? null;
      if (epProof !== null) {
        assertPlainObject(epProof, 'execution_inclusion');
        const bhProof = epProof.block_hash_proof;
        const bnProof = epProof.block_number_proof;
        assertPlainObject(bhProof, 'execution_inclusion.block_hash_proof');
        assertPlainObject(bnProof, 'execution_inclusion.block_number_proof');

        // Reject untrusted attempts to override gindex or branch length
        if (bhProof.gindex !== SSZ_GINDEX.BLOCK_HASH_IN_HEADER) {
          checks.execution_block_hash_inclusion = false;
          errors.push('invalid_block_hash_gindex');
        } else if (!Array.isArray(bhProof.branch) || bhProof.branch.length !== SSZ_GINDEX.INCLUSION_BRANCH_LEN) {
          checks.execution_block_hash_inclusion = false;
          errors.push('invalid_block_hash_branch_depth');
        } else {
          const leafBytes = hexToBytesStrict(bhProof.leaf, 32, 'block_hash_proof.leaf');
          const ok = verifyFixedMerkleBranch(
            leafBytes,
            bhProof.branch,
            SSZ_GINDEX.BLOCK_HASH_IN_HEADER,
            SSZ_GINDEX.INCLUSION_BRANCH_LEN,
            rootBytes,
          );
          checks.execution_block_hash_inclusion = ok;
          if (ok) {
            inclusionElHash = bytesToHex(leafBytes);
          } else {
            errors.push('execution_block_hash_merkle_invalid');
          }
        }

        if (bnProof.gindex !== SSZ_GINDEX.BLOCK_NUMBER_IN_HEADER) {
          checks.execution_block_number_inclusion = false;
          errors.push('invalid_block_number_gindex');
        } else if (!Array.isArray(bnProof.branch) || bnProof.branch.length !== SSZ_GINDEX.INCLUSION_BRANCH_LEN) {
          checks.execution_block_number_inclusion = false;
          errors.push('invalid_block_number_branch_depth');
        } else {
          const bnBig = parseCanonicalUint64(bnProof.leaf, 'block_number_proof.leaf');
          const bnLeaf = u64LePadded32(bnBig, 'block_number_proof.leaf');
          const ok = verifyFixedMerkleBranch(
            bnLeaf,
            bnProof.branch,
            SSZ_GINDEX.BLOCK_NUMBER_IN_HEADER,
            SSZ_GINDEX.INCLUSION_BRANCH_LEN,
            rootBytes,
          );
          checks.execution_block_number_inclusion = ok;
          if (ok) {
            inclusionElNumber = bnBig.toString(10);
          } else {
            errors.push('execution_block_number_merkle_invalid');
          }
        }
      }

      // 10. Optional caller expectations (strict check against inclusion leaves)
      if (options.expectedExecutionBlockHash !== undefined && options.expectedExecutionBlockHash !== null) {
        const expBytes = hexToBytesStrict(options.expectedExecutionBlockHash, 32, 'options.expectedExecutionBlockHash');
        if (inclusionElHash === null) {
          checks.expected_execution_block_hash = false;
          errors.push('missing_cryptographic_execution_block_hash_proof');
        } else {
          const verBytes = hexToBytesStrict(inclusionElHash, 32, 'diagnostics.inclusion_block_hash');
          const eq = constantTimeEqual(expBytes, verBytes);
          checks.expected_execution_block_hash = eq;
          if (!eq) errors.push('execution_block_hash_mismatch');
        }
      }

      if (options.expectedExecutionBlockNumber !== undefined && options.expectedExecutionBlockNumber !== null) {
        const expNum = parseCanonicalUint64(options.expectedExecutionBlockNumber, 'options.expectedExecutionBlockNumber');
        if (inclusionElNumber === null) {
          checks.expected_execution_block_number = false;
          errors.push('missing_cryptographic_execution_block_number_proof');
        } else {
          const eq = expNum.toString(10) === inclusionElNumber;
          checks.expected_execution_block_number = eq;
          if (!eq) errors.push('execution_block_number_mismatch');
        }
      }

      const executionBound =
        consensusVerified &&
        checks.header_binding === true &&
        checks.execution_block_hash_inclusion === true &&
        checks.execution_block_number_inclusion === true &&
        checks.expected_execution_block_hash !== false &&
        checks.expected_execution_block_number !== false;

      // Determine strict status taxonomy (fail closed!)
      const hasAnyFailure =
        !checks.input_limits ||
        !checks.schema ||
        !checks.encoding ||
        !checks.network_domain ||
        !checks.key_authorized ||
        !checks.hybrid_signature ||
        checks.header_binding === false ||
        checks.execution_block_hash_inclusion === false ||
        checks.execution_block_number_inclusion === false ||
        checks.expected_execution_block_hash === false ||
        checks.expected_execution_block_number === false;

      const requireExecutionBinding = options.requireExecutionBinding === true;

      let status;
      let valid;
      if (hasAnyFailure) {
        status = 'invalid';
        valid = false;
      } else if (executionBound) {
        status = 'execution_bound';
        valid = true;
      } else if (consensusVerified && !requireExecutionBinding) {
        status = header === null || epProof === null ? 'consensus_verified' : 'incomplete';
        valid = false; // Strictly distinguish consensus_verified from execution_bound!
        if (status === 'consensus_verified') {
          warnings.push('execution_inclusion_proof_not_provided');
        }
      } else {
        status = 'incomplete';
        valid = false;
        if (header === null) errors.push('missing_target_header');
        if (epProof === null) errors.push('missing_execution_inclusion_proof');
      }

      // Only expose execution block values as verified when executionBound holds.
      // Diagnostic inclusion leaves are kept separately under diagnostics.
      const isAuthenticatedConsensus = consensusVerified && checks.header_binding !== false;
      const sourceMeta = typeof bundle.source === 'string' ? bundle.source : null;

      return {
        ...base,
        status,
        valid,
        consensus_verified: isAuthenticatedConsensus,
        execution_bound: executionBound,
        finalized_height: isAuthenticatedConsensus ? heightStr : null,
        finalized_root: isAuthenticatedConsensus ? rootHex : null,
        verified_execution_block_hash: executionBound ? inclusionElHash : null,
        verified_execution_block_number: executionBound ? inclusionElNumber : null,
        carrier_slot: carrierSlotStr,
        carrier_slot_verified: false,
        provenance: {
          carrier_slot: carrierSlotStr,
          source: sourceMeta,
          verified: false,
        },
        diagnostics: {
          inclusion_block_hash: inclusionElHash,
          inclusion_block_number: inclusionElNumber,
        },
        context_hex: bytesToHex(ctxBytes),
        message_tree_hash: bytesToHex(signingMessage),
        message_representative_len: mPrime.length,
        checks,
        errors,
        warnings,
      };
    } catch (err) {
      errors.push(err instanceof Error ? err.message : String(err));
      return base;
    }
  }
}
