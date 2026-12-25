import { decodeSignedTransaction } from './evm/transaction.js';
import { decodeReceipt } from './evm/receipt.js';

export const DEFAULT_TIMEOUT_MS = 12_000;
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024; // 8 MiB strict byte limit

const SAFE_CARRIER_ID_RE = /^(?:finalized|head|genesis|[0-9]{1,20}|0x[0-9a-fA-F]{64})$/;

const SUPPORTED_EVIDENCE_VERSIONS = new Set(['0.3.0-rc.1', '0.3.0-rc.2', '0.4.0-rc.5']);
const SUPPORTED_BUNDLE_VERSIONS = new Set(['0.2.0-rc.2', '0.4.0-rc.5']);
const SUPPORTED_CHECKPOINT_VERSIONS = new Set(['0.3.0-rc.1', '0.3.0-rc.2']);
const SUPPORTED_STATE_PROOF_VERSIONS = new Set(['0.4.0-rc.4', '0.4.0-rc.5']);
const ALLOWED_PROTOCOLS = new Set(['qms-cft-hybrid']);
const ALLOWED_NETWORKS = new Set(['qms-testnet-2']);
const ALLOWED_TRUST_MODELS = new Set(['cft_single_authorized_finalizer']);
const EXPECTED_CHAIN_ID = 19480;
const EXPECTED_CONTEXT_TYPE = 0;

// Minimal, structured provenance allowlist (no free-text warning/note fields).
const ALLOWED_PROVENANCE_KEYS = new Set([
  'collected_at_iso',
  'execution_rpc',
  'casimir_api',
  'receipt_fetch_method',
  'carrier_block_id_requested',
  'rpc_tx_metadata',
  'rpc_receipt_metadata',
  'source',
]);

const ALLOWED_TX_METADATA_KEYS = new Set([
  'from',
  'to',
  'gas',
  'nonce',
  'value',
]);

const ALLOWED_RECEIPT_METADATA_KEYS = new Set([
  'gasUsed',
  'effectiveGasPrice',
  'contractAddress',
]);

const ALLOWED_EVM_HEADER_KEYS = new Set([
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

const SAFE_HEX_OR_DEC_RE = /^(?:0x[0-9a-fA-F]+|[0-9]+)$/;
const HEX_EVEN_RE = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_NONEMPTY_EVEN_RE = /^0x(?:[0-9a-fA-F]{2})+$/;
const HEX_QUANTITY_RE = /^0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)$/;
const HEX_32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_20_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_8_RE = /^0x[0-9a-fA-F]{16}$/;
const HEX_4_RE = /^0x[0-9a-fA-F]{8}$/;
const SHA256_PLAIN_RE = /^[0-9a-fA-F]{64}$/;
const CANONICAL_DEC_RE = /^(?:0|[1-9][0-9]*)$/;
const SAFE_ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const SAFE_METHOD_RE = /^[a-zA-Z0-9_.-]{1,64}$/;
const URL_PROVENANCE_KEYS = new Set(['execution_rpc', 'casimir_api', 'source']);

const EVM_HEADER_HASH32_KEYS = new Set([
  'parentHash',
  'sha3Uncles',
  'stateRoot',
  'transactionsRoot',
  'receiptsRoot',
  'mixHash',
  'withdrawalsRoot',
  'parentBeaconBlockRoot',
  'requestsHash',
]);
const EVM_HEADER_ADDR_KEYS = new Set(['miner']);
const EVM_HEADER_QUANTITY_KEYS = new Set([
  'difficulty',
  'number',
  'gasLimit',
  'gasUsed',
  'timestamp',
  'baseFeePerGas',
  'blobGasUsed',
  'excessBlobGas',
]);

function normalizeAllowedString(value, allowedSet) {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return allowedSet.has(trimmed) ? trimmed : undefined;
}

function isCanonicalUint64Value(value) {
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= 0;
  }
  if (typeof value === 'string') {
    if (CANONICAL_DEC_RE.test(value)) {
      try {
        const b = BigInt(value);
        return b >= 0n && b <= 0xffffffffffffffffn;
      } catch {
        return false;
      }
    }
    if (HEX_QUANTITY_RE.test(value)) {
      try {
        const b = BigInt(value);
        return b >= 0n && b <= 0xffffffffffffffffn;
      } catch {
        return false;
      }
    }
  }
  return false;
}

function isValidHexOrPlainSha256(value) {
  return typeof value === 'string' && SHA256_PLAIN_RE.test(value);
}

function isValidGindex(value) {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0;
  if (typeof value === 'string') return /^[1-9][0-9]*$/.test(value);
  return false;
}

/**
 * Strips credentials, query strings, fragments, and arbitrary URL paths from
 * endpoint URLs, keeping only the safe origin (protocol://host[:port]).
 */
export function sanitizeEndpointUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.trim() === '') {
    return '[redacted-endpoint]';
  }
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return '[redacted-endpoint]';
    }
    return u.origin;
  } catch {
    return '[redacted-endpoint]';
  }
}

/**
 * Redacts credentials, Authorization headers, Bearer/Basic tokens, private keys/tokens,
 * query secrets, and sensitive URL paths from error strings before returning or logging.
 */
export function sanitizeErrorMessage(input, maxLen = 240) {
  const raw = input instanceof Error ? input.message : String(input ?? '');
  return raw
    .replace(/(authorization\s*[:=]\s*)(?:bearer|basic|token)?\s*[^\s,;'"`]+/gi, '$1[REDACTED]')
    .replace(/(bearer\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED]')
    .replace(/(basic\s+)[A-Za-z0-9._~+/=-]+/gi, '$1[REDACTED]')
    .replace(/(x-witness-api-key\s*[:=]\s*)[^\s,;'"`]+/gi, '$1[REDACTED]')
    .replace(/(x-api-key\s*[:=]\s*)[^\s,;'"`]+/gi, '$1[REDACTED]')
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)[^/@\s]+:[^/@\s]+@/gi, '$1[REDACTED]@')
    .replace(/([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s"'<>?#]+)\/[^\s"'<>]*/gi, '$1/[REDACTED_PATH]')
    .replace(/([?&](?:api[-_]?key|access[-_]?token|token|secret|key|auth|password|sig)=)[^&#\s"'<>]+/gi, '$1[REDACTED]')
    .replace(/\b(?:sk|pk|tok|api)[-_][A-Za-z0-9_-]{8,}\b/gi, '[REDACTED_TOKEN]')
    .replace(/((?:token|secret|password|apikey|api_key|private_key)\s*[:=]\s*)[^\s,;'"`]+/gi, '$1[REDACTED]')
    .slice(0, maxLen);
}

/**
 * Validates that a carrier block identifier is safe to emit in provenance
 * metadata without risking path/token leakage.
 */
export function sanitizeCarrierBlockId(value) {
  if (value === null || value === undefined) return '[redacted-block-id]';
  const s = String(value).trim();
  return SAFE_CARRIER_ID_RE.test(s) ? s : '[redacted-block-id]';
}

/**
 * Sanitizes any string that looks like a URL so credentials, query strings,
 * fragments, and sensitive paths can never leak into exported artifacts.
 */
function isPlainObj(val) {
  if (!val || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function sanitizeTextForExport(val, maxLen = 240) {
  if (typeof val !== 'string') return val;
  return sanitizeErrorMessage(val, maxLen);
}

function sanitizeStringIfUrl(val) {
  if (typeof val !== 'string') return val;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(val.trim())) {
    return sanitizeEndpointUrl(val);
  }
  return sanitizeTextForExport(val);
}

function pickAllowlisted(obj, allowedKeys, { hexOnly = false } = {}) {
  if (!isPlainObj(obj)) return null;
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!allowedKeys.has(k)) continue;
    if (v === null) {
      out[k] = null;
    } else if (typeof v === 'string') {
      if (hexOnly && !SAFE_HEX_OR_DEC_RE.test(v)) continue;
      out[k] = hexOnly ? v : sanitizeStringIfUrl(v);
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      out[k] = v;
    }
  }
  return out;
}

function assertStrictHexProofArray(arr, label) {
  if (!Array.isArray(arr)) {
    throw new Error(`${label} must be an array`);
  }
  const out = [];
  for (let i = 0; i < arr.length; i++) {
    const node = arr[i];
    if (typeof node !== 'string' || !HEX_EVEN_RE.test(node)) {
      throw new Error(`${label}[${i}] must be a canonical hex string`);
    }
    out.push(node);
  }
  return out;
}

function sanitizeOptionalAncestryHeaders(headers) {
  if (headers === undefined) return undefined;
  if (!Array.isArray(headers)) {
    throw new Error('ancestry_headers must be an array when provided');
  }
  return headers.map((h, i) => {
    if (!isPlainObj(h)) {
      throw new Error(`ancestry_headers[${i}] must be a plain object`);
    }
    return sanitizeEvmHeader(h);
  });
}

function sanitizeMerkleProof(proof, label) {
  if (!isPlainObj(proof)) {
    throw new Error(`${label} must be a plain object`);
  }
  const out = {};
  if (proof.gindex !== undefined) {
    if (isValidGindex(proof.gindex)) out.gindex = proof.gindex;
  }
  if (proof.leaf !== undefined) {
    if (typeof proof.leaf === 'string' && (HEX_32_RE.test(proof.leaf) || CANONICAL_DEC_RE.test(proof.leaf))) {
      out.leaf = proof.leaf;
    } else if (isCanonicalUint64Value(proof.leaf)) {
      out.leaf = proof.leaf;
    }
  }
  if (proof.branch !== undefined) {
    out.branch = assertStrictHexProofArray(proof.branch, `${label}.branch`);
  }
  return out;
}

function sanitizeStateSource(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') return '[redacted-endpoint]';
  const atMatch = /^(.*)(@0x[0-9a-fA-F]{64})$/.exec(raw.trim());
  if (atMatch) {
    return `${sanitizeEndpointUrl(atMatch[1])}${atMatch[2].toLowerCase()}`;
  }
  return sanitizeEndpointUrl(raw);
}

/**
 * Returns a strict schema-allowlisted EVM header object preserving all
 * authenticated canonical fields verbatim without leaking unknown metadata.
 */
export function sanitizeEvmHeader(header) {
  if (!isPlainObj(header)) {
    throw new Error('evm_header must be a plain object');
  }
  const out = {};
  for (const [k, v] of Object.entries(header)) {
    if (!ALLOWED_EVM_HEADER_KEYS.has(k)) continue;
    if (EVM_HEADER_HASH32_KEYS.has(k)) {
      if (typeof v === 'string' && HEX_32_RE.test(v)) out[k] = v;
    } else if (EVM_HEADER_ADDR_KEYS.has(k)) {
      if (typeof v === 'string' && HEX_20_RE.test(v)) out[k] = v;
    } else if (EVM_HEADER_QUANTITY_KEYS.has(k)) {
      if (typeof v === 'string' && HEX_QUANTITY_RE.test(v)) out[k] = v;
    } else if (k === 'nonce') {
      if (typeof v === 'string' && HEX_8_RE.test(v)) out[k] = v;
    } else if (k === 'logsBloom') {
      if (typeof v === 'string' && /^0x[0-9a-fA-F]{512}$/.test(v)) out[k] = v;
    } else if (k === 'extraData') {
      if (typeof v === 'string' && HEX_EVEN_RE.test(v)) out[k] = v;
    }
  }
  return out;
}

/**
 * Produces a credential-free, strictly allowlisted, minimal structured
 * unverified provenance object safe for portable exports (no free-text
 * warning/note fields and no nested arbitrary objects).
 */
export function sanitizeProvenance(input) {
  if (!isPlainObj(input)) {
    return null;
  }
  const out = {};
  for (const [k, v] of Object.entries(input)) {
    if (!ALLOWED_PROVENANCE_KEYS.has(k)) continue;
    if (k === 'rpc_tx_metadata') {
      const clean = pickAllowlisted(v, ALLOWED_TX_METADATA_KEYS, { hexOnly: true });
      if (clean) out[k] = clean;
      continue;
    }
    if (k === 'rpc_receipt_metadata') {
      const clean = pickAllowlisted(v, ALLOWED_RECEIPT_METADATA_KEYS, { hexOnly: true });
      if (clean) out[k] = clean;
      continue;
    }
    if (k === 'carrier_block_id_requested') {
      out[k] = sanitizeCarrierBlockId(v);
      continue;
    }
    if (URL_PROVENANCE_KEYS.has(k)) {
      out[k] = sanitizeEndpointUrl(v);
      continue;
    }
    if (k === 'collected_at_iso') {
      if (typeof v === 'string' && SAFE_ISO_RE.test(v)) out[k] = v;
      continue;
    }
    if (k === 'receipt_fetch_method') {
      if (typeof v === 'string' && SAFE_METHOD_RE.test(v)) out[k] = v;
      continue;
    }
  }
  return out;
}

/**
 * Returns a strictly schema-allowlisted finality bundle with strict scalar
 * value validation, provenance `source` stripped to origin-only, and all
 * unknown top-level or nested keys removed. Throws on malformed proof arrays.
 */
export function sanitizeFinalityBundle(bundle) {
  if (!isPlainObj(bundle)) {
    throw new Error('finality_bundle must be a plain object');
  }
  const out = {};
  const bundleVer = normalizeAllowedString(bundle.bundle_version, SUPPORTED_BUNDLE_VERSIONS);
  if (bundleVer !== undefined) out.bundle_version = bundleVer;
  const proto = normalizeAllowedString(bundle.protocol, ALLOWED_PROTOCOLS);
  if (proto !== undefined) out.protocol = proto;
  const net = normalizeAllowedString(bundle.network, ALLOWED_NETWORKS);
  if (net !== undefined) out.network = net;
  if (bundle.chain_id === EXPECTED_CHAIN_ID) out.chain_id = EXPECTED_CHAIN_ID;
  if (bundle.context_type === EXPECTED_CONTEXT_TYPE) out.context_type = EXPECTED_CONTEXT_TYPE;
  if (typeof bundle.fork_version === 'string' && HEX_4_RE.test(bundle.fork_version)) {
    out.fork_version = bundle.fork_version;
  }
  if (typeof bundle.genesis_state_root === 'string' && HEX_32_RE.test(bundle.genesis_state_root)) {
    out.genesis_state_root = bundle.genesis_state_root;
  }
  if (isValidHexOrPlainSha256(bundle.genesis_ssz_sha256)) {
    out.genesis_ssz_sha256 = bundle.genesis_ssz_sha256;
  }
  if (typeof bundle.finalizer_public_key === 'string' && HEX_NONEMPTY_EVEN_RE.test(bundle.finalizer_public_key)) {
    out.finalizer_public_key = bundle.finalizer_public_key;
  }
  if (isCanonicalUint64Value(bundle.carrier_slot)) {
    out.carrier_slot = bundle.carrier_slot;
  }
  if (bundle.source !== undefined) {
    out.source = sanitizeEndpointUrl(bundle.source);
  }
  if (isPlainObj(bundle.finalization_message)) {
    const fmOut = {};
    if (isPlainObj(bundle.finalization_message.message)) {
      const msgOut = {};
      if (isPlainObj(bundle.finalization_message.message.finalized_root)) {
        const fr = bundle.finalization_message.message.finalized_root;
        const frOut = {};
        if (typeof fr.root === 'string' && HEX_32_RE.test(fr.root)) frOut.root = fr.root;
        if (isCanonicalUint64Value(fr.height)) frOut.height = fr.height;
        msgOut.finalized_root = frOut;
      }
      fmOut.message = msgOut;
    }
    if (
      typeof bundle.finalization_message.signature === 'string' &&
      HEX_NONEMPTY_EVEN_RE.test(bundle.finalization_message.signature)
    ) {
      fmOut.signature = bundle.finalization_message.signature;
    }
    out.finalization_message = fmOut;
  }
  if (isPlainObj(bundle.target_header)) {
    const th = bundle.target_header;
    const thOut = {};
    if (isCanonicalUint64Value(th.slot)) thOut.slot = th.slot;
    for (const f of ['parent_root', 'state_root', 'body_root']) {
      if (typeof th[f] === 'string' && HEX_32_RE.test(th[f])) thOut[f] = th[f];
    }
    out.target_header = thOut;
  }
  if (isPlainObj(bundle.execution_inclusion)) {
    const ei = bundle.execution_inclusion;
    const eiOut = {};
    if (typeof ei.body_root === 'string' && HEX_32_RE.test(ei.body_root)) eiOut.body_root = ei.body_root;
    if (ei.block_hash_proof !== undefined) {
      eiOut.block_hash_proof = sanitizeMerkleProof(ei.block_hash_proof, 'execution_inclusion.block_hash_proof');
    }
    if (ei.block_number_proof !== undefined) {
      eiOut.block_number_proof = sanitizeMerkleProof(ei.block_number_proof, 'execution_inclusion.block_number_proof');
    }
    out.execution_inclusion = eiOut;
  }
  return out;
}

/**
 * Returns a strictly schema-allowlisted checkpoint with strict scalar value
 * validation and nested `finality_bundle` recursively sanitized.
 */
export function sanitizeCheckpoint(checkpoint) {
  if (!isPlainObj(checkpoint)) {
    throw new Error('checkpoint must be a plain object');
  }
  const out = {};
  const cpVer = normalizeAllowedString(checkpoint.checkpoint_version, SUPPORTED_CHECKPOINT_VERSIONS);
  if (cpVer !== undefined) out.checkpoint_version = cpVer;
  const net = normalizeAllowedString(checkpoint.network, ALLOWED_NETWORKS);
  if (net !== undefined) out.network = net;
  if (checkpoint.chain_id === EXPECTED_CHAIN_ID) out.chain_id = EXPECTED_CHAIN_ID;
  const proto = normalizeAllowedString(checkpoint.protocol, ALLOWED_PROTOCOLS);
  if (proto !== undefined) out.protocol = proto;
  const trustModel = normalizeAllowedString(checkpoint.trust_model, ALLOWED_TRUST_MODELS);
  if (trustModel !== undefined) out.trust_model = trustModel;
  if (isValidHexOrPlainSha256(checkpoint.trust_anchor_genesis_sha256)) {
    out.trust_anchor_genesis_sha256 = checkpoint.trust_anchor_genesis_sha256;
  }
  if (isValidHexOrPlainSha256(checkpoint.trust_anchor_pk_sha256)) {
    out.trust_anchor_pk_sha256 = checkpoint.trust_anchor_pk_sha256;
  }
  if (typeof checkpoint.finalized_beacon_root === 'string' && HEX_32_RE.test(checkpoint.finalized_beacon_root)) {
    out.finalized_beacon_root = checkpoint.finalized_beacon_root;
  }
  if (isCanonicalUint64Value(checkpoint.finalized_beacon_height)) {
    out.finalized_beacon_height = checkpoint.finalized_beacon_height;
  }
  if (typeof checkpoint.execution_block_hash === 'string' && HEX_32_RE.test(checkpoint.execution_block_hash)) {
    out.execution_block_hash = checkpoint.execution_block_hash;
  }
  if (isCanonicalUint64Value(checkpoint.execution_block_number)) {
    out.execution_block_number = checkpoint.execution_block_number;
  }
  if (checkpoint.finality_bundle !== undefined) {
    out.finality_bundle = sanitizeFinalityBundle(checkpoint.finality_bundle);
  }
  return out;
}

/**
 * Returns a strictly schema-allowlisted transaction evidence package with:
 * - Strict value validation for versions, protocol, network, chain_id, hashes, indices
 * - `transaction.type` and `receipt.type` derived from decoded authenticated bytes
 * - Strict non-repairing validation of proof arrays and `ancestry_headers`
 * - Minimal structured safe provenance (no free-text warning/note)
 * Authenticated proof bytes are never altered.
 */
export function sanitizeTransactionEvidencePackage(pkg) {
  if (!isPlainObj(pkg)) {
    throw new Error('transaction_evidence must be a plain object');
  }
  const out = {};
  const evVer = normalizeAllowedString(pkg.evidence_version, SUPPORTED_EVIDENCE_VERSIONS);
  if (evVer !== undefined) out.evidence_version = evVer;
  const proto = normalizeAllowedString(pkg.protocol, ALLOWED_PROTOCOLS);
  if (proto !== undefined) out.protocol = proto;
  const net = normalizeAllowedString(pkg.network, ALLOWED_NETWORKS);
  if (net !== undefined) out.network = net;
  if (pkg.chain_id === EXPECTED_CHAIN_ID) out.chain_id = EXPECTED_CHAIN_ID;
  if (typeof pkg.tx_hash === 'string' && HEX_32_RE.test(pkg.tx_hash)) out.tx_hash = pkg.tx_hash;
  if (isCanonicalUint64Value(pkg.tx_index)) out.tx_index = pkg.tx_index;

  if (pkg.transaction !== undefined) {
    if (!isPlainObj(pkg.transaction)) {
      throw new Error('transaction must be a plain object');
    }
    const txOut = {};
    if (pkg.transaction.raw !== undefined) {
      if (typeof pkg.transaction.raw !== 'string' || !HEX_NONEMPTY_EVEN_RE.test(pkg.transaction.raw)) {
        throw new Error('transaction.raw must be a canonical hex string');
      }
      txOut.raw = pkg.transaction.raw;
      // Derive transaction.type strictly from authenticated raw bytes (never trust metadata).
      try {
        txOut.type = decodeSignedTransaction(pkg.transaction.raw).type;
      } catch {
        // Leave type omitted when raw bytes cannot be decoded; verification fails closed.
      }
    }
    if (pkg.transaction.proof !== undefined) {
      txOut.proof = assertStrictHexProofArray(pkg.transaction.proof, 'transaction.proof');
    }
    out.transaction = txOut;
  }

  if (pkg.receipt !== undefined) {
    if (!isPlainObj(pkg.receipt)) {
      throw new Error('receipt must be a plain object');
    }
    const rOut = {};
    if (isCanonicalUint64Value(pkg.receipt.index)) rOut.index = pkg.receipt.index;
    if (pkg.receipt.raw !== undefined) {
      if (typeof pkg.receipt.raw !== 'string' || !HEX_NONEMPTY_EVEN_RE.test(pkg.receipt.raw)) {
        throw new Error('receipt.raw must be a canonical hex string');
      }
      rOut.raw = pkg.receipt.raw;
      // Derive receipt.type strictly from authenticated raw bytes (never trust metadata).
      try {
        rOut.type = decodeReceipt(pkg.receipt.raw).type;
      } catch {
        // Leave type omitted when raw bytes cannot be decoded; verification fails closed.
      }
    }
    if (pkg.receipt.proof !== undefined) {
      rOut.proof = assertStrictHexProofArray(pkg.receipt.proof, 'receipt.proof');
    }
    out.receipt = rOut;
  }

  if (pkg.evm_header !== undefined) {
    out.evm_header = sanitizeEvmHeader(pkg.evm_header);
  }
  const cleanAncestry = sanitizeOptionalAncestryHeaders(pkg.ancestry_headers);
  if (cleanAncestry !== undefined) {
    out.ancestry_headers = cleanAncestry;
  }
  if (pkg.finality_bundle !== undefined) {
    out.finality_bundle = sanitizeFinalityBundle(pkg.finality_bundle);
  }
  if (pkg.checkpoint !== undefined) {
    out.checkpoint = sanitizeCheckpoint(pkg.checkpoint);
  }
  if (pkg.unverified_provenance !== undefined) {
    const cleanProv = sanitizeProvenance(pkg.unverified_provenance);
    if (cleanProv !== null) out.unverified_provenance = cleanProv;
  }
  return out;
}

/**
 * Returns a strictly schema-allowlisted EIP-1186 state proof package with
 * strict scalar value validation, non-repairing proof array/entry validation,
 * and origin-only `source` sanitization. Authenticated proof bytes are untouched.
 */
export function sanitizeStateProofPackage(pkg) {
  if (!isPlainObj(pkg)) {
    throw new Error('state_proof must be a plain object');
  }
  const out = {};
  if (typeof pkg.synthetic === 'boolean') out.synthetic = pkg.synthetic;
  const spVer = normalizeAllowedString(pkg.state_proof_version, SUPPORTED_STATE_PROOF_VERSIONS);
  if (spVer !== undefined) out.state_proof_version = spVer;
  const proto = normalizeAllowedString(pkg.protocol, ALLOWED_PROTOCOLS);
  if (proto !== undefined) out.protocol = proto;
  if (pkg.source !== undefined) {
    out.source = sanitizeStateSource(pkg.source);
  }
  if (pkg.evm_header !== undefined) {
    out.evm_header = sanitizeEvmHeader(pkg.evm_header);
  }
  const cleanAncestry = sanitizeOptionalAncestryHeaders(pkg.ancestry_headers);
  if (cleanAncestry !== undefined) {
    out.ancestry_headers = cleanAncestry;
  }
  if (pkg.finality_bundle !== undefined) {
    out.finality_bundle = sanitizeFinalityBundle(pkg.finality_bundle);
  }
  if (pkg.checkpoint !== undefined) {
    out.checkpoint = sanitizeCheckpoint(pkg.checkpoint);
  }
  if (pkg.account_proof !== undefined) {
    if (!isPlainObj(pkg.account_proof)) {
      throw new Error('account_proof must be a plain object');
    }
    const ap = pkg.account_proof;
    const apOut = {};
    if (typeof ap.address === 'string' && HEX_20_RE.test(ap.address)) apOut.address = ap.address;
    if (typeof ap.nonce === 'string' && HEX_QUANTITY_RE.test(ap.nonce)) apOut.nonce = ap.nonce;
    if (typeof ap.balance === 'string' && HEX_QUANTITY_RE.test(ap.balance)) apOut.balance = ap.balance;
    if (typeof ap.storageHash === 'string' && HEX_32_RE.test(ap.storageHash)) apOut.storageHash = ap.storageHash;
    if (typeof ap.codeHash === 'string' && HEX_32_RE.test(ap.codeHash)) apOut.codeHash = ap.codeHash;
    if (ap.accountProof !== undefined) {
      apOut.accountProof = assertStrictHexProofArray(ap.accountProof, 'account_proof.accountProof');
    }
    if (ap.storageProof !== undefined) {
      if (!Array.isArray(ap.storageProof)) {
        throw new Error('account_proof.storageProof must be an array');
      }
      apOut.storageProof = ap.storageProof.map((sp, i) => {
        if (!isPlainObj(sp)) {
          throw new Error(`account_proof.storageProof[${i}] must be a plain object`);
        }
        const spOut = {};
        if (typeof sp.key === 'string' && HEX_EVEN_RE.test(sp.key)) spOut.key = sp.key;
        if (typeof sp.value === 'string' && HEX_QUANTITY_RE.test(sp.value)) spOut.value = sp.value;
        if (sp.proof !== undefined) {
          spOut.proof = assertStrictHexProofArray(sp.proof, `account_proof.storageProof[${i}].proof`);
        }
        return spOut;
      });
    }
    out.account_proof = apOut;
  }
  if (pkg.bytecode !== undefined) {
    if (typeof pkg.bytecode === 'string' && HEX_EVEN_RE.test(pkg.bytecode)) {
      out.bytecode = pkg.bytecode;
    } else if (pkg.bytecode !== null) {
      throw new Error('bytecode must be a canonical hex string');
    }
  }
  return out;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

async function readResponseTextWithLimit(res, maxResponseBytes) {
  const contentLengthHeader = res.headers?.get?.('content-length');
  if (contentLengthHeader) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxResponseBytes) {
      throw new Error(`Endpoint response exceeds safety limit (${maxResponseBytes} bytes)`);
    }
  }

  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        totalBytes += chunk.byteLength;
        if (totalBytes > maxResponseBytes) {
          try {
            await reader.cancel();
          } catch {
            // ignore cancel errors
          }
          throw new Error(`Endpoint response exceeds safety limit (${maxResponseBytes} bytes)`);
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock?.();
    }
    const merged = new Uint8Array(totalBytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return textDecoder.decode(merged);
  }

  // Fallback for minimal mock Response objects without ReadableStream body
  if (typeof res.text === 'function') {
    const text = await res.text();
    const byteLen = textEncoder.encode(text).byteLength;
    if (byteLen > maxResponseBytes) {
      throw new Error(`Endpoint response exceeds safety limit (${maxResponseBytes} bytes)`);
    }
    return text;
  }
  if (typeof res.json === 'function') {
    const obj = await res.json();
    const text = JSON.stringify(obj);
    const byteLen = textEncoder.encode(text).byteLength;
    if (byteLen > maxResponseBytes) {
      throw new Error(`Endpoint response exceeds safety limit (${maxResponseBytes} bytes)`);
    }
    return text;
  }
  throw new Error('Response object does not implement body, text(), or json()');
}

function isNonRetryableError(err) {
  if (!err) return false;
  if (err.name === 'SyntaxError') return true;
  if (typeof err.message === 'string' && err.message.includes('exceeds safety limit')) return true;
  return false;
}

/**
 * Fetches JSON with AbortController timeout covering both headers and body
 * streaming, bounded byte-size enforcement, and selective retry for 429/5xx
 * or transient network failures. Never logs or leaks raw endpoint URLs.
 */
export async function fetchJsonWithGuards(
  url,
  {
    method = 'GET',
    body = null,
    headers = {},
    fetchImpl = globalThis.fetch,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    maxRetries = DEFAULT_MAX_RETRIES,
    maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
    signal = null,
    acceptStatuses = [],
    returnMeta = false,
  } = {},
) {
  const accepted = new Set(acceptStatuses);
  let lastErr;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    if (signal?.aborted) {
      throw new Error('Endpoint request cancelled');
    }
    const controller = new AbortController();
    let timedOut = false;
    let externallyAborted = false;
    const onExternalAbort = () => {
      externallyAborted = true;
      controller.abort();
    };
    signal?.addEventListener?.('abort', onExternalAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    try {
      const res = await fetchImpl(url, {
        method,
        headers: {
          Accept: 'application/json',
          ...(body ? { 'Content-Type': 'application/json' } : {}),
          ...headers,
        },
        body: body ? JSON.stringify(body) : undefined,
        redirect: 'error',
        signal: controller.signal,
      });

      if (!accepted.has(res.status) && (res.status === 429 || (res.status >= 500 && res.status <= 599))) {
        lastErr = new Error(`HTTP ${res.status} from endpoint`);
        lastErr.httpStatus = res.status;
        if (attempt < maxRetries) {
          await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
          continue;
        }
        throw lastErr;
      }

      if (!res.ok && !accepted.has(res.status)) {
        const err = new Error(`HTTP ${res.status} from endpoint`);
        err.noRetry = true;
        err.httpStatus = res.status;
        throw err;
      }

      const text = await readResponseTextWithLimit(res, maxResponseBytes);
      const data = JSON.parse(text);
      if (returnMeta) {
        return { status: res.status, ok: res.ok, data };
      }
      return data;
    } catch (err) {
      if (externallyAborted) {
        const cancelErr = new Error('Endpoint request cancelled');
        cancelErr.noRetry = true;
        throw cancelErr;
      }
      if (timedOut || err?.name === 'AbortError') {
        lastErr = new Error(`Endpoint request timed out after ${timeoutMs} ms`);
      } else {
        lastErr = err;
      }
      if (err?.noRetry || isNonRetryableError(lastErr)) {
        throw lastErr;
      }
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 200 * (attempt + 1)));
        continue;
      }
      throw lastErr;
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener?.('abort', onExternalAbort);
    }
  }
  throw lastErr;
}
