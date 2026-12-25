import { buildExecutionInclusionProofs } from './ssz.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { parseCanonicalUint64 } from './validation.js';
import { verifyExecutionBlockFinality } from './verifier.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  fetchJsonWithGuards,
  sanitizeEndpointUrl,
} from './http-utils.js';

/**
 * Extracts a portable Witness v2 proof bundle from a configured Casimir Beacon REST API
 * and cryptographically validates it before returning.
 * Enforces streaming byte limits, timeouts, retries, and URL credential/path sanitization.
 * Never trusts or embeds a custom key as the trust anchor; the verifier always checks
 * against the pinned trust anchor.
 */
export async function extractProofBundleFromCasimir({
  beaconUrl,
  carrierBlockId = 'finalized',
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  signal = null,
}) {
  if (!beaconUrl || typeof beaconUrl !== 'string') {
    throw new Error('beaconUrl is required');
  }
  const base = beaconUrl.replace(/\/+$/, '');
  const sanitizedOrigin = sanitizeEndpointUrl(beaconUrl);
  const getJson = (path) =>
    fetchJsonWithGuards(`${base}${path}`, {
      method: 'GET',
      fetchImpl,
      timeoutMs,
      maxRetries,
      maxResponseBytes,
      signal,
    });

  const carrier = await getJson(`/eth/v2/beacon/blocks/${encodeURIComponent(String(carrierBlockId))}`);
  const carrierMsg = carrier?.data?.message;
  if (!carrierMsg?.body?.finalization_message) {
    throw new Error(`Beacon block '${carrierBlockId}' does not contain a finalization_message`);
  }

  const fm = carrierMsg.body.finalization_message;
  const targetRoot = fm.message?.finalized_root?.root;
  if (typeof targetRoot !== 'string' || !targetRoot.startsWith('0x')) {
    throw new Error(`Beacon block '${carrierBlockId}' contains invalid finalized_root.root`);
  }
  const targetBlock = await getJson(`/eth/v2/beacon/blocks/${encodeURIComponent(targetRoot)}`);
  const targetMsg = targetBlock?.data?.message;
  if (!targetMsg) {
    throw new Error(`Target beacon block ${targetRoot} could not be fetched`);
  }

  const inclusion = buildExecutionInclusionProofs(targetMsg);

  const bundle = {
    bundle_version: '0.2.0-rc.2',
    protocol: 'qms-cft-hybrid',
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    source: sanitizedOrigin,
    context_type: QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization,
    fork_version: QMS_TESTNET2_TRUST_ANCHOR.forkVersion,
    genesis_state_root: QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot,
    genesis_ssz_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    finalizer_public_key: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKey,
    carrier_slot: parseCanonicalUint64(carrierMsg.slot, 'carrier.slot').toString(10),
    finalization_message: fm,
    target_header: inclusion.header,
    execution_inclusion: {
      body_root: inclusion.body_root,
      block_hash_proof: inclusion.block_hash_proof,
      block_number_proof: inclusion.block_number_proof,
    },
  };

  // Validate extracted bundle against pinned trust anchor and extracted EL block before returning
  const check = verifyExecutionBlockFinality(
    bundle,
    inclusion.block_hash_proof.leaf,
    inclusion.block_number_proof.leaf,
  );
  if (!check.valid || check.status !== 'execution_bound') {
    const detail = check.errors.length > 0 ? check.errors.join(', ') : check.status;
    throw new Error(`Extracted proof bundle failed self-verification (${check.status}): ${detail}`);
  }

  return bundle;
}
