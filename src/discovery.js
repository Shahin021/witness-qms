import { quantityToDecimalString } from './evm/header.js';
import { buildTransactionEvidencePackage, createRpcClient } from './collector.js';
import { extractProofBundleFromCasimir } from './extract.js';
import { MAX_ANCESTRY_HEADERS } from './ancestry.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  sanitizeCarrierBlockId,
  sanitizeEndpointUrl,
  sanitizeErrorMessage,
} from './http-utils.js';
import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { bytesToHex, hexToBytesStrict } from './validation.js';
import { verifyProofBundle } from './verifier.js';

export const DEFAULT_MAX_CARRIER_SCAN = 16;

function sanitizeUpstreamErrorReason(err, label = 'Casimir') {
  const msg = err instanceof Error ? err.message : String(err ?? '');
  if (/timed out/i.test(msg)) return `${label} endpoint request timed out`;
  if (/cancelled|aborted/i.test(msg)) return `${label} endpoint request cancelled`;
  if (/exceeds safety limit/i.test(msg)) return `${label} response exceeded safety byte limit`;
  if (/failed self-verification/i.test(msg)) return `${label} proof failed local cryptographic verification`;
  if (/does not contain a finalization_message/i.test(msg)) return `${label} carrier block lacks a finalization message`;
  if (/invalid finalized_root/i.test(msg)) return `${label} carrier block contains an invalid finalized root`;
  if (/HTTP \d{3}/i.test(msg)) return `${label} endpoint returned an HTTP error`;
  return sanitizeErrorMessage(`${label} endpoint unavailable (raw error details redacted)`);
}

async function fetchBlockReceiptsBounded(rpc, blockNumberHex, transactions) {
  try {
    const receipts = await rpc.call('eth_getBlockReceipts', [blockNumberHex]);
    if (Array.isArray(receipts) && receipts.length === transactions.length) {
      return { receipts, methodUsed: 'eth_getBlockReceipts' };
    }
  } catch {
    // bounded fallback
  }
  if (transactions.length > 256) {
    throw new Error(`Block has ${transactions.length} transactions (> 256 receipt fallback bound)`);
  }
  const receipts = [];
  for (const tx of transactions) {
    const r = await rpc.call('eth_getTransactionReceipt', [tx.hash]);
    if (!r) throw new Error(`Missing receipt for tx ${tx.hash}`);
    receipts.push(r);
  }
  return { receipts, methodUsed: 'eth_getTransactionReceipt_fallback' };
}

/**
 * Automatic proof discovery starting from a QMS transaction hash:
 * 1. Checks verified historical cache & persisted tx evidence first (no RPC required)
 *    and ALWAYS independently re-verifies before returning.
 * 2. Resolves containing execution block via execution RPC (untrusted lookup).
 * 3. Searches verified historical index block entries (direct or bounded descendant).
 * 4. Supports explicit `carrierBlockId` override as fallback.
 * 5. Automatically inspects Casimir finalized head and bounded carrier window,
 *    NEVER assuming beacon slots equal execution block numbers.
 * 6. Prefers direct finality; falls back to bounded verified descendant ancestry.
 * 7. Self-verifies every discovered proof before returning.
 * 8. Returns honest states: 'discovered', 'pending', 'unavailable', 'invalid', or 'error'.
 *
 * Security invariants (v0.4.0-rc.3):
 * - NEVER returns raw upstream error messages, URLs, paths, or secrets in `reason` or `trace`.
 * - Historical cache/index hits ALWAYS set `historical_cached: true` and `implies_current_head: false`.
 */
export async function discoverTransactionProof({
  txHash,
  rpcUrl = null,
  beaconUrl = null,
  cache = null,
  indexer = null,
  carrierBlockId = null,
  expectedBlockNumber,
  maxAncestryLength = MAX_ANCESTRY_HEADERS,
  maxCarrierScan = DEFAULT_MAX_CARRIER_SCAN,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
  signal = null,
}) {
  const startedAt = Date.now();
  const trace = [];
  const normalizedTxHash = bytesToHex(hexToBytesStrict(txHash, 32, 'txHash'));
  const txHashLower = normalizedTxHash.toLowerCase();
  const txVerifyOpts = expectedBlockNumber !== undefined ? { expectedBlockNumber } : {};

  // 1a. Check historical ProofCache for a complete tx_evidence package (works without RPC)
  if (cache && typeof cache.getByAlias === 'function') {
    let cachedEntry = null;
    try {
      cachedEntry = cache.getByAlias('tx_evidence', txHashLower);
    } catch {
      trace.push('cache_integrity_error');
      if (!rpcUrl) {
        return {
          status: 'invalid',
          valid: false,
          source: 'historical_cache',
          historical_cached: true,
          implies_current_head: false,
          tx_hash: normalizedTxHash,
          package: null,
          verification: null,
          trace,
          reason: 'Cached evidence failed integrity verification',
          elapsed_ms: Date.now() - startedAt,
        };
      }
    }

    if (cachedEntry?.payload) {
      const localCheck = await verifyTransactionFinalityStrict(cachedEntry.payload, normalizedTxHash, txVerifyOpts);
      if (localCheck.valid) {
        trace.push('cache_hit_verified');
        return {
          status: 'discovered',
          valid: true,
          source: 'historical_cache',
          historical_cached: true,
          implies_current_head: false,
          tx_hash: localCheck.verified_transaction_hash,
          finality_mode: localCheck.finality_mode,
          ancestry_length: localCheck.ancestry_length,
          package: cachedEntry.payload,
          verification: localCheck,
          trace,
          elapsed_ms: Date.now() - startedAt,
        };
      }
      trace.push('cache_hit_failed_reverification');
      if (!rpcUrl) {
        return {
          status: 'invalid',
          valid: false,
          source: 'historical_cache',
          historical_cached: true,
          implies_current_head: false,
          tx_hash: normalizedTxHash,
          package: null,
          verification: localCheck,
          errors: localCheck.errors,
          trace,
          reason: 'Cached evidence failed independent cryptographic re-verification',
          elapsed_ms: Date.now() - startedAt,
        };
      }
    } else if (!trace.includes('cache_integrity_error')) {
      trace.push('cache_miss');
    }
  }

  // 1b. Check persisted ProofIndexer for a complete verified tx_evidence package (works without RPC)
  if (indexer && typeof indexer.findByTransactionHash === 'function') {
    const loc = indexer.findByTransactionHash(txHashLower);
    if (loc?.tx_evidence) {
      const localCheck = await verifyTransactionFinalityStrict(loc.tx_evidence, normalizedTxHash, txVerifyOpts);
      if (localCheck.valid) {
        trace.push('index_tx_evidence_hit_verified');
        return {
          status: 'discovered',
          valid: true,
          source: 'historical_index',
          historical_cached: true,
          implies_current_head: false,
          tx_hash: localCheck.verified_transaction_hash,
          finality_mode: localCheck.finality_mode,
          ancestry_length: localCheck.ancestry_length,
          package: loc.tx_evidence,
          verification: localCheck,
          trace,
          elapsed_ms: Date.now() - startedAt,
        };
      }
      trace.push('index_tx_evidence_failed_reverification');
      if (!rpcUrl) {
        return {
          status: 'invalid',
          valid: false,
          source: 'historical_index',
          historical_cached: true,
          implies_current_head: false,
          tx_hash: normalizedTxHash,
          package: null,
          verification: localCheck,
          errors: localCheck.errors,
          trace,
          reason: 'Persisted index evidence failed independent cryptographic re-verification',
          elapsed_ms: Date.now() - startedAt,
        };
      }
    } else if (loc) {
      trace.push('index_tx_location_hint_only');
    }
  }

  if (!rpcUrl) {
    return {
      status: 'unavailable',
      valid: false,
      source: null,
      historical_cached: false,
      implies_current_head: false,
      tx_hash: normalizedTxHash,
      package: null,
      verification: null,
      trace: [...trace, 'missing_rpc_url'],
      reason: 'Execution RPC URL is required when no verified cached or persisted evidence package exists',
      elapsed_ms: Date.now() - startedAt,
    };
  }

  const rpc = createRpcClient(rpcUrl, { fetchImpl, timeoutMs, maxRetries, maxResponseBytes, signal });

  // 2. Resolve containing execution block
  const txObj = await rpc.call('eth_getTransactionByHash', [normalizedTxHash]);
  if (!txObj) {
    return {
      status: 'unavailable',
      valid: false,
      source: null,
      historical_cached: false,
      implies_current_head: false,
      tx_hash: normalizedTxHash,
      package: null,
      verification: null,
      trace: [...trace, 'tx_not_found'],
      reason: `Transaction ${normalizedTxHash} not found on execution RPC`,
      elapsed_ms: Date.now() - startedAt,
    };
  }
  if (!txObj.blockNumber) {
    return {
      status: 'pending',
      valid: false,
      source: null,
      historical_cached: false,
      implies_current_head: false,
      tx_hash: normalizedTxHash,
      package: null,
      verification: null,
      trace: [...trace, 'tx_in_mempool_unmined'],
      reason: 'Transaction exists on RPC but is not yet included in a block',
      elapsed_ms: Date.now() - startedAt,
    };
  }

  const block = await rpc.call('eth_getBlockByNumber', [txObj.blockNumber, true]);
  if (!block) {
    return {
      status: 'unavailable',
      valid: false,
      source: null,
      historical_cached: false,
      implies_current_head: false,
      tx_hash: normalizedTxHash,
      package: null,
      verification: null,
      trace: [...trace, 'block_fetch_failed'],
      reason: 'Containing execution block could not be fetched',
      elapsed_ms: Date.now() - startedAt,
    };
  }
  const targetBlockNum = BigInt(quantityToDecimalString(block.number, 'block.number'));
  trace.push(`resolved_target_block:${targetBlockNum.toString(10)}`);

  let chosenBundle = null;
  let discoverySource = null;

  // 3. Search verified historical index block entries FIRST
  if (indexer) {
    const cover = indexer.findCoveringFinality(targetBlockNum, maxAncestryLength);
    if (cover) {
      const check = verifyProofBundle(cover.record.finality_bundle, { requireExecutionBinding: true });
      if (check.valid && check.status === 'execution_bound') {
        chosenBundle = cover.record.finality_bundle;
        discoverySource = `verified_index:${cover.mode}`;
        trace.push(`index_hit:${cover.mode}:el_${cover.record.execution_block_number}`);
      } else {
        trace.push('index_hit_failed_reverification');
      }
    } else {
      trace.push('index_miss');
    }
  }

  // 4. Explicit carrier override fallback
  if (!chosenBundle && carrierBlockId && beaconUrl) {
    try {
      const bundle = await extractProofBundleFromCasimir({
        beaconUrl,
        carrierBlockId,
        fetchImpl,
        timeoutMs,
        maxRetries,
        maxResponseBytes,
        signal,
      });
      const elNum = BigInt(String(bundle.execution_inclusion.block_number_proof.leaf));
      if (elNum >= targetBlockNum && Number(elNum - targetBlockNum) <= maxAncestryLength) {
        chosenBundle = bundle;
        discoverySource = `carrier_override:${sanitizeCarrierBlockId(carrierBlockId)}`;
        trace.push(`carrier_override_ok:el_${elNum.toString(10)}`);
      } else {
        trace.push(`carrier_override_out_of_range:el_${elNum.toString(10)}`);
      }
    } catch (err) {
      trace.push('carrier_override_error');
      return {
        status: 'unavailable',
        valid: false,
        source: null,
        historical_cached: false,
        implies_current_head: false,
        tx_hash: normalizedTxHash,
        package: null,
        verification: null,
        trace,
        reason: sanitizeUpstreamErrorReason(err, 'Casimir'),
        elapsed_ms: Date.now() - startedAt,
      };
    }
  }

  // 5. Automatic Casimir discovery (never assuming beacon slot === EL block number)
  if (!chosenBundle) {
    if (!beaconUrl) {
      return {
        status: 'unavailable',
        valid: false,
        source: null,
        historical_cached: false,
        implies_current_head: false,
        tx_hash: normalizedTxHash,
        package: null,
        verification: null,
        trace: [...trace, 'missing_beacon_url'],
        reason: 'No indexed finality proof found and no Casimir Beacon URL configured',
        elapsed_ms: Date.now() - startedAt,
      };
    }

    let finalizedBundle;
    try {
      finalizedBundle = await extractProofBundleFromCasimir({
        beaconUrl,
        carrierBlockId: 'finalized',
        fetchImpl,
        timeoutMs,
        maxRetries,
        maxResponseBytes,
        signal,
      });
    } catch (err) {
      return {
        status: 'unavailable',
        valid: false,
        source: null,
        historical_cached: false,
        implies_current_head: false,
        tx_hash: normalizedTxHash,
        package: null,
        verification: null,
        trace: [...trace, 'casimir_finalized_unavailable'],
        reason: sanitizeUpstreamErrorReason(err, 'Casimir'),
        elapsed_ms: Date.now() - startedAt,
      };
    }

    const finElNum = BigInt(String(finalizedBundle.execution_inclusion.block_number_proof.leaf));
    trace.push(`casimir_finalized:el_${finElNum.toString(10)},carrier_slot_${finalizedBundle.carrier_slot}`);

    if (finElNum < targetBlockNum) {
      return {
        status: 'pending',
        valid: false,
        source: null,
        historical_cached: false,
        implies_current_head: false,
        tx_hash: normalizedTxHash,
        target_block_number: targetBlockNum.toString(10),
        latest_finalized_el_block: finElNum.toString(10),
        package: null,
        verification: null,
        trace: [...trace, 'awaiting_finality'],
        reason: `Target block #${targetBlockNum} is ahead of latest finalized execution block #${finElNum}`,
        elapsed_ms: Date.now() - startedAt,
      };
    }

    if (finElNum === targetBlockNum) {
      chosenBundle = finalizedBundle;
      discoverySource = 'casimir_finalized_direct';
    } else {
      const finSlot = BigInt(finalizedBundle.carrier_slot);
      let directFound = null;
      const scanCount = Math.min(Math.max(Number(maxCarrierScan) || 0, 0), 64);
      for (let i = 1; i <= scanCount; i++) {
        const probeSlot = finSlot - BigInt(i);
        if (probeSlot < 0n) break;
        try {
          const probe = await extractProofBundleFromCasimir({
            beaconUrl,
            carrierBlockId: probeSlot.toString(10),
            fetchImpl,
            timeoutMs,
            maxRetries: 0,
            maxResponseBytes,
            signal,
          });
          const probeElNum = BigInt(String(probe.execution_inclusion.block_number_proof.leaf));
          trace.push(`scan_slot_${probeSlot.toString(10)}:el_${probeElNum.toString(10)}`);
          if (probeElNum === targetBlockNum) {
            directFound = probe;
            discoverySource = `casimir_scan_direct:slot_${probeSlot.toString(10)}`;
            break;
          }
          if (probeElNum < targetBlockNum) {
            break;
          }
        } catch {
          // Slot may be empty/missed or lack finalization_message; continue bounded scan
        }
      }

      if (directFound) {
        chosenBundle = directFound;
      } else if (Number(finElNum - targetBlockNum) <= maxAncestryLength) {
        chosenBundle = finalizedBundle;
        discoverySource = 'casimir_finalized_ancestry';
      } else {
        return {
          status: 'unavailable',
          valid: false,
          source: null,
          historical_cached: false,
          implies_current_head: false,
          tx_hash: normalizedTxHash,
          target_block_number: targetBlockNum.toString(10),
          latest_finalized_el_block: finElNum.toString(10),
          package: null,
          verification: null,
          trace: [...trace, 'ancestry_gap_exceeds_limit'],
          reason: `Ancestry gap (${finElNum - targetBlockNum} blocks) exceeds maxAncestryLength (${maxAncestryLength})`,
          elapsed_ms: Date.now() - startedAt,
        };
      }
    }
  }

  // 6. Fetch receipts & bounded descendant headers
  const finalizedElNum = BigInt(String(chosenBundle.execution_inclusion.block_number_proof.leaf));
  const { receipts, methodUsed } = await fetchBlockReceiptsBounded(rpc, txObj.blockNumber, block.transactions);

  const descendantHeaders = [];
  for (let n = targetBlockNum + 1n; n <= finalizedElNum; n++) {
    const h = await rpc.call('eth_getBlockByNumber', ['0x' + n.toString(16), false]);
    if (!h) {
      throw new Error(`Missing descendant header for block #${n}`);
    }
    descendantHeaders.push(h);
  }

  // 7. Build & strictly self-verify the portable evidence package
  const built = await buildTransactionEvidencePackage({
    txHash: normalizedTxHash,
    block,
    receipts,
    finalityBundle: chosenBundle,
    descendantHeaders,
    provenance: {
      collected_at_iso: new Date().toISOString(),
      execution_rpc: rpc.sanitizedUrl,
      casimir_api: beaconUrl ? sanitizeEndpointUrl(beaconUrl) : '[none]',
      receipt_fetch_method: methodUsed,
      carrier_block_id_requested: sanitizeCarrierBlockId(carrierBlockId ?? 'auto'),
    },
  });

  if (expectedBlockNumber !== undefined) {
    const strictCheck = await verifyTransactionFinalityStrict(built.package, normalizedTxHash, { expectedBlockNumber });
    if (!strictCheck.valid) {
      return {
        status: 'invalid',
        valid: false,
        source: discoverySource,
        historical_cached: false,
        implies_current_head: false,
        tx_hash: normalizedTxHash,
        package: null,
        verification: strictCheck,
        errors: strictCheck.errors,
        trace: [...trace, 'expected_block_number_mismatch'],
        reason: 'Discovered evidence did not match expectedBlockNumber',
        elapsed_ms: Date.now() - startedAt,
      };
    }
  }

  let indexStatus = 'not_configured';
  if (indexer) {
    try {
      const idxRes = await indexer.indexTransactionEvidence(built.package, { expectedTxHash: normalizedTxHash });
      indexStatus = idxRes.status;
    } catch (err) {
      indexStatus = err?.code === 'INDEX_CONFLICT' ? 'conflict_detected' : 'index_error';
      trace.push(`index_update:${indexStatus}`);
    }
  }

  return {
    status: 'discovered',
    valid: true,
    source: discoverySource,
    historical_cached: Boolean(discoverySource?.startsWith('verified_index:')),
    implies_current_head: false,
    index_status: indexStatus,
    tx_hash: normalizedTxHash,
    finality_mode: built.verification.finality_mode,
    ancestry_length: built.verification.ancestry_length,
    package: built.package,
    verification: built.verification,
    trace,
    elapsed_ms: Date.now() - startedAt,
  };
}
