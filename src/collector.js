import { normalizeEvmHeader, verifyEvmHeader, quantityToDecimalString } from './evm/header.js';
import { serializeRpcTransaction } from './evm/transaction.js';
import { encodeReceipt } from './evm/receipt.js';
import { buildIndexedTrie } from './evm/mpt.js';
import { extractProofBundleFromCasimir } from './extract.js';
import { buildCheckpoint } from './checkpoint.js';
import { MAX_ANCESTRY_HEADERS } from './ancestry.js';
import { verifyTransactionFinalityStrict, TX_EVIDENCE_VERSION } from './tx-evidence.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { hexToBytesStrict, bytesToHex } from './validation.js';
import {
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  fetchJsonWithGuards,
  sanitizeCarrierBlockId,
  sanitizeEndpointUrl,
  sanitizeErrorMessage,
  sanitizeFinalityBundle,
  sanitizeProvenance,
} from './http-utils.js';

export { sanitizeEndpointUrl };

export function createRpcClient(rpcUrl, options = {}) {
  let nextId = 1;
  return {
    sanitizedUrl: sanitizeEndpointUrl(rpcUrl),
    async call(method, params = []) {
      let payload;
      try {
        payload = await fetchJsonWithGuards(rpcUrl, {
          method: 'POST',
          body: { jsonrpc: '2.0', id: nextId++, method, params },
          fetchImpl: options.fetchImpl,
          timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          maxRetries: options.maxRetries ?? DEFAULT_MAX_RETRIES,
          maxResponseBytes: options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
          signal: options.signal ?? null,
        });
      } catch (err) {
        throw new Error(`RPC ${method} failed: ${sanitizeErrorMessage(err)}`);
      }
      if (payload?.error) {
        throw new Error(`RPC ${method} error (${payload.error.code}): ${sanitizeErrorMessage(payload.error.message)}`);
      }
      return payload?.result ?? null;
    },
  };
}

/**
 * Fetches all receipts for a block, preferring eth_getBlockReceipts with a
 * bounded fallback to eth_getTransactionReceipt.
 */
async function fetchBlockReceipts(rpc, blockNumberHex, transactions) {
  let methodUsed = 'eth_getBlockReceipts';
  try {
    const receipts = await rpc.call('eth_getBlockReceipts', [blockNumberHex]);
    if (Array.isArray(receipts) && receipts.length === transactions.length) {
      return { receipts, methodUsed };
    }
  } catch {
    // Fallback below
  }

  methodUsed = 'eth_getTransactionReceipt_fallback';
  if (transactions.length > 256) {
    throw new Error(`eth_getBlockReceipts unavailable and block has ${transactions.length} txs (> 256 fallback bound)`);
  }
  const receipts = [];
  for (const tx of transactions) {
    const rcpt = await rpc.call('eth_getTransactionReceipt', [tx.hash]);
    if (!rcpt) {
      throw new Error(`Missing receipt for tx ${tx.hash}`);
    }
    receipts.push(rcpt);
  }
  return { receipts, methodUsed };
}

/**
 * Builds a complete, portable Transaction Evidence Package from an already-fetched
 * block, receipts, finality bundle, and optional descendant ancestry headers.
 * Can be called offline with local fixtures!
 */
export async function buildTransactionEvidencePackage({
  txHash,
  block,
  receipts,
  finalityBundle,
  descendantHeaders = [],
  includeCheckpoint = true,
  provenance = {},
}) {
  const targetTxHashBytes = hexToBytesStrict(txHash, 32, 'txHash');
  const normalizedTargetTxHash = bytesToHex(targetTxHashBytes);

  if (!Array.isArray(block?.transactions) || block.transactions.length === 0) {
    throw new Error('Containing block has no transactions');
  }
  if (!Array.isArray(receipts) || receipts.length !== block.transactions.length) {
    throw new Error('Receipts array length must match block transactions length');
  }

  const headerCheck = verifyEvmHeader(block);
  if (!headerCheck.valid) {
    throw new Error(`Containing block header failed verification: ${headerCheck.errors.join(', ')}`);
  }

  const txIndex = block.transactions.findIndex(
    (tx) => typeof tx?.hash === 'string' && tx.hash.toLowerCase() === normalizedTargetTxHash.toLowerCase(),
  );
  if (txIndex === -1) {
    throw new Error(`Transaction ${normalizedTargetTxHash} not found in block ${headerCheck.block_number}`);
  }

  const rawTxs = await Promise.all(block.transactions.map((tx) => serializeRpcTransaction(tx)));
  const encodedReceipts = receipts.map((r) => encodeReceipt(r));

  const txTrie = await buildIndexedTrie(rawTxs.map((t) => t.rawBytes), txIndex);
  if (txTrie.root.toLowerCase() !== headerCheck.transactions_root.toLowerCase()) {
    throw new Error(`Reconstructed transactionsRoot mismatch: ${txTrie.root} != ${headerCheck.transactions_root}`);
  }

  const rcptTrie = await buildIndexedTrie(encodedReceipts.map((r) => r.rawBytes), txIndex);
  if (rcptTrie.root.toLowerCase() !== headerCheck.receipts_root.toLowerCase()) {
    throw new Error(`Reconstructed receiptsRoot mismatch: ${rcptTrie.root} != ${headerCheck.receipts_root}`);
  }

  const targetTxRpc = block.transactions[txIndex];
  const targetRcptRpc = receipts[txIndex];
  const cleanBundle = sanitizeFinalityBundle(finalityBundle);
  const checkpoint = includeCheckpoint ? buildCheckpoint(cleanBundle) : undefined;
  const sanitizedProvenance = sanitizeProvenance({
    ...provenance,
    rpc_tx_metadata: {
      from: targetTxRpc.from ?? null,
      to: targetTxRpc.to ?? null,
      gas: targetTxRpc.gas ?? null,
      nonce: targetTxRpc.nonce ?? null,
      value: targetTxRpc.value ?? null,
    },
    rpc_receipt_metadata: {
      gasUsed: targetRcptRpc.gasUsed ?? null,
      effectiveGasPrice: targetRcptRpc.effectiveGasPrice ?? null,
      contractAddress: targetRcptRpc.contractAddress ?? null,
    },
    warning: 'RPC metadata above is informational only and NOT authenticated unless independently proven.',
  });

  const pkg = {
    evidence_version: TX_EVIDENCE_VERSION,
    protocol: 'qms-cft-hybrid',
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    tx_hash: rawTxs[txIndex].hashHex,
    tx_index: txIndex,
    transaction: {
      type: rawTxs[txIndex].type,
      raw: rawTxs[txIndex].rawHex,
      proof: txTrie.proof,
    },
    receipt: {
      index: txIndex,
      type: encodedReceipts[txIndex].type,
      raw: encodedReceipts[txIndex].rawHex,
      proof: rcptTrie.proof,
    },
    evm_header: normalizeEvmHeader(block),
    ancestry_headers: descendantHeaders.map((h) => normalizeEvmHeader(h)),
    finality_bundle: cleanBundle,
    ...(checkpoint ? { checkpoint } : {}),
    unverified_provenance: sanitizedProvenance,
  };

  // Strict offline self-verification before returning
  const verification = await verifyTransactionFinalityStrict(pkg, rawTxs[txIndex].hashHex);
  if (!verification.valid) {
    throw new Error(`Constructed evidence package failed self-verification: ${verification.errors.join(', ')}`);
  }

  return { package: pkg, verification };
}

/**
 * Collects complete QMS transaction evidence starting from a user-supplied
 * transaction hash using configurable execution RPC and Casimir REST endpoints.
 */
export async function collectTransactionEvidence({
  txHash,
  rpcUrl,
  beaconUrl,
  carrierBlockId = 'finalized',
  maxAncestryLength = MAX_ANCESTRY_HEADERS,
  fetchImpl = globalThis.fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxRetries = DEFAULT_MAX_RETRIES,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
}) {
  if (!rpcUrl || !beaconUrl) {
    throw new Error('Both rpcUrl and beaconUrl are required for live evidence collection');
  }
  const normalizedTxHash = bytesToHex(hexToBytesStrict(txHash, 32, 'txHash'));
  const rpc = createRpcClient(rpcUrl, { fetchImpl, timeoutMs, maxRetries, maxResponseBytes });

  // 1. Lookup tx (untrusted provenance)
  const txObj = await rpc.call('eth_getTransactionByHash', [normalizedTxHash]);
  if (!txObj || !txObj.blockNumber) {
    throw new Error(`Transaction ${normalizedTxHash} not found or not yet mined`);
  }

  // 2. Fetch containing execution block with full transaction objects
  const block = await rpc.call('eth_getBlockByNumber', [txObj.blockNumber, true]);
  if (!block) {
    throw new Error(`Block ${txObj.blockNumber} could not be fetched`);
  }

  const targetBlockNum = BigInt(quantityToDecimalString(block.number, 'block.number'));

  // 3. Fetch all block receipts (eth_getBlockReceipts with bounded fallback)
  const { receipts, methodUsed } = await fetchBlockReceipts(rpc, txObj.blockNumber, block.transactions);

  // 4. Fetch & self-verify QMS hybrid finality proof from Casimir REST API
  const finalityBundle = await extractProofBundleFromCasimir({
    beaconUrl,
    carrierBlockId,
    fetchImpl,
    timeoutMs,
    maxRetries,
    maxResponseBytes,
  });

  const finalizedElNum = BigInt(String(finalityBundle.execution_inclusion.block_number_proof.leaf));
  if (finalizedElNum < targetBlockNum) {
    throw new Error(
      `Target block ${targetBlockNum} is ahead of finalized execution block ${finalizedElNum}`,
    );
  }

  // 5. Fetch bounded descendant ancestry headers when not directly finalized
  const gap = Number(finalizedElNum - targetBlockNum);
  if (gap > maxAncestryLength) {
    throw new Error(
      `Ancestry gap (${gap} blocks) exceeds maxAncestryLength (${maxAncestryLength})`,
    );
  }

  const descendantHeaders = [];
  for (let n = targetBlockNum + 1n; n <= finalizedElNum; n++) {
    const h = await rpc.call('eth_getBlockByNumber', ['0x' + n.toString(16), false]);
    if (!h) {
      throw new Error(`Missing descendant header for block ${n}`);
    }
    descendantHeaders.push(h);
  }

  return buildTransactionEvidencePackage({
    txHash: normalizedTxHash,
    block,
    receipts,
    finalityBundle,
    descendantHeaders,
    provenance: {
      collected_at_iso: new Date().toISOString(),
      execution_rpc: rpc.sanitizedUrl,
      casimir_api: sanitizeEndpointUrl(beaconUrl),
      receipt_fetch_method: methodUsed,
      carrier_block_id_requested: sanitizeCarrierBlockId(carrierBlockId),
    },
  });
}
