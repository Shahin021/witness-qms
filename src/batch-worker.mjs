import { parentPort, workerData } from 'node:worker_threads';
import { verifyProofBundle } from './verifier.js';
import { verifyTransactionEvidence } from './tx-evidence.js';
import { verifyStateProofPackage } from './state-proof.js';

async function runItem(item, idx, itemTimeoutMs) {
  const itemStart = performance.now();
  const itemId = item?.id ?? `item-${idx}`;
  try {
    if (!item || typeof item !== 'object') {
      throw new Error('Batch item must be an object');
    }
    const kind = item.kind;
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`Batch item timed out after ${itemTimeoutMs} ms`)), itemTimeoutMs);
    });
    const workPromise = (async () => {
      if (kind === 'finality') {
        return verifyProofBundle(item.evidence, {
          requireExecutionBinding: item.options?.requireExecutionBinding ?? true,
          ...(item.expectedExecutionBlockHash !== undefined
            ? { expectedExecutionBlockHash: item.expectedExecutionBlockHash }
            : {}),
          ...(item.expectedExecutionBlockNumber !== undefined
            ? { expectedExecutionBlockNumber: item.expectedExecutionBlockNumber }
            : {}),
        });
      }
      if (kind === 'transaction') {
        return verifyTransactionEvidence(item.evidence, {
          requireExpectedTxHash: true,
          ...(item.expectedTxHash !== undefined ? { expectedTxHash: item.expectedTxHash } : {}),
          ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
        });
      }
      if (kind === 'state') {
        return verifyStateProofPackage(item.evidence, {
          ...(item.expectedAddress !== undefined ? { expectedAddress: item.expectedAddress } : {}),
          ...(item.expectedBlockHash !== undefined ? { expectedBlockHash: item.expectedBlockHash } : {}),
          ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
          ...(item.expectedStorageSlots !== undefined ? { expectedStorageSlots: item.expectedStorageSlots } : {}),
          ...(item.requiredStorageKeys !== undefined ? { requiredStorageKeys: item.requiredStorageKeys } : {}),
          ...(item.requireBytecode !== undefined ? { requireBytecode: item.requireBytecode } : {}),
          ...(item.minFinalizedHeight !== undefined ? { minFinalizedHeight: item.minFinalizedHeight } : {}),
        });
      }
      throw new Error(`Unsupported batch item kind: ${String(kind)}`);
    })();

    const result = await Promise.race([workPromise, timeoutPromise]).finally(() => clearTimeout(timer));
    return {
      index: idx,
      id: itemId,
      kind,
      valid: Boolean(result.valid),
      status: result.status,
      elapsed_ms: Number((performance.now() - itemStart).toFixed(2)),
      errors: result.errors ?? [],
      result,
    };
  } catch (err) {
    return {
      index: idx,
      id: itemId,
      kind: item?.kind ?? 'unknown',
      valid: false,
      status: 'error',
      elapsed_ms: Number((performance.now() - itemStart).toFixed(2)),
      errors: [err instanceof Error ? err.message : String(err)],
      result: null,
    };
  }
}

(async () => {
  const { chunk, itemTimeoutMs } = workerData;
  const out = [];
  for (const entry of chunk) {
    out.push(await runItem(entry.item, entry.index, itemTimeoutMs));
  }
  parentPort.postMessage(out);
})();
