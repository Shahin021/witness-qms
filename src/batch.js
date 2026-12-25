import { verifyProofBundle } from './verifier.js';
import { verifyTransactionEvidence } from './tx-evidence.js';
import { verifyStateProofPackage } from './state-proof.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';

export const DEFAULT_MAX_BATCH_SIZE = 200;
export const DEFAULT_BATCH_CONCURRENCY = 4;
export const DEFAULT_ITEM_TIMEOUT_MS = 10_000;

function withTimeout(promise, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new WitnessError(WITNESS_ERROR_CODES.UPSTREAM_TIMEOUT, `Batch item timed out after ${timeoutMs} ms`));
    }, timeoutMs);

    const onAbort = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new WitnessError(WITNESS_ERROR_CODES.BATCH_CANCELLED, 'Batch verification cancelled'));
    };

    if (signal?.aborted) {
      onAbort();
      return;
    }
    signal?.addEventListener?.('abort', onAbort, { once: true });

    Promise.resolve(promise).then(
      (val) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener?.('abort', onAbort);
        resolve(val);
      },
      (err) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener?.('abort', onAbort);
        reject(err);
      },
    );
  });
}

async function runWorkerChunk(chunk, itemTimeoutMs, signal) {
  const modName = 'node:worker_threads';
  const { Worker } = await import(/* @vite-ignore */ modName);
  const workerScriptUrl = new URL('./batch-worker.mjs', import.meta.url);
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new WitnessError(WITNESS_ERROR_CODES.BATCH_CANCELLED, 'Batch verification cancelled'));
      return;
    }
    const worker = new Worker(workerScriptUrl, {
      workerData: { chunk, itemTimeoutMs },
    });
    let settled = false;
    const cleanup = () => {
      signal?.removeEventListener?.('abort', onAbort);
    };
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      worker.terminate().catch(() => {});
      reject(new WitnessError(WITNESS_ERROR_CODES.BATCH_CANCELLED, 'Batch verification cancelled'));
    };
    signal?.addEventListener?.('abort', onAbort, { once: true });

    worker.once('message', (data) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(data);
    });
    worker.once('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    });
    worker.once('exit', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (code !== 0) reject(new Error(`Batch worker exited with code ${code}`));
    });
  });
}

/**
 * Bounded batch and CPU-parallel verifier (v0.4.0-rc.2).
 *
 * Execution modes:
 * - `execution_mode: 'worker_threads'`: true CPU-parallel verification across bounded
 *   Node.js worker threads (enabled via `useWorkerThreads: true`).
 * - `execution_mode: 'cooperative_async'`: bounded single-thread async pool (default
 *   for small batches to avoid worker startup overhead).
 *
 * Security invariants:
 * - Rejects empty batches (`INVALID_INPUT`).
 * - Independent expected inputs per item (no cross-item trust or result contamination).
 * - Server-enforced ceiling via `maxBatchSize`.
 * - Cancellation terminates active worker threads promptly.
 */
export async function verifyBatch(items, options = {}) {
  const startedAt = Date.now();
  if (!Array.isArray(items) || items.length === 0) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Batch items must be a non-empty array');
  }
  const maxBatchSize = Number.isInteger(options.maxBatchSize) && options.maxBatchSize > 0
    ? options.maxBatchSize
    : DEFAULT_MAX_BATCH_SIZE;
  if (items.length > maxBatchSize) {
    throw new WitnessError(
      WITNESS_ERROR_CODES.BATCH_LIMIT_EXCEEDED,
      `Batch size ${items.length} exceeds maxBatchSize (${maxBatchSize})`,
    );
  }
  const concurrency = Math.min(
    Math.max(Number(options.concurrency) || DEFAULT_BATCH_CONCURRENCY, 1),
    items.length,
    16,
  );
  const itemTimeoutMs = Number(options.itemTimeoutMs) > 0 ? Number(options.itemTimeoutMs) : DEFAULT_ITEM_TIMEOUT_MS;
  const signal = options.signal ?? null;
  const canUseWorkers =
    Boolean(options.useWorkerThreads) &&
    typeof process !== 'undefined' &&
    Boolean(process.versions?.node);
  const useWorkerThreads = canUseWorkers;

  const results = new Array(items.length);

  if (useWorkerThreads && !signal?.aborted) {
    const chunks = Array.from({ length: concurrency }, () => []);
    for (let i = 0; i < items.length; i++) {
      chunks[i % concurrency].push({ index: i, item: items[i] });
    }
    const nonEmptyChunks = chunks.filter((c) => c.length > 0);
    try {
      const workerOutputs = await Promise.all(
        nonEmptyChunks.map((chunk) => runWorkerChunk(chunk, itemTimeoutMs, signal)),
      );
      for (const arr of workerOutputs) {
        for (const r of arr) {
          results[r.index] = r;
        }
      }
    } catch (err) {
      if (signal?.aborted) {
        for (let i = 0; i < items.length; i++) {
          if (!results[i]) {
            results[i] = {
              index: i,
              id: items[i]?.id ?? `item-${i}`,
              kind: items[i]?.kind ?? 'unknown',
              valid: false,
              status: 'cancelled',
              elapsed_ms: 0,
              errors: ['batch_cancelled'],
              result: null,
            };
          }
        }
      } else {
        throw err;
      }
    }

    const passed = results.filter((r) => r?.valid).length;
    const failed = results.length - passed;
    return {
      total: results.length,
      passed,
      failed,
      all_valid: results.length > 0 && failed === 0,
      cancelled: Boolean(signal?.aborted),
      execution_mode: 'worker_threads',
      concurrency_used: nonEmptyChunks.length,
      elapsed_ms: Date.now() - startedAt,
      results,
    };
  }

  // Cooperative async pool (single-threaded, documented accurately)
  let nextIndex = 0;
  async function worker() {
    while (true) {
      if (signal?.aborted) return;
      const idx = nextIndex++;
      if (idx >= items.length) return;

      const item = items[idx];
      const itemStart = performance.now();
      const itemId = item?.id ?? `item-${idx}`;
      try {
        if (!item || typeof item !== 'object') {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'Batch item must be an object');
        }
        const kind = item.kind;
        let result;
        if (kind === 'finality') {
          const opts = {
            requireExecutionBinding: item.options?.requireExecutionBinding ?? true,
            ...(item.expectedExecutionBlockHash !== undefined
              ? { expectedExecutionBlockHash: item.expectedExecutionBlockHash }
              : {}),
            ...(item.expectedExecutionBlockNumber !== undefined
              ? { expectedExecutionBlockNumber: item.expectedExecutionBlockNumber }
              : {}),
          };
          result = await withTimeout(
            Promise.resolve().then(() => verifyProofBundle(item.evidence, opts)),
            itemTimeoutMs,
            signal,
          );
        } else if (kind === 'transaction') {
          const opts = {
            requireExpectedTxHash: true,
            ...(item.expectedTxHash !== undefined ? { expectedTxHash: item.expectedTxHash } : {}),
            ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
          };
          result = await withTimeout(verifyTransactionEvidence(item.evidence, opts), itemTimeoutMs, signal);
        } else if (kind === 'state') {
          const opts = {
            ...(item.expectedAddress !== undefined ? { expectedAddress: item.expectedAddress } : {}),
            ...(item.expectedBlockHash !== undefined ? { expectedBlockHash: item.expectedBlockHash } : {}),
            ...(item.expectedBlockNumber !== undefined ? { expectedBlockNumber: item.expectedBlockNumber } : {}),
            ...(item.expectedStorageSlots !== undefined ? { expectedStorageSlots: item.expectedStorageSlots } : {}),
            ...(item.requiredStorageKeys !== undefined ? { requiredStorageKeys: item.requiredStorageKeys } : {}),
            ...(item.requireBytecode !== undefined ? { requireBytecode: item.requireBytecode } : {}),
            ...(item.minFinalizedHeight !== undefined ? { minFinalizedHeight: item.minFinalizedHeight } : {}),
          };
          result = await withTimeout(verifyStateProofPackage(item.evidence, opts), itemTimeoutMs, signal);
        } else {
          throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, `Unsupported batch item kind: ${String(kind)}`);
        }

        results[idx] = {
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
        results[idx] = {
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
  }

  const workers = Array.from({ length: concurrency }, () => worker());
  await Promise.all(workers);

  for (let i = 0; i < items.length; i++) {
    if (!results[i]) {
      results[i] = {
        index: i,
        id: items[i]?.id ?? `item-${i}`,
        kind: items[i]?.kind ?? 'unknown',
        valid: false,
        status: 'cancelled',
        elapsed_ms: 0,
        errors: ['batch_cancelled'],
        result: null,
      };
    }
  }

  const passed = results.filter((r) => r.valid).length;
  const failed = results.length - passed;
  return {
    total: results.length,
    passed,
    failed,
    all_valid: results.length > 0 && failed === 0,
    cancelled: Boolean(signal?.aborted),
    execution_mode: 'cooperative_async',
    concurrency_used: concurrency,
    elapsed_ms: Date.now() - startedAt,
    results,
  };
}
