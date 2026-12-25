import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ProofCache,
  ProofIndexer,
  buildSyntheticStateProofFixture,
  verifyBatch,
  verifyProofBundle,
  verifyStateProofPackage,
  verifyTransactionFinalityStrict,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function stats(arr) {
  const s = [...arr].sort((a, b) => a - b);
  const pick = (p) => Number(s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))].toFixed(2));
  const avg = Number((s.reduce((a, b) => a + b, 0) / s.length).toFixed(2));
  return { runs: s.length, avg_ms: avg, p50_ms: pick(50), p95_ms: pick(95), min_ms: s[0], max_ms: s[s.length - 1] };
}

const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const tx186Direct = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const tx186Ancestry = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
const block1721 = loadJson('fixtures/evm/block_1721.json');

const stateFixture = await buildSyntheticStateProofFixture({
  address: '0x2222222222222222222222222222222222222222',
  nonce: 3n,
  balance: 123456789000000000n,
  storageEntries: {
    '0x0000000000000000000000000000000000000000000000000000000000000000': '0x2a',
  },
  bytecodeHex: '0x6000600055',
  baseHeader: block1721,
  finalityBundle: bundle1721,
});

// 1. Single hybrid finality verification (repeated genuine fixture 1724->1721)
const finLat = [];
for (let i = 0; i < 50; i++) {
  const t0 = performance.now();
  const r = verifyProofBundle(bundle1721, { requireExecutionBinding: true });
  if (!r.valid) throw new Error('finality bench failed');
  finLat.push(Number((performance.now() - t0).toFixed(2)));
}

// 2. Complete transaction & receipt verification (repeated genuine fixture #186)
const txLat = [];
for (let i = 0; i < 20; i++) {
  const t0 = performance.now();
  const r = await verifyTransactionFinalityStrict(tx186Direct, tx186Direct.tx_hash, { expectedBlockNumber: '186' });
  if (!r.valid) throw new Error('tx bench failed');
  txLat.push(Number((performance.now() - t0).toFixed(2)));
}

// 3. State proof verification (clearly labelled SYNTHETIC fixture)
const stateLat = [];
for (let i = 0; i < 20; i++) {
  const t0 = performance.now();
  const r = await verifyStateProofPackage(stateFixture, {
    expectedAddress: stateFixture.account_proof.address,
  });
  // Synthetic stateRoot alters blockHash, so finality ancestry MUST reject; check all cryptographic layers ran
  if (!r.checks.finality_proof || !r.checks.evm_header || !r.checks.account_proof || !r.checks.storage_proofs || !r.checks.bytecode_hash) {
    throw new Error('state bench checks failed');
  }
  stateLat.push(Number((performance.now() - t0).toFixed(2)));
}

// 4. Batch sizes 1, 10, 100 (repeated genuine finality fixtures: cooperative vs worker threads)
const batches = {};
for (const size of [1, 10, 100]) {
  const items = Array.from({ length: size }, (_, i) => ({
    id: `fin-${i}`,
    kind: 'finality',
    evidence: bundle1721,
    expectedExecutionBlockNumber: '1721',
  }));
  const t0 = performance.now();
  const b = await verifyBatch(items, { concurrency: 4, useWorkerThreads: false });
  if (!b.all_valid) throw new Error(`batch ${size} failed`);
  batches[`coop_${size}`] = { execution_mode: b.execution_mode, elapsed_ms: Number((performance.now() - t0).toFixed(2)), passed: b.passed };
}
{
  const items = Array.from({ length: 100 }, (_, i) => ({
    id: `fin-wt-${i}`,
    kind: 'finality',
    evidence: bundle1721,
    expectedExecutionBlockNumber: '1721',
  }));
  const t0 = performance.now();
  const b = await verifyBatch(items, { concurrency: 4, useWorkerThreads: true });
  if (!b.all_valid) throw new Error('worker thread batch 100 failed');
  batches['worker_threads_100'] = { execution_mode: b.execution_mode, elapsed_ms: Number((performance.now() - t0).toFixed(2)), passed: b.passed };
}

// 5. Cold vs warm cache lookup
const cache = new ProofCache();
const tCold0 = performance.now();
const coldMiss = cache.getByAlias('tx_evidence', tx186Direct.tx_hash.toLowerCase());
await cache.put({ kind: 'tx_evidence', payload: tx186Direct, expectedTxHash: tx186Direct.tx_hash, aliasKey: tx186Direct.tx_hash.toLowerCase() });
const coldMs = Number((performance.now() - tCold0).toFixed(2));

const warmLat = [];
for (let i = 0; i < 50; i++) {
  const t0 = performance.now();
  const hit = cache.getByAlias('tx_evidence', tx186Direct.tx_hash.toLowerCase());
  if (!hit) throw new Error('cache miss');
  warmLat.push(Number((performance.now() - t0).toFixed(2)));
}

// 6. Indexer storage size
const idx = new ProofIndexer();
idx.indexFinalityBundle(bundle1721, { persist: false });
await idx.indexTransactionEvidence(tx186Direct, { persist: false });
const idxBytes = Buffer.byteLength(idx._serializeBody(), 'utf8');

const report = {
  benchmark_note: 'Repeated fixtures used for verifier micro-benchmarking. Verifier throughput is NOT blockchain TPS.',
  measured_at_iso: new Date().toISOString(),
  environment: {
    node: process.version,
    platform: `${process.platform}/${process.arch}`,
    cpu_model: os.cpus()[0]?.model ?? 'unknown',
    cpu_cores: os.cpus().length,
    total_mem_gib: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
  },
  package_sizes_bytes: {
    finality_bundle_1721: Buffer.byteLength(JSON.stringify(bundle1721), 'utf8'),
    tx_evidence_186_direct: Buffer.byteLength(JSON.stringify(tx186Direct), 'utf8'),
    tx_evidence_186_ancestry: Buffer.byteLength(JSON.stringify(tx186Ancestry), 'utf8'),
    synthetic_state_proof: Buffer.byteLength(JSON.stringify(stateFixture), 'utf8'),
    index_2_blocks_1_tx: idxBytes,
  },
  single_verification_latency: {
    finality_repeated_genuine_1721: stats(finLat),
    tx_and_receipt_repeated_genuine_186: stats(txLat),
    state_proof_synthetic_fixture: stats(stateLat),
  },
  batch_finality_repeated_genuine_1721: batches,
  cache_cold_vs_warm: {
    cold_verify_plus_store_ms: coldMs,
    cold_was_miss: coldMiss === null,
    warm_cache_hit_with_sha256_check: stats(warmLat),
  },
  peak_memory_mib: Number((process.memoryUsage().rss / 1024 ** 2).toFixed(2)),
};

console.log(JSON.stringify(report, null, 2));
