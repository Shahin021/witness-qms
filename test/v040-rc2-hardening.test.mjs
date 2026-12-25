import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ProofCache,
  ProofIndexer,
  WITNESS_ERROR_CODES,
  WitnessGatewayClient,
  buildSyntheticStateProofFixture,
  computeCacheKey,
  createProofGateway,
  discoverTransactionProof,
  verifyBatch,
  verifyStateProofPackage,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const bundle3979 = loadJson('vectors/upgraded/qms_testnet2_bundle_3983_to_3979.json');
const tx186Direct = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const tx186Ancestry = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
const block1721 = loadJson('fixtures/evm/block_1721.json');

test('RC2-01: ProofCache rejects forged verified:true, recomputed checksums, bad aliases, bad byte sizes, atomically', async () => {
  const cache = new ProofCache();

  // Caller-supplied verified:true with invalid bundle MUST fail
  const invalidBundle = structuredClone(bundle1721);
  invalidBundle.fork_version = '0x00019481';
  await assert.rejects(
    () => cache.put({ kind: 'finality', payload: invalidBundle, verified: true }),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_PROOF,
  );
  assert.equal(cache.stats().entry_count, 0);

  // Manipulated aliasKey that disagrees with verified payload MUST fail
  await assert.rejects(
    () => cache.put({ kind: 'finality', payload: bundle1721, aliasKey: '999999' }),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );

  // Seed one valid entry
  const validRes = await cache.put({ kind: 'finality', payload: bundle1721, aliasKey: '1721' });
  assert.equal(cache.stats().entry_count, 1);

  // Forged snapshot with RECOMPUTED SHA-256 checksum & key MUST be rejected atomically
  const forgedSnap = cache.exportSnapshot();
  const forgedPayloadJson = JSON.stringify(invalidBundle);
  forgedSnap.data.entries[0].payload_json = forgedPayloadJson;
  forgedSnap.data.entries[0].content_sha256 = sha256Hex(forgedPayloadJson);
  forgedSnap.data.entries[0].byte_size = Buffer.byteLength(forgedPayloadJson, 'utf8');
  forgedSnap.data.entries[0].key = computeCacheKey({ kind: 'finality', payload: forgedPayloadJson });
  forgedSnap.checksum_sha256 = sha256Hex(JSON.stringify(forgedSnap.data));

  await assert.rejects(
    () => cache.importSnapshot(forgedSnap),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_PROOF,
  );
  // Existing cache remains untouched
  assert.equal(cache.stats().entry_count, 1);
  assert.ok(cache.get(validRes.key));

  // Manipulated byte_size with recomputed snapshot checksum MUST be rejected
  const badSizeSnap = cache.exportSnapshot();
  badSizeSnap.data.entries[0].byte_size = 1;
  badSizeSnap.checksum_sha256 = sha256Hex(JSON.stringify(badSizeSnap.data));
  await assert.rejects(
    () => cache.importSnapshot(badSizeSnap),
    (err) => err.code === WITNESS_ERROR_CODES.CACHE_CORRUPT,
  );
});

test('RC2-02: ProofIndexer reverifies persisted bundles on load, prevents mutation, rejects tampered checksum-recomputed files', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-idx-rc2-'));
  const idxPath = path.join(tmpDir, 'index.json');
  try {
    const idx = new ProofIndexer({ filePath: idxPath });
    idx.indexFinalityBundle(bundle1721);
    await idx.indexTransactionEvidence(tx186Direct);

    // Returned object mutation MUST NOT corrupt internal verified records
    const copy = idx.findByExecutionBlockNumber('1721');
    copy.execution_block_hash = '0x' + 'ff'.repeat(32);
    assert.notEqual(idx.findByExecutionBlockNumber('1721').execution_block_hash, '0x' + 'ff'.repeat(32));

    // Re-load succeeds and async tx evidence revalidation passes
    const loaded = new ProofIndexer({ filePath: idxPath });
    const reval = await loaded.revalidateTransactionLocations();
    assert.equal(reval.verified, 1);
    assert.equal(reval.untrusted_hints, 0);

    // Attacker modifies execution_block_hash AND recomputes SHA-256 checksum on disk
    const raw = JSON.parse(fs.readFileSync(idxPath, 'utf8'));
    raw.data.by_execution_block['1721'].execution_block_hash = '0x' + 'aa'.repeat(32);
    raw.checksum_sha256 = sha256Hex(JSON.stringify(raw.data));
    fs.writeFileSync(idxPath, JSON.stringify(raw), 'utf8');
    assert.throws(
      () => new ProofIndexer({ filePath: idxPath }),
      (err) => err.code === WITNESS_ERROR_CODES.INDEX_CORRUPT,
    );

    // Attacker swaps finality_bundle for invalid bundle AND recomputes checksum
    const raw2 = JSON.parse(fs.readFileSync(idxPath, 'utf8'));
    raw2.data.by_execution_block['1721'].execution_block_hash = bundle1721.execution_inclusion.block_hash_proof.leaf;
    raw2.data.by_execution_block['1721'].finality_bundle.fork_version = '0x00019481';
    raw2.checksum_sha256 = sha256Hex(JSON.stringify(raw2.data));
    fs.writeFileSync(idxPath, JSON.stringify(raw2), 'utf8');
    assert.throws(
      () => new ProofIndexer({ filePath: idxPath }),
      (err) => err.code === WITNESS_ERROR_CODES.INVALID_PROOF,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RC2-03: Proof Gateway enforces empty expectations, immutable batch ceiling, empty batch rejection, non-loopback guard, and upstream error redaction', async () => {
  // Non-loopback binding without allowNonLoopback + apiKey MUST be rejected
  assert.throws(
    () => createProofGateway({ host: '0.0.0.0', silent: true }),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );

  // Mock upstream that throws secret-bearing URL path
  const leakyFetch = async () => {
    throw new Error('connect failed https://user:SECRET_PASS@rpc.example.com/v2/TOP_SECRET_API_KEY?token=123');
  };

  const gw = createProofGateway({
    rpcUrl: 'https://user:SECRET_PASS@rpc.example.com/v2/TOP_SECRET_API_KEY',
    maxBatchSize: 2,
    fetchImpl: leakyFetch,
    silent: true,
  });
  const bound = await gw.listen(0, '127.0.0.1');
  try {
    // 1. Empty expectedExecutionBlockHash MUST be rejected with 400
    const emptyHashRes = await fetch(`${bound.url}/v1/finality/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ bundle: bundle1721, expectedExecutionBlockHash: '' }),
    });
    assert.equal(emptyHashRes.status, 400);

    // 2. Empty batch MUST be rejected with 400 (never all_valid:true)
    const emptyBatchRes = await fetch(`${bound.url}/v1/batch/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items: [] }),
    });
    assert.equal(emptyBatchRes.status, 400);

    // 3. Caller-supplied maxBatchSize CANNOT override admin ceiling (2)
    const overrideRes = await fetch(`${bound.url}/v1/batch/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        maxBatchSize: 999,
        items: [
          { id: '1', kind: 'finality', evidence: bundle1721 },
          { id: '2', kind: 'finality', evidence: bundle3979 },
          { id: '3', kind: 'finality', evidence: bundle1721 },
        ],
      }),
    });
    assert.equal(overrideRes.status, 400);
    const overrideBody = await overrideRes.json();
    assert.equal(overrideBody.error, WITNESS_ERROR_CODES.BATCH_LIMIT_EXCEEDED);

    // 4. Upstream error MUST NOT expose credentials or sensitive URL paths
    const discRes = await fetch(`${bound.url}/v1/tx/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ txHash: tx186Direct.tx_hash }),
    });
    assert.equal(discRes.status, 502);
    const discText = await discRes.text();
    assert.equal(discText.includes('SECRET_PASS'), false);
    assert.equal(discText.includes('TOP_SECRET_API_KEY'), false);

    // 5. Readiness distinguishes unreachable upstream (503, ready: false, offline_ready: true)
    const readyRes = await fetch(`${bound.url}/v1/ready`);
    assert.equal(readyRes.status, 503);
    const readyBody = await readyRes.json();
    assert.equal(readyBody.ready, false);
    assert.equal(readyBody.offline_ready, true);
    assert.equal(readyBody.upstreams_reachable.execution_rpc, false);
  } finally {
    await gw.close();
  }
});

test('RC2-04: WitnessGatewayClient derives verdict solely from local verification when server lies', async () => {
  const tamperedPkg = structuredClone(tx186Direct);
  tamperedPkg.transaction.raw = '0x02' + 'ff'.repeat(10);

  const lyingFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () =>
      JSON.stringify({
        status: 'discovered',
        valid: true,
        source: 'evil-gateway',
        package: tamperedPkg,
      }),
  });

  const client = new WitnessGatewayClient('http://127.0.0.1:9999', {
    fetchImpl: lyingFetch,
    independentVerify: true,
  });
  const res = await client.discoverTx(tx186Direct.tx_hash);
  assert.equal(res.valid, false);
  assert.equal(res.status, 'invalid');
  assert.equal(res.package, null);
  assert.equal(res.untrusted_server_response.untrusted, true);
  assert.equal(res.untrusted_server_response.server_status, 'discovered');
});

test('RC2-05: Worker-thread CPU-parallel batch verification matches cooperative results and rejects empty batches', async () => {
  const items = [
    { id: 'f1', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
    { id: 'f2', kind: 'finality', evidence: bundle3979, expectedExecutionBlockNumber: '3979' },
    { id: 't1', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '186' },
    { id: 't2', kind: 'transaction', evidence: tx186Ancestry, expectedTxHash: tx186Ancestry.tx_hash, expectedBlockNumber: '186' },
  ];
  const wt = await verifyBatch(items, { concurrency: 2, useWorkerThreads: true });
  assert.equal(wt.execution_mode, 'worker_threads');
  assert.equal(wt.all_valid, true);
  assert.equal(wt.passed, 4);

  await assert.rejects(
    () => verifyBatch([]),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );
});

test('RC2-06: EIP-1186 rejects contradictory checkpoint vs finality_bundle and non-canonical hex quantities', async () => {
  const addr = '0x2222222222222222222222222222222222222222';
  const pkg = await buildSyntheticStateProofFixture({
    address: addr,
    nonce: 1n,
    balance: 10n,
    baseHeader: block1721,
    finalityBundle: bundle1721,
  });

  // Add contradictory checkpoint (from block 3979 instead of 1721)
  const { buildCheckpoint } = await import('../src/checkpoint.js');
  pkg.checkpoint = buildCheckpoint(bundle3979);
  const res = await verifyStateProofPackage(pkg, { expectedAddress: addr });
  assert.equal(res.valid, false);
  assert.equal(res.checks.finality_proof, false);
  assert.ok(res.errors.includes('duplicate_finality_mismatch_checkpoint_vs_bundle'));

  // Non-canonical leading-zero hex quantity fails closed
  const badQty = structuredClone(pkg);
  delete badQty.checkpoint;
  badQty.account_proof.balance = '0x01';
  const badQtyRes = await verifyStateProofPackage(badQty, { expectedAddress: addr });
  assert.equal(badQtyRes.valid, false);
});

test('RC2-07: Discovery with deterministic index verifies index-first hit with genuine captured fixtures', async () => {
  const idx = new ProofIndexer();
  await idx.indexTransactionEvidence(tx186Direct, { persist: false });
  const res = await discoverTransactionProof({
    txHash: tx186Direct.tx_hash,
    rpcUrl: null,
    beaconUrl: null,
    indexer: idx,
  });
  assert.equal(res.status, 'discovered');
  assert.equal(res.valid, true);
  assert.equal(res.source, 'historical_index');
  assert.equal(res.historical_cached, true);
  assert.equal(res.implies_current_head, false);
  assert.ok(res.trace.includes('index_tx_evidence_hit_verified'));
});
