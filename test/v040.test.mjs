import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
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
  createProofGateway,
  discoverTransactionProof,
  verifyBatch,
  verifyStateProofPackage,
  verifyTransactionFinalityStrict,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const bundle3979 = loadJson('vectors/upgraded/qms_testnet2_bundle_3983_to_3979.json');
const tx186Direct = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const block1721 = loadJson('fixtures/evm/block_1721.json');

test('V040-01: ProofCache content addressing, deduplication, LRU, integrity, and historical labels', async () => {
  const cache = new ProofCache({ maxEntries: 2, maxBytes: 1024 * 1024 });

  // Refuses unverified payloads even if caller supplies verified: true
  await assert.rejects(
    () => cache.put({ kind: 'finality', payload: { forged: true }, verified: true }),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_PROOF,
  );

  const p1 = await cache.put({ kind: 'finality', payload: bundle1721, aliasKey: '1721' });
  assert.equal(p1.deduplicated, false);
  const p1Dup = await cache.put({ kind: 'finality', payload: bundle1721, aliasKey: '1721' });
  assert.equal(p1Dup.deduplicated, true);

  const hit = cache.get(p1.key);
  assert.equal(hit.historical_cached, true);
  assert.equal(hit.implies_current_head, false);

  // LRU eviction
  const p2 = await cache.put({ kind: 'finality', payload: bundle3979, aliasKey: '3979' });
  await cache.put({ kind: 'tx_evidence', payload: tx186Direct, expectedTxHash: tx186Direct.tx_hash, aliasKey: tx186Direct.tx_hash.toLowerCase() });
  assert.equal(cache.get(p1.key), null);
  assert.ok(cache.get(p2.key));

  // Snapshot export/import & corruption detection
  const snap = cache.exportSnapshot();
  const cache2 = new ProofCache();
  assert.equal((await cache2.importSnapshot(snap)).imported, 2);

  const badSnap = structuredClone(snap);
  badSnap.data.entries[0].payload_json = '{"tampered":true}';
  await assert.rejects(
    () => cache2.importSnapshot(badSnap),
    (err) => err.code === WITNESS_ERROR_CODES.CACHE_CORRUPT,
  );

  const incompatSnap = structuredClone(snap);
  incompatSnap.data.trust_anchor_genesis_sha256 = 'deadbeef';
  await assert.rejects(
    () => new ProofCache().importSnapshot(incompatSnap),
    (err) => err.code === WITNESS_ERROR_CODES.CACHE_CORRUPT || err.code === WITNESS_ERROR_CODES.CACHE_INCOMPATIBLE,
  );
});

test('V040-02: ProofIndexer persistence, resume, conflict detection, and corruption guard', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-idx-'));
  const idxPath = path.join(tmpDir, 'index.json');
  try {
    const idx = new ProofIndexer({ filePath: idxPath });

    // Refuses unverified proof
    const badBundle = structuredClone(bundle1721);
    badBundle.fork_version = '0x00019481';
    assert.throws(
      () => idx.indexFinalityBundle(badBundle),
      (err) => err.code === WITNESS_ERROR_CODES.INVALID_PROOF,
    );

    const r1 = idx.indexFinalityBundle(bundle1721);
    assert.equal(r1.status, 'indexed');
    const r1Dup = idx.indexFinalityBundle(bundle1721);
    assert.equal(r1Dup.status, 'duplicate');

    await idx.indexTransactionEvidence(tx186Direct);
    assert.equal(idx.stats().indexed_blocks, 2);
    assert.equal(idx.stats().indexed_transactions, 1);

    // Reload / resume after simulated restart
    const resumed = new ProofIndexer({ filePath: idxPath });
    assert.ok(resumed.findByExecutionBlockNumber('1721'));
    assert.ok(resumed.findByTransactionHash(tx186Direct.tx_hash));
    assert.equal(resumed.findCoveringFinality('186', 4).mode, 'direct');
    assert.equal(resumed.search({ query: '1721' }).blocks.length, 1);

    // Simulate conflicting record for same execution block #1721 (must NEVER silently overwrite)
    resumed.byExecutionBlock['1721'].finalized_beacon_root =
      '0x' + 'aa'.repeat(32);
    resumed._rebuildLookups();
    assert.throws(
      () => resumed.indexFinalityBundle(bundle1721),
      (err) => err.code === WITNESS_ERROR_CODES.INDEX_CONFLICT,
    );
    assert.equal(resumed.stats().conflicts_count, 1);

    // Corrupt index file fails closed on load
    fs.writeFileSync(idxPath, '{"broken":true}', 'utf8');
    assert.throws(
      () => new ProofIndexer({ filePath: idxPath }),
      (err) => err.code === WITNESS_ERROR_CODES.INDEX_CORRUPT,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('V040-03: Automatic Proof Discovery handles pending, unavailable, and index-first states', async () => {
  const txHash = tx186Direct.tx_hash;
  // Unmined / mempool tx -> pending
  const pendingRpc = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    json: async () => ({ jsonrpc: '2.0', id: 1, result: { hash: txHash, blockNumber: null } }),
  });
  const pendingRes = await discoverTransactionProof({
    txHash,
    rpcUrl: 'http://127.0.0.1:9999',
    beaconUrl: 'http://127.0.0.1:9998',
    fetchImpl: pendingRpc,
    maxRetries: 0,
  });
  assert.equal(pendingRes.status, 'pending');

  // Missing tx -> unavailable
  const missingRpc = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    json: async () => ({ jsonrpc: '2.0', id: 1, result: null }),
  });
  const missingRes = await discoverTransactionProof({
    txHash,
    rpcUrl: 'http://127.0.0.1:9999',
    fetchImpl: missingRpc,
    maxRetries: 0,
  });
  assert.equal(missingRes.status, 'unavailable');

  // Index-first hit returns independently verified historical package without touching RPC or Casimir!
  const idx = new ProofIndexer();
  await idx.indexTransactionEvidence(tx186Direct, { persist: false });
  const hitRes = await discoverTransactionProof({
    txHash,
    rpcUrl: 'http://127.0.0.1:9999',
    beaconUrl: null,
    indexer: idx,
    fetchImpl: async () => {
      throw new Error('RPC MUST NOT be called when verified historical evidence exists');
    },
    maxRetries: 0,
  });
  assert.equal(hitRes.status, 'discovered');
  assert.equal(hitRes.valid, true);
  assert.equal(hitRes.source, 'historical_index');
  assert.equal(hitRes.historical_cached, true);
  assert.equal(hitRes.implies_current_head, false);
});

test('V040-04: SYNTHETIC EIP-1186 state proofs verify inclusion, exclusion, storage, bytecode, and reject tampering', async () => {
  const addr = '0x2222222222222222222222222222222222222222';
  const slot0 = '0x0000000000000000000000000000000000000000000000000000000000000000';
  const slot1 = '0x0000000000000000000000000000000000000000000000000000000000000001';

  const presentPkg = await buildSyntheticStateProofFixture({
    address: addr,
    nonce: 7n,
    balance: 5000000000000000000n,
    storageEntries: { [slot0]: '0x2a', [slot1]: '0x0' },
    bytecodeHex: '0x6000600055',
    baseHeader: block1721,
    finalityBundle: bundle1721,
  });

  // Synthetic fixture alters stateRoot (which changes blockHash), so it fails finality binding against genuine 1721!
  // We test state verification explicitly by verifying the header/account/storage checks directly:
  const resAgainstGenuineAnchor = await verifyStateProofPackage(presentPkg, {
    expectedAddress: addr,
    expectedBlockNumber: '1721',
    expectedStorageSlots: { [slot0]: '0x2a', [slot1]: '0x0' },
  });
  assert.equal(resAgainstGenuineAnchor.state_scope, 'end_of_block_state');
  assert.equal(resAgainstGenuineAnchor.checks.evm_header, true);
  assert.equal(resAgainstGenuineAnchor.checks.account_proof, true);
  assert.equal(resAgainstGenuineAnchor.checks.storage_proofs, true);
  assert.equal(resAgainstGenuineAnchor.checks.bytecode_hash, true);
  assert.equal(resAgainstGenuineAnchor.checks.expected_address, true);
  // Crucially, finality ancestry MUST reject because synthetic stateRoot altered blockHash!
  assert.equal(resAgainstGenuineAnchor.checks.ancestry, false);
  assert.equal(resAgainstGenuineAnchor.valid, false);

  // Tampered balance claim fails account_proof check
  const badBalance = structuredClone(presentPkg);
  badBalance.account_proof.balance = '0x1';
  const badBalRes = await verifyStateProofPackage(badBalance, { expectedAddress: addr });
  assert.equal(badBalRes.checks.account_proof, false);
  assert.equal(badBalRes.valid, false);

  // Tampered bytecode fails bytecode_hash check
  const badCode = structuredClone(presentPkg);
  badCode.bytecode = '0x6001600055';
  const badCodeRes = await verifyStateProofPackage(badCode, { expectedAddress: addr });
  assert.equal(badCodeRes.checks.bytecode_hash, false);
  assert.equal(badCodeRes.valid, false);

  // Expected address mismatch fails closed
  const badAddrRes = await verifyStateProofPackage(presentPkg, {
    expectedAddress: '0x3333333333333333333333333333333333333333',
  });
  assert.equal(badAddrRes.checks.expected_address, false);
  assert.equal(badAddrRes.valid, false);

  // Exclusion proof for absent account
  const absentPkg = await buildSyntheticStateProofFixture({
    address: '0x9999999999999999999999999999999999999999',
    absent: true,
    baseHeader: block1721,
    finalityBundle: bundle1721,
  });
  const absRes = await verifyStateProofPackage(absentPkg, {
    expectedAddress: '0x9999999999999999999999999999999999999999',
  });
  assert.equal(absRes.checks.account_proof, true);
  assert.equal(absRes.checks.ancestry, false); // synthetic header not finalized by genuine 1721 sig
});

test('V040-05: Bounded batch verification isolates failures, respects limits and cancellation', async () => {
  const mixed = [
    { id: 'ok-fin', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
    { id: 'ok-tx', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '186' },
    { id: 'bad-fin', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '9999' },
  ];
  const res = await verifyBatch(mixed, { concurrency: 2 });
  assert.equal(res.total, 3);
  assert.equal(res.passed, 2);
  assert.equal(res.failed, 1);
  assert.equal(res.all_valid, false);
  assert.equal(res.results[0].valid, true);
  assert.equal(res.results[1].valid, true);
  assert.equal(res.results[2].valid, false);

  await assert.rejects(
    () => verifyBatch(mixed, { maxBatchSize: 2 }),
    (err) => err.code === WITNESS_ERROR_CODES.BATCH_LIMIT_EXCEEDED,
  );

  const ac = new AbortController();
  ac.abort();
  const cancelled = await verifyBatch(mixed, { signal: ac.signal });
  assert.equal(cancelled.cancelled, true);
  assert.equal(cancelled.passed, 0);
});

test('V040-06: Proof Gateway API enforces SSRF block, auth, rate limit, OpenAPI, metrics, and client verification', async () => {
  const gw = createProofGateway({
    apiKey: 'TEST_ONLY_FAKE_KEY_V040',
    rateLimitPerMin: 20,
    silent: true,
  });
  gw.indexer.indexFinalityBundle(bundle1721, { persist: false });
  await gw.indexer.indexTransactionEvidence(tx186Direct, { persist: false });

  const bound = await gw.listen(0, '127.0.0.1');
  try {
    const clientNoAuth = new WitnessGatewayClient(bound.url, { independentVerify: true });
    const health = await clientNoAuth.health();
    assert.equal(health.status, 'ok');

    // Unauthenticated call to protected endpoint -> 401
    const unauthResp = await fetch(`${bound.url}/v1/metrics`);
    assert.equal(unauthResp.status, 401);

    const client = new WitnessGatewayClient(bound.url, {
      apiKey: 'TEST_ONLY_FAKE_KEY_V040',
      independentVerify: true,
    });

    const ready = await client.ready();
    assert.equal(ready.ready, true);
    assert.equal(ready.offline_ready, true);

    const metrics = await client.metrics();
    assert.equal(metrics.indexer.indexed_blocks, 2);

    const prom = await fetch(`${bound.url}/v1/metrics?format=prometheus`, {
      headers: { 'X-Witness-API-Key': 'TEST_ONLY_FAKE_KEY_V040' },
    }).then((r) => r.text());
    assert.ok(prom.includes('witness_indexer_blocks 2'));

    const spec = await fetch(`${bound.url}/v1/openapi.json`).then((r) => r.json());
    assert.equal(spec.openapi, '3.1.0');

    // SSRF blocked when caller tries to pass arbitrary upstream URL
    const ssrfResp = await fetch(`${bound.url}/v1/tx/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Witness-API-Key': 'TEST_ONLY_FAKE_KEY_V040' },
      body: JSON.stringify({ txHash: tx186Direct.tx_hash, rpcUrl: 'http://169.254.169.254/latest/meta-data/' }),
    });
    assert.equal(ssrfResp.status, 400);
    const ssrfBody = await ssrfResp.json();
    assert.equal(ssrfBody.error, WITNESS_ERROR_CODES.SSRF_BLOCKED);

    // Checkpoint retrieval + client independent verification
    const cpRes = await client.latestCheckpoint();
    assert.equal(cpRes.historical_cached, true);
    assert.equal(cpRes.implies_current_head, false);

    // Batch verify endpoint
    const batchResp = await fetch(`${bound.url}/v1/batch/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Witness-API-Key': 'TEST_ONLY_FAKE_KEY_V040' },
      body: JSON.stringify({
        items: [
          { id: 'f1', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
          { id: 't1', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '186' },
        ],
      }),
    });
    assert.equal(batchResp.status, 200);
    const batchBody = await batchResp.json();
    assert.equal(batchBody.all_valid, true);
    assert.equal(batchBody.passed, 2);

    // Pack export endpoint
    const pack = await client.exportPack(tx186Direct, tx186Direct.tx_hash);
    assert.equal(pack.valid, true);
    assert.ok(pack.files['SHA256SUMS.txt']);
  } finally {
    await gw.close();
  }
});

test('V040-07: DRY-RUN integration examples execute cleanly offline', () => {
  for (const script of [
    'examples/integrations/wallet-verify.mjs',
    'examples/integrations/payment-backend.mjs',
    'examples/integrations/exchange-deposit.mjs',
    'examples/integrations/bridge-relayer.mjs',
  ]) {
    const out = execFileSync(process.execPath, [path.join(ROOT, script)], { encoding: 'utf8' });
    const parsed = JSON.parse(out);
    assert.ok(parsed.example.includes('DRY-RUN'));
  }
});
