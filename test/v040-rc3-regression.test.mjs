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
  buildSyntheticStateProofFixture,
  createProofGateway,
  discoverTransactionProof,
  verifyStateProofPackage,
} from '../src/index.js';
import { evaluateAssetEventPolicy } from '../examples/integrations/policy.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const tx186Direct = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const tx186Ancestry = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
const block1721 = loadJson('fixtures/evm/block_1721.json');

test('RC3-01: verifyStateProofPackage works without global Buffer (browser compatibility)', async () => {
  const addr = '0x2222222222222222222222222222222222222222';
  const slot0 = '0x0000000000000000000000000000000000000000000000000000000000000000';
  const pkg = await buildSyntheticStateProofFixture({
    address: addr,
    nonce: 4n,
    balance: 2500n,
    storageEntries: { [slot0]: '0x2a' },
    bytecodeHex: '0x6000600055',
    baseHeader: block1721,
    finalityBundle: bundle1721,
  });

  const savedBuffer = globalThis.Buffer;
  try {
    // Simulate browser environment with no Buffer global
    globalThis.Buffer = undefined;
    const res = await verifyStateProofPackage(pkg, {
      expectedAddress: addr,
      expectedBlockNumber: '1721',
      expectedStorageSlots: { [slot0]: '0x2a' },
    });
    assert.equal(res.state_scope, 'end_of_block_state');
    assert.equal(res.checks.input_limits, true);
    assert.equal(res.checks.evm_header, true);
    assert.equal(res.checks.account_proof, true);
    assert.equal(res.checks.storage_proofs, true);
    assert.equal(res.checks.bytecode_hash, true);
    // Synthetic stateRoot alters blockHash, so finality ancestry MUST reject
    assert.equal(res.checks.ancestry, false);
    assert.equal(res.valid, false);
    assert.ok(!res.errors.some((e) => e.includes('Buffer is not defined')));
  } finally {
    globalThis.Buffer = savedBuffer;
  }
});

test('RC3-02: Casimir upstream errors never leak sensitive URL paths or credentials in HTTP 202 reason', async () => {
  const secretToken = 'CASIMIR_TOP_SECRET_PATH_TOKEN_98765';
  const secretPass = 'CASIMIR_PASS_43210';

  const mockFetch = async (url, init) => {
    const u = String(url);
    // Execution RPC responds with block 186 so discovery reaches Casimir
    if (init?.method === 'POST') {
      const body = JSON.parse(init.body);
      if (body.method === 'eth_getTransactionByHash') {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          text: async () => JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { hash: tx186Direct.tx_hash, blockNumber: tx186Direct.evm_header.number } }),
        };
      }
      if (body.method === 'eth_getBlockByNumber') {
        return {
          ok: true,
          status: 200,
          headers: new Headers(),
          text: async () => JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { ...tx186Direct.evm_header, transactions: [{ hash: tx186Direct.tx_hash }] } }),
        };
      }
    }
    // Casimir throws an error containing credentials and sensitive URL path
    if (u.includes('casimir')) {
      throw new Error(`fetch failed https://admin:${secretPass}@casimir.example.local/${secretToken}/eth/v2/beacon/blocks/finalized?api_key=${secretToken}`);
    }
    throw new Error('unexpected mock call');
  };

  // Direct SDK check
  const direct = await discoverTransactionProof({
    txHash: tx186Direct.tx_hash,
    rpcUrl: 'http://127.0.0.1:18545',
    beaconUrl: `https://admin:${secretPass}@casimir.example.local/${secretToken}`,
    fetchImpl: mockFetch,
    maxRetries: 0,
  });
  assert.equal(direct.status, 'unavailable');
  assert.equal(JSON.stringify(direct).includes(secretToken), false);
  assert.equal(JSON.stringify(direct).includes(secretPass), false);

  // Gateway HTTP 202 check
  const gw = createProofGateway({
    rpcUrl: 'http://127.0.0.1:18545',
    beaconUrl: `https://admin:${secretPass}@casimir.example.local/${secretToken}`,
    fetchImpl: mockFetch,
    silent: true,
  });
  const bound = await gw.listen(0, '127.0.0.1');
  try {
    const resp = await fetch(`${bound.url}/v1/tx/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ txHash: tx186Direct.tx_hash }),
    });
    assert.equal(resp.status, 202);
    const bodyText = await resp.text();
    assert.equal(bodyText.includes(secretToken), false);
    assert.equal(bodyText.includes(secretPass), false);
    assert.equal(bodyText.includes('casimir.example.local'), false);
  } finally {
    await gw.close();
  }
});

test('RC3-03: Gateway listen() enforces non-loopback bind guard even when constructor defaulted to loopback', async () => {
  const gw = createProofGateway({ silent: true }); // defaults to 127.0.0.1
  await assert.rejects(
    () => gw.listen(0, '0.0.0.0'),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );
  await assert.rejects(
    () => gw.listen(0, '::'),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );
  await assert.rejects(
    () => gw.listen(0, '192.0.2.1'),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );
  assert.equal(gw.server.listening, false);

  // Whitespace-only API key does not satisfy non-loopback guard
  assert.throws(
    () => createProofGateway({ host: '0.0.0.0', allowNonLoopback: true, apiKey: '   ', silent: true }),
    (err) => err.code === WITNESS_ERROR_CODES.INVALID_INPUT,
  );
});

test('RC3-04: ProofIndexer.revalidateTransactionLocations rejects tampered tx_index, execution_succeeded, and ancestry_length even with recomputed checksum', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-idx-rc3-'));
  const idxPath = path.join(tmpDir, 'index.json');
  try {
    const idx = new ProofIndexer({ filePath: idxPath });
    await idx.indexTransactionEvidence(tx186Direct);
    const txKey = tx186Direct.tx_hash.toLowerCase();

    for (const [field, badValue] of [
      ['tx_index', 999],
      ['execution_succeeded', false],
      ['ancestry_length', 42],
      ['finality_mode', 'descendant_ancestry'],
    ]) {
      const saved = fs.readFileSync(idxPath, 'utf8');
      const raw = JSON.parse(saved);
      raw.data.tx_locations[txKey][field] = badValue;
      raw.checksum_sha256 = sha256Hex(JSON.stringify(raw.data));
      fs.writeFileSync(idxPath, JSON.stringify(raw), 'utf8');

      const reloaded = new ProofIndexer({ filePath: idxPath });
      await assert.rejects(
        () => reloaded.revalidateTransactionLocations(),
        (err) => err.code === WITNESS_ERROR_CODES.INDEX_CORRUPT && err.message.includes(field),
      );
      fs.writeFileSync(idxPath, saved, 'utf8');
    }

    // Untampered index revalidates cleanly and reconstructs authenticated fields
    const okReloaded = new ProofIndexer({ filePath: idxPath });
    const rv = await okReloaded.revalidateTransactionLocations();
    assert.equal(rv.verified, 1);
    const loc = okReloaded.findByTransactionHash(txKey);
    assert.equal(loc.verified_location, true);
    assert.equal(loc.trust_status, 'verified');
    assert.equal(loc.tx_index, tx186Direct.tx_index);
    assert.equal(loc.ancestry_length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RC3-05: evaluateAssetEventPolicy fails closed on empty/incomplete/malformed policy and enforces replay protection', () => {
  const txHash = '0x' + 'ab'.repeat(32);
  const contract = '0x1111111111111111111111111111111111111111';
  const topic0 = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  const senderTopic = '0x' + '0'.repeat(24) + '2222222222222222222222222222222222222222';
  const recipientTopic = '0x' + '0'.repeat(24) + '3333333333333333333333333333333333333333';
  const amountData = '0x' + (1000n).toString(16).padStart(64, '0');

  const validVer = {
    valid: true,
    status: 'verified_finalized_transaction',
    verified_transaction_hash: txHash,
    execution_succeeded: true,
    verified_receipt: {
      logs: [{ address: contract, topics: [topic0, senderTopic, recipientTopic], data: amountData }],
    },
  };

  const validPolicy = {
    expectedTxHash: txHash,
    expectedAssetContract: contract,
    expectedEventTopic0: topic0,
    expectedRecipientTopic: recipientTopic,
    expectedAmountWei: '500',
  };

  // Empty policy MUST fail closed
  const emptyRes = evaluateAssetEventPolicy({ verification: validVer, policy: {} });
  assert.equal(emptyRes.authorized, false);
  assert.equal(emptyRes.reasons.length, 5);

  // Missing any single mandatory field MUST fail closed
  for (const field of Object.keys(validPolicy)) {
    const partial = { ...validPolicy };
    delete partial[field];
    const r = evaluateAssetEventPolicy({ verification: validVer, policy: partial });
    assert.equal(r.authorized, false, `Missing ${field} must be rejected`);
  }

  // Malformed amount (zero / negative / hex) MUST fail closed
  for (const badAmt of ['0', '-5', '0x10', 0n, 100]) {
    const r = evaluateAssetEventPolicy({ verification: validVer, policy: { ...validPolicy, expectedAmountWei: badAmt } });
    assert.equal(r.authorized, false);
  }

  // Reverted execution MUST fail closed
  const revertedRes = evaluateAssetEventPolicy({
    verification: { ...validVer, execution_succeeded: false },
    policy: validPolicy,
  });
  assert.equal(revertedRes.authorized, false);

  // Positive authorization works once, then replay is rejected
  const seen = new Set();
  const okRes = evaluateAssetEventPolicy({ verification: validVer, policy: validPolicy, seenDeposits: seen });
  assert.equal(okRes.authorized, true);
  const replayRes = evaluateAssetEventPolicy({ verification: validVer, policy: validPolicy, seenDeposits: seen });
  assert.equal(replayRes.authorized, false);
  assert.ok(replayRes.reasons.includes('duplicate_replay_detected'));
});

test('RC3-06: Gateway explicit CORS allowlist sets Vary: Origin and returns CORS on HTTP 401', async () => {
  const allowedOrigin = 'http://127.0.0.1:4173';
  const gw = createProofGateway({
    apiKey: 'TEST_ONLY_KEY_RC3',
    allowedOrigins: [allowedOrigin],
    silent: true,
  });
  const bound = await gw.listen(0, '127.0.0.1');
  try {
    // Allowlisted origin receives CORS headers even on 401
    const unauthAllowed = await fetch(`${bound.url}/v1/metrics`, {
      headers: { Origin: allowedOrigin },
    });
    assert.equal(unauthAllowed.status, 401);
    assert.equal(unauthAllowed.headers.get('access-control-allow-origin'), allowedOrigin);
    assert.equal(unauthAllowed.headers.get('vary'), 'Origin');

    // Disallowed origin does NOT receive access-control-allow-origin
    const unauthEvil = await fetch(`${bound.url}/v1/metrics`, {
      headers: { Origin: 'https://evil.example' },
    });
    assert.equal(unauthEvil.status, 401);
    assert.equal(unauthEvil.headers.get('access-control-allow-origin'), null);
    assert.equal(unauthEvil.headers.get('vary'), 'Origin');

    // Preflight OPTIONS from allowed origin succeeds
    const preflight = await fetch(`${bound.url}/v1/metrics`, {
      method: 'OPTIONS',
      headers: { Origin: allowedOrigin },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), allowedOrigin);
  } finally {
    await gw.close();
  }
});

test('RC3-07: Discovery retrieves genuine cached & persisted tx evidence without RPC, and rejects corrupted/wrong hashes', async () => {
  // 1. Positive historical ProofCache hit WITHOUT RPC
  const cache = new ProofCache();
  await cache.put({
    kind: 'tx_evidence',
    payload: tx186Direct,
    expectedTxHash: tx186Direct.tx_hash,
    aliasKey: tx186Direct.tx_hash.toLowerCase(),
  });
  const cacheHit = await discoverTransactionProof({
    txHash: tx186Direct.tx_hash,
    rpcUrl: null,
    beaconUrl: null,
    cache,
  });
  assert.equal(cacheHit.status, 'discovered');
  assert.equal(cacheHit.valid, true);
  assert.equal(cacheHit.source, 'historical_cache');
  assert.equal(cacheHit.historical_cached, true);
  assert.equal(cacheHit.implies_current_head, false);
  assert.equal(cacheHit.verification.verified_block_number, '186');

  // 2. Wrong expectedBlockNumber against cached genuine evidence fails closed
  const wrongBlock = await discoverTransactionProof({
    txHash: tx186Direct.tx_hash,
    rpcUrl: null,
    beaconUrl: null,
    cache,
    expectedBlockNumber: '999',
  });
  assert.equal(wrongBlock.status, 'invalid');
  assert.equal(wrongBlock.valid, false);
  assert.equal(wrongBlock.package, null);

  // 3. Corrupted cache entry fails closed without returning tampered package
  const badCache = new ProofCache();
  const stored = await badCache.put({
    kind: 'tx_evidence',
    payload: tx186Direct,
    expectedTxHash: tx186Direct.tx_hash,
    aliasKey: tx186Direct.tx_hash.toLowerCase(),
  });
  badCache.entries.get(stored.key).payload_json = '{"corrupted":true}';
  const corruptHit = await discoverTransactionProof({
    txHash: tx186Direct.tx_hash,
    rpcUrl: null,
    beaconUrl: null,
    cache: badCache,
  });
  assert.equal(corruptHit.status, 'invalid');
  assert.equal(corruptHit.valid, false);
  assert.equal(corruptHit.package, null);

  // 4. Positive persisted ProofIndexer retrieval WITHOUT RPC (genuine ancestry proof)
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-disc-rc3-'));
  const idxPath = path.join(tmpDir, 'index.json');
  try {
    const idx = new ProofIndexer({ filePath: idxPath });
    await idx.indexTransactionEvidence(tx186Ancestry);

    const resumed = new ProofIndexer({ filePath: idxPath });
    const idxHit = await discoverTransactionProof({
      txHash: tx186Ancestry.tx_hash,
      rpcUrl: null,
      beaconUrl: null,
      indexer: resumed,
    });
    assert.equal(idxHit.status, 'discovered');
    assert.equal(idxHit.valid, true);
    assert.equal(idxHit.source, 'historical_index');
    assert.equal(idxHit.finality_mode, 'descendant_ancestry');
    assert.equal(idxHit.historical_cached, true);
    assert.equal(idxHit.implies_current_head, false);

    // 5. Wrong transaction hash lookup returns unavailable
    const wrongTx = await discoverTransactionProof({
      txHash: '0x' + 'de'.repeat(32),
      rpcUrl: null,
      beaconUrl: null,
      indexer: resumed,
    });
    assert.equal(wrongTx.status, 'unavailable');
    assert.equal(wrongTx.package, null);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('RC3-08: src/index.d.ts declares all v0.4.0-rc.3 public runtime exports', () => {
  const dts = fs.readFileSync(path.join(ROOT, 'src/index.d.ts'), 'utf8');
  for (const sym of [
    'WITNESS_ERROR_CODES',
    'WitnessError',
    'ProofCache',
    'computeCacheKey',
    'ProofIndexer',
    'discoverTransactionProof',
    'verifyStateProofPackage',
    'buildSyntheticStateProofFixture',
    'verifyBatch',
    'createProofGateway',
    'WitnessGatewayClient',
    'CACHE_SCHEMA_VERSION',
    'INDEX_SCHEMA_VERSION',
    'STATE_PROOF_VERSION',
    'GATEWAY_VERSION',
  ]) {
    assert.ok(dts.includes(sym), `Missing declaration for ${sym} in src/index.d.ts`);
  }
});
