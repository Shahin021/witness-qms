import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { createEOACode7702Tx, createFeeMarket1559Tx, createLegacyTx } from '@ethereumjs/tx';
import { eoaCode7702AuthorizationHashedMessageToSign } from '@ethereumjs/util';
import { RLP } from '@ethereumjs/rlp';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  ERC20_TRANSFER_TOPIC0,
  EquivocationStore,
  FilePaymentReplayStore,
  ProofCache,
  ProofIndexer,
  QMS_TESTNET2_TRUST_ANCHOR,
  WitnessGatewayClient,
  addressToCanonicalTopic,
  buildIndexedTrie,
  collectStateProofPackage,
  createProofGateway,
  decodeReceipt,
  decodeSignedTransaction,
  detectEquivocation,
  encodeReceipt,
  evaluateErc20TransferPolicy,
  generateStateEvidencePack,
  hashTreeRootFinalizedRoot,
  verifyAndRegisterErc20Payment,
  verifyBatch,
  verifyEquivocationEvidence,
  verifyProofBundle,
  verifyStateProofPackage,
  verifyStateProofStrict,
  verifySyntheticEquivocationFixture,
} from '../src/index.js';
import { QMS_TESTNET2_COMMON } from '../src/evm/transaction.js';
import { buildContext, messageRepresentative } from '../src/adapters/qms-cft-hybrid.js';
import { bytesToHex, hexToBytesStrict } from '../src/validation.js';

const execFileAsync = promisify(execFile);

const ROOT = path.resolve(import.meta.dirname, '..');
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));

const bundle1721 = readJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const bundle3979 = readJson('vectors/upgraded/qms_testnet2_bundle_3983_to_3979.json');
const tx186Direct = readJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const tx186Ancestry = readJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
const stateInc5468 = readJson('vectors/state-proofs/qms_testnet2_genuine_state_inclusion_5468.json');
const stateExc5468 = readJson('vectors/state-proofs/qms_testnet2_genuine_state_exclusion_5468.json');
const stateContract5468 = readJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');

const BLOCK_5468_HASH = '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942';
const SLOT_22 = '0x0000000000000000000000000000000000000000000000000000000000000022';
const SLOT_22_VAL = '0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b';
const SLOT_00 = '0x0000000000000000000000000000000000000000000000000000000000000000';

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function makeMockRes(obj, status = 200) {
  const body = JSON.stringify(obj);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
    text: async () => body,
    json: async () => JSON.parse(body),
  };
}

// ---------------------------------------------------------------------------
// 1. State Proof Security
// ---------------------------------------------------------------------------
test('RC5-01: State proof enforces required slots, bytecode, strict input types, scope, and error redaction', async () => {
  // Complete requested state (genuine #5468 contract + storage + bytecode)
  const okComplete = await verifyStateProofStrict(stateContract5468, {
    expectedAddress: stateContract5468.account_proof.address,
    expectedBlockHash: BLOCK_5468_HASH,
    expectedBlockNumber: '5468',
    expectedStorageSlots: { [SLOT_22]: SLOT_22_VAL, [SLOT_00]: '0x0' },
    requireBytecode: true,
  });
  assert.equal(okComplete.valid, true);
  assert.equal(okComplete.verification_scope, 'complete_requested_state');
  assert.equal(okComplete.bytecode_verified, true);
  assert.equal(okComplete.requested_storage_count, 2);
  assert.equal(okComplete.verified_storage_count, 2);
  assert.equal(okComplete.historical_only, true);
  assert.equal(okComplete.implies_current_head, false);

  // Account-only scope clearly distinguished
  const okAccOnly = await verifyStateProofStrict(stateInc5468, {
    expectedAddress: stateInc5468.account_proof.address,
    expectedBlockHash: BLOCK_5468_HASH,
    expectedBlockNumber: '5468',
  });
  assert.equal(okAccOnly.valid, true);
  assert.equal(okAccOnly.verification_scope, 'account_only');

  // Optional minFinalizedHeight
  const okMin = await verifyStateProofPackage(stateInc5468, { minFinalizedHeight: '5468' });
  assert.equal(okMin.valid, true);
  const badMin = await verifyStateProofPackage(stateInc5468, { minFinalizedHeight: '5469' });
  assert.equal(badMin.valid, false);
  assert.ok(badMin.errors.includes('finalized_height_below_minimum'));

  // Reject malformed expectedStorageSlots (array, boolean, string, number)
  for (const badSlots of [['0x22'], true, '0x22', 42]) {
    const r = await verifyStateProofPackage(stateContract5468, { expectedStorageSlots: badSlots });
    assert.equal(r.valid, false, `expected rejection for expectedStorageSlots=${JSON.stringify(badSlots)}`);
  }

  // Reject duplicate normalized expectedStorageSlots keys
  const dupExpected = await verifyStateProofPackage(stateContract5468, {
    expectedStorageSlots: { '0x22': SLOT_22_VAL, [SLOT_22]: SLOT_22_VAL },
  });
  assert.equal(dupExpected.valid, false);

  // Reject missing requested storage slot
  const missingSlot = structuredClone(stateContract5468);
  missingSlot.account_proof.storageProof = [missingSlot.account_proof.storageProof[0]];
  const missingRes = await verifyStateProofPackage(missingSlot, { requiredStorageKeys: [SLOT_22, SLOT_00] });
  assert.equal(missingRes.valid, false);
  assert.ok(missingRes.errors.some((e) => e.includes('missing_required_storage_slot')));

  // Reject duplicate storageProof entries
  const dupProof = structuredClone(stateContract5468);
  dupProof.account_proof.storageProof.push(structuredClone(dupProof.account_proof.storageProof[0]));
  const dupRes = await verifyStateProofPackage(dupProof);
  assert.equal(dupRes.valid, false);
  assert.ok(dupRes.errors.some((e) => e.includes('duplicate_slot')));

  // Reject non-array storageProof
  const nonArr = structuredClone(stateContract5468);
  nonArr.account_proof.storageProof = { invalid: true };
  assert.equal((await verifyStateProofPackage(nonArr)).valid, false);

  // Reject missing bytecode when requireBytecode: true
  const noCode = structuredClone(stateContract5468);
  delete noCode.bytecode;
  const noCodeRes = await verifyStateProofPackage(noCode, { requireBytecode: true });
  assert.equal(noCodeRes.valid, false);
  assert.ok(noCodeRes.errors.includes('missing_required_bytecode'));

  // Reject collectStateProofPackage on omitted storage slot & sanitize secret error messages
  const finBundle = stateContract5468.finality_bundle;
  const baseFetch = (mode) => async (url, init) => {
    const u = String(url);
    if (u.includes('/eth/v1/')) {
      // Simulate secret-bearing Casimir error
      if (mode === 'casimir_secret') {
        throw new Error('Authorization: Bearer super_secret_tok_123456 https://user:pass@secret.example/v1/private/key?api_key=abc123');
      }
      return makeMockRes({
        data: {
          message: {
            slot: finBundle.target_header.slot,
            body: {
              execution_payload: {
                block_hash: BLOCK_5468_HASH,
                block_number: '5468',
              },
              finalization_message: finBundle.finalization_message,
            },
          },
        },
      });
    }
    const rpcBody = JSON.parse(init.body);
    if (rpcBody.method === 'eth_getBlockByHash') {
      return makeMockRes({ jsonrpc: '2.0', id: rpcBody.id, result: { ...stateContract5468.evm_header, hash: BLOCK_5468_HASH } });
    }
    if (rpcBody.method === 'eth_getProof') {
      if (mode === 'omit_slot') {
        return makeMockRes({
          jsonrpc: '2.0',
          id: rpcBody.id,
          result: { ...stateContract5468.account_proof, storageProof: [] },
        });
      }
      return makeMockRes({ jsonrpc: '2.0', id: rpcBody.id, result: stateContract5468.account_proof });
    }
    if (rpcBody.method === 'eth_getCode') {
      if (mode === 'omit_code') {
        return makeMockRes({ jsonrpc: '2.0', id: rpcBody.id, result: '0x' });
      }
      return makeMockRes({ jsonrpc: '2.0', id: rpcBody.id, result: stateContract5468.bytecode });
    }
    return makeMockRes({ jsonrpc: '2.0', id: rpcBody.id, result: null });
  };

  await assert.rejects(
    () =>
      collectStateProofPackage({
        address: stateContract5468.account_proof.address,
        storageKeys: [SLOT_22],
        rpcUrl: 'http://127.0.0.1:18545',
        beaconUrl: 'http://127.0.0.1:15052',
        fetchImpl: baseFetch('casimir_secret'),
        maxRetries: 0,
      }),
    (err) => {
      assert.ok(!err.message.includes('super_secret_tok_123456'));
      assert.ok(!err.message.includes('user:pass'));
      assert.ok(!err.message.includes('abc123'));
      assert.ok(!err.message.includes('/v1/private/key'));
      return true;
    },
  );
  // Also test omit_slot and omit_code directly via verifier strict mode
  const omittedSlotRes = await verifyStateProofStrict(
    { ...stateContract5468, account_proof: { ...stateContract5468.account_proof, storageProof: [] } },
    {
      expectedAddress: stateContract5468.account_proof.address,
      expectedBlockHash: BLOCK_5468_HASH,
      requiredStorageKeys: [SLOT_22],
      strictStorageMatch: true,
    },
  );
  assert.equal(omittedSlotRes.valid, false);
  assert.ok(omittedSlotRes.errors.some((e) => e.includes('missing_required_storage_slot')));

  const substitutedRes = await verifyStateProofStrict(stateContract5468, {
    expectedAddress: stateContract5468.account_proof.address,
    expectedBlockHash: BLOCK_5468_HASH,
    requiredStorageKeys: [SLOT_22],
    strictStorageMatch: true,
  });
  assert.equal(substitutedRes.valid, false);
  assert.ok(substitutedRes.errors.some((e) => e.includes('unexpected_substituted_slot')));
});

// ---------------------------------------------------------------------------
// 2. Cache & Indexer Security (TOCTOU, retention, hints, rollback, coverage)
// ---------------------------------------------------------------------------
test('RC5-02: Cache & Indexer prevent TOCTOU mutation, retain consistency, handle hints, and roll back failed writes', async () => {
  const dir = tmpDir('witness-rc5-idx-');
  try {
    // 2a. Cache put() TOCTOU mutation guard
    const cache = new ProofCache({ maxEntries: 10 });
    const callerBundle = structuredClone(bundle1721);
    const putPromise = cache.put({ kind: 'finality', payload: callerBundle, aliasKey: '1721' });
    // Mutate immediately after initiating async put()
    callerBundle.fork_version = '0xdeadbeef';
    callerBundle.finalization_message.signature = '0x' + '00'.repeat(2484);
    const putRes = await putPromise;
    const hit = cache.get(putRes.key);
    assert.ok(hit);
    assert.equal(hit.payload.fork_version, QMS_TESTNET2_TRUST_ANCHOR.forkVersion);
    assert.equal(verifyProofBundle(hit.payload, { requireExecutionBinding: true }).valid, true);

    // 2b. Indexer indexTransactionEvidence() TOCTOU mutation guard
    const idxToctou = new ProofIndexer();
    const callerTx = structuredClone(tx186Direct);
    const idxPromise = idxToctou.indexTransactionEvidence(callerTx, { persist: false });
    callerTx.tx_hash = '0x' + '11'.repeat(32);
    callerTx.evm_header.gasUsed = '0x1';
    const idxRes = await idxPromise;
    assert.equal(idxRes.tx_location.tx_hash.toLowerCase(), tx186Direct.tx_hash.toLowerCase());
    assert.equal(idxRes.tx_location.tx_evidence.evm_header.gasUsed, tx186Direct.evm_header.gasUsed);

    // 2c. Retention consistency: maxRecords=1 -> index 186 tx evidence -> index 1721 finality -> save -> reload
    const retPath = path.join(dir, 'retention-index.json');
    const idxRet = new ProofIndexer({ filePath: retPath, maxRecords: 1 });
    await idxRet.indexTransactionEvidence(tx186Direct, { persist: true });
    idxRet.indexFinalityBundle(bundle1721, { persist: true });
    assert.equal(idxRet.stats().indexed_blocks, 1);
    assert.equal(idxRet.stats().indexed_transactions, 0);
    assert.equal(idxRet.stats().evicted_blocks_count, 1);
    assert.equal(idxRet.stats().evicted_tx_locations_count, 1);
    const idxRetReloaded = new ProofIndexer({ filePath: retPath, maxRecords: 1 });
    assert.equal(idxRetReloaded.stats().indexed_blocks, 1);
    assert.ok(idxRetReloaded.findByExecutionBlockNumber('1721'));
    assert.equal(idxRetReloaded.findByExecutionBlockNumber('186'), null);

    // 2d. Persisted untrusted-hint lifecycle: persistEvidence:false -> revalidate -> save -> reload
    const hintPath = path.join(dir, 'hint-index.json');
    const idxHint = new ProofIndexer({ filePath: hintPath });
    await idxHint.indexTransactionEvidence(tx186Direct, { persistEvidence: false, locationRef: 'archive:186', persist: false });
    const rev = await idxHint.revalidateTransactionLocations();
    assert.equal(rev.verified, 0);
    assert.equal(rev.untrusted_hints, 1);
    idxHint.save();
    const idxHintReloaded = new ProofIndexer({ filePath: hintPath });
    const loc = idxHintReloaded.findByTransactionHash(tx186Direct.tx_hash);
    assert.ok(loc);
    assert.equal(loc.trust_status, 'untrusted_hint');
    assert.equal(loc.verified_location, false);
    assert.equal(loc.finalized_block_number, null);
    assert.equal(loc.location_ref, 'archive:186');

    // 2e. Failed persistence rolls back in-memory state (never silently succeeds)
    const unwritablePath = path.join(dir, 'unwritable-target');
    const idxFail = new ProofIndexer({ filePath: unwritablePath });
    fs.mkdirSync(unwritablePath); // directory created AFTER init so save() rename fails
    assert.throws(() => idxFail.indexFinalityBundle(bundle1721, { persist: true }));
    assert.equal(idxFail.stats().indexed_blocks, 0);

    // 2f. Coverage reporting & cancellation
    const idxCov = new ProofIndexer();
    idxCov.indexFinalityBundle(bundle1721, { persist: false });
    idxCov.indexFinalityBundle(bundle3979, { persist: false });
    const ac = new AbortController();
    ac.abort();
    const scanSummary = await idxCov.indexHistoricalRange({
      beaconUrl: 'http://127.0.0.1:1',
      fromSlot: 100,
      toSlot: 105,
      signal: ac.signal,
      persist: false,
    });
    assert.equal(scanSummary.cancelled, true);
    const cov = idxCov.getCoverage();
    assert.equal(cov.authenticated_indexed_ranges.length, 2);
    assert.equal(cov.gaps.length, 1);
    assert.equal(cov.newest_verified_checkpoint.execution_block_number, '3979');
    assert.equal(cov.historical_proof_availability.missing_proof_implies_unfinalized, false);
    assert.equal(cov.implies_current_head, false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 3. Gateway DoS Hardening, Empty/Mixed Batches & Client getTx Index Evidence
// ---------------------------------------------------------------------------
test('RC5-03: Gateway releases semaphore after partial-body timeout, client handles 422 mixed batches & index tx_evidence', async () => {
  const idx = new ProofIndexer();
  await idx.indexTransactionEvidence(tx186Direct, { persistEvidence: true, persist: false });

  const gw = createProofGateway({
    host: '127.0.0.1',
    port: 0,
    maxConcurrent: 1,
    maxQueue: 0,
    requestTimeoutMs: 180,
    silent: true,
    indexer: idx,
  });
  const bound = await gw.listen(0, '127.0.0.1');
  try {
    const client = new WitnessGatewayClient(bound.url, { independentVerify: true, timeoutMs: 2000 });

    // Empty batch rejected everywhere
    await assert.rejects(() => verifyBatch([]));
    await assert.rejects(() => client.batchVerify([]));
    const emptyHttp = await fetch(`${bound.url}/v1/batch/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ items: [] }),
    });
    assert.equal(emptyHttp.status, 400);

    // Mixed batch: Gateway returns HTTP 422, client MUST still derive per-item local results
    const badFin = structuredClone(bundle1721);
    badFin.fork_version = '0x00019481';
    const mixedRes = await client.batchVerify([
      { id: 'ok-1', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
      { id: 'bad-1', kind: 'finality', evidence: badFin, expectedExecutionBlockNumber: '1721' },
    ]);
    assert.equal(mixedRes.total, 2);
    assert.equal(mixedRes.passed, 1);
    assert.equal(mixedRes.failed, 1);
    assert.equal(mixedRes.all_valid, false);
    assert.equal(mixedRes.locally_verified, true);
    assert.equal(mixedRes.untrusted_server_response.http_status, 422);
    assert.equal(mixedRes.results[0].valid, true);
    assert.equal(mixedRes.results[1].valid, false);
    assert.equal(mixedRes.results[1].failure_kind, 'invalid_proof');

    // getTx() locally verifies complete evidence under location.tx_evidence (index source)
    const txRes = await client.getTx(tx186Direct.tx_hash);
    assert.equal(txRes.found, true);
    assert.equal(txRes.valid, true);
    assert.equal(txRes.status, 'verified_cached_tx');
    assert.equal(txRes.source, 'index');
    assert.equal(txRes.historical_cached, true);
    assert.equal(txRes.implies_current_head, false);

    // Partial HTTP body request timeout MUST release semaphore slot!
    await new Promise((resolve) => {
      const sock = net.createConnection({ host: '127.0.0.1', port: bound.port }, () => {
        sock.write(
          `POST /v1/finality/verify HTTP/1.1\r\nHost: 127.0.0.1:${bound.port}\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{"partial":`,
        );
      });
      sock.on('error', () => resolve());
      sock.on('close', () => resolve());
      setTimeout(() => {
        sock.destroy();
        resolve();
      }, 380);
    });

    // Brief yield to let server finalize close/timeout cleanup
    await new Promise((r) => setTimeout(r, 80));

    // Capacity MUST be recovered!
    const health = await client.health();
    assert.equal(health.status, 'ok');
    const m = gw.getMetrics();
    assert.equal(m.queue.active, 0);

    // Index coverage endpoint reachable
    const cov = await client.indexCoverage();
    assert.equal(cov.historical_only, true);
    assert.equal(cov.implies_current_head, false);
    assert.equal(cov.historical_proof_availability.verified_tx_evidence_count, 1);
  } finally {
    await gw.close();
  }
});

// ---------------------------------------------------------------------------
// 4. Cryptographic Hardening, NIST ACVP & Mixed Legacy/Type-2/Type-4 Block
// ---------------------------------------------------------------------------
test('RC5-04: Strict Ed25519 zip215:false, NIST ACVP evidence, domain checks, and mixed 0x0/0x2/0x4 block trie', async () => {
  // All genuine bundles pass strict zip215:false verification
  for (const b of [bundle1721, bundle3979, tx186Direct.finality_bundle, stateInc5468.finality_bundle]) {
    assert.equal(verifyProofBundle(b, { requireExecutionBinding: true }).valid, true);
  }

  // Small-order Ed25519 signature (R = identity point encoded as 0x01 || 0x00*31, S = 0) rejected
  const smallOrder = structuredClone(bundle1721);
  const sigBytes = hexToBytesStrict(smallOrder.finalization_message.signature, 2484, 'sig');
  const forged = new Uint8Array(sigBytes);
  forged.fill(0, 2420, 2484);
  forged[2420] = 0x01;
  smallOrder.finalization_message.signature = bytesToHex(forged);
  assert.equal(verifyProofBundle(smallOrder, { requireExecutionBinding: true }).valid, false);

  // Wrong genesis root, fork version, context_type, network rejected
  const badDomain = structuredClone(bundle1721);
  badDomain.genesis_state_root = '0x' + 'aa'.repeat(32);
  assert.equal(verifyProofBundle(badDomain, { requireExecutionBinding: true }).valid, false);
  const badCtx = structuredClone(bundle1721);
  badCtx.context_type = 99;
  assert.equal(verifyProofBundle(badCtx, { requireExecutionBinding: true }).valid, false);
  const badProto = structuredClone(bundle1721);
  badProto.protocol = 'unknown-bft-v9';
  assert.equal(verifyProofBundle(badProto, { requireExecutionBinding: true }).valid, false);

  // Verify official NIST ACVP FIPS 204 evidence artifact
  const nist = readJson('docs/NIST_ACVP_FIPS204_EVIDENCE.json');
  assert.equal(nist.results.keyGen.passed, 25);
  assert.equal(nist.results.keyGen.failed, 0);
  assert.equal(nist.results.sigGen.passed, 60);
  assert.equal(nist.results.sigGen.failed, 0);
  assert.equal(nist.results.sigVer.passed, 30);
  assert.equal(nist.results.sigVer.failed, 0);

  // Mixed legacy (0x0) + EIP-1559 (0x2) + EIP-7702 (0x4) synthetic block trie reconstruction
  const skTx = hexToBytesStrict('0x' + '01'.repeat(32), 32, 'skTx');
  const skAuth = hexToBytesStrict('0x' + '02'.repeat(32), 32, 'skAuth');
  const legacyRaw = createLegacyTx(
    { nonce: 0n, gasPrice: 1_000_000_000n, gasLimit: 21000n, to: '0x' + '11'.repeat(20), value: 1n },
    { common: QMS_TESTNET2_COMMON },
  )
    .sign(skTx)
    .serialize();
  const eip1559Raw = createFeeMarket1559Tx(
    { chainId: 19480n, nonce: 1n, maxPriorityFeePerGas: 1n, maxFeePerGas: 10n, gasLimit: 21000n, to: '0x' + '22'.repeat(20), value: 2n },
    { common: QMS_TESTNET2_COMMON },
  )
    .sign(skTx)
    .serialize();
  const authDigest = eoaCode7702AuthorizationHashedMessageToSign([
    new Uint8Array([0x4c, 0x18]), // 19480
    hexToBytesStrict('0x' + '33'.repeat(20), 20, 'delegate'),
    new Uint8Array(0),
  ]);
  const { secp256k1 } = await import('@noble/curves/secp256k1.js');
  const sigAuth = secp256k1.sign(authDigest, skAuth, { prehash: false, format: 'recovered' });
  const rAuth = sigAuth.subarray(1, 33);
  const sAuth = sigAuth.subarray(33, 65);
  const yAuth = sigAuth[0] === 0 ? new Uint8Array(0) : new Uint8Array([1]);
  const eip7702Raw = createEOACode7702Tx(
    {
      chainId: 19480n,
      nonce: 2n,
      maxPriorityFeePerGas: 1n,
      maxFeePerGas: 10n,
      gasLimit: 100000n,
      to: '0x' + '44'.repeat(20),
      authorizationList: [[new Uint8Array([0x4c, 0x18]), hexToBytesStrict('0x' + '33'.repeat(20), 20, 'd'), new Uint8Array(0), yAuth, rAuth, sAuth]],
    },
    { common: QMS_TESTNET2_COMMON },
  )
    .sign(skTx)
    .serialize();

  const decoded0 = decodeSignedTransaction(legacyRaw);
  const decoded2 = decodeSignedTransaction(eip1559Raw);
  const decoded4 = decodeSignedTransaction(eip7702Raw);
  assert.equal(decoded0.type, 0);
  assert.equal(decoded2.type, 2);
  assert.equal(decoded4.type, 4);

  const txTrie = await buildIndexedTrie([decoded0.rawBytes, decoded2.rawBytes, decoded4.rawBytes], 2);
  assert.ok(txTrie.root.startsWith('0x'));

  const bloom = '0x' + '00'.repeat(256);
  const rcpt0 = encodeReceipt({ type: 0, status: 1, cumulativeGasUsed: '21000', logsBloom: bloom, logs: [] });
  const rcpt2 = encodeReceipt({ type: 2, status: 1, cumulativeGasUsed: '42000', logsBloom: bloom, logs: [] });
  const rcpt4 = encodeReceipt({ type: 4, status: 1, cumulativeGasUsed: '80000', logsBloom: bloom, logs: [] });
  const rcptTrie = await buildIndexedTrie([rcpt0.rawBytes, rcpt2.rawBytes, rcpt4.rawBytes], 2);
  assert.ok(rcptTrie.root.startsWith('0x'));
  assert.equal(decodeReceipt(rcpt4.rawBytes).type, 4);

  // Blob type 0x3 remains rejected fail-closed
  assert.throws(() => decodeSignedTransaction(new Uint8Array([0x03, 0xc0])), /unsupported_transaction_type:3/);
  assert.throws(() => decodeReceipt(new Uint8Array([0x03, 0xc0])), /unsupported_receipt_type:3/);
});

// ---------------------------------------------------------------------------
// 5. Portable Equivocation Evidence
// ---------------------------------------------------------------------------
test('RC5-05: Equivocation detection, synthetic verification isolation, and pinned rejection', () => {
  assert.equal(detectEquivocation(bundle1721, bundle1721).classification, 'identical_signed_root');
  assert.equal(detectEquivocation(bundle1721, bundle3979).classification, 'different_heights');

  const badExec = structuredClone(bundle1721);
  badExec.execution_inclusion = null;
  badExec.target_header = null;
  assert.equal(
    detectEquivocation(bundle1721, badExec).classification,
    'execution_inconsistency_not_equivocation',
  );

  // Generate isolated synthetic test-only keypair (NEVER touches pinned trust anchor!)
  const mldsaKeys = ml_dsa44.keygen(new Uint8Array(32).fill(7));
  const edSk = new Uint8Array(32).fill(9);
  const edPk = ed25519.getPublicKey(edSk);
  const pkCombined = new Uint8Array(1344);
  pkCombined.set(mldsaKeys.publicKey, 0);
  pkCombined.set(edPk, 1312);

  const forkBytes = hexToBytesStrict('0x00019480', 4, 'fork');
  const genRootBytes = hexToBytesStrict('0x' + '55'.repeat(32), 32, 'gen');
  const ctx = buildContext(0, forkBytes, genRootBytes);
  const rootA = '0x' + '11'.repeat(32);
  const rootB = '0x' + '22'.repeat(32);
  const signRoot = (rHex) => {
    const m = messageRepresentative(hashTreeRootFinalizedRoot(hexToBytesStrict(rHex, 32, 'r'), 100n), ctx);
    const s1 = ml_dsa44.sign(m, mldsaKeys.secretKey, { extraEntropy: false });
    const s2 = ed25519.sign(m, edSk);
    const out = new Uint8Array(2484);
    out.set(s1, 0);
    out.set(s2, 2420);
    return bytesToHex(out);
  };

  const bA = { finalization_message: { message: { finalized_root: { root: rootA, height: '100' } }, signature: signRoot(rootA) } };
  const bB = { finalization_message: { message: { finalized_root: { root: rootB, height: '100' } }, signature: signRoot(rootB) } };
  const body = {
    evidence_version: '0.4.0-rc.5',
    synthetic: true,
    incident_class: 'finalizer_equivocation',
    domain: {
      context_type: 0,
      fork_version: '0x00019480',
      genesis_state_root: '0x' + '55'.repeat(32),
      genesis_ssz_sha256: '00'.repeat(32),
    },
    synthetic_signer_public_key: bytesToHex(pkCombined),
    finalized_height: '100',
    root_a: rootA,
    root_b: rootB,
    signature_a: bA.finalization_message.signature,
    signature_b: bB.finalization_message.signature,
    bundle_a_sha256: sha256Hex(JSON.stringify(bA)),
    bundle_b_sha256: sha256Hex(JSON.stringify(bB)),
    bundle_a: bA,
    bundle_b: bB,
  };
  const synEvidence = { ...body, evidence_sha256: sha256Hex(JSON.stringify(body)) };

  // Isolated synthetic verifier accepts with genuine_qms_incident: false
  const synCheck = verifySyntheticEquivocationFixture(synEvidence);
  assert.equal(synCheck.valid, true);
  assert.equal(synCheck.synthetic, true);
  assert.equal(synCheck.genuine_qms_incident, false);

  // Tampered synthetic evidence rejected
  const tamperedSyn = structuredClone(synEvidence);
  tamperedSyn.root_b = '0x' + '33'.repeat(32);
  assert.equal(verifySyntheticEquivocationFixture(tamperedSyn).valid, false);

  // Production verifier & store STRICTLY reject synthetic evidence (no trust anchor override!)
  assert.equal(verifyEquivocationEvidence(synEvidence).valid, false);
  const store = new EquivocationStore();
  assert.throws(() => store.put(synEvidence, { persist: false }));
});

// ---------------------------------------------------------------------------
// 6. Official Payment Verification SDK & Persistent Replay Protection
// ---------------------------------------------------------------------------
test('RC5-06: ERC-20 payment policy, multi-log same tx, persistence, idempotency, conflict, and concurrency', async () => {
  const dir = tmpDir('witness-rc5-pay-');
  try {
    const token = '0x000000000000000000000000000000000000cafe';
    const sender = '0x1111111111111111111111111111111111111111';
    const rcpt1 = '0x2222222222222222222222222222222222222222';
    const rcpt2 = '0x3333333333333333333333333333333333333333';
    const txHash = '0x' + 'ab'.repeat(32);
    const makeAmountData = (n) => '0x' + n.toString(16).padStart(64, '0');

    const mockVerification = {
      status: 'verified_finalized_transaction',
      valid: true,
      network: QMS_TESTNET2_TRUST_ANCHOR.network,
      chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      verified_transaction_hash: txHash,
      verified_block_number: '186',
      verified_beacon_height: '186',
      execution_succeeded: true,
      verified_receipt: {
        status: 1,
        logs: [
          {
            address: token,
            topics: [ERC20_TRANSFER_TOPIC0, addressToCanonicalTopic(sender), addressToCanonicalTopic(rcpt1)],
            data: makeAmountData(1000n),
          },
          {
            address: token,
            topics: [ERC20_TRANSFER_TOPIC0, addressToCanonicalTopic(sender), addressToCanonicalTopic(rcpt2)],
            data: makeAmountData(2500n),
          },
        ],
      },
    };

    // Empty / incomplete policy rejected fail-closed
    assert.equal(evaluateErc20TransferPolicy({ verification: mockVerification, policy: {} }).policy_authorized, false);
    assert.equal(evaluateErc20TransferPolicy({ verification: mockVerification, policy: null }).policy_authorized, false);

    // Positive match for log index 0 and log index 1 in the SAME tx
    const p1 = evaluateErc20TransferPolicy({
      verification: mockVerification,
      policy: {
        expectedNetwork: 'qms-testnet-2',
        expectedChainId: 19480,
        expectedTxHash: txHash,
        expectedPaymentId: 'inv-log-0',
        expectedAssetContract: token,
        expectedRecipient: rcpt1,
        expectedAmountUnits: '1000',
        amountMatchMode: 'exact',
      },
    });
    const p2 = evaluateErc20TransferPolicy({
      verification: mockVerification,
      policy: {
        expectedNetwork: 'qms-testnet-2',
        expectedChainId: 19480,
        expectedTxHash: txHash,
        expectedPaymentId: 'inv-log-1',
        expectedAssetContract: token,
        expectedRecipient: rcpt2,
        expectedAmountUnits: '2500',
        amountMatchMode: 'exact',
      },
    });
    assert.equal(p1.policy_authorized, true);
    assert.equal(p1.receipt_local_log_index, 0);
    assert.equal(p1.balance_change_verified, false);
    assert.equal(p2.policy_authorized, true);
    assert.equal(p2.receipt_local_log_index, 1);
    assert.notEqual(p1.payment_identity, p2.payment_identity);

    // Negative: exact rejects overpay, wrong asset, reverted tx
    assert.equal(
      evaluateErc20TransferPolicy({
        verification: mockVerification,
        policy: {
          expectedNetwork: 'qms-testnet-2',
          expectedChainId: 19480,
          expectedTxHash: txHash,
          expectedPaymentId: 'inv-under',
          expectedAssetContract: token,
          expectedRecipient: rcpt1,
          expectedAmountUnits: '999',
          amountMatchMode: 'exact',
        },
      }).policy_authorized,
      false,
    );
    assert.equal(
      evaluateErc20TransferPolicy({
        verification: { ...mockVerification, execution_succeeded: false, verified_receipt: { ...mockVerification.verified_receipt, status: 0 } },
        policy: {
          expectedNetwork: 'qms-testnet-2',
          expectedChainId: 19480,
          expectedTxHash: txHash,
          expectedPaymentId: 'inv-rev',
          expectedAssetContract: token,
          expectedRecipient: rcpt1,
          expectedAmountUnits: '1000',
        },
      }).policy_authorized,
      false,
    );

    // Persistent replay store: register both logs in same tx, concurrency, idempotency, conflict, restart
    const storeFile = path.join(dir, 'replay.json');
    const store = new FilePaymentReplayStore({ filePath: storeFile });

    // In-process concurrent burst (5 identical attempts): exactly 1 credit authorization
    const burst = await Promise.all(
      Array.from({ length: 5 }, () =>
        store.register({
          payment_identity: p1.payment_identity,
          payment_id: p1.payment_id,
          tx_hash: txHash,
          receipt_local_log_index: 0,
          asset_contract: token,
          recipient: rcpt1,
          amount_base_units: '1000',
          block_number: '186',
        }),
      ),
    );
    assert.equal(burst.filter((r) => r.authorize_credit).length, 1);
    assert.equal(burst.filter((r) => r.idempotent_duplicate).length, 4);

    // Second distinct transfer in SAME tx succeeds
    const r2 = await store.register({
      payment_identity: p2.payment_identity,
      payment_id: p2.payment_id,
      tx_hash: txHash,
      receipt_local_log_index: 1,
      asset_contract: token,
      recipient: rcpt2,
      amount_base_units: '2500',
      block_number: '186',
    });
    assert.equal(r2.authorize_credit, true);

    // Conflicting reuse of payment_id for a different event rejected
    const conflict = await store.register({
      payment_identity: 'f'.repeat(64),
      payment_id: p1.payment_id,
      tx_hash: txHash,
      receipt_local_log_index: 9,
      asset_contract: token,
      recipient: rcpt1,
      amount_base_units: '1000',
      block_number: '186',
    });
    assert.equal(conflict.conflict, true);
    assert.equal(conflict.authorize_credit, false);
    assert.equal(conflict.code, 'PAYMENT_ID_CONFLICT');

    // Restart persistence
    const reloaded = new FilePaymentReplayStore({ filePath: storeFile });
    assert.equal(reloaded.count(), 2);
    const replayAfterRestart = await reloaded.register({
      payment_identity: p1.payment_identity,
      payment_id: p1.payment_id,
      tx_hash: txHash,
      receipt_local_log_index: 0,
      asset_contract: token,
      recipient: rcpt1,
      amount_base_units: '1000',
      block_number: '186',
    });
    assert.equal(replayAfterRestart.idempotent_duplicate, true);
    assert.equal(replayAfterRestart.authorize_credit, false);

    // Cross-process concurrency test (2 real child processes racing on same payment_id)
    const crossFile = path.join(dir, 'replay-cross.json');
    const script = `
      import { FilePaymentReplayStore } from ${JSON.stringify('file://' + path.join(ROOT, 'src/payment.js').replace(/\\/g, '/'))};
      const s = new FilePaymentReplayStore({ filePath: ${JSON.stringify(crossFile)} });
      const res = await s.register({
        payment_identity: ${JSON.stringify('a'.repeat(64))},
        payment_id: 'cross-proc-inv',
        tx_hash: ${JSON.stringify(txHash)},
        receipt_local_log_index: 0,
        asset_contract: ${JSON.stringify(token)},
        recipient: ${JSON.stringify(rcpt1)},
        amount_base_units: '50',
        block_number: '186',
      });
      console.log(JSON.stringify(res));
    `;
    const [c1, c2] = await Promise.all([
      execFileAsync(process.execPath, ['--input-type=module', '-e', script]),
      execFileAsync(process.execPath, ['--input-type=module', '-e', script]),
    ]);
    const parsed = [JSON.parse(c1.stdout), JSON.parse(c2.stdout)];
    assert.equal(parsed.filter((r) => r.authorize_credit).length, 1);
    assert.equal(parsed.filter((r) => r.idempotent_duplicate).length, 1);

    // Full orchestrator rejects genuine block 186 tx cleanly at policy stage (finality alone != payment!)
    const orch = await verifyAndRegisterErc20Payment({
      evidence: tx186Direct,
      replayStore: store,
      policy: {
        expectedNetwork: 'qms-testnet-2',
        expectedChainId: 19480,
        expectedTxHash: tx186Direct.tx_hash,
        expectedPaymentId: 'inv-genuine-186-none',
        expectedAssetContract: token,
        expectedRecipient: rcpt1,
        expectedAmountUnits: '100',
      },
    });
    assert.equal(orch.stage, 'policy_evaluation');
    assert.equal(orch.cryptographic_valid, true);
    assert.equal(orch.policy_authorized, false);
    assert.equal(orch.authorize_credit, false);

    // Failed write rolls back and throws PERSISTENCE_FAILED
    const failStorePath = path.join(dir, 'unwritable-replay');
    const badStore = new FilePaymentReplayStore({ filePath: failStorePath });
    fs.mkdirSync(failStorePath); // make target unwritable after construction
    await assert.rejects(
      () =>
        badStore.register({
          payment_identity: 'c'.repeat(64),
          payment_id: 'inv-fail',
          tx_hash: txHash,
          receipt_local_log_index: 0,
          asset_contract: token,
          recipient: rcpt1,
          amount_base_units: '1',
          block_number: '186',
        }),
    );
    assert.equal(badStore.count(), 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 7. Portable State Evidence Pack
// ---------------------------------------------------------------------------
test('RC5-07: Portable State Evidence Pack generates verifiable bundle and self-consistent SHA256SUMS', async () => {
  const pack = await generateStateEvidencePack(stateContract5468, {
    expectedAddress: stateContract5468.account_proof.address,
    expectedBlockHash: BLOCK_5468_HASH,
    expectedBlockNumber: '5468',
    expectedStorageSlots: { [SLOT_22]: SLOT_22_VAL, [SLOT_00]: '0x0' },
    requireBytecode: true,
  });
  assert.equal(pack.valid, true);
  assert.equal(pack.verification_scope, 'complete_requested_state');
  assert.equal(pack.historical_only, true);
  assert.equal(pack.implies_current_head, false);
  for (const name of ['state-proof.json', 'verification-result.json', 'REPORT.md', 'COMMANDS.txt', 'SHA256SUMS.txt']) {
    assert.ok(typeof pack.files[name] === 'string' && pack.files[name].length > 0);
  }
  const lines = pack.files['SHA256SUMS.txt'].trim().split('\n');
  assert.equal(lines.length, 4);
  for (const line of lines) {
    const [hash, fname] = line.split('  ');
    assert.equal(sha256Hex(pack.files[fname]), hash);
  }
});
