import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  ProofCache,
  ProofIndexer,
  buildSyntheticStateProofFixture,
  generateStateEvidencePack,
  verifyStateProofPackage,
  verifyStateProofStrict,
} from '../src/index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const STATE_5468_ADDR = '0x00000000219ab540356cbb839cbe05303d7705fa';
const STATE_5468_HASH = '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942';
const SLOT_22 = '0x0000000000000000000000000000000000000000000000000000000000000022';
const SLOT_22_VAL = '0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b';
const SLOT_00 = '0x0000000000000000000000000000000000000000000000000000000000000000';

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-rc9-'));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

test('RC9-01: ProofCache.put() verifies original input BEFORE sanitization, rejects bad chain_id/network/protocol, and keeps TOCTOU & atomic persistence', async () => {
  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
  const state5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');

  const badMutations = [
    { label: 'wrong chain_id', apply: (o) => { o.chain_id = 99999; } },
    { label: 'wrong network', apply: (o) => { o.network = 'wrong-testnet'; } },
    { label: 'wrong protocol', apply: (o) => { o.protocol = 'fake-bft-protocol'; } },
  ];

  await withTempDir(async (tmpDir) => {
    const cache = new ProofCache();

    // Reject bad chain_id / network / protocol on tx_evidence BEFORE sanitization
    for (const mut of badMutations) {
      const badTx = structuredClone(tx186);
      mut.apply(badTx);
      await assert.rejects(
        () => cache.put({ kind: 'tx_evidence', payload: badTx, expectedTxHash: tx186.tx_hash }),
        /chain_id_mismatch|network_mismatch|unsupported_protocol/,
        `tx_evidence must reject ${mut.label}`,
      );
    }

    // Reject bad chain_id / network / protocol on state_proof BEFORE sanitization
    for (const mut of badMutations) {
      const badState = structuredClone(state5468);
      mut.apply(badState);
      await assert.rejects(
        () => cache.put({
          kind: 'state_proof',
          payload: badState,
          expectedAddress: STATE_5468_ADDR,
          expectedBlockHash: STATE_5468_HASH,
          expectedBlockNumber: '5468',
        }),
        /chain_id_mismatch|network_mismatch|unsupported_protocol/,
        `state_proof must reject ${mut.label}`,
      );
    }

    // Reject bad chain_id / network / protocol on finality_bundle and checkpoint
    for (const mut of badMutations) {
      const badBundle = structuredClone(tx186.finality_bundle);
      mut.apply(badBundle);
      await assert.rejects(
        () => cache.put({ kind: 'finality', payload: badBundle }),
        /chain_id_mismatch|network_mismatch|unsupported_protocol/,
        `finality must reject ${mut.label}`,
      );

      const badCp = structuredClone(tx186.checkpoint);
      mut.apply(badCp);
      await assert.rejects(
        () => cache.put({ kind: 'checkpoint', payload: badCp }),
        /checkpoint_network_identity_mismatch|unsupported_protocol/,
        `checkpoint must reject ${mut.label}`,
      );
    }

    // Cache remains empty after all rejected admissions
    assert.equal(cache.stats().entry_count, 0);

    // Reject malformed proof array before sanitization can touch it
    const malformedTx = structuredClone(tx186);
    malformedTx.transaction.proof = [12345, ...malformedTx.transaction.proof];
    await assert.rejects(
      () => cache.put({ kind: 'tx_evidence', payload: malformedTx, expectedTxHash: tx186.tx_hash }),
      /INVALID_PROOF|Refusing to cache|hex/i,
    );
    assert.equal(cache.stats().entry_count, 0);

    // TOCTOU protection: mutating caller object after synchronous call start does not affect stored proof
    const mutableTx = structuredClone(tx186);
    const putPromise = cache.put({
      kind: 'tx_evidence',
      payload: mutableTx,
      aliasKey: tx186.tx_hash,
      expectedTxHash: tx186.tx_hash,
    });
    mutableTx.tx_hash = '0x' + '00'.repeat(32);
    mutableTx.chain_id = 1;
    mutableTx.network = 'mutated-after-call';
    const stored = await putPromise;
    assert.equal(stored.deduplicated, false);

    const fetched = cache.get(stored.key);
    assert.equal(fetched.payload.tx_hash, tx186.tx_hash);
    assert.equal(fetched.payload.chain_id, 19480);
    assert.equal(fetched.payload.network, 'qms-testnet-2');

    // Atomic persistence round-trip
    const filePath = path.join(tmpDir, 'rc9-cache.json');
    cache.saveToFile(filePath);
    const reloaded = new ProofCache();
    const res = await reloaded.loadFromFile(filePath);
    assert.equal(res.imported, 1);
    assert.equal(reloaded.getByAlias('tx_evidence', tx186.tx_hash).payload.tx_hash, tx186.tx_hash);
  });
});

test('RC9-02: ProofIndexer.indexTransactionEvidence() verifies original BEFORE sanitization, rejects bad chain_id/network/protocol, and preserves TOCTOU & atomicity', async () => {
  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');

  await withTempDir(async (tmpDir) => {
    const dbPath = path.join(tmpDir, 'rc9-index.json');
    const indexer = new ProofIndexer({ filePath: dbPath });

    const badMutations = [
      { label: 'wrong chain_id', apply: (o) => { o.chain_id = 1; } },
      { label: 'wrong network', apply: (o) => { o.network = 'mainnet'; } },
      { label: 'wrong protocol', apply: (o) => { o.protocol = 'qms-fake-consensus'; } },
    ];

    for (const mut of badMutations) {
      const badTx = structuredClone(tx186);
      mut.apply(badTx);
      await assert.rejects(
        () => indexer.indexTransactionEvidence(badTx, { expectedTxHash: tx186.tx_hash }),
        /chain_id_mismatch|network_mismatch|unsupported_protocol/,
        `indexTransactionEvidence must reject ${mut.label}`,
      );
    }

    // Index and disk file remain untouched after rejected inputs
    assert.equal(indexer.stats().indexed_blocks, 0);
    assert.equal(indexer.stats().indexed_transactions, 0);
    assert.equal(fs.existsSync(dbPath), false);

    // TOCTOU protection on genuine input
    const mutableTx = structuredClone(tx186);
    const idxPromise = indexer.indexTransactionEvidence(mutableTx, {
      expectedTxHash: tx186.tx_hash,
      locationRef: 'rc9-test',
    });
    mutableTx.tx_hash = '0x' + 'ff'.repeat(32);
    mutableTx.chain_id = 12345;
    mutableTx.network = 'tampered-after-call';
    const idxRes = await idxPromise;
    assert.equal(idxRes.status, 'indexed');
    assert.equal(idxRes.tx_location.tx_hash, tx186.tx_hash);
    assert.equal(idxRes.tx_location.tx_evidence.chain_id, 19480);

    // Atomic reload + async revalidation
    const reloaded = new ProofIndexer({ filePath: dbPath });
    const reval = await reloaded.revalidateTransactionLocations();
    assert.equal(reval.verified, 1);
    assert.equal(reloaded.findByTransactionHash(tx186.tx_hash).verified_location, true);
  });
});

test('RC9-03: generateStateEvidencePack() forwards all VerifyStateProofOptions including strictStorageMatch and maxAncestryLength', async () => {
  const state5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');
  assert.equal(state5468.account_proof.storageProof.length, 2, 'fixture #5468 must contain 2 storage slots');

  // Regression case: genuine #5468 proof with 2 storage slots MUST be rejected when
  // strictStorageMatch=true and only 1 slot is required.
  await assert.rejects(
    () => generateStateEvidencePack(state5468, {
      expectedAddress: STATE_5468_ADDR,
      expectedBlockHash: STATE_5468_HASH,
      expectedBlockNumber: '5468',
      requiredStorageKeys: [SLOT_22],
      strictStorageMatch: true,
    }),
    /unexpected_substituted_slot/,
    'strictStorageMatch=true must reject extra unrequested storage slot',
  );

  await assert.rejects(
    () => generateStateEvidencePack(state5468, {
      expectedAddress: STATE_5468_ADDR,
      expectedBlockHash: STATE_5468_HASH,
      expectedBlockNumber: '5468',
      expectedStorageSlots: { [SLOT_22]: SLOT_22_VAL },
      strictStorageMatch: true,
    }),
    /unexpected_substituted_slot/,
    'strictStorageMatch=true with single expectedStorageSlots entry must reject extra slot',
  );

  // Confirm same single-slot request succeeds when strictStorageMatch=false (default)
  const nonStrictPack = await generateStateEvidencePack(state5468, {
    expectedAddress: STATE_5468_ADDR,
    expectedBlockHash: STATE_5468_HASH,
    expectedBlockNumber: '5468',
    requiredStorageKeys: [SLOT_22],
    strictStorageMatch: false,
  });
  assert.equal(nonStrictPack.valid, true);

  // Confirm strictStorageMatch=true succeeds when BOTH slots in #5468 are required
  const strictBothPack = await generateStateEvidencePack(state5468, {
    expectedAddress: STATE_5468_ADDR,
    expectedBlockHash: STATE_5468_HASH,
    expectedBlockNumber: '5468',
    requiredStorageKeys: [SLOT_22, SLOT_00],
    strictStorageMatch: true,
  });
  assert.equal(strictBothPack.valid, true);

  // Confirm maxAncestryLength is forwarded using a genuine-header-backed synthetic depth-1 proof
  const tx186Via187 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
  const depth1State = await buildSyntheticStateProofFixture({
    address: '0x1111111111111111111111111111111111111111',
    nonce: 1n,
    balance: 100n,
    baseHeader: tx186Via187.evm_header,
    finalityBundle: tx186Via187.finality_bundle,
    ancestryHeaders: tx186Via187.ancestry_headers,
  });
  const baseDepthOpts = {
    expectedAddress: '0x1111111111111111111111111111111111111111',
    expectedBlockNumber: '186',
  };
  const directCheck = await verifyStateProofStrict(depth1State, { ...baseDepthOpts, maxAncestryLength: 0 });
  assert.equal(directCheck.valid, false);
  assert.ok(directCheck.errors.some((e) => e.includes('ancestry_chain_exceeds_limit:1>0')));
  await assert.rejects(
    () => generateStateEvidencePack(depth1State, { ...baseDepthOpts, maxAncestryLength: 0 }),
    /ancestry_chain_exceeds_limit:1>0/,
    'maxAncestryLength: 0 must be forwarded into verifyHeaderAncestry inside generateStateEvidencePack()',
  );
  // With maxAncestryLength: 1, the length check passes and validation advances to header linkage
  await assert.rejects(
    () => generateStateEvidencePack(depth1State, { ...baseDepthOpts, maxAncestryLength: 1 }),
    (err) => {
      assert.ok(!err.message.includes('ancestry_chain_exceeds_limit'), 'maxAncestryLength: 1 must bypass the depth-0 limit');
      assert.match(err.message, /ancestry_header\[0\]_invalid/);
      return true;
    },
  );
});

test('RC9-04: ProofCache state_proof snapshot uses sanitizeStateProofPackage() and strips fake secret sentinels', async () => {
  const SENTINEL = 'SECRET_SENTINEL_RC9_STATE_CACHE_889900';
  const state5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');

  const dirtyState = structuredClone(state5468);
  dirtyState.api_key = SENTINEL;
  dirtyState.authorization = `Bearer ${SENTINEL}`;
  dirtyState.nested_secret = { token: SENTINEL, deep: [{ key: SENTINEL }] };
  dirtyState.source = `https://admin:${SENTINEL}@priv-rpc.example.com/v1?api_key=${SENTINEL}@${STATE_5468_HASH}`;
  dirtyState.account_proof.extra_account_leak = { secret: SENTINEL };
  dirtyState.account_proof.storageProof[0].extra_slot_leak = SENTINEL;
  dirtyState.finality_bundle.source = `https://u:${SENTINEL}@priv-beacon.example.com/api?token=${SENTINEL}`;
  dirtyState.finality_bundle.extra_bundle_leak = SENTINEL;

  await withTempDir(async (tmpDir) => {
    const cache = new ProofCache();

    // Unknown field inside evm_header MUST be rejected BEFORE sanitization
    const badHeaderState = structuredClone(state5468);
    badHeaderState.evm_header.extra_leak = SENTINEL;
    await assert.rejects(
      () => cache.put({
        kind: 'state_proof',
        payload: badHeaderState,
        expectedAddress: STATE_5468_ADDR,
        expectedBlockHash: STATE_5468_HASH,
        expectedBlockNumber: '5468',
      }),
      /Unknown or ambiguous header field: extra_leak/,
    );
    assert.equal(cache.stats().entry_count, 0);

    const putRes = await cache.put({
      kind: 'state_proof',
      payload: dirtyState,
      metadata: { source: `https://u:${SENTINEL}@meta.example.com/x?key=${SENTINEL}`, leaked: SENTINEL },
      expectedAddress: STATE_5468_ADDR,
      expectedBlockHash: STATE_5468_HASH,
      expectedBlockNumber: '5468',
    });

    const snapshot = cache.exportSnapshot();
    const snapshotJson = JSON.stringify(snapshot);
    assert.ok(!snapshotJson.includes(SENTINEL), 'fake secret sentinel must never appear in exported cache snapshot');

    const storedPayload = cache.get(putRes.key).payload;
    assert.equal(storedPayload.api_key, undefined);
    assert.equal(storedPayload.authorization, undefined);
    assert.equal(storedPayload.nested_secret, undefined);
    assert.equal(storedPayload.account_proof.extra_account_leak, undefined);
    assert.equal(storedPayload.account_proof.storageProof[0].extra_slot_leak, undefined);
    assert.equal(storedPayload.finality_bundle.extra_bundle_leak, undefined);
    assert.equal(storedPayload.source, `https://priv-rpc.example.com@${STATE_5468_HASH}`);
    assert.equal(storedPayload.finality_bundle.source, 'https://priv-beacon.example.com');

    // Stored state proof independently re-verifies
    const reVerified = await verifyStateProofPackage(storedPayload, {
      expectedAddress: STATE_5468_ADDR,
      expectedBlockHash: STATE_5468_HASH,
      expectedBlockNumber: '5468',
    });
    assert.equal(reVerified.valid, true);
    assert.equal(reVerified.verified_storage_count, 2);

    // Persisted snapshot file also contains zero sentinels and imports cleanly
    const snapFile = path.join(tmpDir, 'rc9-state-cache.json');
    cache.saveToFile(snapFile);
    const diskText = fs.readFileSync(snapFile, 'utf8');
    assert.ok(!diskText.includes(SENTINEL), 'fake secret sentinel must never appear on disk in cache snapshot');

    const reloaded = new ProofCache();
    const imp = await reloaded.loadFromFile(snapFile);
    assert.equal(imp.imported, 1);
  });
});

test('RC9-05: release metadata bumped to v0.4.0-rc.11 with private: true and license: Apache-2.0', () => {
  const pkg = loadJson('package.json');
  const lock = loadJson('package-lock.json');
  assert.equal(pkg.version, '0.4.0-rc.11');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(lock.version, '0.4.0-rc.11');
  assert.equal(lock.packages[''].version, '0.4.0-rc.11');
});
