import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateBuilderEvidencePack,
  generateStateEvidencePack,
  sanitizeCheckpoint,
  sanitizeFinalityBundle,
  sanitizeProvenance,
  sanitizeStateProofPackage,
  sanitizeTransactionEvidencePackage,
  verifyStateProofPackage,
  verifyStateProofStrict,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
} from '../src/index.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const STATE_5468_HASH = '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942';

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

test('RC8-01: strict nested field value validation strips string & nested-object sentinels in all 6 affected fields and derives types from raw bytes', async () => {
  const SENTINEL = 'SECRET_SENTINEL_RC8_VALUE_LEAK_445566';
  const NESTED = { secret: SENTINEL, nested: { token: `Bearer ${SENTINEL}` } };

  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
  const variants = [
    { label: 'primitive strings', makeVal: () => SENTINEL },
    { label: 'nested objects', makeVal: () => structuredClone(NESTED) },
    { label: 'arrays with objects', makeVal: () => [SENTINEL, { inner: SENTINEL }] },
  ];

  for (const variant of variants) {
    const dirtyTx = structuredClone(tx186);
    dirtyTx.transaction.type = variant.makeVal();
    dirtyTx.receipt.type = variant.makeVal();
    dirtyTx.evidence_version = variant.makeVal();
    dirtyTx.finality_bundle.bundle_version = variant.makeVal();
    dirtyTx.checkpoint.trust_model = variant.makeVal();
    dirtyTx.checkpoint.finality_bundle.bundle_version = variant.makeVal();
    dirtyTx.unverified_provenance = {
      collected_at_iso: '2026-12-25T11:00:00Z',
      execution_rpc: `https://u:${SENTINEL}@priv.example.com/rpc?token=${SENTINEL}`,
      casimir_api: `https://u:${SENTINEL}@beacon.example.com/api?key=${SENTINEL}`,
      receipt_fetch_method: 'eth_getBlockReceipts',
      carrier_block_id_requested: '190',
      rpc_tx_metadata: { from: '0x' + '11'.repeat(20), extra: variant.makeVal() },
      rpc_receipt_metadata: { gasUsed: '0x5208', extra: variant.makeVal() },
      warning: variant.makeVal(),
      note: variant.makeVal(),
    };

    // 1. Direct sanitizer checks
    const cleanTx = sanitizeTransactionEvidencePackage(dirtyTx);
    const cleanJson = JSON.stringify(cleanTx);
    assert.ok(!cleanJson.includes(SENTINEL), `[${variant.label}] sentinel leaked in sanitized tx`);
    assert.equal(cleanTx.transaction.type, 2, `[${variant.label}] tx.type must be derived from raw bytes`);
    assert.equal(cleanTx.receipt.type, 2, `[${variant.label}] receipt.type must be derived from raw bytes`);
    assert.equal(cleanTx.evidence_version, undefined, `[${variant.label}] invalid evidence_version must be dropped`);
    assert.equal(cleanTx.finality_bundle.bundle_version, undefined, `[${variant.label}] invalid bundle_version must be dropped`);
    assert.equal(cleanTx.checkpoint.trust_model, undefined, `[${variant.label}] invalid trust_model must be dropped`);
    assert.equal(cleanTx.checkpoint.finality_bundle.bundle_version, undefined, `[${variant.label}] invalid nested bundle_version must be dropped`);
    assert.equal(cleanTx.unverified_provenance.warning, undefined, `[${variant.label}] warning must be dropped`);
    assert.equal(cleanTx.unverified_provenance.note, undefined, `[${variant.label}] note must be dropped`);
    assert.equal(cleanTx.unverified_provenance.execution_rpc, 'https://priv.example.com');
    assert.equal(cleanTx.unverified_provenance.casimir_api, 'https://beacon.example.com');
    assert.equal(cleanTx.transaction.raw, tx186.transaction.raw);
    assert.equal(cleanTx.receipt.raw, tx186.receipt.raw);

    // Independent verification of sanitized package
    const verifiedClean = await verifyTransactionFinalityStrict(cleanTx, tx186.tx_hash);
    assert.equal(verifiedClean.valid, true);
    assert.equal(verifiedClean.verified_transaction_type, 2);

    // 2. Builder Evidence Pack check
    const pack = await generateBuilderEvidencePack(dirtyTx, tx186.tx_hash);
    for (const [name, content] of Object.entries(pack.files)) {
      assert.ok(!content.includes(SENTINEL), `[${variant.label}] sentinel leaked in Builder Pack file ${name}`);
    }
    const exportedBundle = JSON.parse(pack.files['evidence-bundle.json']);
    assert.equal(exportedBundle.transaction.type, 2);
    assert.equal(exportedBundle.receipt.type, 2);
    assert.equal(exportedBundle.unverified_provenance.warning, undefined);
    assert.equal(exportedBundle.unverified_provenance.note, undefined);
    assert.equal((await verifyTransactionFinalityStrict(exportedBundle, tx186.tx_hash)).valid, true);

    // 3. Direct bundle, checkpoint, provenance helpers
    const cleanFin = sanitizeFinalityBundle(dirtyTx.finality_bundle);
    assert.ok(!JSON.stringify(cleanFin).includes(SENTINEL));
    const cleanCp = sanitizeCheckpoint(dirtyTx.checkpoint);
    assert.ok(!JSON.stringify(cleanCp).includes(SENTINEL));
    const cleanProv = sanitizeProvenance(dirtyTx.unverified_provenance);
    assert.ok(!JSON.stringify(cleanProv).includes(SENTINEL));
    assert.equal(cleanProv.warning, undefined);
    assert.equal(cleanProv.note, undefined);
  }

  // Genuine historical version fields remain normalized and preserved
  const cleanGenuine = sanitizeTransactionEvidencePackage(tx186);
  assert.equal(cleanGenuine.evidence_version, '0.3.0-rc.1');
  assert.equal(cleanGenuine.finality_bundle.bundle_version, '0.2.0-rc.2');
  assert.equal(cleanGenuine.checkpoint.trust_model, 'cft_single_authorized_finalizer');
  assert.equal(cleanGenuine.transaction.type, 2);
  assert.equal(cleanGenuine.receipt.type, 2);
  assert.equal(cleanGenuine.unverified_provenance.warning, undefined);
  assert.equal((await verifyTransactionFinalityStrict(cleanGenuine, tx186.tx_hash)).valid, true);

  // Spoofed wrong numeric tx/receipt type metadata is overridden by decoded raw bytes
  const spoofedTypes = structuredClone(tx186);
  spoofedTypes.transaction.type = 0;
  spoofedTypes.receipt.type = 4;
  const fixedTypes = sanitizeTransactionEvidencePackage(spoofedTypes);
  assert.equal(fixedTypes.transaction.type, 2);
  assert.equal(fixedTypes.receipt.type, 2);

  // State proof version & nested finality_bundle.bundle_version sentinel stripping
  const statePkg = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');
  const dirtyState = structuredClone(statePkg);
  dirtyState.state_proof_version = NESTED;
  dirtyState.finality_bundle.bundle_version = NESTED;
  const cleanState = sanitizeStateProofPackage(dirtyState);
  assert.ok(!JSON.stringify(cleanState).includes(SENTINEL));
  assert.equal(cleanState.state_proof_version, undefined);
  assert.equal(cleanState.finality_bundle.bundle_version, undefined);
  const sPack = await generateStateEvidencePack(dirtyState, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockHash: STATE_5468_HASH,
    expectedBlockNumber: '5468',
    requireBytecode: true,
  });
  for (const [name, content] of Object.entries(sPack.files)) {
    assert.ok(!content.includes(SENTINEL), `Sentinel leaked into State Pack file ${name}`);
  }
  const cleanGenuineState = sanitizeStateProofPackage(statePkg);
  assert.equal(cleanGenuineState.state_proof_version, '0.4.0-rc.4');
  assert.equal(
    (await verifyStateProofStrict(cleanGenuineState, {
      expectedAddress: statePkg.account_proof.address,
      expectedBlockHash: STATE_5468_HASH,
      expectedBlockNumber: '5468',
      requireBytecode: true,
    })).valid,
    true,
  );
});

test('RC8-02: sanitization never repairs invalid proofs across all 6 confirmed malformed scenarios', async () => {
  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
  const state5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');
  const stateOpts = {
    expectedAddress: state5468.account_proof.address,
    expectedBlockHash: STATE_5468_HASH,
    expectedBlockNumber: '5468',
    requireBytecode: true,
  };

  // Case 1: Non-string transaction MPT proof node
  const badTxNode = structuredClone(tx186);
  badTxNode.transaction.proof.push(12345);
  assert.equal((await verifyTransactionEvidence(badTxNode, { expectedTxHash: tx186.tx_hash })).valid, false);
  assert.throws(() => sanitizeTransactionEvidencePackage(badTxNode), /canonical hex string/);
  await assert.rejects(() => generateBuilderEvidencePack(badTxNode, tx186.tx_hash));

  // Case 2: Non-string receipt MPT proof node
  const badRcptNode = structuredClone(tx186);
  badRcptNode.receipt.proof.push({ bad: true });
  assert.equal((await verifyTransactionEvidence(badRcptNode, { expectedTxHash: tx186.tx_hash })).valid, false);
  assert.throws(() => sanitizeTransactionEvidencePackage(badRcptNode), /canonical hex string/);
  await assert.rejects(() => generateBuilderEvidencePack(badRcptNode, tx186.tx_hash));

  // Case 3: Non-array ancestry_headers (both tx and state, plus null)
  for (const badVal of ['not-an-array', { 0: {} }, 42, null]) {
    const badTxAnc = structuredClone(tx186);
    badTxAnc.ancestry_headers = badVal;
    assert.equal((await verifyTransactionEvidence(badTxAnc, { expectedTxHash: tx186.tx_hash })).valid, false);
    assert.throws(() => sanitizeTransactionEvidencePackage(badTxAnc), /ancestry_headers must be an array/);
    await assert.rejects(() => generateBuilderEvidencePack(badTxAnc, tx186.tx_hash));

    const badStAnc = structuredClone(state5468);
    badStAnc.ancestry_headers = badVal;
    assert.equal((await verifyStateProofPackage(badStAnc, stateOpts)).valid, false);
    assert.throws(() => sanitizeStateProofPackage(badStAnc), /ancestry_headers must be an array/);
    await assert.rejects(() => generateStateEvidencePack(badStAnc, stateOpts));
  }

  // Case 4: Non-string accountProof node
  const badAccNode = structuredClone(state5468);
  badAccNode.account_proof.accountProof.push(999);
  assert.equal((await verifyStateProofPackage(badAccNode, stateOpts)).valid, false);
  assert.throws(() => sanitizeStateProofPackage(badAccNode), /canonical hex string/);
  await assert.rejects(() => generateStateEvidencePack(badAccNode, stateOpts));

  // Case 5: Non-object storageProof entry
  const badStorageEntry = structuredClone(state5468);
  badStorageEntry.account_proof.storageProof.push('not-an-object');
  assert.equal((await verifyStateProofPackage(badStorageEntry, stateOpts)).valid, false);
  assert.throws(() => sanitizeStateProofPackage(badStorageEntry), /must be a plain object/);
  await assert.rejects(() => generateStateEvidencePack(badStorageEntry, stateOpts));

  // Case 6: Non-string storage MPT proof node
  const badStorageNode = structuredClone(state5468);
  badStorageNode.account_proof.storageProof[0].proof.push(null);
  assert.equal((await verifyStateProofPackage(badStorageNode, stateOpts)).valid, false);
  assert.throws(() => sanitizeStateProofPackage(badStorageNode), /canonical hex string/);
  await assert.rejects(() => generateStateEvidencePack(badStorageNode, stateOpts));
});

test('RC8-03: release metadata bumped to v0.4.0-rc.11 while keeping private Apache-2.0 and lock match', () => {
  const pkg = loadJson('package.json');
  const lock = loadJson('package-lock.json');
  assert.equal(pkg.version, '0.4.0-rc.11');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(lock.version, '0.4.0-rc.11');
  assert.equal(lock.packages[''].version, '0.4.0-rc.11');
});
