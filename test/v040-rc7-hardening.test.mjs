import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createAccessList2930Tx } from '@ethereumjs/tx';
import { keccak_256 } from '@noble/hashes/sha3.js';
import {
  QMS_TESTNET2_TRUST_ANCHOR,
  buildIndexedTrie,
  bytesToHex,
  decodeReceipt,
  decodeSignedTransaction,
  encodeReceipt,
  generateBuilderEvidencePack,
  generateStateEvidencePack,
  hexToBytesStrict,
  sanitizeCheckpoint,
  sanitizeFinalityBundle,
  sanitizeStateProofPackage,
  sanitizeTransactionEvidencePackage,
  verifyIndexedMerkleProof,
  verifyProofBundle,
  verifyStateProofStrict,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
} from '../src/index.js';
import { QMS_TESTNET2_COMMON } from '../src/evm/transaction.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

test('RC7-01: strict schema allowlisting strips fake secret sentinels from top-level and nested exports', async () => {
  const SENTINEL = 'SECRET_SENTINEL_RC7_DO_NOT_EXPORT_987654';
  const SECRET_URL = `https://admin:${SENTINEL}@private-internal.example.com/rpc/v1/secret?api_key=${SENTINEL}#frag`;

  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
  const dirtyTx = structuredClone(tx186);
  dirtyTx.api_key = SENTINEL;
  dirtyTx.debug_token = SENTINEL;
  dirtyTx.private_url = SECRET_URL;
  dirtyTx.transaction.secret_note = SENTINEL;
  dirtyTx.receipt.secret_note = SENTINEL;
  dirtyTx.evm_header.secret_header_ext = SENTINEL;
  dirtyTx.finality_bundle.source = SECRET_URL;
  dirtyTx.finality_bundle.extra_secret = SENTINEL;
  dirtyTx.finality_bundle.finalization_message.secret = SENTINEL;
  dirtyTx.finality_bundle.finalization_message.message.secret = SENTINEL;
  dirtyTx.finality_bundle.finalization_message.message.finalized_root.secret = SENTINEL;
  dirtyTx.finality_bundle.target_header.secret = SENTINEL;
  dirtyTx.finality_bundle.execution_inclusion.secret = SENTINEL;
  dirtyTx.finality_bundle.execution_inclusion.block_hash_proof.secret = SENTINEL;
  dirtyTx.finality_bundle.execution_inclusion.block_number_proof.secret = SENTINEL;
  dirtyTx.checkpoint.secret = SENTINEL;
  dirtyTx.checkpoint.finality_bundle.source = SECRET_URL;
  dirtyTx.checkpoint.finality_bundle.nested_secret = SENTINEL;
  dirtyTx.unverified_provenance = {
    collected_at_iso: '2026-12-25T10:00:00Z',
    execution_rpc: SECRET_URL,
    casimir_api: SECRET_URL,
    receipt_fetch_method: 'eth_getBlockReceipts',
    carrier_block_id_requested: `secret-${SENTINEL}`,
    unknown_field: SENTINEL,
    rpc_tx_metadata: { from: '0x' + '11'.repeat(20), token: SENTINEL },
    rpc_receipt_metadata: { gasUsed: '0x5208', password: SENTINEL },
    warning: `Note with Bearer ${SENTINEL} and ${SECRET_URL}`,
  };

  // 1. sanitizeTransactionEvidencePackage
  const cleanTx = sanitizeTransactionEvidencePackage(dirtyTx);
  const cleanTxJson = JSON.stringify(cleanTx);
  assert.ok(!cleanTxJson.includes(SENTINEL), 'Sentinel leaked into sanitized tx evidence');
  assert.ok(!cleanTxJson.includes('private-internal.example.com/rpc'), 'Private path leaked');
  assert.ok(!cleanTxJson.includes('api_key='), 'Query param leaked');
  assert.equal(cleanTx.finality_bundle.source, 'https://private-internal.example.com');
  assert.equal(cleanTx.checkpoint.finality_bundle.source, 'https://private-internal.example.com');
  assert.equal(cleanTx.unverified_provenance.carrier_block_id_requested, '[redacted-block-id]');
  assert.equal(cleanTx.transaction.raw, tx186.transaction.raw, 'Authenticated tx bytes must remain intact');
  assert.equal(cleanTx.receipt.raw, tx186.receipt.raw, 'Authenticated receipt bytes must remain intact');

  // Independently verify sanitized tx proof
  const verifyCleanTx = await verifyTransactionFinalityStrict(cleanTx, tx186.tx_hash);
  assert.equal(verifyCleanTx.valid, true);
  assert.equal(verifyCleanTx.verified_transaction_hash, tx186.tx_hash);

  // 2. sanitizeFinalityBundle & sanitizeCheckpoint
  const cleanFin = sanitizeFinalityBundle(dirtyTx.finality_bundle);
  assert.ok(!JSON.stringify(cleanFin).includes(SENTINEL));
  assert.equal(verifyProofBundle(cleanFin, { requireExecutionBinding: true }).valid, true);

  const cleanCp = sanitizeCheckpoint(dirtyTx.checkpoint);
  assert.ok(!JSON.stringify(cleanCp).includes(SENTINEL));

  // 3. Builder Evidence Pack rejects invalid original evm_header (RC8: never repair before verifying)
  await assert.rejects(() => generateBuilderEvidencePack(dirtyTx, tx186.tx_hash), /Unknown or ambiguous header field/);

  // Builder Evidence Pack succeeds on valid evm_header with dirty non-authenticated metadata and strips all sentinels
  const dirtyTxValidHeader = structuredClone(dirtyTx);
  delete dirtyTxValidHeader.evm_header.secret_header_ext;
  const bPack = await generateBuilderEvidencePack(dirtyTxValidHeader, tx186.tx_hash);
  for (const [name, content] of Object.entries(bPack.files)) {
    assert.ok(!content.includes(SENTINEL), `Sentinel leaked into Builder Pack file ${name}`);
    assert.ok(!content.includes('private-internal.example.com/rpc'), `Private path leaked into ${name}`);
  }
  const reparsedBundle = JSON.parse(bPack.files['evidence-bundle.json']);
  assert.equal((await verifyTransactionFinalityStrict(reparsedBundle, tx186.tx_hash)).valid, true);

  // 4. State Proof Package & State Evidence Pack
  const statePkg = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');
  const dirtyState = structuredClone(statePkg);
  dirtyState.api_key = SENTINEL;
  dirtyState.source = `${SECRET_URL}@0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942`;
  dirtyState.evm_header.secret = SENTINEL;
  dirtyState.finality_bundle.source = SECRET_URL;
  dirtyState.finality_bundle.secret = SENTINEL;
  dirtyState.account_proof.secret = SENTINEL;
  dirtyState.account_proof.storageProof[0].secret = SENTINEL;

  const cleanState = sanitizeStateProofPackage(dirtyState);
  assert.ok(!JSON.stringify(cleanState).includes(SENTINEL), 'Sentinel leaked into sanitized state proof');
  assert.equal(
    cleanState.source,
    'https://private-internal.example.com@0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
  );
  const sVerify = await verifyStateProofStrict(cleanState, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
    requireBytecode: true,
    expectedStorageSlots: {
      '0x0000000000000000000000000000000000000000000000000000000000000022':
        '0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b',
      '0x0000000000000000000000000000000000000000000000000000000000000000': '0x0',
    },
  });
  assert.equal(sVerify.valid, true);

  // State Evidence Pack rejects invalid original evm_header (RC8: never repair before verifying)
  await assert.rejects(() => generateStateEvidencePack(dirtyState, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
    requireBytecode: true,
  }), /Unknown or ambiguous header field/);

  // State Evidence Pack succeeds on valid evm_header with dirty non-authenticated metadata and strips all sentinels
  const dirtyStateValidHeader = structuredClone(dirtyState);
  delete dirtyStateValidHeader.evm_header.secret;
  const sPack = await generateStateEvidencePack(dirtyStateValidHeader, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
    requireBytecode: true,
  });
  for (const [name, content] of Object.entries(sPack.files)) {
    assert.ok(!content.includes(SENTINEL), `Sentinel leaked into State Pack file ${name}`);
    assert.ok(!content.includes('private-internal.example.com/rpc'), `Private path leaked into ${name}`);
  }
});

test('RC7-02: specification-based EIP-2930 type 0x1 tx & receipt decoding and MPT inclusion', async () => {
  const privKey = hexToBytesStrict('0x' + '22'.repeat(32), 32, 'privKey');
  const accessAddr = '0x' + '33'.repeat(20);
  const accessSlot = '0x' + '44'.repeat(32);

  const unsigned = createAccessList2930Tx(
    {
      chainId: BigInt(QMS_TESTNET2_TRUST_ANCHOR.chainId),
      nonce: 3n,
      gasPrice: 1_000_000_000n,
      gasLimit: 50_000n,
      to: '0x' + '55'.repeat(20),
      value: 12345n,
      data: '0xabcdef',
      accessList: [
        {
          address: accessAddr,
          storageKeys: [accessSlot],
        },
      ],
    },
    { common: QMS_TESTNET2_COMMON },
  );
  const signed = unsigned.sign(privKey);
  const rawBytes = signed.serialize();
  assert.equal(rawBytes[0], 0x01, 'EIP-2930 envelope prefix must be 0x01');

  const decoded = decodeSignedTransaction(rawBytes);
  assert.equal(decoded.type, 1);
  assert.equal(decoded.hashHex, bytesToHex(keccak_256(rawBytes)));
  assert.equal(decoded.tx.accessList.length, 1);

  const rcpt = encodeReceipt({
    type: '0x1',
    status: '0x1',
    cumulativeGasUsed: '0xc350',
    logsBloom: '0x' + '00'.repeat(256),
    logs: [],
  });
  assert.equal(rcpt.type, 1);
  const decodedRcpt = decodeReceipt(rcpt.rawHex);
  assert.equal(decodedRcpt.type, 1);
  assert.equal(decodedRcpt.execution_succeeded, true);

  const txTrie = await buildIndexedTrie([decoded.rawBytes], 0);
  const txProof = await verifyIndexedMerkleProof({
    root: txTrie.root,
    index: 0,
    expectedValue: decoded.rawBytes,
    proof: txTrie.proof,
  });
  assert.equal(txProof.valid, true);

  const rcptTrie = await buildIndexedTrie([rcpt.rawBytes], 0);
  const rcptProof = await verifyIndexedMerkleProof({
    root: rcptTrie.root,
    index: 0,
    expectedValue: rcpt.rawHex,
    proof: rcptTrie.proof,
  });
  assert.equal(rcptProof.valid, true);

  // Truncated/invalid type 0x1 envelope rejected
  assert.throws(() => decodeSignedTransaction('0x01c0'));
});

test('RC7-03: strict hash-mismatch classification rejects forged, missing-ancestry, wrong-block, corrupted, and contradictory proofs', async () => {
  const anc = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
  const wrongHash = '0x' + '11'.repeat(32);

  async function classifyMismatch(pkg, opts = {}) {
    const expHash = opts.expectedTxHash ?? wrongHash;
    const res = await verifyTransactionEvidence(pkg, {
      expectedTxHash: expHash,
      ...(opts.expectedBlockNumber !== undefined ? { expectedBlockNumber: opts.expectedBlockNumber } : {}),
    });
    if (res.valid) return 'VALID';
    const errors = Array.isArray(res.errors) ? res.errors : [];
    const c = res.checks ?? {};
    const fc = res.finality_result?.checks ?? {};
    const candidate =
      errors.length === 1 &&
      errors[0] === 'expected_transaction_hash_mismatch' &&
      res.finality_result?.valid === true &&
      fc.key_authorized === true &&
      fc.hybrid_signature === true &&
      c.input_limits === true &&
      c.schema === true &&
      c.finality_proof === true &&
      c.checkpoint !== false &&
      c.finality_consistency !== false &&
      c.ancestry === true &&
      c.evm_header === true &&
      c.transaction_encoding === true &&
      c.transaction_hash_match === true &&
      c.transaction_inclusion === true &&
      c.receipt_encoding === true &&
      c.receipt_inclusion === true &&
      c.envelope_type_match === true &&
      c.expected_tx_hash === false &&
      c.expected_block_number !== false &&
      c.min_finalized_height !== false;
    if (!candidate) return 'INVALID';
    const selfRes = await verifyTransactionFinalityStrict(
      pkg,
      pkg.tx_hash,
      opts.expectedBlockNumber !== undefined ? { expectedBlockNumber: opts.expectedBlockNumber } : {},
    );
    return selfRes.valid ? 'HASH_MISMATCH' : 'INVALID';
  }

  // 1. Genuine proof + wrong expected hash -> HASH_MISMATCH
  assert.equal(await classifyMismatch(anc), 'HASH_MISMATCH');

  // 2. Forged claimed tx_hash + wrong expected hash -> INVALID
  const forgedClaim = structuredClone(anc);
  forgedClaim.tx_hash = '0x' + '22'.repeat(32);
  assert.equal(await classifyMismatch(forgedClaim), 'INVALID');

  // 3. Removed ancestry_headers + wrong expected hash -> INVALID
  const noAnc = structuredClone(anc);
  noAnc.ancestry_headers = [];
  assert.equal(await classifyMismatch(noAnc), 'INVALID');

  // 4. Wrong expected block number + wrong expected hash -> INVALID
  assert.equal(await classifyMismatch(anc, { expectedBlockNumber: '9999' }), 'INVALID');

  // 5. Corrupted MPT proof + wrong expected hash -> INVALID
  const badMpt = structuredClone(anc);
  badMpt.transaction.proof[0] = '0x' + (badMpt.transaction.proof[0].slice(2, 4) === '00' ? '01' : '00') + badMpt.transaction.proof[0].slice(4);
  assert.equal(await classifyMismatch(badMpt), 'INVALID');

  // 6. Contradictory checkpoint + wrong expected hash -> INVALID
  const badCp = structuredClone(anc);
  badCp.checkpoint.execution_block_hash = '0x' + '33'.repeat(32);
  assert.equal(await classifyMismatch(badCp), 'INVALID');

  // 7. Invalid signature & wrong network domain + wrong expected hash -> INVALID
  const badSig = structuredClone(anc);
  const s = badSig.finality_bundle.finalization_message.signature;
  badSig.finality_bundle.finalization_message.signature = '0x' + (s.slice(2, 4) === '00' ? '01' : '00') + s.slice(4);
  assert.equal(await classifyMismatch(badSig), 'INVALID');

  const badDomain = structuredClone(anc);
  badDomain.finality_bundle.fork_version = '0x00019481';
  badDomain.checkpoint.finality_bundle.fork_version = '0x00019481';
  assert.equal(await classifyMismatch(badDomain), 'INVALID');
});

test('RC7-04: fixture inventory matches actual transaction envelope types', () => {
  const tx186 = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
  assert.equal(tx186.transaction.type, 2);

  const b155407 = loadJson('fixtures/evm/block_155407.json');
  const counts = {};
  for (const tx of b155407.transactions) {
    const t = tx.type ?? '0x0';
    counts[t] = (counts[t] || 0) + 1;
  }
  assert.equal(b155407.transactions.length, 88);
  assert.equal(counts['0x0'], 15);
  assert.equal(counts['0x2'], 73);
  assert.equal(counts['0x1'] ?? 0, 0);
});
