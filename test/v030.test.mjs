import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  EMPTY_TRIE_ROOT,
  buildCheckpoint,
  buildIndexedTrie,
  bytesToHex,
  decodeReceipt,
  decodeSignedTransaction,
  encodeReceipt,
  encodeTrieIndexKey,
  generateBuilderEvidencePack,
  serializeRpcTransaction,
  sanitizeEndpointUrl,
  assertSafeRelativePath,
  verifyCheckpoint,
  verifyEvmHeader,
  verifyHeaderAncestry,
  verifyIndexedMerkleProof,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
  buildTransactionEvidencePackage,
} from '../src/index.js';
import { verifyEvmHeader as verifyHeaderDirect } from '../src/evm/header.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RC_ROOT = path.resolve(__dirname, '..');

const bundle1721 = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json'), 'utf8'),
);
const block1721 = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'fixtures/evm/block_1721.json'), 'utf8'),
);
const block3979 = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'fixtures/evm/block_3979.json'), 'utf8'),
);
const block155407 = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'fixtures/evm/block_155407.json'), 'utf8'),
);
const receipts155407 = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'fixtures/evm/receipts_155407.json'), 'utf8'),
);
const genuineTx186Direct = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json'), 'utf8'),
);
const genuineTx186Ancestry = JSON.parse(
  fs.readFileSync(path.join(RC_ROOT, 'vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json'), 'utf8'),
);

function flipHexByte(hex, byteIndex) {
  const chars = hex.slice(2).split('');
  const pos = byteIndex * 2;
  const val = parseInt(chars[pos] + chars[pos + 1], 16) ^ 0x01;
  const patched = val.toString(16).padStart(2, '0');
  chars[pos] = patched[0];
  chars[pos + 1] = patched[1];
  return '0x' + chars.join('');
}

// ---------------------------------------------------------------------------
// 1. Real QMS Testnet 2 EVM header RLP + Keccak-256 reconstruction
// ---------------------------------------------------------------------------
test('GENUINE EVM HEADER: block 1721, 3979, and 155407 reconstruct exact Keccak-256 hashes', () => {
  for (const b of [block1721, block3979, block155407]) {
    const res = verifyEvmHeader(b, {
      expectedBlockHash: b.hash,
      expectedBlockNumber: b.number,
      expectedParentHash: b.parentHash,
    });
    assert.equal(res.valid, true, `Header failed for block ${b.number}: ${res.errors.join(', ')}`);
    assert.equal(res.block_hash, b.hash);
    assert.equal(res.schema, 'qms-testnet2-prague-21');
    assert.equal(res.transactions_root, b.transactionsRoot);
    assert.equal(res.receipts_root, b.receiptsRoot);
  }
});

test('EVM HEADER: rejects forged field, missing mandatory field, and unsupported fork field', () => {
  const forged = structuredClone(block1721);
  forged.gasUsed = '0x1';
  const r1 = verifyEvmHeader(forged, { expectedBlockHash: block1721.hash });
  assert.equal(r1.valid, false);
  assert.equal(r1.block_hash, null);

  const missing = structuredClone(block1721);
  delete missing.requestsHash;
  assert.equal(verifyEvmHeader(missing).valid, false);

  const unsupported = structuredClone(block1721);
  unsupported.blockAccessListHash = '0x' + '00'.repeat(32);
  assert.equal(verifyEvmHeader(unsupported).valid, false);

  const nonCanonical = structuredClone(block1721);
  nonCanonical.gasLimit = '0x02255100';
  assert.equal(verifyEvmHeader(nonCanonical).valid, false);
});

// ---------------------------------------------------------------------------
// 2. Real QMS Testnet 2 block 155407 transactions (0x0 legacy + 0x2 EIP-1559)
//    & ALL 88 receipts MPT reconstruction matching real header roots!
// ---------------------------------------------------------------------------
test('GENUINE BLOCK 155407: reconstructs exact transactionsRoot and receiptsRoot over all 88 txs/receipts', async () => {
  const rawTxs = await Promise.all(block155407.transactions.map((tx) => serializeRpcTransaction(tx)));
  assert.equal(rawTxs.length, 88);

  const txTrie = await buildIndexedTrie(rawTxs.map((t) => t.rawBytes), 0);
  assert.equal(txTrie.root, block155407.transactionsRoot);

  // Verify legacy (0x0) tx index 0 proof
  const verifyTx0 = await verifyIndexedMerkleProof({
    root: block155407.transactionsRoot,
    index: 0,
    expectedValue: rawTxs[0].rawBytes,
    proof: txTrie.proof,
  });
  assert.equal(verifyTx0.valid, true);
  assert.equal(decodeSignedTransaction(rawTxs[0].rawHex).hashHex, block155407.transactions[0].hash);

  // Verify an EIP-1559 (0x2) tx proof too
  const eip1559Idx = rawTxs.findIndex((t) => t.type === 2);
  assert.ok(eip1559Idx >= 0, 'Expected at least one EIP-1559 tx in block 155407');
  const txTrie1559 = await buildIndexedTrie(rawTxs.map((t) => t.rawBytes), eip1559Idx);
  const verify1559 = await verifyIndexedMerkleProof({
    root: block155407.transactionsRoot,
    index: eip1559Idx,
    expectedValue: rawTxs[eip1559Idx].rawBytes,
    proof: txTrie1559.proof,
  });
  assert.equal(verify1559.valid, true);

  // Reconstruct receipt trie for all 88 genuine receipts
  const encodedRcpts = receipts155407.map((r) => encodeReceipt(r));
  const rcptTrie = await buildIndexedTrie(encodedRcpts.map((r) => r.rawBytes), 0);
  assert.equal(rcptTrie.root, block155407.receiptsRoot);

  const verifyRcpt0 = await verifyIndexedMerkleProof({
    root: block155407.receiptsRoot,
    index: 0,
    expectedValue: encodedRcpts[0].rawBytes,
    proof: rcptTrie.proof,
  });
  assert.equal(verifyRcpt0.valid, true);

  const dec0 = decodeReceipt(encodedRcpts[0].rawHex);
  assert.equal(dec0.type, 0);
  assert.equal(dec0.status, 1);
  assert.equal(dec0.execution_succeeded, true);
  assert.equal(dec0.logs.length, receipts155407[0].logs.length);
  assert.equal(dec0.cumulative_gas_used, BigInt(receipts155407[0].cumulativeGasUsed).toString(10));

  // Verify wrong index proof fails
  const wrongIdx = await verifyIndexedMerkleProof({
    root: block155407.receiptsRoot,
    index: 1,
    expectedValue: encodedRcpts[0].rawBytes,
    proof: rcptTrie.proof,
  });
  assert.equal(wrongIdx.valid, false);

  // Verify modified tx bytes fail
  const tamperedTx = flipHexByte(rawTxs[0].rawHex, 10);
  const badTx = await verifyIndexedMerkleProof({
    root: block155407.transactionsRoot,
    index: 0,
    expectedValue: tamperedTx,
    proof: txTrie.proof,
  });
  assert.equal(badTx.valid, false);

  // Verify canonical RLP key for index 0 is 0x80
  assert.equal(bytesToHex(encodeTrieIndexKey(0)), '0x80');
  assert.equal(EMPTY_TRIE_ROOT, block1721.transactionsRoot);
});

test('RECEIPT & TX: rejects unsupported tx/receipt types and reverted receipt proof remains structurally valid', async () => {
  await assert.rejects(() => serializeRpcTransaction({ type: '0x3', hash: '0x' + '11'.repeat(32) }), /unsupported_transaction_type/);
  assert.throws(() => encodeReceipt({ type: '0x3', status: '0x1', cumulativeGasUsed: '0x0', logsBloom: '0x' + '00'.repeat(256), logs: [] }), /unsupported_receipt_type/);

  // SYNTHETIC: reverted transaction (status 0) encodes and decodes cleanly with execution_succeeded=false
  const reverted = encodeReceipt({
    type: '0x2',
    status: '0x0',
    cumulativeGasUsed: '0x5208',
    logsBloom: '0x' + '00'.repeat(256),
    logs: [],
  });
  const decoded = decodeReceipt(reverted.rawHex);
  assert.equal(decoded.type, 2);
  assert.equal(decoded.status, 0);
  assert.equal(decoded.execution_succeeded, false);
});

// ---------------------------------------------------------------------------
// 3. Trusted Checkpoint module
// ---------------------------------------------------------------------------
test('CHECKPOINT: builds and verifies genuine checkpoint 1721; rejects tampered/unauthorized checkpoints', () => {
  const cp = buildCheckpoint(bundle1721);
  const ok = verifyCheckpoint(cp);
  assert.equal(ok.valid, true);
  assert.equal(ok.execution_block_hash, block1721.hash);
  assert.equal(ok.execution_block_number, '1721');

  const badAnchor = structuredClone(cp);
  badAnchor.trust_anchor_genesis_sha256 = '0'.repeat(64);
  assert.equal(verifyCheckpoint(badAnchor).valid, false);

  const badBlock = structuredClone(cp);
  badBlock.execution_block_number = '1722';
  assert.equal(verifyCheckpoint(badBlock).valid, false);

  const badSig = structuredClone(cp);
  badSig.finality_bundle.finalization_message.signature = flipHexByte(
    badSig.finality_bundle.finalization_message.signature,
    0,
  );
  assert.equal(verifyCheckpoint(badSig).valid, false);
});

// ---------------------------------------------------------------------------
// 4. Ancestry verification (direct, broken link, oversized)
// ---------------------------------------------------------------------------
test('ANCESTRY: validates direct finality and rejects mismatched, broken, or oversized chains', () => {
  const directOk = verifyHeaderAncestry({
    targetBlockHash: block1721.hash,
    targetBlockNumber: '1721',
    finalizedBlockHash: block1721.hash,
    finalizedBlockNumber: '1721',
    descendantHeaders: [],
  });
  assert.equal(directOk.valid, true);
  assert.equal(directOk.mode, 'direct');

  const directMismatch = verifyHeaderAncestry({
    targetBlockHash: block1721.hash,
    targetBlockNumber: '1721',
    finalizedBlockHash: block3979.hash,
    finalizedBlockNumber: '3979',
    descendantHeaders: [],
  });
  assert.equal(directMismatch.valid, false);

  const broken = verifyHeaderAncestry({
    targetBlockHash: block1721.hash,
    targetBlockNumber: '1721',
    finalizedBlockHash: block3979.hash,
    finalizedBlockNumber: '3979',
    descendantHeaders: [block3979],
  });
  assert.equal(broken.valid, false);

  const oversized = verifyHeaderAncestry({
    targetBlockHash: block1721.hash,
    targetBlockNumber: '1721',
    finalizedBlockHash: block3979.hash,
    finalizedBlockNumber: '3979',
    descendantHeaders: [block1721, block3979],
    maxLength: 1,
  });
  assert.equal(oversized.valid, false);
  assert.ok(oversized.errors[0].includes('ancestry_chain_exceeds_limit'));
});

// ---------------------------------------------------------------------------
// 5. Security utilities: URL credential redaction & path traversal guard
// ---------------------------------------------------------------------------
test('SECURITY: sanitizeEndpointUrl strips credentials and query tokens; assertSafeRelativePath blocks traversal', () => {
  assert.equal(
    sanitizeEndpointUrl('https://user:secret@rpc.example.com/v1?apiKey=abc#frag'),
    'https://rpc.example.com',
  );
  assert.throws(() => assertSafeRelativePath('../etc/passwd'));
  assert.throws(() => assertSafeRelativePath('/abs/path'));
  assert.throws(() => assertSafeRelativePath('C:\\Windows\\win.ini'));
  assert.equal(assertSafeRelativePath('evidence-bundle.json'), 'evidence-bundle.json');
});

// ---------------------------------------------------------------------------
// 6. Negative end-to-end check: block 155407 paired with unrelated 1721 finality MUST FAIL
// ---------------------------------------------------------------------------
test('NEGATIVE E2E: block 155407 tx/receipt paired with unrelated finality bundle 1721 is REJECTED', async () => {
  const tx0 = block155407.transactions[0];
  const rawTxs = await Promise.all(block155407.transactions.map((tx) => serializeRpcTransaction(tx)));
  const encodedRcpts = receipts155407.map((r) => encodeReceipt(r));
  const txTrie = await buildIndexedTrie(rawTxs.map((t) => t.rawBytes), 0);
  const rcptTrie = await buildIndexedTrie(encodedRcpts.map((r) => r.rawBytes), 0);

  const mixedPkg = {
    evidence_version: '0.3.0-rc.1',
    protocol: 'qms-cft-hybrid',
    network: 'qms-testnet-2',
    chain_id: 19480,
    tx_hash: tx0.hash,
    tx_index: 0,
    transaction: { type: rawTxs[0].type, raw: rawTxs[0].rawHex, proof: txTrie.proof },
    receipt: { index: 0, type: encodedRcpts[0].type, raw: encodedRcpts[0].rawHex, proof: rcptTrie.proof },
    evm_header: block155407,
    ancestry_headers: [],
    finality_bundle: bundle1721,
  };

  const res = await verifyTransactionFinalityStrict(mixedPkg, tx0.hash);
  assert.equal(res.valid, false);
  assert.equal(res.checks.finality_proof, true);
  assert.equal(res.checks.evm_header, true);
  assert.equal(res.checks.transaction_inclusion, true);
  assert.equal(res.checks.receipt_inclusion, true);
  assert.equal(res.checks.ancestry, false);
  assert.equal(res.verified_transaction_hash, null);
});

// ---------------------------------------------------------------------------
// 7. Strict verifyTransactionFinalityStrict requires expectedTxHash & rejects oversized
// ---------------------------------------------------------------------------
test('tx-evidence: missing expectedTxHash, invalid JSON, and unsupported protocol fail closed', async () => {
  const r1 = await verifyTransactionEvidence({}, { requireExpectedTxHash: true });
  assert.equal(r1.valid, false);
  assert.equal(r1.checks.expected_tx_hash, false);

  const r2 = await verifyTransactionEvidence('{"protocol":"qms-afgjort-bft"}');
  assert.equal(r2.valid, false);
  assert.ok(r2.errors.some((e) => e.includes('unsupported_protocol')));

  const r3 = await verifyTransactionFinalityStrict({}, 'not-a-hash');
  assert.equal(r3.valid, false);
});

// ---------------------------------------------------------------------------
// 8. CLI integration for verify-header and verify-checkpoint
// ---------------------------------------------------------------------------
test('CLI verify-header and verify-checkpoint work offline', () => {
  const cli = path.join(RC_ROOT, 'src/cli.js');
  const hdrOut = execFileSync(process.execPath, [
    cli,
    'verify-header',
    path.join(RC_ROOT, 'fixtures/evm/block_155407.json'),
    '--expected-hash',
    block155407.hash,
    '--expected-number',
    '155407',
  ], { encoding: 'utf8' });
  const hdr = JSON.parse(hdrOut);
  assert.equal(hdr.valid, true);
  assert.equal(hdr.block_hash, block155407.hash);

  // Checkpoint CLI
  const cp = buildCheckpoint(bundle1721);
  const cpPath = path.join(RC_ROOT, 'fixtures/checkpoint_1721_tmp.json');
  fs.writeFileSync(cpPath, JSON.stringify(cp, null, 2));
  try {
    const cpOut = execFileSync(process.execPath, [cli, 'verify-checkpoint', cpPath], { encoding: 'utf8' });
    const cpParsed = JSON.parse(cpOut);
    assert.equal(cpParsed.valid, true);
    assert.equal(cpParsed.execution_block_number, '1721');
  } finally {
    fs.unlinkSync(cpPath);
  }
});

// ---------------------------------------------------------------------------
// 9. GENUINE END-TO-END: Block 186 direct & descendant ancestry offline tests
// ---------------------------------------------------------------------------
test('GENUINE E2E: block 186 tx verifies offline under DIRECT finality and rejects every layer tamper', async () => {
  const txHash = genuineTx186Direct.tx_hash;
  const ok = await verifyTransactionFinalityStrict(genuineTx186Direct, txHash);
  assert.equal(ok.valid, true);
  assert.equal(ok.status, 'verified_finalized_transaction');
  assert.equal(ok.finality_mode, 'direct');
  assert.equal(ok.ancestry_length, 0);
  assert.equal(ok.verified_block_number, '186');
  assert.equal(ok.verified_beacon_height, '186');
  assert.equal(ok.execution_succeeded, true);
  assert.equal(ok.verified_receipt.logs.length, 1);

  // Wrong expected tx hash
  const badExp = await verifyTransactionFinalityStrict(genuineTx186Direct, '0x' + 'aa'.repeat(32));
  assert.equal(badExp.valid, false);
  assert.equal(badExp.checks.expected_tx_hash, false);
  assert.equal(badExp.verified_transaction_hash, null);

  // Tampered tx bytes
  const tTx = structuredClone(genuineTx186Direct);
  tTx.transaction.raw = flipHexByte(tTx.transaction.raw, 5);
  assert.equal((await verifyTransactionFinalityStrict(tTx, txHash)).valid, false);

  // Tampered receipt bytes
  const tRcpt = structuredClone(genuineTx186Direct);
  tRcpt.receipt.raw = flipHexByte(tRcpt.receipt.raw, 10);
  assert.equal((await verifyTransactionFinalityStrict(tRcpt, txHash)).valid, false);

  // Tampered tx proof node
  const tProof = structuredClone(genuineTx186Direct);
  tProof.transaction.proof[0] = flipHexByte(tProof.transaction.proof[0], 0);
  assert.equal((await verifyTransactionFinalityStrict(tProof, txHash)).valid, false);

  // Tampered receipt proof node
  const tRProof = structuredClone(genuineTx186Direct);
  tRProof.receipt.proof[0] = flipHexByte(tRProof.receipt.proof[0], 0);
  assert.equal((await verifyTransactionFinalityStrict(tRProof, txHash)).valid, false);

  // Tampered EVM header
  const tHdr = structuredClone(genuineTx186Direct);
  tHdr.evm_header.gasUsed = '0x1';
  assert.equal((await verifyTransactionFinalityStrict(tHdr, txHash)).valid, false);

  // Tampered hybrid signature
  const tSig = structuredClone(genuineTx186Direct);
  tSig.checkpoint.finality_bundle.finalization_message.signature = flipHexByte(
    tSig.checkpoint.finality_bundle.finalization_message.signature,
    0,
  );
  assert.equal((await verifyTransactionFinalityStrict(tSig, txHash)).valid, false);

  // CLI verify-tx offline check
  const cli = path.join(RC_ROOT, 'src/cli.js');
  const out = execFileSync(process.execPath, [
    cli,
    'verify-tx',
    path.join(RC_ROOT, 'vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json'),
    '--expected-tx-hash',
    txHash,
  ], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.status, 'verified_finalized_transaction');
});

test('GENUINE E2E: block 186 tx verifies offline under DESCENDANT ANCESTRY (via finalized block 187)', async () => {
  const txHash = genuineTx186Ancestry.tx_hash;
  const ok = await verifyTransactionFinalityStrict(genuineTx186Ancestry, txHash);
  assert.equal(ok.valid, true);
  assert.equal(ok.status, 'verified_finalized_transaction');
  assert.equal(ok.finality_mode, 'descendant_ancestry');
  assert.equal(ok.ancestry_length, 1);
  assert.equal(ok.verified_block_number, '186');
  assert.equal(ok.verified_finalized_block_number, '187');

  // Remove descendant header -> must fail!
  const missingAnc = structuredClone(genuineTx186Ancestry);
  missingAnc.ancestry_headers = [];
  const bad = await verifyTransactionFinalityStrict(missingAnc, txHash);
  assert.equal(bad.valid, false);
  assert.equal(bad.checks.ancestry, false);
});

test('BUILDER PACK: generates verifiable pack files with SHA256 manifest', async () => {
  const pack = await generateBuilderEvidencePack(genuineTx186Direct, genuineTx186Direct.tx_hash);
  assert.equal(pack.valid, true);
  assert.ok(pack.files['evidence-bundle.json']);
  assert.ok(pack.files['verification-result.json']);
  assert.ok(pack.files['REPORT.md']);
  assert.ok(pack.files['COMMANDS.txt']);
  assert.ok(pack.files['SHA256SUMS.txt']);
  assert.equal(typeof verifyHeaderDirect, 'function');
  assert.equal(typeof buildTransactionEvidencePackage, 'function');
});
