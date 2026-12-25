import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519.js';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { sha256 } from '@noble/hashes/sha2.js';
import {
  QMS_TESTNET2_TRUST_ANCHOR,
  SSZ_GINDEX,
  buildExecutionInclusionProofs,
  bytesToHex,
  extractProofBundleFromCasimir,
  hashTreeRootFinalizedRoot,
  hashTreeRootTransactions,
  hashTreeRootWithdrawals,
  hexToBytesStrict,
  parseCanonicalUint64,
  validateGenesisBytes,
  verifyExecutionBlockFinality,
  verifyProofBundle,
} from '../src/index.js';
import { buildContext, messageRepresentative } from '../src/adapters/qms-cft-hybrid.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RC_ROOT = path.resolve(__dirname, '..');
const FIXTURES_DIR = path.join(RC_ROOT, 'fixtures');

const bundle1721 = JSON.parse(fs.readFileSync(path.join(RC_ROOT, 'vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json'), 'utf8'));
const bundle3979 = JSON.parse(fs.readFileSync(path.join(RC_ROOT, 'vectors/upgraded/qms_testnet2_bundle_3983_to_3979.json'), 'utf8'));

function flipHexByte(hex, byteIndex) {
  const chars = hex.slice(2).split('');
  const pos = byteIndex * 2;
  const val = parseInt(chars[pos] + chars[pos + 1], 16) ^ 0x01;
  const patched = val.toString(16).padStart(2, '0');
  chars[pos] = patched[0];
  chars[pos + 1] = patched[1];
  return '0x' + chars.join('');
}

function concatBytes(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

const REQUIRED_RESULT_KEYS = [
  'status',
  'valid',
  'consensus_verified',
  'execution_bound',
  'protocol',
  'network',
  'chain_id',
  'trust_model',
  'trust_anchor_genesis_sha256',
  'trust_anchor_pk_sha256',
  'finalized_height',
  'finalized_root',
  'verified_execution_block_hash',
  'verified_execution_block_number',
  'carrier_slot',
  'carrier_slot_verified',
  'provenance',
  'diagnostics',
  'context_hex',
  'message_tree_hash',
  'message_representative_len',
  'checks',
  'errors',
  'warnings',
];

function assertResultShape(res) {
  for (const k of REQUIRED_RESULT_KEYS) {
    assert.ok(Object.prototype.hasOwnProperty.call(res, k), `Missing VerificationResult field: ${k}`);
  }
  assert.equal(res.carrier_slot_verified, false);
  assert.equal(res.provenance.verified, false);
  assert.ok(Object.prototype.hasOwnProperty.call(res.diagnostics, 'inclusion_block_hash'));
  assert.ok(Object.prototype.hasOwnProperty.call(res.diagnostics, 'inclusion_block_number'));
  assert.ok(Array.isArray(res.errors));
  assert.ok(Array.isArray(res.warnings));
  assert.ok(res.checks && typeof res.checks === 'object');
}

// ---------------------------------------------------------------------------
// 1. Offline verification of genuine upgraded bundles
// ---------------------------------------------------------------------------
test('genuine 1724 -> 1721 verifies as execution_bound offline (hash + number)', () => {
  const res = verifyExecutionBlockFinality(
    bundle1721,
    '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
    '1721',
  );
  assertResultShape(res);
  assert.equal(res.status, 'execution_bound');
  assert.equal(res.valid, true);
  assert.equal(res.consensus_verified, true);
  assert.equal(res.execution_bound, true);
  assert.equal(res.verified_execution_block_hash, '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7');
  assert.equal(res.verified_execution_block_number, '1721');
  assert.equal(res.checks.mldsa44_signature, true);
  assert.equal(res.checks.ed25519_signature, true);
  assert.equal(res.checks.key_authorized, true);
  assert.equal(res.checks.header_binding, true);
  assert.equal(res.checks.execution_block_hash_inclusion, true);
  assert.equal(res.checks.execution_block_number_inclusion, true);
  assert.equal(res.checks.expected_execution_block_hash, true);
  assert.equal(res.checks.expected_execution_block_number, true);
  assert.equal(res.provenance.carrier_slot, '1724');
  assert.equal(res.provenance.verified, false);
});

test('genuine 3983 -> 3979 verifies as execution_bound offline (hash + number)', () => {
  const res = verifyExecutionBlockFinality(
    bundle3979,
    '0x6a24247a82746da34696258db4f01c88b62db304a5892a833c374cce927169c9',
    '3979',
  );
  assertResultShape(res);
  assert.equal(res.status, 'execution_bound');
  assert.equal(res.valid, true);
  assert.equal(res.verified_execution_block_number, '3979');
  assert.equal(res.provenance.carrier_slot, '3983');
  assert.equal(res.provenance.verified, false);
});

test('genuine bundled genesis.ssz validates against pinned trust anchor; tampered fails', () => {
  const genesisPath = path.join(FIXTURES_DIR, 'genesis/genesis.ssz');
  const bytes = new Uint8Array(fs.readFileSync(genesisPath));
  const ok = validateGenesisBytes(bytes);
  assert.equal(ok.valid, true);
  assert.equal(ok.finalizer_public_key_sha256, '8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc');

  const tampered = new Uint8Array(bytes);
  tampered[QMS_TESTNET2_TRUST_ANCHOR.genesisFinalizerKeyOffset] ^= 1;
  const bad = validateGenesisBytes(tampered);
  assert.equal(bad.valid, false);
});

// ---------------------------------------------------------------------------
// 2. Adversarial authorization tests
// ---------------------------------------------------------------------------
test('adversarial: self-signed proof with unauthorized hybrid keypair is REJECTED', () => {
  const mlSeed = new Uint8Array(32).fill(7);
  const mlKeys = ml_dsa44.keygen(mlSeed);
  const edPriv = new Uint8Array(32).fill(9);
  const edPub = ed25519.getPublicKey(edPriv);
  const roguePk = concatBytes(mlKeys.publicKey, edPub);

  const b = structuredClone(bundle1721);
  b.finalizer_public_key = bytesToHex(roguePk);

  const ctx = buildContext(
    0,
    hexToBytesStrict(QMS_TESTNET2_TRUST_ANCHOR.forkVersion, 4),
    hexToBytesStrict(QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot, 32),
  );
  const msg = hashTreeRootFinalizedRoot(
    hexToBytesStrict(b.finalization_message.message.finalized_root.root, 32),
    b.finalization_message.message.finalized_root.height,
  );
  const mPrime = messageRepresentative(msg, ctx);
  const mlSig = ml_dsa44.sign(mPrime, mlKeys.secretKey);
  const edSig = ed25519.sign(mPrime, edPriv);
  b.finalization_message.signature = bytesToHex(concatBytes(mlSig, edSig));

  const res = verifyProofBundle(b, { requireExecutionBinding: true });
  assertResultShape(res);
  assert.equal(res.status, 'invalid');
  assert.equal(res.valid, false);
  assert.equal(res.checks.key_authorized, false);
  assert.equal(res.verified_execution_block_hash, null);
  assert.equal(res.verified_execution_block_number, null);
  assert.equal(res.finalized_height, null);
  assert.equal(res.finalized_root, null);
  assert.ok(res.errors.includes('unauthorized_public_key'));
});

test('adversarial: altered public key in bundle or options is REJECTED', () => {
  const b = structuredClone(bundle1721);
  b.finalizer_public_key = flipHexByte(b.finalizer_public_key, 1320);
  const r1 = verifyProofBundle(b);
  assertResultShape(r1);
  assert.equal(r1.valid, false);
  assert.equal(r1.checks.key_authorized, false);
  assert.equal(r1.verified_execution_block_hash, null);

  const r2 = verifyProofBundle(bundle1721, {
    expectedPublicKey: flipHexByte(QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKey, 5),
  });
  assertResultShape(r2);
  assert.equal(r2.valid, false);
  assert.equal(r2.checks.key_authorized, false);
  assert.equal(r2.verified_execution_block_hash, null);
});

test('adversarial: unsupported key rotation field is REJECTED', () => {
  const b = structuredClone(bundle1721);
  b.key_rotation = { new_key: '0x00' };
  const res = verifyProofBundle(b);
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.ok(res.errors.some((e) => e.includes('unsupported_key_rotation')));
});

// ---------------------------------------------------------------------------
// 3. Signature & message tampering
// ---------------------------------------------------------------------------
test('adversarial: modified ML-DSA-44 signature alone fails and nulls verified EL fields', () => {
  const b = structuredClone(bundle1721);
  b.finalization_message.signature = flipHexByte(b.finalization_message.signature, 0);
  const res = verifyProofBundle(b);
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.equal(res.checks.mldsa44_signature, false);
  assert.equal(res.checks.ed25519_signature, true);
  assert.equal(res.verified_execution_block_hash, null);
  assert.equal(res.verified_execution_block_number, null);
  // Raw Merkle inclusion leaf is kept strictly under diagnostics
  assert.equal(res.diagnostics.inclusion_block_hash, '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7');
  assert.equal(res.diagnostics.inclusion_block_number, '1721');
});

test('adversarial: modified Ed25519 signature alone fails and nulls verified EL fields', () => {
  const b = structuredClone(bundle1721);
  b.finalization_message.signature = flipHexByte(b.finalization_message.signature, 2420);
  const res = verifyProofBundle(b);
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.equal(res.checks.mldsa44_signature, true);
  assert.equal(res.checks.ed25519_signature, false);
  assert.equal(res.verified_execution_block_hash, null);
  assert.equal(res.verified_execution_block_number, null);
});

test('adversarial: modified signed message fails both signatures', () => {
  const b = structuredClone(bundle1721);
  b.finalization_message.message.finalized_root.height = '1722';
  const res = verifyProofBundle(b);
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.equal(res.checks.mldsa44_signature, false);
  assert.equal(res.checks.ed25519_signature, false);
  assert.equal(res.verified_execution_block_hash, null);
  assert.equal(res.verified_execution_block_number, null);
});

// ---------------------------------------------------------------------------
// 4. Fail-closed on missing mandatory evidence
// ---------------------------------------------------------------------------
test('fail-closed: missing target_header & execution_inclusion returns consensus_verified (valid:false) or incomplete', () => {
  const b = structuredClone(bundle1721);
  delete b.target_header;
  delete b.execution_inclusion;

  const rDefault = verifyProofBundle(b);
  assertResultShape(rDefault);
  assert.equal(rDefault.status, 'consensus_verified');
  assert.equal(rDefault.consensus_verified, true);
  assert.equal(rDefault.execution_bound, false);
  assert.equal(rDefault.valid, false);

  const rStrict = verifyProofBundle(b, { requireExecutionBinding: true });
  assertResultShape(rStrict);
  assert.equal(rStrict.status, 'incomplete');
  assert.equal(rStrict.valid, false);
});

test('fail-closed: missing execution_inclusion when expected EL hash requested fails', () => {
  const b = structuredClone(bundle1721);
  delete b.execution_inclusion;
  const res = verifyExecutionBlockFinality(
    b,
    '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
  );
  assertResultShape(res);
  assert.equal(res.status, 'invalid');
  assert.equal(res.valid, false);
  assert.equal(res.checks.expected_execution_block_hash, false);
});

// ---------------------------------------------------------------------------
// 5. uint64 overflow & non-canonical numeric encoding
// ---------------------------------------------------------------------------
test('adversarial: uint64 overflow and invalid numeric encodings are REJECTED', () => {
  for (const bad of ['18446744073709551616', '01721', '-1', '0x6b9', '1721.0', ' 1721', '', Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => parseCanonicalUint64(bad, 'height'));
  }
  const b = structuredClone(bundle1721);
  b.finalization_message.message.finalized_root.height = '18446744073709551616';
  const res = verifyProofBundle(b);
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.equal(res.checks.encoding, false);
});

// ---------------------------------------------------------------------------
// 6. Network domain & genesis mismatches
// ---------------------------------------------------------------------------
test('adversarial: incorrect network domain, fork_version, genesis root, genesis sha256 fail', () => {
  for (const mutate of [
    (x) => { x.fork_version = '0x00019481'; },
    (x) => { x.genesis_state_root = flipHexByte(x.genesis_state_root, 0); },
    (x) => { x.genesis_ssz_sha256 = '0'.repeat(64); },
    (x) => { x.chain_id = 1; },
    (x) => { x.context_type = 1; },
  ]) {
    const b = structuredClone(bundle1721);
    mutate(b);
    const res = verifyProofBundle(b);
    assertResultShape(res);
    assert.equal(res.valid, false);
    assert.equal(res.checks.network_domain, false);
    assert.equal(res.verified_execution_block_hash, null);
    assert.equal(res.verified_execution_block_number, null);
  }
});

// ---------------------------------------------------------------------------
// 7. SSZ Merkle branch, leaf, gindex, depth & execution expectation attacks
// ---------------------------------------------------------------------------
test('adversarial: tampered Merkle branch, leaf, gindex, depth, EL hash, EL number fail', () => {
  const b1 = structuredClone(bundle1721);
  b1.execution_inclusion.block_hash_proof.branch[0] = flipHexByte(b1.execution_inclusion.block_hash_proof.branch[0], 0);
  const r1 = verifyProofBundle(b1);
  assertResultShape(r1);
  assert.equal(r1.checks.execution_block_hash_inclusion, false);
  assert.equal(r1.verified_execution_block_hash, null);
  assert.equal(r1.verified_execution_block_number, null);

  const b2 = structuredClone(bundle1721);
  b2.execution_inclusion.block_hash_proof.leaf = flipHexByte(b2.execution_inclusion.block_hash_proof.leaf, 0);
  const r2 = verifyProofBundle(b2);
  assert.equal(r2.checks.execution_block_hash_inclusion, false);
  assert.equal(r2.verified_execution_block_hash, null);

  const b3 = structuredClone(bundle1721);
  b3.execution_inclusion.block_hash_proof.gindex = SSZ_GINDEX.BLOCK_HASH_IN_HEADER + 1;
  assert.equal(verifyProofBundle(b3).checks.execution_block_hash_inclusion, false);

  const b4 = structuredClone(bundle1721);
  b4.execution_inclusion.block_hash_proof.branch.pop();
  assert.equal(verifyProofBundle(b4).checks.execution_block_hash_inclusion, false);

  const rHashMismatch = verifyExecutionBlockFinality(bundle1721, '0x' + '22'.repeat(32), '1721');
  assertResultShape(rHashMismatch);
  assert.equal(rHashMismatch.valid, false);
  assert.equal(rHashMismatch.checks.expected_execution_block_hash, false);
  assert.equal(rHashMismatch.verified_execution_block_hash, null);
  assert.equal(rHashMismatch.verified_execution_block_number, null);

  const rNumMismatch = verifyExecutionBlockFinality(
    bundle1721,
    '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
    '1722',
  );
  assertResultShape(rNumMismatch);
  assert.equal(rNumMismatch.valid, false);
  assert.equal(rNumMismatch.checks.expected_execution_block_number, false);
  assert.equal(rNumMismatch.verified_execution_block_hash, null);
  assert.equal(rNumMismatch.verified_execution_block_number, null);
});

// ---------------------------------------------------------------------------
// 8. Unsupported protocol (full VerificationResult shape)
// ---------------------------------------------------------------------------
test('unsupported protocol qms-afgjort-bft and unknown protocol return full VerificationResult shape', () => {
  const res = verifyProofBundle(bundle1721, { protocol: 'qms-afgjort-bft' });
  assertResultShape(res);
  assert.equal(res.valid, false);
  assert.equal(res.error, 'unsupported_protocol');

  const unk = verifyProofBundle(bundle1721, { protocol: 'unknown-proto' });
  assertResultShape(unk);
  assert.equal(unk.valid, false);
  assert.equal(unk.error, 'unsupported_protocol');
});

// ---------------------------------------------------------------------------
// 9. Clearly labelled SYNTHETIC SSZ tests for nonempty transactions/withdrawals
// ---------------------------------------------------------------------------
test('SYNTHETIC SSZ: nonempty transactions list hashes deterministically and changes root', () => {
  const emptyRoot = hashTreeRootTransactions([]);
  const nonEmptyRoot = hashTreeRootTransactions(['0x02f8', '0x02f86b0180']);
  const mutatedRoot = hashTreeRootTransactions(['0x02f8', '0x02f86b0181']);
  assert.notEqual(bytesToHex(emptyRoot), bytesToHex(nonEmptyRoot));
  assert.notEqual(bytesToHex(nonEmptyRoot), bytesToHex(mutatedRoot));
});

test('SYNTHETIC SSZ: nonempty withdrawals list changes root on mutation', () => {
  const w1 = [{ index: '0', validator_index: '1', address: '0x' + 'aa'.repeat(20), amount: '100' }];
  const w2 = [{ index: '0', validator_index: '1', address: '0x' + 'aa'.repeat(20), amount: '101' }];
  assert.notEqual(bytesToHex(hashTreeRootWithdrawals(w1)), bytesToHex(hashTreeRootWithdrawals(w2)));
});

// ---------------------------------------------------------------------------
// 10. Extractor integration (self-contained fixtures + fail-closed validation)
// ---------------------------------------------------------------------------
test('extractProofBundleFromCasimir extracts and self-verifies genuine 1724 -> 1721 bundle', async () => {
  const carrierJson = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/carrier_1724.json'), 'utf8'));
  const targetJson = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/target_1721.json'), 'utf8'));

  const mockFetch = async (url) => {
    if (url.endsWith('/eth/v2/beacon/blocks/finalized')) {
      return { ok: true, status: 200, json: async () => carrierJson };
    }
    if (url.includes('0xdcfe6b3d0f6b1fb3ff0215127cef3162e72ea883864a9696f120ca1928ca189e')) {
      return { ok: true, status: 200, json: async () => targetJson };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  const extracted = await extractProofBundleFromCasimir({
    beaconUrl: 'http://127.0.0.1:15052',
    fetchImpl: mockFetch,
  });
  const res = verifyExecutionBlockFinality(
    extracted,
    '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
    '1721',
  );
  assertResultShape(res);
  assert.equal(res.status, 'execution_bound');
  assert.equal(res.valid, true);
});

test('regression: extractProofBundleFromCasimir rejects tampered carrier signature before returning', async () => {
  const carrierJson = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/carrier_1724.json'), 'utf8'));
  const targetJson = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/target_1721.json'), 'utf8'));
  carrierJson.data.message.body.finalization_message.signature = flipHexByte(
    carrierJson.data.message.body.finalization_message.signature,
    0,
  );

  const mockFetch = async (url) => {
    if (url.endsWith('/eth/v2/beacon/blocks/finalized')) {
      return { ok: true, status: 200, json: async () => carrierJson };
    }
    if (url.includes('0xdcfe6b3d0f6b1fb3ff0215127cef3162e72ea883864a9696f120ca1928ca189e')) {
      return { ok: true, status: 200, json: async () => targetJson };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  };

  await assert.rejects(
    () => extractProofBundleFromCasimir({ beaconUrl: 'http://127.0.0.1:15052', fetchImpl: mockFetch }),
    /failed self-verification/i,
  );
});

// ---------------------------------------------------------------------------
// 11. RC2 regressions: verifyExecutionBlockFinality & generic optionality
// ---------------------------------------------------------------------------
test('regression: verifyExecutionBlockFinality requires valid 32-byte expected block hash', () => {
  for (const badHash of [undefined, null, '', '   ', '0x1234', 'not-hex', '0x' + 'aa'.repeat(31), 123]) {
    const res = verifyExecutionBlockFinality(bundle1721, badHash);
    assertResultShape(res);
    assert.equal(res.status, 'invalid');
    assert.equal(res.valid, false);
    assert.equal(res.checks.expected_execution_block_hash, false);
    assert.equal(res.verified_execution_block_hash, null);
  }
});

test('regression: generic verifyProofBundle preserves optional expectations', () => {
  const res = verifyProofBundle(bundle1721, { requireExecutionBinding: true });
  assertResultShape(res);
  assert.equal(res.status, 'execution_bound');
  assert.equal(res.valid, true);
  assert.equal(res.checks.expected_execution_block_hash, null);
  assert.equal(res.checks.expected_execution_block_number, null);
});

// ---------------------------------------------------------------------------
// 12. CLI integration & missing option value regressions
// ---------------------------------------------------------------------------
test('CLI verify succeeds on genuine bundle, fails on mismatch, and rejects missing option values', () => {
  const cli = path.join(RC_ROOT, 'src/cli.js');
  const vec = path.join(RC_ROOT, 'vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
  const out = execFileSync(process.execPath, [
    cli,
    'verify',
    vec,
    '--expected-el-hash',
    '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
    '--expected-el-number',
    '1721',
  ], { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assertResultShape(parsed);
  assert.equal(parsed.status, 'execution_bound');
  assert.equal(parsed.valid, true);

  for (const args of [
    ['verify', vec, '--expected-el-hash', '0x' + '33'.repeat(32)],
    ['verify', vec, '--expected-el-hash'],
    ['verify', vec, '--expected-el-hash', '--allow-consensus-only'],
    ['verify', vec, '--expected-el-number'],
    ['verify', vec, '--protocol'],
    ['extract', '--beacon-url'],
    ['extract', '--beacon-url', 'http://127.0.0.1:5052', '--out'],
    ['extract', '--beacon-url', 'http://127.0.0.1:5052', '--carrier'],
  ]) {
    let failed = false;
    try {
      execFileSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
    } catch (err) {
      failed = err.status === 1;
      const errOut = err.stdout ? JSON.parse(err.stdout) : null;
      if (errOut) {
        assertResultShape(errOut);
        assert.equal(errOut.valid, false);
      }
    }
    assert.equal(failed, true, `CLI should fail for args: ${args.join(' ')}`);
  }
});

// ---------------------------------------------------------------------------
// 13. Web bundle & self-containment checks
// ---------------------------------------------------------------------------
test('web bundle web/dist/witness.js exists, has no external CDN URLs, and app.js uses safe DOM rendering', () => {
  const distPath = path.join(RC_ROOT, 'web/dist/witness.js');
  assert.equal(fs.existsSync(distPath), true);
  const code = fs.readFileSync(distPath, 'utf8');
  assert.ok(code.length > 50_000, 'Expected non-empty bundled app with crypto + vectors');
  assert.equal(code.includes('https://unpkg.com'), false);
  assert.equal(code.includes('https://cdn.jsdelivr.net'), false);

  const appSrc = fs.readFileSync(path.join(RC_ROOT, 'web/src/app.js'), 'utf8');
  assert.equal(appSrc.includes('innerHTML'), false, 'web/src/app.js must not use innerHTML');
  assert.equal(appSrc.includes('outerHTML'), false, 'web/src/app.js must not use outerHTML');
  assert.equal(appSrc.includes('MAX_BUNDLE_BYTES'), true);
  assert.equal(appSrc.includes('originalBundle'), true);

  // Sanity: buildExecutionInclusionProofs still agrees with bundle1721 using internal fixture
  const target1721 = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/target_1721.json'), 'utf8'));
  const rebuilt = buildExecutionInclusionProofs(target1721.data.message);
  assert.equal(rebuilt.beacon_root, bundle1721.finalization_message.message.finalized_root.root);
});

test('self-contained fixtures: rebuild 3983 -> 3979 matches bundle3979', () => {
  const target3979 = JSON.parse(fs.readFileSync(path.join(FIXTURES_DIR, 'evidence/target_3979.json'), 'utf8'));
  const rebuilt = buildExecutionInclusionProofs(target3979.data.message);
  assert.equal(rebuilt.beacon_root, bundle3979.finalization_message.message.finalized_root.root);
  assert.equal(sha256(new Uint8Array([1, 2, 3])).length, 32);
});
