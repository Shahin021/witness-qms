import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  buildCheckpoint,
  collectTransactionEvidence,
  createRpcClient,
  extractProofBundleFromCasimir,
  generateBuilderEvidencePack,
  sanitizeCarrierBlockId,
  sanitizeEndpointUrl,
  sanitizeProvenance,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
} from '../src/index.js';
import { fetchJsonWithGuards } from '../src/http-utils.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

const tx186Direct = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json');
const tx186Ancestry = loadJson('vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json');
const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');
const carrier1724 = loadJson('fixtures/evidence/carrier_1724.json');
const target1721 = loadJson('fixtures/evidence/target_1721.json');

const TX_186_HASH = tx186Direct.tx_hash;

test('RC2-01: expectedBlockNumber enforced in SDK and CLI (fail-closed)', async () => {
  // Exact match passes for both direct and ancestry
  const okDirect = await verifyTransactionFinalityStrict(tx186Direct, TX_186_HASH, {
    expectedBlockNumber: '186',
  });
  assert.equal(okDirect.valid, true);
  assert.equal(okDirect.checks.expected_block_number, true);

  const okAncestry = await verifyTransactionFinalityStrict(tx186Ancestry, TX_186_HASH, {
    expectedBlockNumber: 186,
  });
  assert.equal(okAncestry.valid, true);
  assert.equal(okAncestry.checks.expected_block_number, true);

  // Mismatch fails closed
  const badNum = await verifyTransactionFinalityStrict(tx186Direct, TX_186_HASH, {
    expectedBlockNumber: '187',
  });
  assert.equal(badNum.valid, false);
  assert.equal(badNum.status, 'invalid');
  assert.equal(badNum.checks.expected_block_number, false);
  assert.equal(badNum.verified_block_number, null);
  assert.ok(badNum.errors.includes('expected_block_number_mismatch'));

  // Non-canonical / malformed block numbers fail closed
  for (const bad of ['0186', '-1', 'abc', '', '186.0']) {
    const r = await verifyTransactionEvidence(tx186Direct, {
      expectedTxHash: TX_186_HASH,
      expectedBlockNumber: bad,
    });
    assert.equal(r.valid, false, `Expected failure for expectedBlockNumber=${JSON.stringify(bad)}`);
    assert.equal(r.checks.expected_block_number, false);
  }

  // CLI --expected-block-number pass & fail
  const cliPath = path.join(ROOT, 'src', 'cli.js');
  const vecPath = path.join(ROOT, 'vectors', 'tx-evidence', 'qms_testnet2_genuine_tx_186_direct.json');
  const cliOk = JSON.parse(
    execFileSync(
      process.execPath,
      [cliPath, 'verify-tx', vecPath, '--expected-tx-hash', TX_186_HASH, '--expected-block-number', '186'],
      { encoding: 'utf8' },
    ),
  );
  assert.equal(cliOk.valid, true);
  assert.equal(cliOk.checks.expected_block_number, true);

  let cliFailed = false;
  try {
    execFileSync(
      process.execPath,
      [cliPath, 'verify-tx', vecPath, '--expected-tx-hash', TX_186_HASH, '--expected-block-number', '999'],
      { encoding: 'utf8', stdio: 'pipe' },
    );
  } catch (err) {
    cliFailed = err.status === 1;
    const out = JSON.parse(err.stdout);
    assert.equal(out.valid, false);
    assert.equal(out.checks.expected_block_number, false);
  }
  assert.equal(cliFailed, true);
});

test('RC2-02: rejects inconsistent duplicate finality_bundle vs checkpoint.finality_bundle', async () => {
  // Valid consistent duplicate passes
  const consistentRes = await verifyTransactionFinalityStrict(tx186Direct, TX_186_HASH);
  assert.equal(consistentRes.valid, true);
  assert.equal(consistentRes.checks.finality_consistency, true);

  // Swap top-level finality_bundle with a DIFFERENT valid genuine bundle (block 1721)
  const swapped = structuredClone(tx186Direct);
  swapped.finality_bundle = structuredClone(bundle1721);
  const swapRes = await verifyTransactionFinalityStrict(swapped, TX_186_HASH);
  assert.equal(swapRes.valid, false);
  assert.equal(swapRes.checks.finality_consistency, false);
  assert.ok(swapRes.errors.includes('duplicate_finality_evidence_mismatch'));

  // Corrupt signature on top-level finality_bundle while leaving checkpoint valid
  const sigMismatch = structuredClone(tx186Direct);
  const sig = sigMismatch.finality_bundle.finalization_message.signature;
  const flippedHex = (parseInt(sig.slice(2, 4), 16) ^ 0x01).toString(16).padStart(2, '0');
  sigMismatch.finality_bundle.finalization_message.signature = '0x' + flippedHex + sig.slice(4);
  const sigRes = await verifyTransactionFinalityStrict(sigMismatch, TX_186_HASH);
  assert.equal(sigRes.valid, false);
  assert.equal(sigRes.checks.finality_proof, false);
  assert.equal(sigRes.checks.finality_consistency, false);

  // Mutate top-level bundle source URL? Fine (provenance). Mutate fork_version? Must fail!
  const forkMismatch = structuredClone(tx186Direct);
  forkMismatch.finality_bundle.fork_version = '0x00019481';
  const forkRes = await verifyTransactionFinalityStrict(forkMismatch, TX_186_HASH);
  assert.equal(forkRes.valid, false);
  assert.equal(forkRes.checks.finality_consistency, false);
});

test('RC2-03: strips credentials, query strings, fragments, and sensitive URL paths everywhere', async () => {
  const secretUser = 'FAKE_USER_99';
  const secretPass = 'FAKE_PASS_ZZ';
  const secretPath = 'FAKE_PATH_SECRET_TOKEN_XYZ';
  const secretQuery = 'FAKE_API_KEY_12345';
  const secretFrag = 'FAKE_FRAGMENT_ABC';
  const dirtyUrl = `https://${secretUser}:${secretPass}@rpc.example.invalid:8443/v3/${secretPath}/eth?key=${secretQuery}#${secretFrag}`;

  const clean = sanitizeEndpointUrl(dirtyUrl);
  assert.equal(clean, 'https://rpc.example.invalid:8443');
  for (const s of [secretUser, secretPass, secretPath, secretQuery, secretFrag]) {
    assert.ok(!clean.includes(s), `Leaked secret fragment: ${s}`);
  }

  assert.equal(sanitizeEndpointUrl('not-a-url'), '[redacted-endpoint]');
  assert.equal(sanitizeEndpointUrl('ftp://user:pass@host/path'), '[redacted-endpoint]');
  assert.equal(sanitizeCarrierBlockId('finalized'), 'finalized');
  assert.equal(sanitizeCarrierBlockId('190'), '190');
  assert.equal(sanitizeCarrierBlockId(`secret/${secretPath}`), '[redacted-block-id]');

  const dirtyProv = sanitizeProvenance({
    collected_at_iso: '2026-12-23T00:00:00.000Z',
    execution_rpc: dirtyUrl,
    casimir_api: dirtyUrl,
    carrier_block_id_requested: `token=${secretQuery}`,
    api_key: secretQuery,
    authorization: `Bearer ${secretPath}`,
    rpc_tx_metadata: { from: '0xabc', secret_field: secretPass },
    rpc_receipt_metadata: { gasUsed: '0x5208', token: secretPath },
  });
  const provStr = JSON.stringify(dirtyProv);
  for (const s of [secretUser, secretPass, secretPath, secretQuery, secretFrag, 'api_key', 'authorization', 'secret_field']) {
    assert.ok(!provStr.includes(s), `Provenance leaked: ${s}`);
  }

  // Dirty nested bundles & checkpoints get completely sanitized during Builder Pack export
  const dirtyPkg = structuredClone(tx186Direct);
  dirtyPkg.finality_bundle.source = dirtyUrl;
  dirtyPkg.checkpoint.finality_bundle.source = dirtyUrl;
  dirtyPkg.unverified_provenance = {
    execution_rpc: dirtyUrl,
    casimir_api: dirtyUrl,
    authorization: `Bearer ${secretPath}`,
  };

  const pack = await generateBuilderEvidencePack(dirtyPkg, TX_186_HASH);
  const allPackText = Object.values(pack.files).join('\n');
  for (const s of [secretUser, secretPass, secretPath, secretQuery, secretFrag]) {
    assert.ok(!allPackText.includes(s), `Builder pack leaked: ${s}`);
  }

  // buildCheckpoint also sanitizes source
  const dirtyBundle = structuredClone(bundle1721);
  dirtyBundle.source = dirtyUrl;
  const cp = buildCheckpoint(dirtyBundle);
  assert.equal(cp.finality_bundle.source, 'https://rpc.example.invalid:8443');
});

test('RC2-04: enforces streaming byte limits and timeouts in both HTTP helper, RPC client, and Casimir extractor', async () => {
  // Streaming ReadableStream exceeding byte limit cancels reader and throws immediately
  let cancelled = false;
  let pulls = 0;
  const oversizedStreamFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    body: new ReadableStream({
      pull(controller) {
        pulls += 1;
        controller.enqueue(new Uint8Array(600));
        if (pulls >= 10) controller.close();
      },
      cancel() {
        cancelled = true;
      },
    }),
  });

  await assert.rejects(
    () =>
      fetchJsonWithGuards('http://127.0.0.1:9999/test', {
        fetchImpl: oversizedStreamFetch,
        maxResponseBytes: 1000,
        maxRetries: 0,
      }),
    /exceeds safety limit/i,
  );
  assert.equal(cancelled, true);

  // Declared content-length header exceeding limit rejects without reading body
  const bigHeaderFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers({ 'content-length': '999999' }),
    body: null,
    text: async () => {
      throw new Error('Should not have read body');
    },
  });
  await assert.rejects(
    () =>
      fetchJsonWithGuards('http://127.0.0.1:9999/test', {
        fetchImpl: bigHeaderFetch,
        maxResponseBytes: 1024,
        maxRetries: 0,
      }),
    /exceeds safety limit/i,
  );

  // Timeout aborts slow request cleanly
  const slowFetch = async (_url, { signal }) =>
    new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => {
        const err = new Error('aborted');
        err.name = 'AbortError';
        reject(err);
      });
    });

  await assert.rejects(
    () =>
      createRpcClient('http://127.0.0.1:9999', {
        fetchImpl: slowFetch,
        timeoutMs: 40,
        maxRetries: 0,
      }).call('eth_blockNumber'),
    /timed out/i,
  );

  await assert.rejects(
    () =>
      extractProofBundleFromCasimir({
        beaconUrl: 'http://127.0.0.1:9999/v3/FAKE_SECRET_PATH',
        carrierBlockId: 'finalized',
        fetchImpl: slowFetch,
        timeoutMs: 40,
        maxRetries: 0,
      }),
    /timed out/i,
  );
});

test('RC2-05: Casimir extractor works with captured fixtures and sanitizes source URL', async () => {
  const dirtyBeacon = 'https://user:FAKE_PASS@beacon.example.invalid:5052/v3/FAKE_TOKEN?api=FAKE_KEY#frag';
  const targetRoot = carrier1724.data.message.finalization_message?.message?.finalized_root?.root
    ?? carrier1724.data.message.body.finalization_message.message.finalized_root.root;

  const mockFetch = async (url) => {
    const u = String(url);
    let bodyObj;
    if (u.includes('/eth/v2/beacon/blocks/1724')) bodyObj = carrier1724;
    else if (u.includes(encodeURIComponent(targetRoot))) bodyObj = target1721;
    else return { ok: false, status: 404, headers: new Headers(), text: async () => '{}' };
    const text = JSON.stringify(bodyObj);
    return {
      ok: true,
      status: 200,
      headers: new Headers({ 'content-length': String(Buffer.byteLength(text)) }),
      body: new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(text));
          controller.close();
        },
      }),
    };
  };

  const extracted = await extractProofBundleFromCasimir({
    beaconUrl: dirtyBeacon,
    carrierBlockId: '1724',
    fetchImpl: mockFetch,
    maxRetries: 0,
  });
  assert.equal(extracted.source, 'https://beacon.example.invalid:5052');
  assert.ok(!JSON.stringify(extracted).includes('FAKE_'));
});

test('RC2-06: Builder Evidence Pack ships valid internal SHA256SUMS.txt and documented paths', () => {
  const packDir = path.join(ROOT, 'builder-pack');
  const manifestPath = path.join(packDir, 'SHA256SUMS.txt');
  assert.ok(fs.existsSync(manifestPath), 'builder-pack/SHA256SUMS.txt must exist');

  const lines = fs
    .readFileSync(manifestPath, 'utf8')
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  assert.ok(lines.length >= 7, 'Manifest should list all pack files');

  for (const line of lines) {
    const [expectedHash, relName] = line.split(/\s{2,}/);
    const full = path.join(packDir, relName);
    assert.ok(fs.existsSync(full), `Missing pack file listed in manifest: ${relName}`);
    const actualHash = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
    assert.equal(actualHash, expectedHash, `Hash mismatch for ${relName}`);
  }

  const commands = fs.readFileSync(path.join(packDir, 'COMMANDS.txt'), 'utf8');
  assert.ok(commands.includes('builder-pack/evidence-bundle.json'));
  assert.ok(commands.includes('--expected-block-number'));
  assert.ok(commands.includes('sha256sum -c SHA256SUMS.txt'));
});
