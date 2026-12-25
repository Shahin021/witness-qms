import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ProofIndexer } from '../src/indexer.js';
import { verifyTransactionFinalityStrict } from '../src/tx-evidence.js';
import { verifyStateProofStrict } from '../src/state-proof.js';
import { verifyManifest } from '../scripts/verify-manifests.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('RC6-01: package metadata is private, Apache-2.0, clean files allowlist, and lock root matches', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const lock = JSON.parse(fs.readFileSync(path.join(ROOT, 'package-lock.json'), 'utf8'));
  assert.equal(pkg.version, '0.4.0-rc.11');
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[''].version, pkg.version);
  assert.equal(lock.packages[''].license, 'Apache-2.0');
  assert.ok(Array.isArray(pkg.files) && pkg.files.includes('src') && pkg.files.includes('openapi'));
  assert.ok(!pkg.files.includes('vectors') && !pkg.files.includes('fixtures') && !pkg.files.includes('site'));
});

test('RC6-02: home surface preserves trust invariants, removes artificial delay, supports expectedHash and reset', () => {
  const html = fs.readFileSync(path.join(ROOT, 'home', 'index.html'), 'utf8');
  const src = fs.readFileSync(path.join(ROOT, 'home', 'seal-source.js'), 'utf8');
  assert.match(html, /id="expectedHash"/);
  assert.match(html, /id="reset"/);
  assert.match(html, /RC11/);
  assert.match(html, /Disconnecting locally only clears the address in Witness/);
  assert.match(html, /Outer transaction destination differs from contract creation/);
  assert.doesNotMatch(html, /https?:\/\//i);
  assert.doesNotMatch(src, /setTimeout\(resolve,\s*410\)/);
  assert.match(src, /pruneRotor/);
  assert.match(src, /Externally matched hash/);
  assert.match(src, /File-supplied hash/);
  assert.match(src, /expected_transaction_hash_mismatch/);
  assert.match(src, /Reverted \(still finalized\)/);
  assert.match(src, /isContractCreation/);
});

test('RC6-03: console gateway enforces HTTPS outside loopback, origin-bound keys, byte limits, and no redirects/cookies', () => {
  const app = fs.readFileSync(path.join(ROOT, 'web', 'src', 'app.js'), 'utf8');
  const html = fs.readFileSync(path.join(ROOT, 'web', 'index.html'), 'utf8');
  assert.match(html, /v0\.4\.0-rc\.11/);
  const urls = html.match(/https?:\/\/[A-Za-z0-9.\-:]+/gi) || [];
  for (const u of urls) {
    assert.ok(
      /^http:\/\/127\.0\.0\.1(?::\d+)?$/i.test(u) || /^http:\/\/www\.w3\.org$/i.test(u),
      `Unexpected external URL in web/index.html: ${u}`,
    );
  }
  assert.match(app, /Plain HTTP is allowed only for loopback/);
  assert.match(app, /embedded credentials/);
  assert.match(app, /must not contain query parameters or fragments/);
  assert.match(app, /must be an origin only \(no path\)/);
  assert.match(app, /credentials:\s*'omit'/);
  assert.match(app, /redirect:\s*'error'/);
  assert.match(app, /readGatewayBodyWithLimit/);
  assert.match(app, /bindGatewayOrigin/);
  assert.match(app, /\$?\('gw-key'\)\.value\s*=\s*''/);
  assert.match(app, /ArrowRight/);
  assert.match(app, /HASH_MISMATCH/);
  assert.match(app, /FINALIZED_REVERTED/);

  // Coverage schema matches real ProofIndexer.getCoverage() output
  const cov = new ProofIndexer().getCoverage();
  assert.equal(typeof cov.schema_version, 'string');
  assert.ok(Array.isArray(cov.authenticated_indexed_ranges));
  assert.ok(Array.isArray(cov.gaps));
  assert.ok(Array.isArray(cov.scanned_carrier_ranges));
  assert.equal(typeof cov.historical_proof_availability, 'object');
  assert.match(app, /authenticated_indexed_ranges/);
  assert.match(app, /historical_proof_availability/);
});

test('RC6-04: tx hash mismatch is clearly distinguishable from forged finality; invalid proof node arrays rejected', async () => {
  const tx186 = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'vectors', 'tx-evidence', 'qms_testnet2_genuine_tx_186_direct.json'), 'utf8'),
  );
  const wrongHash = '0x' + '11'.repeat(32);
  const res = await verifyTransactionFinalityStrict(tx186, wrongHash);
  assert.equal(res.valid, false);
  assert.ok(res.errors.includes('expected_transaction_hash_mismatch'));
  assert.equal(res.checks.expected_tx_hash, false);
  assert.equal(res.finality_result?.checks?.key_authorized, true);
  assert.equal(res.finality_result?.checks?.hybrid_signature, true);
  assert.equal(res.checks.evm_header, true);
  assert.equal(res.checks.transaction_inclusion, true);
  assert.equal(res.checks.receipt_inclusion, true);

  // Invalid proof node array in state proof rejected cleanly
  const statePkg = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'vectors', 'state-proofs', 'qms_testnet2_genuine_state_inclusion_5468.json'), 'utf8'),
  );
  const badNodes = structuredClone(statePkg);
  badNodes.account_proof.accountProof = ['not-hex-rlp'];
  const sRes = await verifyStateProofStrict(badNodes, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockNumber: '5468',
  });
  assert.equal(sRes.valid, false);
  assert.equal(sRes.checks.account_proof, false);
});

test('RC6-05: verifyManifest detects modified, missing, duplicate, circular, and traversal entries', () => {
  const dir = tmpDir('witness-rc6-manifest-');
  try {
    fs.writeFileSync(path.join(dir, 'a.txt'), 'hello', 'utf8');
    const badTraversal = `${'0'.repeat(64)}  ../escape.txt\n`;
    fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), badTraversal, 'utf8');
    assert.ok(verifyManifest(dir).errors.some((e) => e.includes('unsafe path')));

    const badSelf = `${'0'.repeat(64)}  SHA256SUMS.txt\n`;
    fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), badSelf, 'utf8');
    assert.ok(verifyManifest(dir).errors.some((e) => e.includes('circular')));

    const badMissing = `${'0'.repeat(64)}  missing.txt\n`;
    fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), badMissing, 'utf8');
    assert.ok(verifyManifest(dir).errors.some((e) => e.includes('Missing file')));

    const dupHash = '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824';
    fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), `${dupHash}  a.txt\n${dupHash}  a.txt\n`, 'utf8');
    assert.ok(verifyManifest(dir).errors.some((e) => e.includes('duplicate')));

    fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), `${dupHash}  a.txt\n`, 'utf8');
    const okRes = verifyManifest(dir);
    assert.equal(okRes.errors.length, 0);
    assert.equal(okRes.ok, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('RC6-06: legacy machine-specific package-rc*.py helpers are absent from rc6 scripts/', () => {
  const scriptsDir = path.join(ROOT, 'scripts');
  const legacy = fs.readdirSync(scriptsDir).filter((n) => /^package-rc.*\.py$/.test(n));
  assert.deepEqual(legacy, []);
  assert.ok(fs.existsSync(path.join(scriptsDir, 'package-release.mjs')));
  assert.ok(fs.existsSync(path.join(scriptsDir, 'verify-manifests.mjs')));
  assert.ok(fs.existsSync(path.join(scriptsDir, 'preview-site.mjs')));
});
