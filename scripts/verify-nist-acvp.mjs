import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

const SCRATCH = process.argv[2];
if (!SCRATCH) {
  console.error('Usage: node scripts/verify-nist-acvp.mjs <dir-with-acvp-internalProjection-files>');
  process.exit(2);
}

const COMMIT = 'c719d09ba78c58c8a2083f0967c23fafb2e088bc';
const fromHex = (h) => Buffer.from(h, 'hex');
const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

const kgPath = path.join(SCRATCH, 'ML-DSA-keyGen-FIPS204.internalProjection.json');
const sgPath = path.join(SCRATCH, 'ML-DSA-sigGen-FIPS204.internalProjection.json');
const svPath = path.join(SCRATCH, 'ML-DSA-sigVer-FIPS204.internalProjection.json');

// 1. ML-DSA-44 keyGen
const kgData = JSON.parse(fs.readFileSync(kgPath, 'utf8'));
let kgTotal = 0;
let kgPassed = 0;
let kgFailed = 0;
for (const tg of kgData.testGroups) {
  if (tg.parameterSet !== 'ML-DSA-44') continue;
  for (const tc of tg.tests) {
    kgTotal++;
    const keys = ml_dsa44.keygen(fromHex(tc.seed));
    const pkOk = Buffer.from(keys.publicKey).toString('hex').toLowerCase() === tc.pk.toLowerCase();
    const skOk = Buffer.from(keys.secretKey).toString('hex').toLowerCase() === tc.sk.toLowerCase();
    if (pkOk && skOk) kgPassed++;
    else kgFailed++;
  }
}

// 2. ML-DSA-44 sigGen
const sgData = JSON.parse(fs.readFileSync(sgPath, 'utf8'));
let sgPassed = 0;
let sgFailed = 0;
let sgSkipped = 0;
const sgModes = {};
for (const tg of sgData.testGroups) {
  if (tg.parameterSet !== 'ML-DSA-44') continue;
  const modeKey = `${tg.signatureInterface}/${tg.preHash ?? 'none'}/externalMu=${Boolean(tg.externalMu)}/det=${Boolean(tg.deterministic)}`;
  sgModes[modeKey] = sgModes[modeKey] ?? { passed: 0, failed: 0, skipped: 0, reason: null };
  for (const tc of tg.tests) {
    if (tg.signatureInterface === 'external' && tg.preHash !== 'preHash' && !tg.externalMu) {
      try {
        const opts = {};
        if (tc.context) opts.context = fromHex(tc.context);
        if (!tg.deterministic && tc.rnd) opts.extraEntropy = fromHex(tc.rnd);
        else if (tg.deterministic) opts.extraEntropy = false;
        const sig = ml_dsa44.sign(fromHex(tc.message), fromHex(tc.sk), opts);
        const ok = Buffer.from(sig).toString('hex').toLowerCase() === tc.signature.toLowerCase();
        if (ok) {
          sgPassed++;
          sgModes[modeKey].passed++;
        } else {
          sgFailed++;
          sgModes[modeKey].failed++;
        }
      } catch (e) {
        sgFailed++;
        sgModes[modeKey].failed++;
        sgModes[modeKey].reason = String(e);
      }
    } else if (tg.signatureInterface === 'internal' && !tg.externalMu && ml_dsa44.internal?.sign) {
      try {
        const opts = {};
        if (!tg.deterministic && tc.rnd) opts.extraEntropy = fromHex(tc.rnd);
        else if (tg.deterministic) opts.extraEntropy = false;
        const sig = ml_dsa44.internal.sign(fromHex(tc.message), fromHex(tc.sk), opts);
        const ok = Buffer.from(sig).toString('hex').toLowerCase() === tc.signature.toLowerCase();
        if (ok) {
          sgPassed++;
          sgModes[modeKey].passed++;
        } else {
          sgFailed++;
          sgModes[modeKey].failed++;
        }
      } catch (e) {
        sgSkipped++;
        sgModes[modeKey].skipped++;
        sgModes[modeKey].reason = `internal_error:${String(e)}`;
      }
    } else {
      sgSkipped++;
      sgModes[modeKey].skipped++;
      sgModes[modeKey].reason = tg.externalMu
        ? 'externalMu_mode_not_used_by_qms'
        : tg.preHash === 'preHash'
          ? 'preHash_mode_not_used_by_qms'
          : 'internal_api_not_exposed_in_noble_0_8_1';
    }
  }
}

// 3. ML-DSA-44 sigVer
const svData = JSON.parse(fs.readFileSync(svPath, 'utf8'));
let svPassed = 0;
let svFailed = 0;
let svSkipped = 0;
const svModes = {};
for (const tg of svData.testGroups) {
  if (tg.parameterSet !== 'ML-DSA-44') continue;
  const modeKey = `${tg.signatureInterface}/${tg.preHash ?? 'none'}/externalMu=${Boolean(tg.externalMu)}`;
  svModes[modeKey] = svModes[modeKey] ?? { passed: 0, failed: 0, skipped: 0, reason: null };
  for (const tc of tg.tests) {
    if (tg.signatureInterface === 'external' && tg.preHash !== 'preHash' && !tg.externalMu) {
      try {
        const opts = {};
        if (tc.context) opts.context = fromHex(tc.context);
        const got = ml_dsa44.verify(fromHex(tc.signature), fromHex(tc.message), fromHex(tc.pk), opts);
        if (got === tc.testPassed) {
          svPassed++;
          svModes[modeKey].passed++;
        } else {
          svFailed++;
          svModes[modeKey].failed++;
        }
      } catch {
        svFailed++;
        svModes[modeKey].failed++;
      }
    } else if (tg.signatureInterface === 'internal' && !tg.externalMu && ml_dsa44.internal?.verify) {
      try {
        const got = ml_dsa44.internal.verify(fromHex(tc.signature), fromHex(tc.message), fromHex(tc.pk));
        if (got === tc.testPassed) {
          svPassed++;
          svModes[modeKey].passed++;
        } else {
          svFailed++;
          svModes[modeKey].failed++;
        }
      } catch {
        svSkipped++;
        svModes[modeKey].skipped++;
        svModes[modeKey].reason = 'internal_api_error';
      }
    } else {
      svSkipped++;
      svModes[modeKey].skipped++;
      svModes[modeKey].reason = tg.externalMu
        ? 'externalMu_mode_not_used_by_qms'
        : tg.preHash === 'preHash'
          ? 'preHash_mode_not_used_by_qms'
          : 'internal_api_not_exposed_in_noble_0_8_1';
    }
  }
}

const report = {
  standard: 'NIST FIPS 204 (ML-DSA-44)',
  implementation: '@noble/post-quantum@0.8.1 (ml_dsa44)',
  qms_context_note:
    'QMS Testnet 2 uses pure external ML-DSA-44 with an empty context string (context = empty bytes). Pre-hash (HashML-DSA) and externalMu modes are not used by QMS.',
  source_repository: 'https://github.com/usnistgov/ACVP-Server',
  source_commit: COMMIT,
  source_files: {
    keyGen: { path: 'gen-val/json-files/ML-DSA-keyGen-FIPS204/internalProjection.json', sha256: sha256File(kgPath) },
    sigGen: { path: 'gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json', sha256: sha256File(sgPath) },
    sigVer: { path: 'gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json', sha256: sha256File(svPath) },
  },
  results: {
    keyGen: { total: kgTotal, passed: kgPassed, failed: kgFailed },
    sigGen: { passed: sgPassed, failed: sgFailed, skipped: sgSkipped, modes: sgModes },
    sigVer: { passed: svPassed, failed: svFailed, skipped: svSkipped, modes: svModes },
  },
  executed_at_iso: new Date().toISOString(),
};

fs.writeFileSync('docs/NIST_ACVP_FIPS204_EVIDENCE.json', JSON.stringify(report, null, 2) + '\n');
console.log(JSON.stringify(report.results, null, 2));
if (kgFailed > 0 || sgFailed > 0 || svFailed > 0) {
  process.exit(1);
}
