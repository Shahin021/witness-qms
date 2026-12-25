import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildExecutionInclusionProofs } from '../src/ssz.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from '../src/trust-anchor.js';
import { verifyExecutionBlockFinality } from '../src/verifier.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RC_ROOT = path.resolve(__dirname, '..');
const FIXTURE_EV = path.join(RC_ROOT, 'fixtures', 'evidence');
const OUT_DIR = path.join(RC_ROOT, 'vectors', 'upgraded');

const CASES = [
  {
    carrierFile: 'carrier_1724.json',
    targetFile: 'target_1721.json',
    outName: 'qms_testnet2_bundle_1724_to_1721.json',
    expectedBodyRoot: '0x8e9d017b79f223466365e159be3cbaedd28903017dff59885ce22b9086d6a40f',
    expectedBeaconRoot: '0xdcfe6b3d0f6b1fb3ff0215127cef3162e72ea883864a9696f120ca1928ca189e',
    expectedElHash: '0x17be8ae1c76cf8079d4619eb8abd7ebd24761607eec77879cecf303242fd2da7',
    expectedElNumber: '1721',
  },
  {
    carrierFile: 'carrier_3983.json',
    targetFile: 'target_3979.json',
    outName: 'qms_testnet2_bundle_3983_to_3979.json',
    expectedBodyRoot: '0x50518675d93fe59d6762d50c4473c9b09beb8423583d6a900bc18a64c770ca0b',
    expectedBeaconRoot: '0xb9f5189e838238dbb28c6a2ec335e74b5374b32584337cba23c83bde8acd7e3e',
    expectedElHash: '0x6a24247a82746da34696258db4f01c88b62db304a5892a833c374cce927169c9',
    expectedElNumber: '3979',
  },
];

fs.mkdirSync(OUT_DIR, { recursive: true });

for (const c of CASES) {
  const carrier = JSON.parse(fs.readFileSync(path.join(FIXTURE_EV, c.carrierFile), 'utf8'));
  const target = JSON.parse(fs.readFileSync(path.join(FIXTURE_EV, c.targetFile), 'utf8'));
  const targetMsg = target.data.message;
  const carrierMsg = carrier.data.message;

  const inclusion = buildExecutionInclusionProofs(targetMsg);

  console.log(`=== ${c.outName} ===`);
  console.log(`  body_root:   ${inclusion.body_root} (match=${inclusion.body_root === c.expectedBodyRoot})`);
  console.log(`  beacon_root: ${inclusion.beacon_root} (match=${inclusion.beacon_root === c.expectedBeaconRoot})`);
  console.log(`  block_hash gindex=${inclusion.block_hash_proof.gindex} branch_len=${inclusion.block_hash_proof.branch.length}`);
  console.log(`  block_num  gindex=${inclusion.block_number_proof.gindex} branch_len=${inclusion.block_number_proof.branch.length}`);

  if (inclusion.body_root !== c.expectedBodyRoot) {
    throw new Error(`body_root mismatch for ${c.outName}`);
  }
  if (inclusion.beacon_root !== c.expectedBeaconRoot) {
    throw new Error(`beacon_root mismatch for ${c.outName}`);
  }

  const bundle = {
    bundle_version: '0.2.0-rc.2',
    protocol: 'qms-cft-hybrid',
    network: QMS_TESTNET2_TRUST_ANCHOR.network,
    chain_id: QMS_TESTNET2_TRUST_ANCHOR.chainId,
    source: 'local_casimir_beacon_api:/eth/v2/beacon/blocks/finalized',
    context_type: QMS_TESTNET2_TRUST_ANCHOR.contextTypeFinalization,
    fork_version: QMS_TESTNET2_TRUST_ANCHOR.forkVersion,
    genesis_state_root: QMS_TESTNET2_TRUST_ANCHOR.genesisStateRoot,
    genesis_ssz_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
    finalizer_public_key: QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKey,
    carrier_slot: String(carrierMsg.slot),
    finalization_message: carrierMsg.body.finalization_message,
    target_header: inclusion.header,
    execution_inclusion: {
      body_root: inclusion.body_root,
      block_hash_proof: inclusion.block_hash_proof,
      block_number_proof: inclusion.block_number_proof,
    },
  };

  const verifyRes = verifyExecutionBlockFinality(bundle, c.expectedElHash, c.expectedElNumber);
  console.log(`  verify status=${verifyRes.status} valid=${verifyRes.valid} errors=${JSON.stringify(verifyRes.errors)}`);
  if (verifyRes.status !== 'execution_bound' || !verifyRes.valid) {
    throw new Error(`Bundle failed verification: ${JSON.stringify(verifyRes)}`);
  }

  fs.writeFileSync(path.join(OUT_DIR, c.outName), JSON.stringify(bundle, null, 2), 'utf8');
  console.log(`  SAVED ${c.outName}`);
}
