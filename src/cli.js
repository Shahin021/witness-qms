#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  FilePaymentReplayStore,
  ProofIndexer,
  collectStateProofPackage,
  collectTransactionEvidence,
  createProofGateway,
  discoverTransactionProof,
  extractProofBundleFromCasimir,
  generateBuilderEvidencePack,
  generateStateEvidencePack,
  validateGenesisBytes,
  verifyAndRegisterErc20Payment,
  verifyBatch,
  verifyCheckpoint,
  verifyEquivocationEvidence,
  verifyEvmHeader,
  verifyProofBundle,
  verifyStateProofPackage,
  verifyStateProofStrict,
  verifySyntheticEquivocationFixture,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
} from './index.js';
import {
  sanitizeErrorMessage,
  sanitizeFinalityBundle,
  sanitizeStateProofPackage,
  sanitizeTransactionEvidencePackage,
} from './http-utils.js';
import { createBaseVerificationResult } from './result.js';

function printUsage() {
  console.error(
    [
      'Usage:',
      '  qms-witness verify <bundle.json> [--expected-el-hash 0x...] [--expected-el-number N] [--allow-consensus-only] [--protocol qms-cft-hybrid]',
      '  qms-witness verify-tx <tx-evidence.json> --expected-tx-hash 0x... [--expected-block-number N]',
      '  qms-witness verify-state <state-proof.json> [--expected-address 0x...] [--expected-block-hash 0x...] [--expected-block-number N] [--expected-storage slot=val] [--required-storage slot] [--require-bytecode] [--min-finalized-height N] [--strict]',
      '  qms-witness export-state-pack <state-proof.json> --out-dir <dir> [--expected-address 0x...] [--expected-block-hash 0x...] [--expected-block-number N] [--require-bytecode]',
      '  qms-witness collect-state --address 0x... --rpc-url http://... --beacon-url http://... [--storage-key 0x...] [--carrier finalized] [--no-bytecode] [--out state-proof.json]',
      '  qms-witness verify-batch <batch.json> [--concurrency N] [--workers]',
      '  qms-witness index-range --beacon-url http://... --from-slot N --to-slot M [--max-slots K] --index <index.json>',
      '  qms-witness index-coverage --index <index.json>',
      '  qms-witness verify-equivocation <evidence.json> [--allow-synthetic-test]',
      '  qms-witness verify-payment <tx-evidence.json> --policy <policy.json> --replay-store <replay.json>',
      '  qms-witness discover-tx --tx-hash 0x... --rpc-url http://... [--beacon-url http://...] [--carrier finalized] [--out evidence.json]',
      '  qms-witness index-search --index <index.json> [--query text] [--limit N]',
      '  qms-witness serve [--host 127.0.0.1] [--port 8787] [--rpc-url http://...] [--beacon-url http://...] [--index index.json] [--allowed-origin http://127.0.0.1:4173]',
      '  qms-witness verify-header <header.json> [--expected-hash 0x...] [--expected-number N] [--expected-parent 0x...]',
      '  qms-witness verify-checkpoint <checkpoint.json>',
      '  qms-witness collect-tx --tx-hash 0x... --rpc-url http://... --beacon-url http://... [--carrier finalized] [--out evidence.json]',
      '  qms-witness export-pack <tx-evidence.json> --out-dir <dir> [--expected-tx-hash 0x...]',
      '  qms-witness extract --beacon-url http://127.0.0.1:5052 [--carrier finalized] [--out bundle.json]',
      '  qms-witness validate-genesis <genesis.ssz>',
    ].join('\n'),
  );
}

function requireOptionValue(argv, index, flag) {
  const val = argv[index];
  if (val === undefined || val === '' || val.startsWith('-')) {
    throw new Error(`Missing value for option ${flag}`);
  }
  return val;
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h') {
    printUsage();
    process.exit(cmd ? 0 : 2);
  }

  if (cmd === 'verify') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const opts = { requireExecutionBinding: true };
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--expected-el-hash') opts.expectedExecutionBlockHash = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-el-number') opts.expectedExecutionBlockNumber = requireOptionValue(argv, ++i, a);
      else if (a === '--protocol') opts.protocol = requireOptionValue(argv, ++i, a);
      else if (a === '--allow-consensus-only') opts.requireExecutionBinding = false;
      else throw new Error(`Unknown argument: ${a}`);
    }
    const raw = fs.readFileSync(file, 'utf8');
    const result = verifyProofBundle(raw, opts);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'verify-tx') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    let expectedTxHash = null;
    let expectedBlockNumber = null;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--expected-tx-hash') expectedTxHash = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-block-number') expectedBlockNumber = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    const raw = fs.readFileSync(file, 'utf8');
    const txOpts = expectedBlockNumber !== null ? { expectedBlockNumber } : {};
    const result = expectedTxHash
      ? await verifyTransactionFinalityStrict(raw, expectedTxHash, txOpts)
      : await verifyTransactionEvidence(raw, { requireExpectedTxHash: true, ...txOpts });
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'verify-state') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const opts = {};
    const expectedStorageSlots = {};
    const requiredStorageKeys = [];
    let strict = false;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--expected-address') opts.expectedAddress = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-block-hash') opts.expectedBlockHash = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-block-number') opts.expectedBlockNumber = requireOptionValue(argv, ++i, a);
      else if (a === '--min-finalized-height') opts.minFinalizedHeight = requireOptionValue(argv, ++i, a);
      else if (a === '--require-bytecode') opts.requireBytecode = true;
      else if (a === '--required-storage') requiredStorageKeys.push(requireOptionValue(argv, ++i, a));
      else if (a === '--expected-storage') {
        const pair = requireOptionValue(argv, ++i, a);
        const eq = pair.indexOf('=');
        if (eq <= 0 || eq === pair.length - 1) throw new Error(`Invalid --expected-storage format (expected slot=value): ${pair}`);
        expectedStorageSlots[pair.slice(0, eq)] = pair.slice(eq + 1);
      } else if (a === '--strict') strict = true;
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (Object.keys(expectedStorageSlots).length > 0) {
      opts.expectedStorageSlots = expectedStorageSlots;
    }
    if (requiredStorageKeys.length > 0) {
      opts.requiredStorageKeys = requiredStorageKeys;
    }
    const raw = fs.readFileSync(file, 'utf8');
    const result = strict
      ? await verifyStateProofStrict(raw, opts)
      : await verifyStateProofPackage(raw, opts);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  if (cmd === 'export-state-pack') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    let outDir = null;
    const opts = {};
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--out-dir') outDir = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-address') opts.expectedAddress = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-block-hash') opts.expectedBlockHash = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-block-number') opts.expectedBlockNumber = requireOptionValue(argv, ++i, a);
      else if (a === '--require-bytecode') opts.requireBytecode = true;
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!outDir) throw new Error('--out-dir is required');
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    const pack = await generateStateEvidencePack(pkg, opts);
    fs.mkdirSync(outDir, { recursive: true });
    for (const [name, content] of Object.entries(pack.files)) {
      fs.writeFileSync(path.join(outDir, name), content, 'utf8');
    }
    console.log(
      JSON.stringify(
        {
          exported_dir: outDir,
          files: Object.keys(pack.files),
          address: pack.address,
          block_number: pack.block_number,
          verification_scope: pack.verification_scope,
          status: pack.status,
          historical_only: true,
          implies_current_head: false,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (cmd === 'index-coverage') {
    let indexPath = null;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--index') indexPath = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!indexPath) throw new Error('--index is required');
    const idx = new ProofIndexer({ filePath: indexPath });
    console.log(JSON.stringify(idx.getCoverage(), null, 2));
    process.exit(0);
  }

  if (cmd === 'verify-equivocation') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const allowSynthetic = argv.includes('--allow-synthetic-test');
    const raw = fs.readFileSync(file, 'utf8');
    const parsed = JSON.parse(raw);
    const res = allowSynthetic && parsed?.synthetic === true
      ? verifySyntheticEquivocationFixture(parsed)
      : verifyEquivocationEvidence(parsed);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }

  if (cmd === 'verify-payment') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    let policyPath = null;
    let replayStorePath = null;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--policy') policyPath = requireOptionValue(argv, ++i, a);
      else if (a === '--replay-store') replayStorePath = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!policyPath || !replayStorePath) throw new Error('--policy and --replay-store are required');
    const evidence = JSON.parse(fs.readFileSync(file, 'utf8'));
    const policy = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
    const replayStore = new FilePaymentReplayStore({ filePath: replayStorePath });
    const res = await verifyAndRegisterErc20Payment({ evidence, policy, replayStore });
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.authorize_credit ? 0 : 1);
  }

  if (cmd === 'collect-state') {
    let address = null;
    let rpcUrl = null;
    let beaconUrl = null;
    let carrierBlockId = 'finalized';
    let includeBytecode = true;
    let outFile = null;
    const storageKeys = [];
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--address') address = requireOptionValue(argv, ++i, a);
      else if (a === '--rpc-url') rpcUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--carrier') carrierBlockId = requireOptionValue(argv, ++i, a);
      else if (a === '--storage-key') storageKeys.push(requireOptionValue(argv, ++i, a));
      else if (a === '--no-bytecode') includeBytecode = false;
      else if (a === '--out') outFile = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!address || !rpcUrl || !beaconUrl) {
      throw new Error('--address, --rpc-url, and --beacon-url are required');
    }
    const { package: pkg, verification } = await collectStateProofPackage({
      address,
      storageKeys,
      includeBytecode,
      rpcUrl,
      beaconUrl,
      carrierBlockId,
    });
    if (!verification.valid) {
      throw new Error(`Collected state proof failed verification: ${verification.errors.join(', ')}`);
    }
    const safePkg = sanitizeStateProofPackage(pkg);
    const safeVerification = await verifyStateProofStrict(safePkg, {
      expectedAddress: verification.verified_address,
      expectedBlockHash: verification.verified_block_hash,
      expectedBlockNumber: verification.verified_block_number,
      requireBytecode: includeBytecode,
    });
    if (!safeVerification.valid) {
      throw new Error(`Sanitized state proof failed verification: ${safeVerification.errors.join(', ')}`);
    }
    if (outFile) {
      fs.writeFileSync(outFile, JSON.stringify(safePkg, null, 2), 'utf8');
      console.log(
        JSON.stringify(
          {
            saved: outFile,
            status: verification.status,
            valid: verification.valid,
            address: verification.verified_address,
            block_number: verification.verified_block_number,
            block_hash: verification.verified_block_hash,
            account_status: verification.account_status,
            storage_count: verification.verified_storage.length,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(JSON.stringify(safePkg, null, 2));
    }
    process.exit(0);
  }

  if (cmd === 'verify-batch') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const opts = {};
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--concurrency') opts.concurrency = Number(requireOptionValue(argv, ++i, a));
      else if (a === '--workers') opts.useWorkerThreads = true;
      else throw new Error(`Unknown argument: ${a}`);
    }
    const items = JSON.parse(fs.readFileSync(file, 'utf8'));
    const res = await verifyBatch(items, opts);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.all_valid ? 0 : 1);
  }

  if (cmd === 'index-range') {
    let beaconUrl = null;
    let fromSlot = null;
    let toSlot = null;
    let maxSlots = 64;
    let indexPath = null;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--from-slot') fromSlot = requireOptionValue(argv, ++i, a);
      else if (a === '--to-slot') toSlot = requireOptionValue(argv, ++i, a);
      else if (a === '--max-slots') maxSlots = Number(requireOptionValue(argv, ++i, a));
      else if (a === '--index') indexPath = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!beaconUrl || fromSlot === null || toSlot === null || !indexPath) {
      throw new Error('--beacon-url, --from-slot, --to-slot, and --index are required');
    }
    const idx = new ProofIndexer({ filePath: indexPath });
    const summary = await idx.indexHistoricalRange({ beaconUrl, fromSlot, toSlot, maxSlots });
    console.log(JSON.stringify({ ...summary, stats: idx.stats() }, null, 2));
    process.exit(0);
  }

  if (cmd === 'discover-tx') {
    let txHash = null;
    let rpcUrl = null;
    let beaconUrl = null;
    let carrierBlockId = null;
    let outFile = null;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--tx-hash') txHash = requireOptionValue(argv, ++i, a);
      else if (a === '--rpc-url') rpcUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--carrier') carrierBlockId = requireOptionValue(argv, ++i, a);
      else if (a === '--out') outFile = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!txHash || !rpcUrl) throw new Error('--tx-hash and --rpc-url are required');
    const res = await discoverTransactionProof({ txHash, rpcUrl, beaconUrl, carrierBlockId });
    if (res.package) {
      const origTxRes = await verifyTransactionFinalityStrict(res.package, txHash);
      if (!origTxRes.valid) {
        throw new Error(`Discovered tx evidence failed verification: ${origTxRes.errors.join(', ')}`);
      }
    }
    const safePkg = res.package ? sanitizeTransactionEvidencePackage(res.package) : null;
    if (safePkg) {
      const safeTxRes = await verifyTransactionFinalityStrict(safePkg, txHash);
      if (!safeTxRes.valid) {
        throw new Error(`Sanitized tx evidence failed verification: ${safeTxRes.errors.join(', ')}`);
      }
    }
    if (outFile && safePkg) {
      fs.writeFileSync(outFile, JSON.stringify(safePkg, null, 2), 'utf8');
    }
    console.log(JSON.stringify({ ...res, package: outFile ? `[saved:${outFile}]` : safePkg }, null, 2));
    process.exit(res.status === 'discovered' ? 0 : 1);
  }

  if (cmd === 'index-search') {
    let indexPath = null;
    let query = '';
    let limit = 50;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--index') indexPath = requireOptionValue(argv, ++i, a);
      else if (a === '--query') query = requireOptionValue(argv, ++i, a);
      else if (a === '--limit') limit = Number(requireOptionValue(argv, ++i, a));
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!indexPath) throw new Error('--index is required');
    const idx = new ProofIndexer({ filePath: indexPath });
    console.log(JSON.stringify(idx.search({ query, limit }), null, 2));
    process.exit(0);
  }

  if (cmd === 'serve') {
    let host = '127.0.0.1';
    let port = 8787;
    let rpcUrl = process.env.WITNESS_RPC_URL ?? null;
    let beaconUrl = process.env.WITNESS_BEACON_URL ?? null;
    let indexerPath = process.env.WITNESS_INDEX_PATH ?? null;
    const apiKey = process.env.WITNESS_API_KEY ?? null;
    const allowNonLoopback = process.env.WITNESS_ALLOW_NON_LOOPBACK === 'true';
    const allowedOrigins = (process.env.WITNESS_ALLOWED_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--host') host = requireOptionValue(argv, ++i, a);
      else if (a === '--port') port = Number(requireOptionValue(argv, ++i, a));
      else if (a === '--rpc-url') rpcUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--index') indexerPath = requireOptionValue(argv, ++i, a);
      else if (a === '--allowed-origin') allowedOrigins.push(requireOptionValue(argv, ++i, a));
      else throw new Error(`Unknown argument: ${a}`);
    }
    const gw = createProofGateway({ host, port, rpcUrl, beaconUrl, indexerPath, apiKey, allowNonLoopback, allowedOrigins });
    const bound = await gw.listen(port, host);
    console.log(JSON.stringify({ status: 'listening', ...bound, api_key_enabled: Boolean(apiKey), allowed_origins: allowedOrigins }));
    return;
  }

  if (cmd === 'verify-header') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const exp = {};
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--expected-hash') exp.expectedBlockHash = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-number') exp.expectedBlockNumber = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-parent') exp.expectedParentHash = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    const header = JSON.parse(fs.readFileSync(file, 'utf8'));
    const res = verifyEvmHeader(header, exp);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }

  if (cmd === 'verify-checkpoint') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const cp = JSON.parse(fs.readFileSync(file, 'utf8'));
    const res = verifyCheckpoint(cp);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }

  if (cmd === 'collect-tx') {
    let txHash = null;
    let rpcUrl = null;
    let beaconUrl = null;
    let carrierBlockId = 'finalized';
    let outFile = null;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--tx-hash') txHash = requireOptionValue(argv, ++i, a);
      else if (a === '--rpc-url') rpcUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--carrier') carrierBlockId = requireOptionValue(argv, ++i, a);
      else if (a === '--out') outFile = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!txHash || !rpcUrl || !beaconUrl) {
      throw new Error('--tx-hash, --rpc-url, and --beacon-url are required');
    }
    const { package: pkg, verification } = await collectTransactionEvidence({
      txHash,
      rpcUrl,
      beaconUrl,
      carrierBlockId,
    });
    if (!verification.valid) {
      throw new Error(`Collected tx evidence failed verification: ${verification.errors.join(', ')}`);
    }
    const safePkg = sanitizeTransactionEvidencePackage(pkg);
    const safeVerification = await verifyTransactionFinalityStrict(safePkg, verification.verified_transaction_hash);
    if (!safeVerification.valid) {
      throw new Error(`Sanitized tx evidence failed verification: ${safeVerification.errors.join(', ')}`);
    }
    if (outFile) {
      fs.writeFileSync(outFile, JSON.stringify(safePkg, null, 2), 'utf8');
      console.log(
        JSON.stringify(
          {
            saved: outFile,
            status: verification.status,
            valid: verification.valid,
            tx_hash: verification.verified_transaction_hash,
            block_number: verification.verified_block_number,
            finality_mode: verification.finality_mode,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(JSON.stringify(safePkg, null, 2));
    }
    process.exit(0);
  }

  if (cmd === 'export-pack') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    let outDir = null;
    let expectedTxHash = null;
    for (let i = 2; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--out-dir') outDir = requireOptionValue(argv, ++i, a);
      else if (a === '--expected-tx-hash') expectedTxHash = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!outDir) throw new Error('--out-dir is required');
    const pkg = JSON.parse(fs.readFileSync(file, 'utf8'));
    const pack = await generateBuilderEvidencePack(pkg, expectedTxHash);
    fs.mkdirSync(outDir, { recursive: true });
    for (const [name, content] of Object.entries(pack.files)) {
      fs.writeFileSync(path.join(outDir, name), content, 'utf8');
    }
    console.log(
      JSON.stringify(
        {
          exported_dir: outDir,
          files: Object.keys(pack.files),
          tx_hash: pack.tx_hash,
          status: pack.status,
        },
        null,
        2,
      ),
    );
    process.exit(0);
  }

  if (cmd === 'validate-genesis') {
    const file = argv[1];
    if (!file || file.startsWith('-')) {
      printUsage();
      process.exit(2);
    }
    const bytes = new Uint8Array(fs.readFileSync(file));
    const res = validateGenesisBytes(bytes);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.valid ? 0 : 1);
  }

  if (cmd === 'extract') {
    let beaconUrl = null;
    let carrierBlockId = 'finalized';
    let outFile = null;
    for (let i = 1; i < argv.length; i++) {
      const a = argv[i];
      if (a === '--beacon-url') beaconUrl = requireOptionValue(argv, ++i, a);
      else if (a === '--carrier') carrierBlockId = requireOptionValue(argv, ++i, a);
      else if (a === '--out') outFile = requireOptionValue(argv, ++i, a);
      else throw new Error(`Unknown argument: ${a}`);
    }
    if (!beaconUrl) throw new Error('--beacon-url is required');
    const rawBundle = await extractProofBundleFromCasimir({ beaconUrl, carrierBlockId });
    const origBundleVer = verifyProofBundle(rawBundle, { requireExecutionBinding: true });
    if (!origBundleVer.valid) {
      throw new Error(`Extracted finality bundle failed verification: ${origBundleVer.errors.join(', ')}`);
    }
    const bundle = sanitizeFinalityBundle(rawBundle);
    const safeBundleVer = verifyProofBundle(bundle, { requireExecutionBinding: true });
    if (!safeBundleVer.valid) {
      throw new Error(`Sanitized finality bundle failed verification: ${safeBundleVer.errors.join(', ')}`);
    }
    const json = JSON.stringify(bundle, null, 2);
    if (outFile) {
      fs.writeFileSync(outFile, json, 'utf8');
      console.log(
        JSON.stringify(
          {
            saved: outFile,
            status: 'execution_bound',
            carrier_slot: bundle.carrier_slot,
            carrier_slot_verified: false,
            finalized_height: bundle.finalization_message.message.finalized_root.height,
          },
          null,
          2,
        ),
      );
    } else {
      console.log(json);
    }
    process.exit(0);
  }

  printUsage();
  process.exit(2);
}

main().catch((err) => {
  const res = createBaseVerificationResult('qms-cft-hybrid', {
    errors: [sanitizeErrorMessage(err)],
  });
  console.log(JSON.stringify(res, null, 2));
  process.exit(1);
});
