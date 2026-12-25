import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createEOACode7702Tx } from '@ethereumjs/tx';
import { eoaCode7702SignAuthorization, privateToAddress } from '@ethereumjs/util';
import { keccak_256 } from '@noble/hashes/sha3.js';

import {
  EIP7702_AUTH_MAGIC,
  EIP7702_DELEGATION_PREFIX,
  EIP7702_TX_TYPE,
  QMS_TESTNET2_TRUST_ANCHOR,
  bytesToHex,
  collectStateProofPackage,
  computeEip7702AuthorizationDigest,
  decodeReceipt,
  decodeSignedTransaction,
  encodeReceipt,
  hexToBytesStrict,
  inspectEip7702AuthorizationList,
  serializeRpcTransaction,
  verifyProofBundle,
  verifyStateProofPackage,
  verifyStateProofStrict,
  verifyTransactionEvidence,
} from '../src/index.js';
import { QMS_TESTNET2_COMMON } from '../src/evm/transaction.js';
import { buildIndexedTrie } from '../src/evm/mpt.js';
import { normalizeEvmHeader } from '../src/evm/header.js';
import { AfgjortBftPlaceholderAdapter } from '../src/adapters/protocol-adapter.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadJson(rel) {
  return JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
}

const stateInc5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_state_inclusion_5468.json');
const stateExc5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_state_exclusion_5468.json');
const stateContract5468 = loadJson('vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json');
const block1721 = loadJson('fixtures/evm/block_1721.json');
const bundle1721 = loadJson('vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json');

const PINNED_BLOCK_HASH_5468 = '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942';
const DEPOSIT_CONTRACT = '0x00000000219ab540356cbb839cbe05303d7705fa';
const SLOT_ZERO_HASH_0 = '0x0000000000000000000000000000000000000000000000000000000000000022';
const SLOT_ZERO_HASH_0_VAL = '0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b';
const SLOT_EMPTY = '0x0000000000000000000000000000000000000000000000000000000000000000';

// Test-only public dummy private keys (never used with real funds or wallets)
const TEST_AUTH_KEY = hexToBytesStrict('0x' + '01'.repeat(32), 32, 'testAuthKey');
const TEST_SENDER_KEY = hexToBytesStrict('0x' + '02'.repeat(32), 32, 'testSenderKey');
const TEST_AUTH_ADDR = bytesToHex(privateToAddress(TEST_AUTH_KEY)).toLowerCase();

function flipHexByte(hex, byteIdx = 0) {
  const bytes = hexToBytesStrict(hex, null, 'flip');
  bytes[byteIdx] ^= 0x01;
  return bytesToHex(bytes);
}

test('RC4-01: genuine finalized QMS #5468 account inclusion proof verifies strictly without Buffer', async () => {
  const savedBuffer = globalThis.Buffer;
  try {
    globalThis.Buffer = undefined;
    const res = await verifyStateProofStrict(stateInc5468, {
      expectedAddress: stateInc5468.account_proof.address,
      expectedBlockHash: PINNED_BLOCK_HASH_5468,
      expectedBlockNumber: '5468',
    });
    assert.equal(res.valid, true);
    assert.equal(res.status, 'verified_account_state');
    assert.equal(res.account_status, 'present');
    assert.equal(res.state_scope, 'end_of_block_state');
    assert.equal(res.verified_block_number, '5468');
    assert.equal(res.verified_block_hash, PINNED_BLOCK_HASH_5468);
    assert.equal(res.verified_account.balance_wei, '70586032199333001037114');
    assert.equal(res.verified_account.nonce, '0');
    assert.equal(res.checks.finality_proof, true);
    assert.equal(res.checks.ancestry, true);
    assert.equal(res.checks.evm_header, true);
    assert.equal(res.checks.account_proof, true);
  } finally {
    globalThis.Buffer = savedBuffer;
  }
});

test('RC4-02: genuine finalized QMS #5468 account exclusion proof verifies strictly', async () => {
  const res = await verifyStateProofStrict(stateExc5468, {
    expectedAddress: stateExc5468.account_proof.address,
    expectedBlockHash: PINNED_BLOCK_HASH_5468,
    expectedBlockNumber: '5468',
  });
  assert.equal(res.valid, true);
  assert.equal(res.status, 'verified_absent_account');
  assert.equal(res.account_status, 'absent');
  assert.equal(res.verified_account.exists, false);
  assert.equal(res.checks.account_proof, true);
});

test('RC4-03: genuine finalized QMS #5468 deposit contract bytecode + non-zero storage + zero storage proof', async () => {
  const res = await verifyStateProofStrict(stateContract5468, {
    expectedAddress: DEPOSIT_CONTRACT,
    expectedBlockHash: PINNED_BLOCK_HASH_5468,
    expectedBlockNumber: '5468',
    expectedStorageSlots: {
      [SLOT_ZERO_HASH_0]: SLOT_ZERO_HASH_0_VAL,
      [SLOT_EMPTY]: '0x0',
    },
  });
  assert.equal(res.valid, true);
  assert.equal(res.status, 'verified_account_state');
  assert.equal(res.checks.storage_proofs, true);
  assert.equal(res.checks.bytecode_hash, true);
  assert.equal(res.verified_bytecode_hash, '0x6c029a231254fadb724d63be769f75eedd66362df034a3e663252b49d062a666');
  assert.equal(res.verified_storage.length, 2);
  assert.equal(res.verified_storage[0].exists, true);
  assert.equal(res.verified_storage[0].value_hex, SLOT_ZERO_HASH_0_VAL);
  assert.equal(res.verified_storage[1].exists, false);
  assert.equal(res.verified_storage[1].value_hex, '0x0');
});

test('RC4-04: genuine state proofs reject tampering and missing strict expectations', async () => {
  await assert.rejects(() => verifyStateProofStrict(stateInc5468, { expectedBlockNumber: '5468' }), /expectedAddress/);
  await assert.rejects(() => verifyStateProofStrict(stateInc5468, { expectedAddress: stateInc5468.account_proof.address }), /expectedBlockHash/);

  // Wrong expected address
  const wrongAddr = await verifyStateProofStrict(stateInc5468, {
    expectedAddress: '0x000000000000000000000000000000000000dead',
    expectedBlockHash: PINNED_BLOCK_HASH_5468,
  });
  assert.equal(wrongAddr.valid, false);
  assert.ok(wrongAddr.errors.includes('expected_address_mismatch'));

  // Wrong expected block hash
  const wrongHash = await verifyStateProofStrict(stateInc5468, {
    expectedAddress: stateInc5468.account_proof.address,
    expectedBlockHash: '0x' + 'aa'.repeat(32),
  });
  assert.equal(wrongHash.valid, false);
  assert.ok(wrongHash.errors.includes('expected_block_hash_mismatch'));

  // Wrong expected storage value
  const wrongSlot = await verifyStateProofStrict(stateContract5468, {
    expectedAddress: DEPOSIT_CONTRACT,
    expectedBlockHash: PINNED_BLOCK_HASH_5468,
    expectedStorageSlots: { [SLOT_ZERO_HASH_0]: '0x1234' },
  });
  assert.equal(wrongSlot.valid, false);
  assert.ok(wrongSlot.errors.some((e) => e.startsWith('expected_storage_slot_mismatch')));

  // Tampered balance
  const badBal = structuredClone(stateInc5468);
  badBal.account_proof.balance = '0x1';
  const badBalRes = await verifyStateProofPackage(badBal);
  assert.equal(badBalRes.valid, false);

  // Tampered accountProof node
  const badProof = structuredClone(stateInc5468);
  badProof.account_proof.accountProof[0] = flipHexByte(badProof.account_proof.accountProof[0], 2);
  const badProofRes = await verifyStateProofPackage(badProof);
  assert.equal(badProofRes.valid, false);

  // Tampered bytecode
  const badCode = structuredClone(stateContract5468);
  badCode.bytecode = flipHexByte(badCode.bytecode, 0);
  const badCodeRes = await verifyStateProofPackage(badCode);
  assert.equal(badCodeRes.valid, false);
  assert.ok(badCodeRes.errors.includes('bytecode_hash_mismatch_authenticated_code_hash'));

  // Tampered finality signature
  const badSig = structuredClone(stateInc5468);
  badSig.finality_bundle.finalization_message.signature = flipHexByte(
    badSig.finality_bundle.finalization_message.signature,
    0,
  );
  const badSigRes = await verifyStateProofPackage(badSig);
  assert.equal(badSigRes.valid, false);
  assert.equal(badSigRes.checks.finality_proof, false);
});

test('RC4-05: collectStateProofPackage pins block hash and maps Reth 4444 to actionable error', async () => {
  // Directly verify collectStateProofPackage pins block hash throughout and maps 4444 to actionable guidance
  const carrier1724 = loadJson('fixtures/evidence/carrier_1724.json');
  const target1721 = loadJson('fixtures/evidence/target_1721.json');
  const finHash1721 = block1721.hash.toLowerCase();
  const seenParams = [];
  const rpc4444Fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/eth/v2/beacon/blocks/finalized')) {
      return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify(carrier1724) };
    }
    if (u.includes('0xdcfe6b3d0f6b1fb3ff0215127cef3162e72ea883864a9696f120ca1928ca189e')) {
      return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify(target1721) };
    }
    const body = JSON.parse(init?.body || '{}');
    seenParams.push({ method: body.method, params: body.params });
    if (body.method === 'eth_getBlockByHash') {
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () => JSON.stringify({ jsonrpc: '2.0', id: body.id, result: block1721 }),
      };
    }
    if (body.method === 'eth_getProof') {
      return {
        ok: true,
        status: 200,
        headers: new Headers(),
        text: async () =>
          JSON.stringify({
            jsonrpc: '2.0',
            id: body.id,
            error: { code: 4444, message: 'distance to target block exceeds maximum proof window' },
          }),
      };
    }
    throw new Error(`unexpected mock URL ${u}`);
  };

  await assert.rejects(
    () =>
      collectStateProofPackage({
        address: stateInc5468.account_proof.address,
        rpcUrl: 'http://127.0.0.1:18545',
        beaconUrl: 'http://127.0.0.1:15052',
        fetchImpl: rpc4444Fetch,
        maxRetries: 0,
      }),
    /--rpc\.eth-proof-window/,
  );
  assert.equal(seenParams[0].method, 'eth_getBlockByHash');
  assert.equal(seenParams[0].params[0], finHash1721);
  assert.equal(seenParams[1].method, 'eth_getProof');
  assert.equal(seenParams[1].params[2], finHash1721);

  // Also test mismatched account address returned by eth_getProof
  const mismatchFetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith('/eth/v2/beacon/blocks/finalized')) {
      return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify(carrier1724) };
    }
    if (u.includes('0xdcfe6b3d0f6b1fb3ff0215127cef3162e72ea883864a9696f120ca1928ca189e')) {
      return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify(target1721) };
    }
    const body = JSON.parse(init?.body || '{}');
    if (body.method === 'eth_getBlockByHash') {
      return { ok: true, status: 200, headers: new Headers(), text: async () => JSON.stringify({ jsonrpc: '2.0', id: body.id, result: block1721 }) };
    }
    return {
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => JSON.stringify({ jsonrpc: '2.0', id: body.id, result: { ...stateInc5468.account_proof, address: '0x000000000000000000000000000000000000dead' } }),
    };
  };
  await assert.rejects(
    () =>
      collectStateProofPackage({
        address: stateInc5468.account_proof.address,
        rpcUrl: 'http://127.0.0.1:18545',
        beaconUrl: 'http://127.0.0.1:15052',
        fetchImpl: mismatchFetch,
        maxRetries: 0,
      }),
    /mismatched or missing account address/,
  );
});

test('RC4-06: EIP-7702 type 0x4 serialization, decoding, hash, auth recovery, receipt, and MPT inclusion (spec-tested)', async () => {
  assert.equal(EIP7702_TX_TYPE, 0x04);
  assert.equal(EIP7702_AUTH_MAGIC, 0x05);

  const authDelegateAddr = '0x3333333333333333333333333333333333333333';
  const authClearAddr = '0x0000000000000000000000000000000000000000';

  const auth1 = eoaCode7702SignAuthorization(
    { chainId: '0x4c18', address: authDelegateAddr, nonce: '0x1' },
    TEST_AUTH_KEY,
  );
  const auth2 = eoaCode7702SignAuthorization(
    { chainId: '0x0', address: authClearAddr, nonce: '0x2' },
    TEST_AUTH_KEY,
  );

  const unsigned7702 = createEOACode7702Tx(
    {
      chainId: BigInt(QMS_TESTNET2_TRUST_ANCHOR.chainId),
      nonce: 0n,
      maxPriorityFeePerGas: 1000000000n,
      maxFeePerGas: 2000000000n,
      gasLimit: 100000n,
      to: '0x4444444444444444444444444444444444444444',
      value: 0n,
      data: '0x',
      accessList: [],
      authorizationList: [auth1, auth2],
    },
    { common: QMS_TESTNET2_COMMON },
  );
  const signed7702 = unsigned7702.sign(TEST_SENDER_KEY);
  const rawBytes = signed7702.serialize();
  assert.equal(rawBytes[0], 0x04);
  const expectedHash = bytesToHex(keccak_256(rawBytes));

  // Decode raw bytes
  const decoded = decodeSignedTransaction(rawBytes);
  assert.equal(decoded.type, 4);
  assert.equal(decoded.hashHex, expectedHash);
  assert.equal(decoded.authorization_details.length, 2);

  const [a0, a1] = decoded.authorization_details;
  assert.equal(a0.chain_id, '19480');
  assert.equal(a0.chain_id_matches_qms, true);
  assert.equal(a0.address, authDelegateAddr);
  assert.equal(a0.clears_delegation, false);
  assert.equal(a0.delegation_indicator, `${EIP7702_DELEGATION_PREFIX}${authDelegateAddr.slice(2)}`);
  assert.equal(a0.recovered_authority, TEST_AUTH_ADDR);
  assert.equal(a0.signature_low_s, true);
  assert.equal(a0.structurally_eligible_for_execution, true);
  assert.equal(a0.execution_verified, false);

  assert.equal(a1.chain_id, '0');
  assert.equal(a1.chain_id_matches_qms, true);
  assert.equal(a1.clears_delegation, true);
  assert.equal(a1.delegation_indicator, null);
  assert.equal(a1.recovered_authority, TEST_AUTH_ADDR);
  assert.equal(a1.execution_verified, false);

  // Verify standalone digest helper matches
  const d0 = bytesToHex(computeEip7702AuthorizationDigest({ chainId: 19480n, address: authDelegateAddr, nonce: 1n }));
  assert.equal(d0, a0.authorization_digest);

  // Serialize from RPC JSON shape using yParity (standard Reth/Ethereum JSON-RPC)
  const rpcTx = {
    type: '0x4',
    hash: expectedHash,
    chainId: '0x4c18',
    nonce: '0x0',
    maxPriorityFeePerGas: '0x3b9aca00',
    maxFeePerGas: '0x77359400',
    gas: '0x186a0',
    to: '0x4444444444444444444444444444444444444444',
    value: '0x0',
    input: '0x',
    accessList: [],
    authorizationList: [auth1, auth2].map((t) => ({
      chainId: bytesToHex(t[0]) === '0x' ? '0x0' : '0x' + bytesToHex(t[0]).slice(2).replace(/^0+/, ''),
      address: bytesToHex(t[1]),
      nonce: bytesToHex(t[2]) === '0x' ? '0x0' : '0x' + bytesToHex(t[2]).slice(2).replace(/^0+/, ''),
      yParity: bytesToHex(t[3]) === '0x' ? '0x0' : '0x' + bytesToHex(t[3]).slice(2).replace(/^0+/, ''),
      r: bytesToHex(t[4]) === '0x' ? '0x0' : '0x' + bytesToHex(t[4]).slice(2).replace(/^0+/, ''),
      s: bytesToHex(t[5]) === '0x' ? '0x0' : '0x' + bytesToHex(t[5]).slice(2).replace(/^0+/, ''),
    })),
    yParity: signed7702.v === 0n ? '0x0' : '0x1',
    r: '0x' + signed7702.r.toString(16),
    s: '0x' + signed7702.s.toString(16),
  };
  const reser = await serializeRpcTransaction(rpcTx);
  assert.equal(reser.type, 4);
  assert.equal(reser.hashHex, expectedHash);
  assert.equal(reser.rawHex, decoded.rawHex);

  // Type-4 receipt round-trip & MPT inclusion
  const receiptObj = {
    type: '0x4',
    status: '0x1',
    cumulativeGasUsed: '0x10000',
    logsBloom: '0x' + '00'.repeat(256),
    logs: [],
  };
  const encRcpt = encodeReceipt(receiptObj);
  assert.equal(encRcpt.rawBytes[0], 0x04);
  const decRcpt = decodeReceipt(encRcpt.rawBytes);
  assert.equal(decRcpt.type, 4);
  assert.equal(decRcpt.status, 1);
  assert.equal(decRcpt.execution_succeeded, true);

  const txTrie = await buildIndexedTrie([rawBytes], 0);
  const rcptTrie = await buildIndexedTrie([encRcpt.rawBytes], 0);
  const synthHeader = normalizeEvmHeader({
    ...block1721,
    transactionsRoot: txTrie.root,
    receiptsRoot: rcptTrie.root,
  });
  const synthPkg = {
    synthetic: true,
    protocol: 'qms-cft-hybrid',
    tx_hash: expectedHash,
    tx_index: 0,
    transaction: { type: 4, raw: decoded.rawHex, proof: txTrie.proof },
    receipt: { index: 0, type: 4, raw: encRcpt.rawHex, proof: rcptTrie.proof },
    evm_header: synthHeader,
    ancestry_headers: [],
    finality_bundle: bundle1721,
  };
  const ver = await verifyTransactionEvidence(synthPkg, { expectedTxHash: expectedHash });
  // Synthetic roots alter block #1721 hash so ancestry MUST reject, while ALL type-4 checks PASS!
  assert.equal(ver.valid, false);
  assert.equal(ver.checks.transaction_encoding, true);
  assert.equal(ver.checks.transaction_hash_match, true);
  assert.equal(ver.checks.transaction_inclusion, true);
  assert.equal(ver.checks.receipt_encoding, true);
  assert.equal(ver.checks.receipt_inclusion, true);
  assert.equal(ver.checks.envelope_type_match, true);
  assert.equal(ver.checks.ancestry, false);
  assert.ok(ver.warnings.includes('eip7702_inclusion_only_delegation_execution_not_proven'));
});

test('RC4-07: EIP-7702 negative cases & blob type 0x3 remains strictly rejected', async () => {
  // Blob type 0x3 strictly rejected (tx and receipt) per official QMS docs
  await assert.rejects(() => serializeRpcTransaction({ type: '0x3', hash: '0x' + '11'.repeat(32) }), /unsupported_transaction_type:3/);
  assert.throws(() => decodeSignedTransaction(new Uint8Array([0x03, 0xc0])), /unsupported_transaction_type:3/);
  assert.throws(() => encodeReceipt({ type: '0x3', status: '0x1', cumulativeGasUsed: '0x0', logsBloom: '0x' + '00'.repeat(256), logs: [] }), /unsupported_receipt_type:3/);
  assert.throws(() => decodeReceipt(new Uint8Array([0x03, 0xc0])), /unsupported_receipt_type:3/);

  const baseRpc4 = {
    type: '0x4',
    chainId: '0x4c18',
    nonce: '0x0',
    maxPriorityFeePerGas: '0x1',
    maxFeePerGas: '0x1',
    gas: '0x186a0',
    to: '0x4444444444444444444444444444444444444444',
    value: '0x0',
    input: '0x',
    accessList: [],
    authorizationList: [
      { chainId: '0x4c18', address: '0x3333333333333333333333333333333333333333', nonce: '0x0', yParity: '0x0', r: '0x1', s: '0x1' },
    ],
    yParity: '0x0',
    r: '0x1',
    s: '0x1',
  };

  // Empty authorizationList
  await assert.rejects(() => serializeRpcTransaction({ ...baseRpc4, authorizationList: [] }), /non-empty/);
  // Null destination (to)
  await assert.rejects(() => serializeRpcTransaction({ ...baseRpc4, to: null }), /null destination/);
  // Conflicting yParity vs v
  await assert.rejects(() => serializeRpcTransaction({ ...baseRpc4, yParity: '0x0', v: '0x1' }), /conflicting/);
  // Wrong chainId
  await assert.rejects(() => serializeRpcTransaction({ ...baseRpc4, chainId: '0x1' }), /chain_id_mismatch/);
  // Leading zero hex quantity
  await assert.rejects(() => serializeRpcTransaction({ ...baseRpc4, nonce: '0x00' }), /canonical quantity/);
  // Invalid tuple address length
  await assert.rejects(
    () => serializeRpcTransaction({ ...baseRpc4, authorizationList: [{ ...baseRpc4.authorizationList[0], address: '0x1234' }] }),
    /expected 20, got 2/,
  );

  // Runtime-skipped tuples stay inspectable with exact skip_reasons and execution_verified: false
  const badChain = eoaCode7702SignAuthorization(
    { chainId: '0x1', address: '0x3333333333333333333333333333333333333333', nonce: '0x0' },
    TEST_AUTH_KEY,
  );
  const badParity = [badChain[0], badChain[1], badChain[2], new Uint8Array([27]), badChain[4], badChain[5]];
  const maxNonce = [
    new Uint8Array(0),
    badChain[1],
    hexToBytesStrict('0xffffffffffffffff', 8, 'maxNonce'),
    badChain[3],
    badChain[4],
    badChain[5],
  ];
  const highS = [
    new Uint8Array(0),
    badChain[1],
    new Uint8Array(0),
    new Uint8Array(0),
    new Uint8Array([1]),
    hexToBytesStrict('0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1', 32, 'highS'),
  ];
  const inspected = inspectEip7702AuthorizationList([badChain, badParity, maxNonce, highS], 19480);
  assert.ok(inspected[0].skip_reasons.includes('chain_id_mismatch'));
  assert.ok(inspected[1].skip_reasons.includes('invalid_y_parity'));
  assert.equal(inspected[1].recovered_authority, null);
  assert.ok(inspected[2].skip_reasons.includes('nonce_equals_uint64_max'));
  assert.ok(inspected[3].skip_reasons.includes('invalid_low_s'));
  assert.equal(inspected[3].recovered_authority, null);
  assert.ok(inspected.every((x) => x.execution_verified === false));
});

test('RC4-08: Afgjort BFT and key rotation stay rejected fail-closed with pinned Testnet 2 anchor unchanged', () => {
  const afg = new AfgjortBftPlaceholderAdapter().verify(bundle1721);
  assert.equal(afg.valid, false);
  assert.equal(afg.error, 'unsupported_protocol');

  const protoRes = verifyProofBundle({ ...bundle1721, protocol: 'qms-afgjort-bft' });
  assert.equal(protoRes.valid, false);
  assert.ok(protoRes.errors.some((e) => e.includes('unsupported_protocol')));

  const rotRes = verifyProofBundle({ ...bundle1721, key_rotation: { new_key: '0x00' } });
  assert.equal(rotRes.valid, false);
  assert.ok(rotRes.errors.some((e) => e.includes('unsupported_key_rotation')));

  const overrideRes = verifyProofBundle(bundle1721, { expectedPublicKey: '0x' + 'aa'.repeat(1344) });
  assert.equal(overrideRes.valid, false);
  assert.ok(overrideRes.errors.some((e) => e.includes('unauthorized_public_key_override_rejected')));

  assert.equal(QMS_TESTNET2_TRUST_ANCHOR.chainId, 19480);
  assert.equal(QMS_TESTNET2_TRUST_ANCHOR.trustModel, 'cft_single_authorized_finalizer');
  assert.equal(QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256, 'a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1');
});
