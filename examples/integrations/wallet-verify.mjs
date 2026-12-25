/**
 * DRY-RUN Example: Wallet Finality Proof Verification with Explicit Policy Checks
 * No wallets, private keys, or live fund transfers are used.
 */
import fs from 'node:fs';
import { evaluateErc20TransferPolicy, verifyTransactionFinalityStrict } from '../../src/index.js';

const txEvidence = JSON.parse(
  fs.readFileSync(new URL('../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json', import.meta.url), 'utf8'),
);

const expectedTxHash = txEvidence.tx_hash;
const expectedBlockNumber = '186';

const res = await verifyTransactionFinalityStrict(txEvidence, expectedTxHash, { expectedBlockNumber });
const policyCheck = evaluateErc20TransferPolicy({
  verification: res,
  policy: {
    expectedNetwork: 'qms-testnet-2',
    expectedChainId: 19480,
    expectedTxHash,
    expectedPaymentId: 'wallet-check-demo-001',
    expectedAssetContract: '0x000000000000000000000000000000000000dEaD',
    expectedRecipient: '0x1111111111111111111111111111111111111111',
    expectedAmountUnits: '1000000000000000000',
  },
});

console.log(JSON.stringify({
  example: 'wallet-proof-verification (DRY-RUN)',
  valid: res.valid,
  status: res.status,
  execution_succeeded: res.execution_succeeded,
  finality_mode: res.finality_mode,
  block: res.verified_block_number,
  tx_hash: res.verified_transaction_hash,
  asset_event_policy_authorized: policyCheck.policy_authorized,
  asset_event_policy_reasons: policyCheck.reasons,
  note: 'Wallet inclusion verification alone does not prove an ERC-20 transfer or balance change.',
}, null, 2));
if (!res.valid) process.exit(1);
