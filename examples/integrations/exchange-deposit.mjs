/**
 * DRY-RUN Example: Exchange Deposit Confirmation with Explicit Policy Validation
 * Uses descendant ancestry proof (block 186 finalized via block 187).
 */
import fs from 'node:fs';
import { evaluateErc20TransferPolicy, verifyTransactionFinalityStrict, generateBuilderEvidencePack } from '../../src/index.js';

const ancestryEvidence = JSON.parse(
  fs.readFileSync(new URL('../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json', import.meta.url), 'utf8'),
);

const res = await verifyTransactionFinalityStrict(ancestryEvidence, ancestryEvidence.tx_hash, {
  expectedBlockNumber: '186',
});

const policyCheck = evaluateErc20TransferPolicy({
  verification: res,
  policy: {
    expectedNetwork: 'qms-testnet-2',
    expectedChainId: 19480,
    expectedTxHash: ancestryEvidence.tx_hash,
    expectedPaymentId: 'deposit-demo-001',
    expectedAssetContract: '0x000000000000000000000000000000000000dEaD',
    expectedRecipient: '0x2222222222222222222222222222222222222222',
    expectedAmountUnits: '500000000000000000',
  },
});

const pack = await generateBuilderEvidencePack(ancestryEvidence, ancestryEvidence.tx_hash);

console.log(JSON.stringify({
  example: 'exchange-deposit-validation (DRY-RUN)',
  valid: res.valid,
  finality_mode: res.finality_mode,
  ancestry_length: res.ancestry_length,
  finalized_block: res.verified_finalized_block_number,
  execution_succeeded: res.execution_succeeded,
  deposit_credit_authorized: policyCheck.policy_authorized,
  policy_reasons: policyCheck.reasons,
  audit_pack_files: Object.keys(pack.files),
  trust_model: res.trust_model,
}, null, 2));
if (!res.valid) process.exit(1);
