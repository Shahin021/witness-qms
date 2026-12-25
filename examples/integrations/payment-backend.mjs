// DRY-RUN example: Payment backend using official SDK ERC-20 Transfer policy evaluation (NO live payments or wallets).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FilePaymentReplayStore, verifyAndRegisterErc20Payment } from '../../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json'), 'utf8'),
);

const replayPath = path.join(os.tmpdir(), `witness-payment-demo-${process.pid}.json`);
try {
  const replayStore = new FilePaymentReplayStore({ filePath: replayPath });
  // Genuine block #186 tx has NO matching ERC-20 Transfer event for this synthetic merchant invoice,
  // demonstrating that valid finality ALONE does NOT authorize crediting funds!
  const result = await verifyAndRegisterErc20Payment({
    evidence: pkg,
    replayStore,
    policy: {
      expectedNetwork: 'qms-testnet-2',
      expectedChainId: 19480,
      expectedTxHash: pkg.tx_hash,
      expectedBlockNumber: '186',
      expectedPaymentId: 'invoice-demo-001',
      expectedAssetContract: '0x000000000000000000000000000000000000dEaD',
      expectedRecipient: '0x1111111111111111111111111111111111111111',
      expectedAmountUnits: '1000000000000000000',
      amountMatchMode: 'exact',
    },
  });

  console.log(
    JSON.stringify(
      {
        example: 'payment-backend (DRY-RUN)',
        stage: result.stage,
        cryptographic_valid: result.cryptographic_valid,
        policy_authorized: result.policy_authorized,
        authorize_credit: result.authorize_credit,
        reasons: result.reasons,
        balance_change_verified: result.balance_change_verified,
        external_accounting_note: result.external_accounting_note,
      },
      null,
      2,
    ),
  );
} finally {
  if (fs.existsSync(replayPath)) fs.unlinkSync(replayPath);
}
