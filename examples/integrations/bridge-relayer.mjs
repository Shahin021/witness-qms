// DRY-RUN example: Bridge relayer using official SDK policy & replay protection (NO live bridge messages or wallets).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FilePaymentReplayStore, verifyAndRegisterErc20Payment } from '../../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, '../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json'), 'utf8'),
);

const replayPath = path.join(os.tmpdir(), `witness-bridge-demo-${process.pid}.json`);
try {
  const replayStore = new FilePaymentReplayStore({ filePath: replayPath });
  const result = await verifyAndRegisterErc20Payment({
    evidence: pkg,
    replayStore,
    policy: {
      expectedNetwork: 'qms-testnet-2',
      expectedChainId: 19480,
      expectedTxHash: pkg.tx_hash,
      expectedBlockNumber: '186',
      expectedPaymentId: 'bridge-msg-demo-001',
      expectedAssetContract: '0x000000000000000000000000000000000000bEEF',
      expectedRecipient: '0x2222222222222222222222222222222222222222',
      expectedAmountUnits: '500000000000000000',
      amountMatchMode: 'exact',
    },
  });

  console.log(
    JSON.stringify(
      {
        example: 'bridge-relayer (DRY-RUN)',
        stage: result.stage,
        cryptographic_valid: result.cryptographic_valid,
        bridge_release_authorized: result.authorize_credit,
        reasons: result.reasons,
        balance_change_verified: result.balance_change_verified,
        note: 'Bridge relayer enforces network, chainId, txHash, asset, recipient, amount, execution success, and durable replay protection.',
      },
      null,
      2,
    ),
  );
} finally {
  if (fs.existsSync(replayPath)) fs.unlinkSync(replayPath);
}
