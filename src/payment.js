import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { WITNESS_ERROR_CODES, WitnessError } from './errors.js';
import { parseCanonicalUint64 } from './validation.js';

export const PAYMENT_SDK_VERSION = '0.4.0-rc.5';
export const ERC20_TRANSFER_TOPIC0 =
  '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
export const PAYMENT_REPLAY_STORE_SCHEMA = 'witness-payment-replay-v1';

const HASH32_RE = /^0x[0-9a-fA-F]{64}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const POSITIVE_DECIMAL_RE = /^[1-9][0-9]*$/;
const PADDED_ADDRESS_TOPIC_RE = /^0x0{24}([0-9a-fA-F]{40})$/;

function isStrictPlainObject(val) {
  if (val === null || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function parsePositiveBaseUnits(val) {
  if (typeof val === 'bigint') return val > 0n ? val : null;
  if (typeof val === 'string' && POSITIVE_DECIMAL_RE.test(val)) return BigInt(val);
  return null;
}

function writeFileAtomic(filePath, content) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  let fd = null;
  try {
    fd = fs.openSync(tmp, 'w', 0o600);
    fs.writeFileSync(fd, content, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(tmp, filePath);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // ignore
    }
    throw err;
  }
}

async function withCrossProcessFileLock(lockPath, fn, { timeoutMs = 5000, staleMs = 30_000 } = {}) {
  const dir = path.dirname(lockPath);
  fs.mkdirSync(dir, { recursive: true });
  const deadline = Date.now() + timeoutMs;
  let fd = null;

  while (fd === null) {
    try {
      fd = fs.openSync(lockPath, 'wx', 0o600);
      fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, ts: Date.now() }), 'utf8');
    } catch (err) {
      if (err?.code !== 'EEXIST') throw err;
      try {
        const stat = fs.statSync(lockPath);
        if (Date.now() - stat.mtimeMs > staleMs) {
          fs.unlinkSync(lockPath);
          continue;
        }
      } catch {
        continue;
      }
      if (Date.now() >= deadline) {
        throw new WitnessError(
          WITNESS_ERROR_CODES.PERSISTENCE_FAILED,
          'Timed out acquiring payment replay store lock',
        );
      }
      await new Promise((r) => setTimeout(r, 15));
    }
  }

  try {
    return await fn();
  } finally {
    try {
      fs.closeSync(fd);
    } catch {
      // ignore
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore
    }
  }
}

/**
 * Computes a domain-separated payment identity incorporating the pinned
 * QMS Testnet 2 genesis anchor, chain ID, verified transaction hash, and
 * authenticated receipt-local log position (NEVER unauthenticated RPC logIndex).
 */
export function computePaymentIdentity({
  genesisSha256 = QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
  chainId = QMS_TESTNET2_TRUST_ANCHOR.chainId,
  txHash,
  receiptLocalLogIndex,
}) {
  if (typeof txHash !== 'string' || !HASH32_RE.test(txHash)) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'txHash must be a 32-byte 0x hex string');
  }
  if (!Number.isSafeInteger(receiptLocalLogIndex) || receiptLocalLogIndex < 0) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'receiptLocalLogIndex must be a non-negative integer');
  }
  return sha256Hex(
    `QMS-WITNESS-PAYMENT-V1|${genesisSha256.toLowerCase()}|${String(chainId)}|${txHash.toLowerCase()}|${receiptLocalLogIndex}`,
  );
}

export function addressToCanonicalTopic(address) {
  if (typeof address !== 'string' || !ADDRESS_RE.test(address)) {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'address must be a 20-byte 0x hex string');
  }
  return '0x' + '0'.repeat(24) + address.slice(2).toLowerCase();
}

/**
 * Stage 2 (Policy Evaluation): strictly evaluates a cryptographically verified
 * QMS transaction receipt against explicit ERC-20 Transfer payment policy rules.
 *
 * Security invariants:
 * - Finality proof alone NEVER authorizes crediting funds.
 * - Rejects empty, incomplete, or malformed policies fail-closed.
 * - Uses ONLY authenticated receipt logs and receipt-local array position.
 * - Explicitly reports `balance_change_verified: false` (event inclusion != balance delta).
 */
export function evaluateErc20TransferPolicy({ verification, policy }) {
  const baseReject = (reasons) => ({
    policy_authorized: false,
    reasons,
    payment_id: null,
    payment_identity: null,
    receipt_local_log_index: null,
    asset_contract: null,
    sender: null,
    recipient: null,
    amount_base_units: null,
    amount_match_mode: null,
    event_scope: 'authenticated_receipt_log_only',
    balance_change_verified: false,
    evm_execution_reverified: false,
  });

  if (
    !isStrictPlainObject(verification) ||
    verification.valid !== true ||
    verification.status !== 'verified_finalized_transaction'
  ) {
    return baseReject(['finality_verification_failed']);
  }
  if (!isStrictPlainObject(policy)) {
    return baseReject(['policy_missing_or_invalid']);
  }

  const reasons = [];
  if (policy.expectedNetwork !== QMS_TESTNET2_TRUST_ANCHOR.network) {
    reasons.push('missing_or_invalid_expected_network');
  }
  if (policy.expectedChainId !== QMS_TESTNET2_TRUST_ANCHOR.chainId) {
    reasons.push('missing_or_invalid_expected_chain_id');
  }
  if (typeof policy.expectedTxHash !== 'string' || !HASH32_RE.test(policy.expectedTxHash)) {
    reasons.push('missing_or_invalid_expected_tx_hash');
  }
  if (typeof policy.expectedAssetContract !== 'string' || !ADDRESS_RE.test(policy.expectedAssetContract)) {
    reasons.push('missing_or_invalid_expected_asset_contract');
  }
  if (typeof policy.expectedRecipient !== 'string' || !ADDRESS_RE.test(policy.expectedRecipient)) {
    reasons.push('missing_or_invalid_expected_recipient');
  }
  const expectedAmount = parsePositiveBaseUnits(policy.expectedAmountUnits);
  if (expectedAmount === null) {
    reasons.push('missing_or_invalid_expected_amount_units');
  }
  const paymentId = typeof policy.expectedPaymentId === 'string' ? policy.expectedPaymentId.trim() : '';
  if (!paymentId || paymentId.length > 128) {
    reasons.push('missing_or_invalid_expected_payment_id');
  }
  const amountMatchMode = policy.amountMatchMode ?? 'exact';
  if (amountMatchMode !== 'exact' && amountMatchMode !== 'at_least') {
    reasons.push('invalid_amount_match_mode');
  }
  if (policy.expectedSender !== undefined && policy.expectedSender !== null) {
    if (typeof policy.expectedSender !== 'string' || !ADDRESS_RE.test(policy.expectedSender)) {
      reasons.push('invalid_expected_sender');
    }
  }
  if (policy.expectedLogPosition !== undefined && policy.expectedLogPosition !== null) {
    if (!Number.isSafeInteger(policy.expectedLogPosition) || policy.expectedLogPosition < 0) {
      reasons.push('invalid_expected_log_position');
    }
  }
  if (policy.minFinalizedHeight !== undefined && policy.minFinalizedHeight !== null) {
    try {
      const minH = parseCanonicalUint64(policy.minFinalizedHeight, 'policy.minFinalizedHeight');
      if (
        verification.verified_beacon_height === null ||
        verification.verified_beacon_height === undefined ||
        BigInt(verification.verified_beacon_height) < minH
      ) {
        reasons.push('finalized_height_below_policy_minimum');
      }
    } catch {
      reasons.push('invalid_min_finalized_height');
    }
  }

  if (reasons.length > 0) return baseReject(reasons);

  if (
    verification.network !== QMS_TESTNET2_TRUST_ANCHOR.network ||
    verification.chain_id !== QMS_TESTNET2_TRUST_ANCHOR.chainId ||
    verification.trust_anchor_genesis_sha256 !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256
  ) {
    reasons.push('verification_network_or_anchor_mismatch');
  }
  if (
    typeof verification.verified_transaction_hash !== 'string' ||
    verification.verified_transaction_hash.toLowerCase() !== policy.expectedTxHash.toLowerCase()
  ) {
    reasons.push('tx_hash_mismatch');
  }
  if (verification.execution_succeeded !== true || verification.verified_receipt?.status !== 1) {
    reasons.push('execution_did_not_succeed');
  }
  if (reasons.length > 0) return baseReject(reasons);

  const logs = Array.isArray(verification.verified_receipt?.logs) ? verification.verified_receipt.logs : [];
  const expectedRecipientTopic = addressToCanonicalTopic(policy.expectedRecipient);
  const expectedSenderTopic =
    policy.expectedSender !== undefined && policy.expectedSender !== null
      ? addressToCanonicalTopic(policy.expectedSender)
      : null;

  let matchedIndex = -1;
  let matchedDetails = null;
  const candidateMatches = [];

  for (let i = 0; i < logs.length; i++) {
    if (
      policy.expectedLogPosition !== undefined &&
      policy.expectedLogPosition !== null &&
      i !== policy.expectedLogPosition
    ) {
      continue;
    }
    const log = logs[i];
    if (!isStrictPlainObject(log)) continue;
    if (typeof log.address !== 'string' || log.address.toLowerCase() !== policy.expectedAssetContract.toLowerCase()) {
      continue;
    }
    if (!Array.isArray(log.topics) || log.topics.length !== 3) continue;
    if (typeof log.topics[0] !== 'string' || log.topics[0].toLowerCase() !== ERC20_TRANSFER_TOPIC0) continue;
    if (typeof log.topics[1] !== 'string' || !PADDED_ADDRESS_TOPIC_RE.test(log.topics[1])) continue;
    if (typeof log.topics[2] !== 'string' || !PADDED_ADDRESS_TOPIC_RE.test(log.topics[2])) continue;
    if (expectedSenderTopic && log.topics[1].toLowerCase() !== expectedSenderTopic) continue;
    if (log.topics[2].toLowerCase() !== expectedRecipientTopic) continue;
    if (typeof log.data !== 'string' || !HASH32_RE.test(log.data)) continue;

    const amount = BigInt(log.data);
    const amountOk = amountMatchMode === 'exact' ? amount === expectedAmount : amount >= expectedAmount;
    if (!amountOk) continue;

    const senderMatch = PADDED_ADDRESS_TOPIC_RE.exec(log.topics[1]);
    const recipientMatch = PADDED_ADDRESS_TOPIC_RE.exec(log.topics[2]);
    candidateMatches.push({
      receiptLocalLogIndex: i,
      assetContract: log.address.toLowerCase(),
      sender: '0x' + senderMatch[1].toLowerCase(),
      recipient: '0x' + recipientMatch[1].toLowerCase(),
      amountBaseUnits: amount.toString(10),
    });
  }

  if (candidateMatches.length === 0) {
    return baseReject(['required_erc20_transfer_event_not_matched']);
  }
  if (candidateMatches.length > 1) {
    return baseReject(['ambiguous_multiple_matching_transfer_events_specify_expectedLogPosition']);
  }

  matchedDetails = candidateMatches[0];
  matchedIndex = matchedDetails.receiptLocalLogIndex;

  const paymentIdentity = computePaymentIdentity({
    genesisSha256: verification.trust_anchor_genesis_sha256,
    chainId: verification.chain_id,
    txHash: verification.verified_transaction_hash,
    receiptLocalLogIndex: matchedIndex,
  });

  return {
    policy_authorized: true,
    reasons: [],
    payment_id: paymentId,
    payment_identity: paymentIdentity,
    receipt_local_log_index: matchedIndex,
    asset_contract: matchedDetails.assetContract,
    sender: matchedDetails.sender,
    recipient: matchedDetails.recipient,
    amount_base_units: matchedDetails.amountBaseUnits,
    amount_match_mode: amountMatchMode,
    event_scope: 'authenticated_receipt_log_only',
    balance_change_verified: false,
    evm_execution_reverified: false,
  };
}

/**
 * Stage 3 (Durable Payment Replay Store):
 * Persistent, checksummed, atomic, lock-coordinated store enforcing uniqueness
 * across BOTH `payment_identity` (anchor + chainId + txHash + receiptLocalLogIndex)
 * AND `payment_id` (invoice/payment ID).
 *
 * NOTE: External crediting/ledger systems MUST still integrate this with their own
 * atomic database transaction / accounting constraint before releasing value.
 */
export class FilePaymentReplayStore {
  constructor({ filePath, maxEntries = 100_000 } = {}) {
    if (!filePath || typeof filePath !== 'string') {
      throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'filePath is required for FilePaymentReplayStore');
    }
    this.filePath = filePath;
    this.lockPath = `${filePath}.lock`;
    this.maxEntries = Number.isInteger(maxEntries) && maxEntries > 0 ? maxEntries : 100_000;
    this._inProcessLock = Promise.resolve();
    this.byIdentity = new Map();
    this.byPaymentId = new Map();
    if (fs.existsSync(this.filePath)) {
      this._loadFromDisk();
    }
  }

  _withInProcessLock(fn) {
    const next = this._inProcessLock.then(fn, fn);
    this._inProcessLock = next.catch(() => {});
    return next;
  }

  _loadFromDisk() {
    if (!fs.existsSync(this.filePath)) {
      this.byIdentity = new Map();
      this.byPaymentId = new Map();
      return;
    }
    const raw = fs.readFileSync(this.filePath, 'utf8');
    const wrapper = JSON.parse(raw);
    if (!wrapper?.data || typeof wrapper.checksum_sha256 !== 'string') {
      throw new WitnessError(WITNESS_ERROR_CODES.PERSISTENCE_FAILED, 'Payment replay store missing checksum');
    }
    if (sha256Hex(JSON.stringify(wrapper.data)) !== wrapper.checksum_sha256) {
      throw new WitnessError(WITNESS_ERROR_CODES.PERSISTENCE_FAILED, 'Payment replay store checksum mismatch');
    }
    if (
      wrapper.data.schema_version !== PAYMENT_REPLAY_STORE_SCHEMA ||
      wrapper.data.trust_anchor_genesis_sha256 !== QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256
    ) {
      throw new WitnessError(WITNESS_ERROR_CODES.TRUST_ANCHOR_MISMATCH, 'Payment replay store schema or anchor mismatch');
    }
    const nextById = new Map();
    const nextByPayId = new Map();
    for (const rec of wrapper.data.entries ?? []) {
      if (!rec?.payment_identity || !rec?.payment_id) {
        throw new WitnessError(WITNESS_ERROR_CODES.PERSISTENCE_FAILED, 'Malformed payment replay store entry');
      }
      if (nextById.has(rec.payment_identity)) {
        throw new WitnessError(WITNESS_ERROR_CODES.PERSISTENCE_FAILED, 'Duplicate payment_identity on disk');
      }
      if (nextByPayId.has(rec.payment_id) && nextByPayId.get(rec.payment_id) !== rec.payment_identity) {
        throw new WitnessError(WITNESS_ERROR_CODES.PAYMENT_ID_CONFLICT, 'Conflicting payment_id mapping on disk');
      }
      nextById.set(rec.payment_identity, rec);
      nextByPayId.set(rec.payment_id, rec.payment_identity);
    }
    this.byIdentity = nextById;
    this.byPaymentId = nextByPayId;
  }

  _persistToDisk() {
    const body = JSON.stringify({
      schema_version: PAYMENT_REPLAY_STORE_SCHEMA,
      trust_anchor_genesis_sha256: QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256,
      entries: Array.from(this.byIdentity.values()),
    });
    const wrapper = JSON.stringify(
      {
        schema_version: PAYMENT_REPLAY_STORE_SCHEMA,
        checksum_sha256: sha256Hex(body),
        data: JSON.parse(body),
      },
      null,
      2,
    );
    writeFileAtomic(this.filePath, wrapper);
  }

  async register(record) {
    const snap = JSON.parse(JSON.stringify(record));
    return this._withInProcessLock(() =>
      withCrossProcessFileLock(this.lockPath, async () => {
        // Refresh from disk inside lock to catch concurrent cross-process commits
        this._loadFromDisk();

        const existingByIdentity = this.byIdentity.get(snap.payment_identity);
        const existingIdentityForPayId = this.byPaymentId.get(snap.payment_id);

        // Conflicting reuse of invoice/payment_id for a DIFFERENT payment event
        if (existingIdentityForPayId && existingIdentityForPayId !== snap.payment_identity) {
          return {
            registered: false,
            idempotent_duplicate: false,
            conflict: true,
            authorize_credit: false,
            code: WITNESS_ERROR_CODES.PAYMENT_ID_CONFLICT,
            reason: 'payment_id_already_bound_to_different_transfer_event',
          };
        }

        // Already registered event: idempotent replay (NEVER authorize a second credit)
        if (existingByIdentity) {
          if (existingByIdentity.payment_id !== snap.payment_id) {
            return {
              registered: false,
              idempotent_duplicate: false,
              conflict: true,
              authorize_credit: false,
              code: WITNESS_ERROR_CODES.PAYMENT_REPLAY_DETECTED,
              reason: 'transfer_event_already_claimed_by_different_payment_id',
            };
          }
          return {
            registered: false,
            idempotent_duplicate: true,
            conflict: false,
            authorize_credit: false,
            code: WITNESS_ERROR_CODES.PAYMENT_REPLAY_DETECTED,
            reason: 'already_registered_idempotent_duplicate',
          };
        }

        if (this.byIdentity.size >= this.maxEntries) {
          throw new WitnessError(
            WITNESS_ERROR_CODES.PERSISTENCE_FAILED,
            `Payment replay store reached maxEntries (${this.maxEntries})`,
          );
        }

        const prevById = new Map(this.byIdentity);
        const prevByPayId = new Map(this.byPaymentId);
        const entry = {
          payment_identity: snap.payment_identity,
          payment_id: snap.payment_id,
          tx_hash: snap.tx_hash,
          receipt_local_log_index: snap.receipt_local_log_index,
          asset_contract: snap.asset_contract,
          recipient: snap.recipient,
          amount_base_units: snap.amount_base_units,
          block_number: snap.block_number,
          registered_at_iso: new Date().toISOString(),
        };

        this.byIdentity.set(entry.payment_identity, entry);
        this.byPaymentId.set(entry.payment_id, entry.payment_identity);

        try {
          this._persistToDisk();
        } catch (err) {
          this.byIdentity = prevById;
          this.byPaymentId = prevByPayId;
          throw new WitnessError(
            WITNESS_ERROR_CODES.PERSISTENCE_FAILED,
            `Failed to durably persist payment registration: ${err instanceof Error ? err.message : String(err)}`,
          );
        }

        return {
          registered: true,
          idempotent_duplicate: false,
          conflict: false,
          authorize_credit: true,
          code: null,
          reason: null,
          entry,
        };
      }),
    );
  }

  count() {
    return this.byIdentity.size;
  }
}

/**
 * Full three-stage ERC-20 payment verification orchestrator (DRY-RUN safe):
 *   1. Cryptographic verification (hybrid finality + SSZ + header + tx/receipt MPT)
 *   2. Explicit policy evaluation (network, txHash, asset, recipient, amount, paymentId)
 *   3. Durable replay registration (atomic uniqueness + idempotency)
 */
export async function verifyAndRegisterErc20Payment({ evidence, policy, replayStore }) {
  if (!replayStore || typeof replayStore.register !== 'function') {
    throw new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'replayStore implementing register() is required');
  }
  const policySnap = isStrictPlainObject(policy) ? JSON.parse(JSON.stringify(policy)) : policy;

  // Stage 1: Cryptographic verification
  const txHashOpt = isStrictPlainObject(policySnap) ? policySnap.expectedTxHash : undefined;
  const blockNumOpt = isStrictPlainObject(policySnap) ? policySnap.expectedBlockNumber : undefined;
  const verification = await verifyTransactionFinalityStrict(evidence, txHashOpt, {
    ...(blockNumOpt !== undefined ? { expectedBlockNumber: blockNumOpt } : {}),
  });
  if (!verification.valid) {
    return {
      stage: 'cryptographic_verification',
      cryptographic_valid: false,
      policy_authorized: false,
      registered: false,
      idempotent_duplicate: false,
      conflict: false,
      authorize_credit: false,
      reasons: verification.errors,
      balance_change_verified: false,
      external_accounting_note:
        'External crediting systems require their own atomic accounting transaction before releasing funds.',
      verification,
    };
  }

  // Stage 2: Policy evaluation
  const policyRes = evaluateErc20TransferPolicy({ verification, policy: policySnap });
  if (!policyRes.policy_authorized) {
    return {
      stage: 'policy_evaluation',
      cryptographic_valid: true,
      policy_authorized: false,
      registered: false,
      idempotent_duplicate: false,
      conflict: false,
      authorize_credit: false,
      reasons: policyRes.reasons,
      balance_change_verified: false,
      external_accounting_note:
        'External crediting systems require their own atomic accounting transaction before releasing funds.',
      policy_result: policyRes,
      verification,
    };
  }

  // Stage 3: Durable replay registration
  const reg = await replayStore.register({
    payment_identity: policyRes.payment_identity,
    payment_id: policyRes.payment_id,
    tx_hash: verification.verified_transaction_hash.toLowerCase(),
    receipt_local_log_index: policyRes.receipt_local_log_index,
    asset_contract: policyRes.asset_contract,
    recipient: policyRes.recipient,
    amount_base_units: policyRes.amount_base_units,
    block_number: verification.verified_block_number,
  });

  return {
    stage: 'durable_registration',
    cryptographic_valid: true,
    policy_authorized: true,
    registered: reg.registered,
    idempotent_duplicate: reg.idempotent_duplicate,
    conflict: reg.conflict,
    authorize_credit: reg.authorize_credit,
    payment_id: policyRes.payment_id,
    payment_identity: policyRes.payment_identity,
    receipt_local_log_index: policyRes.receipt_local_log_index,
    amount_base_units: policyRes.amount_base_units,
    amount_match_mode: policyRes.amount_match_mode,
    reasons: reg.reason ? [reg.reason] : [],
    code: reg.code,
    balance_change_verified: false,
    evm_execution_reverified: false,
    external_accounting_note:
      'External crediting systems require their own atomic accounting transaction before releasing funds.',
    policy_result: policyRes,
    verification,
  };
}
