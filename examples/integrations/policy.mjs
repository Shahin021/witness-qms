const HASH32_RE = /^0x[0-9a-fA-F]{64}$/;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const POSITIVE_DECIMAL_RE = /^[1-9][0-9]*$/;

function isPlainObject(val) {
  if (val === null || typeof val !== 'object' || Array.isArray(val)) return false;
  const proto = Object.getPrototypeOf(val);
  return proto === Object.prototype || proto === null;
}

function parsePositiveAmount(val) {
  if (typeof val === 'bigint') {
    return val > 0n ? val : null;
  }
  if (typeof val === 'string' && POSITIVE_DECIMAL_RE.test(val)) {
    return BigInt(val);
  }
  return null;
}

/**
 * Explicit, FAIL-CLOSED application-level authorization policy checker for DRY-RUN examples.
 *
 * Security invariants:
 * - A valid QMS finality proof alone MUST NEVER authorize a payment, deposit, or bridge release.
 * - Empty, incomplete, or malformed policies are ALWAYS rejected fail-closed.
 * - All mandatory policy fields (`expectedTxHash`, `expectedAssetContract`,
 *   `expectedEventTopic0`, `expectedRecipientTopic`, `expectedAmountWei`) are required.
 */
export function evaluateAssetEventPolicy({
  verification,
  policy,
  seenDeposits = new Set(),
}) {
  if (!isPlainObject(verification) || !verification.valid || verification.status !== 'verified_finalized_transaction') {
    return { authorized: false, reasons: ['finality_verification_failed'] };
  }
  if (!isPlainObject(policy)) {
    return { authorized: false, reasons: ['policy_missing_or_invalid'] };
  }
  if (!(seenDeposits instanceof Set)) {
    return { authorized: false, reasons: ['invalid_replay_tracker'] };
  }

  const reasons = [];

  // Mandatory strict policy field validation (fail closed on empty/incomplete/malformed)
  const expectedTxHash = policy.expectedTxHash;
  const expectedAssetContract = policy.expectedAssetContract;
  const expectedEventTopic0 = policy.expectedEventTopic0;
  const expectedRecipientTopic = policy.expectedRecipientTopic;
  const minAmountWei = parsePositiveAmount(policy.expectedAmountWei);

  if (typeof expectedTxHash !== 'string' || !HASH32_RE.test(expectedTxHash)) {
    reasons.push('missing_or_invalid_expected_tx_hash');
  }
  if (typeof expectedAssetContract !== 'string' || !ADDRESS_RE.test(expectedAssetContract)) {
    reasons.push('missing_or_invalid_expected_asset_contract');
  }
  if (typeof expectedEventTopic0 !== 'string' || !HASH32_RE.test(expectedEventTopic0)) {
    reasons.push('missing_or_invalid_expected_event_topic0');
  }
  if (typeof expectedRecipientTopic !== 'string' || !HASH32_RE.test(expectedRecipientTopic)) {
    reasons.push('missing_or_invalid_expected_recipient_topic');
  }
  if (minAmountWei === null) {
    reasons.push('missing_or_invalid_expected_amount_wei');
  }

  // Reject immediately if policy itself is incomplete or malformed
  if (reasons.length > 0) {
    return { authorized: false, reasons };
  }

  if (typeof verification.verified_transaction_hash !== 'string' || !HASH32_RE.test(verification.verified_transaction_hash)) {
    return { authorized: false, reasons: ['missing_verified_transaction_hash'] };
  }

  const verifiedTxLower = verification.verified_transaction_hash.toLowerCase();
  if (verifiedTxLower !== expectedTxHash.toLowerCase()) {
    reasons.push('tx_hash_mismatch');
  }
  if (verification.execution_succeeded !== true) {
    reasons.push('execution_did_not_succeed');
  }
  if (seenDeposits.has(verifiedTxLower)) {
    reasons.push('duplicate_replay_detected');
  }

  const logs = Array.isArray(verification.verified_receipt?.logs) ? verification.verified_receipt.logs : [];
  const matchingLog = logs.find((log) => {
    if (!log || typeof log !== 'object') return false;
    if (typeof log.address !== 'string' || log.address.toLowerCase() !== expectedAssetContract.toLowerCase()) {
      return false;
    }
    if (!Array.isArray(log.topics) || log.topics.length < 3) {
      return false;
    }
    if (typeof log.topics[0] !== 'string' || log.topics[0].toLowerCase() !== expectedEventTopic0.toLowerCase()) {
      return false;
    }
    if (typeof log.topics[2] !== 'string' || log.topics[2].toLowerCase() !== expectedRecipientTopic.toLowerCase()) {
      return false;
    }
    if (typeof log.data !== 'string' || !HASH32_RE.test(log.data)) {
      return false;
    }
    return BigInt(log.data) >= minAmountWei;
  });

  if (!matchingLog) {
    reasons.push('required_authenticated_event_not_matched');
  }

  if (reasons.length === 0) {
    seenDeposits.add(verifiedTxLower);
    return {
      authorized: true,
      reasons: [],
      matched_log_address: matchingLog.address,
      matched_amount_wei: BigInt(matchingLog.data).toString(10),
    };
  }
  return { authorized: false, reasons };
}
