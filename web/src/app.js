import { verifyProofBundle, QMS_TESTNET2_TRUST_ANCHOR } from '../../src/verifier.js';
import { MAX_BUNDLE_BYTES } from '../../src/validation.js';
import { verifyTransactionEvidence, verifyTransactionFinalityStrict, MAX_TX_EVIDENCE_BYTES } from '../../src/tx-evidence.js';
import { sanitizeFinalityBundle, sanitizeTransactionEvidencePackage } from '../../src/http-utils.js';
import { generateBuilderEvidencePack } from '../../src/evidence-pack.js';
import {
  MAX_STATE_PROOF_BYTES,
  buildSyntheticStateProofFixture,
  verifyStateProofPackage,
  verifyStateProofStrict,
} from '../../src/state-proof.js';
import { verifyBatch } from '../../src/batch.js';

const MAX_BATCH_FILE_BYTES = 10 * 1024 * 1024;

import tx186Direct from '../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_direct.json';
import tx186Ancestry from '../../vectors/tx-evidence/qms_testnet2_genuine_tx_186_ancestry.json';
import bundle1721 from '../../vectors/upgraded/qms_testnet2_bundle_1724_to_1721.json';
import bundle3979 from '../../vectors/upgraded/qms_testnet2_bundle_3983_to_3979.json';
import block1721 from '../../fixtures/evm/block_1721.json';
import stateInc5468 from '../../vectors/state-proofs/qms_testnet2_genuine_state_inclusion_5468.json';
import stateExc5468 from '../../vectors/state-proofs/qms_testnet2_genuine_state_exclusion_5468.json';
import stateContract5468 from '../../vectors/state-proofs/qms_testnet2_genuine_contract_proof_5468.json';

// Immutable original bundle/evidence state (never mutated by tamper actions)
let originalBundle = null;
let originalKind = null;
let originalLabel = '';
let currentEvidence = null;
let currentLabel = '';
let currentKind = null; // 'tx' | 'finality' | null
let currentIsTampered = false;
let lastResultValid = false;

// Monotonic operation sequence IDs to prevent stale async results from overwriting newer UI state
let activeOpId = 0;
let activeStateOpId = 0;
let activeBatchOpId = 0;
let activeGwOpId = 0;
let activeGwAbort = null;

// Session KPIs
const kpi = { total: 0, passed: 0, failed: 0, lastMs: null };

const CHECK_KEYS = [
  'mldsa44_signature',
  'ed25519_signature',
  'key_authorized',
  'ssz_binding',
  'evm_header',
  'ancestry',
  'transaction_inclusion',
  'receipt_inclusion',
];

const $ = (id) => document.getElementById(id);

function updateKpis() {
  $('kpi-total').textContent = String(kpi.total);
  $('kpi-passed').textContent = String(kpi.passed);
  $('kpi-failed').textContent = String(kpi.failed);
  $('kpi-latency').textContent = kpi.lastMs === null ? '—' : `${kpi.lastMs} ms`;
}

function isPlainObject(val) {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function detectKind(obj) {
  if (!isPlainObject(obj)) return null;
  if (obj.transaction && obj.receipt && obj.evm_header) return 'tx';
  if (obj.finalization_message) return 'finality';
  return null;
}

function flipHexByte(hex, byteIndex) {
  if (typeof hex !== 'string' || !/^0x[0-9a-fA-F]+$/.test(hex)) return null;
  const bodyLen = hex.length - 2;
  const pos = byteIndex * 2;
  if (pos + 2 > bodyLen || bodyLen % 2 !== 0) return null;
  const chars = hex.slice(2).split('');
  const val = parseInt(chars[pos] + chars[pos + 1], 16) ^ 0x01;
  const patched = val.toString(16).padStart(2, '0');
  chars[pos] = patched[0];
  chars[pos + 1] = patched[1];
  return '0x' + chars.join('');
}

// Accessible tab switching with keyboard arrow support
const tabButtons = Array.from(document.querySelectorAll('.tab-btn'));
function switchTab(tabName, focusButton = false) {
  tabButtons.forEach((btn) => {
    const active = btn.getAttribute('data-tab') === tabName;
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    btn.tabIndex = active ? 0 : -1;
    if (active && focusButton) btn.focus();
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.hidden = panel.id !== `view-${tabName}`;
  });
}

tabButtons.forEach((btn, idx) => {
  btn.tabIndex = idx === 0 ? 0 : -1;
  btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab')));
  btn.addEventListener('keydown', (e) => {
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + 1) % tabButtons.length;
    else if (e.key === 'ArrowLeft') next = (idx - 1 + tabButtons.length) % tabButtons.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabButtons.length - 1;
    if (next >= 0) {
      e.preventDefault();
      switchTab(tabButtons[next].getAttribute('data-tab'), true);
    }
  });
});

function setFlowState(map) {
  for (const [k, state] of Object.entries(map)) {
    const el = document.querySelector(`.flow-step[data-flow="${k}"]`);
    if (!el) continue;
    el.classList.remove('is-ok', 'is-bad');
    if (state === true) el.classList.add('is-ok');
    else if (state === false) el.classList.add('is-bad');
  }
}

function resetCheckCards() {
  for (const key of CHECK_KEYS) {
    const card = document.querySelector(`.check-card[data-check="${key}"]`);
    if (!card) continue;
    card.classList.remove('is-ok', 'is-bad', 'is-warn');
    card.querySelector('.state').textContent = '—';
  }
  setFlowState({ sig: null, ssz: null, hdr: null, anc: null, mpt: null });
}

function setCardState(key, val) {
  const card = document.querySelector(`.check-card[data-check="${key}"]`);
  if (!card) return;
  const stateEl = card.querySelector('.state');
  card.classList.remove('is-ok', 'is-bad', 'is-warn');
  if (val === true) {
    card.classList.add('is-ok');
    stateEl.textContent = 'PASS';
  } else if (val === false) {
    card.classList.add('is-bad');
    stateEl.textContent = 'FAIL';
  } else {
    card.classList.add('is-warn');
    stateEl.textContent = 'N/A';
  }
}

function setModePill(text, cls = 'tag-neutral') {
  const pill = $('finality-mode-pill');
  if (!pill) return;
  if (!text) {
    pill.hidden = true;
    pill.textContent = '';
    pill.className = 'tag tag-neutral';
    return;
  }
  pill.hidden = false;
  pill.textContent = text;
  pill.className = 'tag ' + cls;
}

function setReceiptSummary(receipt) {
  const box = $('receipt-summary');
  if (!box) return;
  if (!receipt) {
    box.hidden = true;
    box.replaceChildren();
    return;
  }
  box.hidden = false;
  const items = [
    ['Receipt Status', `${receipt.status} (${receipt.execution_succeeded ? 'execution succeeded' : 'reverted'})`],
    ['Receipt Type', `0x${Number(receipt.type).toString(16)} (${receipt.type})`],
    ['Cumulative Gas Used', String(receipt.cumulative_gas_used)],
    ['Authenticated Logs', `${receipt.logs?.length ?? 0} log(s)`],
  ];
  box.replaceChildren();
  for (const [label, value] of items) {
    const cell = document.createElement('div');
    cell.className = 'receipt-cell';
    const k = document.createElement('span');
    k.className = 'receipt-k';
    k.textContent = label;
    const v = document.createElement('strong');
    v.className = 'receipt-v mono';
    v.textContent = value;
    cell.appendChild(k);
    cell.appendChild(v);
    box.appendChild(cell);
  }
}

function renderKeyValues(pairs) {
  const grid = $('kv-grid');
  grid.replaceChildren();
  for (const [k, v] of pairs) {
    const item = document.createElement('div');
    item.className = 'kv-item';

    const kEl = document.createElement('div');
    kEl.className = 'k';
    kEl.textContent = String(k);

    const vEl = document.createElement('div');
    vEl.className = 'v';
    vEl.textContent = v === null || v === undefined ? '—' : String(v);

    item.appendChild(kEl);
    item.appendChild(vEl);
    grid.appendChild(item);
  }
}

function updateButtons() {
  const hasEvidence = Boolean(currentEvidence && currentKind);
  $('btn-verify').disabled = !hasEvidence;
  $('btn-export').disabled = !(hasEvidence && lastResultValid && !currentIsTampered);
  $('btn-export-pack').disabled = !(hasEvidence && currentKind === 'tx' && lastResultValid && !currentIsTampered);

  const canTamperBase = Boolean(originalBundle && originalKind);
  document.querySelectorAll('[data-tamper]').forEach((b) => {
    const mode = b.getAttribute('data-tamper');
    if (!canTamperBase) {
      b.disabled = true;
      return;
    }
    if (originalKind === 'finality' && (mode === 'tx_bytes' || mode === 'receipt_bytes' || mode === 'header')) {
      b.disabled = true;
      return;
    }
    b.disabled = false;
  });
}

function clearState({
  labelText = 'No bundle loaded',
  labelClass = 'tag-neutral',
  badgeText = 'IDLE',
  badgeClass = 'badge-neutral',
  title = 'Awaiting Proof Package',
  summary = 'Choose a genuine QMS Testnet 2 example or import a portable JSON evidence file (max 10 MiB).',
  errors = [],
  meta = '',
  clearInputs = false,
} = {}) {
  activeOpId += 1;

  originalBundle = null;
  originalKind = null;
  originalLabel = '';
  currentEvidence = null;
  currentLabel = '';
  currentKind = null;
  currentIsTampered = false;
  lastResultValid = false;

  if (clearInputs) {
    $('exp-hash').value = '';
    $('exp-el-num').value = '';
    $('file-input').value = '';
  }

  const lbl = $('bundle-label');
  lbl.textContent = labelText;
  lbl.className = 'tag ' + labelClass;

  const badge = $('verdict-badge');
  badge.className = 'status-badge ' + badgeClass;
  badge.textContent = badgeText;

  $('verdict-status').textContent = title;
  $('verdict-summary').textContent = summary;
  $('evidence-meta').textContent = meta;

  setModePill('');
  setReceiptSummary(null);
  resetCheckCards();
  $('kv-grid').replaceChildren();
  $('provenance-json').textContent = '{}';
  $('result-json').textContent = '{}';

  const errBox = $('error-box');
  if (errors.length > 0) {
    errBox.hidden = false;
    errBox.textContent = 'Errors: ' + errors.join(', ');
  } else {
    errBox.hidden = true;
    errBox.textContent = '';
  }

  updateButtons();
}

async function loadOriginal(obj, label) {
  const kind = detectKind(obj);
  if (!kind) {
    clearState({
      labelText: 'Invalid import rejected',
      labelClass: 'tag-bad',
      badgeText: 'INVALID',
      badgeClass: 'badge-bad',
      title: 'Unsupported or Incomplete JSON Package',
      summary: 'Imported JSON is missing mandatory proof fields. Previous state was cleared and export is disabled.',
      errors: ['missing_mandatory_proof_fields'],
    });
    return;
  }

  activeOpId += 1;
  originalBundle = structuredClone(obj);
  originalKind = kind;
  originalLabel = label;
  currentEvidence = structuredClone(obj);
  currentLabel = label;
  currentKind = kind;
  currentIsTampered = false;
  lastResultValid = false;

  const lbl = $('bundle-label');
  lbl.textContent = label;
  lbl.className = 'tag tag-ok';

  await runVerify();
}

async function applyTamper(copy, label) {
  activeOpId += 1;
  currentEvidence = structuredClone(copy);
  currentLabel = label;
  currentIsTampered = true;
  lastResultValid = false;
  const lbl = $('bundle-label');
  lbl.textContent = label;
  lbl.className = 'tag tag-bad';
  await runVerify();
}

async function isStrictOnlyTxHashMismatch(res, snapshotEvidence, { tampered, expHash, expNum }) {
  if (res.valid === true || tampered || !expHash) return false;
  const errors = Array.isArray(res.errors) ? res.errors : [];
  if (errors.length !== 1 || errors[0] !== 'expected_transaction_hash_mismatch') return false;
  const c = res.checks ?? {};
  const fc = res.finality_result?.checks ?? {};
  if (
    res.finality_result?.valid !== true ||
    fc.key_authorized !== true ||
    fc.hybrid_signature !== true ||
    c.input_limits !== true ||
    c.schema !== true ||
    c.finality_proof !== true ||
    c.checkpoint === false ||
    c.finality_consistency === false ||
    c.ancestry !== true ||
    c.evm_header !== true ||
    c.transaction_encoding !== true ||
    c.transaction_hash_match !== true ||
    c.transaction_inclusion !== true ||
    c.receipt_encoding !== true ||
    c.receipt_inclusion !== true ||
    c.envelope_type_match !== true ||
    c.expected_tx_hash !== false ||
    c.expected_block_number === false ||
    c.min_finalized_height === false
  ) {
    return false;
  }
  const selfOpts = expNum ? { expectedBlockNumber: expNum } : {};
  const selfRes = await verifyTransactionFinalityStrict(snapshotEvidence, snapshotEvidence.tx_hash, selfOpts);
  return selfRes.valid === true;
}

async function runVerify() {
  if (!currentEvidence || !currentKind) return;

  const opId = ++activeOpId;
  const snapshotKind = currentKind;
  const snapshotEvidence = currentEvidence;
  const snapshotLabel = currentLabel;
  const snapshotTampered = currentIsTampered;

  const expHash = $('exp-hash').value.trim();
  const expNum = $('exp-el-num').value.trim();
  const t0 = performance.now();

  let res;
  let elapsed;
  let isOnlyHashMismatch = false;
  if (snapshotKind === 'tx') {
    const opts = {};
    if (expHash) opts.expectedTxHash = expHash;
    if (expNum) opts.expectedBlockNumber = expNum;
    res = await verifyTransactionEvidence(snapshotEvidence, opts);
    if (opId !== activeOpId) return;
    isOnlyHashMismatch = await isStrictOnlyTxHashMismatch(res, snapshotEvidence, {
      tampered: snapshotTampered,
      expHash,
      expNum,
    });
    if (opId !== activeOpId) return;
    elapsed = (performance.now() - t0).toFixed(1);
    lastResultValid = Boolean(res.valid && !snapshotTampered);

    const fc = res.finality_result?.checks ?? {};
    const sigOk = Boolean(fc.mldsa44_signature && fc.ed25519_signature && fc.key_authorized);
    const sszOk = Boolean(fc.execution_block_hash_inclusion && fc.execution_block_number_inclusion);
    const hdrOk = res.checks?.evm_header ?? false;
    const ancOk = res.checks?.ancestry ?? false;
    const mptOk = Boolean(res.checks?.transaction_inclusion && res.checks?.receipt_inclusion);

    setCardState('mldsa44_signature', fc.mldsa44_signature ?? false);
    setCardState('ed25519_signature', fc.ed25519_signature ?? false);
    setCardState('key_authorized', fc.key_authorized ?? false);
    setCardState('ssz_binding', sszOk);
    setCardState('evm_header', hdrOk);
    setCardState('ancestry', ancOk);
    setCardState('transaction_inclusion', res.checks?.transaction_inclusion ?? false);
    setCardState('receipt_inclusion', res.checks?.receipt_inclusion ?? false);
    setFlowState({ sig: sigOk, ssz: sszOk, hdr: hdrOk, anc: ancOk, mpt: mptOk });

    if (res.valid && res.finality_mode === 'direct') {
      setModePill('DIRECT FINALITY', 'tag-ok');
    } else if (res.valid && res.finality_mode === 'descendant_ancestry') {
      setModePill(`DESCENDANT ANCESTRY (DEPTH ${res.ancestry_length})`, 'tag-info');
    } else {
      setModePill('');
    }

    setReceiptSummary(res.valid ? res.verified_receipt : null);

    const expSourceParts = [];
    if (expHash) expSourceParts.push('expected tx hash (user-supplied)');
    else expSourceParts.push('tx hash (file-supplied)');
    if (expNum) expSourceParts.push('expected block # (user-supplied)');
    else expSourceParts.push('block # (file-supplied)');

    renderKeyValues([
      ['Status', res.status],
      ['Expectation Source', expSourceParts.join(' · ')],
      ['Finality Mode', res.finality_mode ? `${res.finality_mode} (depth ${res.ancestry_length})` : '—'],
      ['Verified Tx Hash', res.verified_transaction_hash],
      ['Verified Tx Index / Type', res.valid ? `${res.verified_transaction_index} / type ${res.verified_transaction_type}` : null],
      ['Verified Execution Block', res.valid ? `#${res.verified_block_number} (${res.verified_block_hash})` : null],
      ['Finalized Execution Block', res.valid ? `#${res.verified_finalized_block_number} (${res.verified_finalized_block_hash})` : null],
      ['Finalized Beacon Root', res.verified_beacon_root],
      ['Verified Transactions Root', res.verified_transactions_root],
      ['Verified Receipts Root', res.verified_receipts_root],
      ['Pinned Genesis SHA-256', QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256],
    ]);

    $('provenance-json').textContent = JSON.stringify(
      {
        authenticated_logs: res.verified_receipt?.logs ?? null,
        unverified_provenance: res.unverified_provenance,
      },
      null,
      2,
    );
  } else {
    const opts = { requireExecutionBinding: true };
    if (expHash) opts.expectedExecutionBlockHash = expHash;
    if (expNum) opts.expectedExecutionBlockNumber = expNum;
    res = verifyProofBundle(snapshotEvidence, opts);
    if (opId !== activeOpId) return;
    elapsed = (performance.now() - t0).toFixed(1);
    lastResultValid = Boolean(res.valid && !snapshotTampered);

    const sigOk = Boolean(res.checks?.mldsa44_signature && res.checks?.ed25519_signature && res.checks?.key_authorized);
    const sszOk = Boolean(res.checks?.execution_block_hash_inclusion && res.checks?.execution_block_number_inclusion);

    setCardState('mldsa44_signature', res.checks?.mldsa44_signature ?? false);
    setCardState('ed25519_signature', res.checks?.ed25519_signature ?? false);
    setCardState('key_authorized', res.checks?.key_authorized ?? false);
    setCardState('ssz_binding', sszOk);
    setCardState('evm_header', null);
    setCardState('ancestry', null);
    setCardState('transaction_inclusion', null);
    setCardState('receipt_inclusion', null);
    setFlowState({ sig: sigOk, ssz: sszOk, hdr: null, anc: null, mpt: null });

    setModePill(res.valid ? 'EXECUTION BLOCK FINALITY ONLY' : '', 'tag-neutral');
    setReceiptSummary(null);

    const expSourceParts = [];
    if (expHash) expSourceParts.push('expected block hash (user-supplied)');
    else expSourceParts.push('block hash (file-supplied)');
    if (expNum) expSourceParts.push('expected block # (user-supplied)');
    else expSourceParts.push('block # (file-supplied)');

    renderKeyValues([
      ['Status', res.status],
      ['Expectation Source', expSourceParts.join(' · ')],
      ['Carrier Slot (Unverified)', res.provenance?.carrier_slot ?? res.carrier_slot],
      ['Finalized Height', res.finalized_height],
      ['Finalized Beacon Root', res.finalized_root],
      ['Verified EL Block Hash', res.verified_execution_block_hash],
      ['Verified EL Block Number', res.verified_execution_block_number],
      ['Pinned Genesis SHA-256', QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256],
      ['Pinned Key SHA-256', QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256],
    ]);

    $('provenance-json').textContent = JSON.stringify({ provenance: res.provenance, diagnostics: res.diagnostics }, null, 2);
  }

  kpi.total += 1;
  if (res.valid) kpi.passed += 1;
  else kpi.failed += 1;
  kpi.lastMs = elapsed;
  updateKpis();

  const badge = $('verdict-badge');
  const title = $('verdict-status');
  const summary = $('verdict-summary');
  const lbl = $('bundle-label');

  badge.className = 'status-badge';
  if (res.valid) {
    if (snapshotTampered) {
      badge.classList.add('badge-warn');
      badge.textContent = 'UNEXPECTED_PASS';
      title.textContent = 'Tampered Copy Unexpectedly Passed';
      summary.textContent = 'Review the mutated fields below.';
      lbl.className = 'tag tag-bad';
    } else if (snapshotKind === 'tx') {
      badge.classList.add('badge-ok');
      badge.textContent = res.execution_succeeded ? 'TX_FINALIZED' : 'FINALIZED_REVERTED';
      title.textContent = res.execution_succeeded
        ? 'Transaction & Receipt Cryptographically Finalized'
        : 'Transaction Finalized (Execution Reverted)';
      summary.textContent = res.execution_succeeded
        ? `Full chain verified offline (${res.finality_mode}, ancestry depth ${res.ancestry_length}). Execution succeeded: true.`
        : `Cryptographic finality verified offline (${res.finality_mode}, ancestry depth ${res.ancestry_length}), but EVM execution reverted (receipt status 0). Reverted executions can still be finalized.`;
      lbl.className = 'tag tag-ok';
    } else {
      badge.classList.add('badge-ok');
      badge.textContent = 'EXECUTION_BOUND';
      title.textContent = 'Consensus & Execution Block Bound';
      summary.textContent = 'Hybrid signature and SSZ execution block hash/number inclusion proofs passed.';
      lbl.className = 'tag tag-ok';
    }
  } else {
    badge.classList.add('badge-bad');
    badge.textContent = snapshotTampered ? 'TAMPER_REJECTED' : isOnlyHashMismatch ? 'HASH_MISMATCH' : 'INVALID';
    title.textContent = snapshotTampered
      ? 'Tampered Copy Rejected (Expected)'
      : isOnlyHashMismatch
        ? 'Expected Transaction Hash Mismatch'
        : 'Verification Rejected';
    summary.textContent = isOnlyHashMismatch
      ? 'This proof is cryptographically valid for a different transaction (not forged finality), but does not match the expected hash you entered.'
      : 'One or more cryptographic, authorization, header, MPT, ancestry, consistency, expectation, or SSZ checks failed.';
    lbl.className = 'tag tag-bad';
  }

  $('evidence-meta').textContent = `${elapsed} ms · ${snapshotLabel}`;
  const errBox = $('error-box');
  if (res.errors && res.errors.length > 0) {
    errBox.hidden = false;
    errBox.textContent = 'Errors: ' + res.errors.join(', ');
  } else {
    errBox.hidden = true;
    errBox.textContent = '';
  }

  $('result-json').textContent = JSON.stringify(res, null, 2);
  updateButtons();
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

$('btn-load-tx-direct').addEventListener('click', () => {
  $('exp-hash').value = '';
  $('exp-el-num').value = '';
  loadOriginal(tx186Direct, 'Genuine Tx #186 (Direct Finality)');
});

$('btn-load-tx-ancestry').addEventListener('click', () => {
  $('exp-hash').value = '';
  $('exp-el-num').value = '';
  loadOriginal(tx186Ancestry, 'Genuine Tx #186 (Ancestry via #187)');
});

$('btn-load-1721').addEventListener('click', () => {
  $('exp-hash').value = '';
  $('exp-el-num').value = '';
  loadOriginal(bundle1721, 'Genuine Block #1721 (Finality)');
});

$('btn-load-3979').addEventListener('click', () => {
  $('exp-hash').value = '';
  $('exp-el-num').value = '';
  loadOriginal(bundle3979, 'Genuine Block #3979 (Finality)');
});

$('btn-reset').addEventListener('click', () => clearState({ clearInputs: true }));
$('btn-verify').addEventListener('click', () => runVerify());

$('file-input').addEventListener('cancel', () => {
  clearState({
    labelText: 'Import cancelled',
    labelClass: 'tag-neutral',
    badgeText: 'CANCELLED',
    badgeClass: 'badge-neutral',
    title: 'Import Cancelled',
    summary: 'File selection was cancelled. Previous state was cleared and export is disabled.',
    clearInputs: false,
  });
});

$('file-input').addEventListener('change', async (ev) => {
  const inputEl = ev.target;
  const file = inputEl.files?.[0];
  if (!file) {
    clearState({
      labelText: 'Import cancelled',
      labelClass: 'tag-neutral',
      badgeText: 'CANCELLED',
      badgeClass: 'badge-neutral',
      title: 'Import Cancelled',
      summary: 'File selection was cancelled. Previous state was cleared and export is disabled.',
      clearInputs: false,
    });
    return;
  }

  // Immediately invalidate prior results and disable export while reading (preserve user-entered expectations!)
  clearState({
    labelText: `Reading ${file.name}…`,
    labelClass: 'tag-neutral',
    badgeText: 'LOADING',
    badgeClass: 'badge-neutral',
    title: 'Reading Evidence File…',
    summary: 'Previous results were cleared and export is disabled while the uploaded file is read.',
    clearInputs: false,
  });
  const importOpId = activeOpId;

  if (file.size > MAX_TX_EVIDENCE_BYTES) {
    inputEl.value = '';
    clearState({
      labelText: `Rejected oversized file (${file.size} bytes)`,
      labelClass: 'tag-bad',
      badgeText: 'INVALID',
      badgeClass: 'badge-bad',
      title: 'File Too Large',
      summary: `Imported file exceeds ${MAX_TX_EVIDENCE_BYTES} bytes (10 MiB). Previous state was cleared.`,
      errors: [`file_exceeds_max_size:${file.size}`],
      clearInputs: false,
    });
    return;
  }

  try {
    const text = await file.text();
    if (importOpId !== activeOpId) return;
    const parsed = JSON.parse(text);
    if (!isPlainObject(parsed)) throw new Error('Imported JSON must be a plain object');
    const kind = detectKind(parsed);
    if (kind === 'finality' && file.size > MAX_BUNDLE_BYTES) {
      throw new Error(`Finality bundle exceeds max size of ${MAX_BUNDLE_BYTES} bytes`);
    }
    // Preserve user-entered expected transaction hash and block number during imports
    await loadOriginal(parsed, `Imported: ${file.name}`);
  } catch (err) {
    if (importOpId !== activeOpId) return;
    clearState({
      labelText: 'Import rejected',
      labelClass: 'tag-bad',
      badgeText: 'INVALID',
      badgeClass: 'badge-bad',
      title: 'Invalid JSON File',
      summary: 'File could not be parsed as a valid evidence object. Previous state was cleared and export is disabled.',
      errors: [err instanceof Error ? err.message : String(err)],
      clearInputs: false,
    });
  } finally {
    if (importOpId === activeOpId) inputEl.value = '';
  }
});

$('btn-export').addEventListener('click', async () => {
  if (!currentEvidence || !lastResultValid || currentIsTampered) return;
  const exportOpId = activeOpId;
  const expHash = $('exp-hash').value.trim();
  const expNum = $('exp-el-num').value.trim();
  const errBox = $('error-box');
  if (currentKind === 'tx') {
    const txOpts = expNum ? { expectedBlockNumber: expNum } : {};
    const origRes = await verifyTransactionFinalityStrict(
      currentEvidence,
      expHash || currentEvidence.tx_hash,
      txOpts,
    );
    if (exportOpId !== activeOpId) return;
    if (!origRes.valid) {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: original evidence failed independent verification.';
      return;
    }
    let sanitized;
    try {
      sanitized = sanitizeTransactionEvidencePackage(currentEvidence);
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: evidence failed strict sanitization.';
      return;
    }
    const verifyRes = await verifyTransactionFinalityStrict(
      sanitized,
      origRes.verified_transaction_hash,
      txOpts,
    );
    if (exportOpId !== activeOpId) return;
    if (!verifyRes.valid) {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: sanitized evidence failed independent verification.';
      return;
    }
    const name = `witness-tx-evidence-${sanitized.evm_header?.number ? BigInt(sanitized.evm_header.number).toString(10) : 'proof'}.json`;
    downloadJson(name, sanitized);
  } else {
    const opts = { requireExecutionBinding: true };
    if (expHash) opts.expectedExecutionBlockHash = expHash;
    if (expNum) opts.expectedExecutionBlockNumber = expNum;
    const origRes = verifyProofBundle(currentEvidence, opts);
    if (!origRes.valid) {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: original finality bundle failed independent verification.';
      return;
    }
    let sanitized;
    try {
      sanitized = sanitizeFinalityBundle(currentEvidence);
    } catch {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: finality bundle failed strict sanitization.';
      return;
    }
    const verifyRes = verifyProofBundle(sanitized, opts);
    if (!verifyRes.valid) {
      errBox.hidden = false;
      errBox.textContent = 'Export blocked: sanitized finality bundle failed independent verification.';
      return;
    }
    const name = `witness-finality-${sanitized.finalization_message?.message?.finalized_root?.height ?? 'proof'}.json`;
    downloadJson(name, sanitized);
  }
});

$('btn-export-pack').addEventListener('click', async () => {
  if (!currentEvidence || currentKind !== 'tx' || !lastResultValid || currentIsTampered) return;
  const packOpId = activeOpId;
  const snapshot = currentEvidence;
  const expHash = $('exp-hash').value.trim();
  try {
    const pack = await generateBuilderEvidencePack(snapshot, expHash || snapshot.tx_hash);
    if (packOpId !== activeOpId) return;
    downloadJson(`witness-builder-pack-${pack.tx_hash.slice(2, 10)}.json`, pack);
  } catch (err) {
    if (packOpId !== activeOpId) return;
    const errBox = $('error-box');
    errBox.hidden = false;
    errBox.textContent = 'Builder pack export blocked: ' + (err instanceof Error ? err.message : String(err));
  }
});

document.querySelectorAll('[data-tamper]').forEach((btn) => {
  btn.addEventListener('click', async () => {
    if (!originalBundle || !originalKind) return;
    const mode = btn.getAttribute('data-tamper');
    const copy = structuredClone(originalBundle);
    try {
      const fin = originalKind === 'tx'
        ? (copy.checkpoint?.finality_bundle ?? copy.finality_bundle)
        : copy;

      if (mode === 'mldsa') {
        const flipped = flipHexByte(fin?.finalization_message?.signature, 0);
        if (!flipped) throw new Error('Signature missing');
        fin.finalization_message.signature = flipped;
        if (originalKind === 'tx' && copy.finality_bundle) {
          copy.finality_bundle.finalization_message.signature = flipped;
        }
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): ML-DSA-44 signature flipped`);
      } else if (mode === 'ed25519') {
        const flipped = flipHexByte(fin?.finalization_message?.signature, QMS_TESTNET2_TRUST_ANCHOR.mldsa44SigLen);
        if (!flipped) throw new Error('Signature missing');
        fin.finalization_message.signature = flipped;
        if (originalKind === 'tx' && copy.finality_bundle) {
          copy.finality_bundle.finalization_message.signature = flipped;
        }
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): Ed25519 signature flipped`);
      } else if (mode === 'tx_bytes' && originalKind === 'tx') {
        const flipped = flipHexByte(copy.transaction?.raw, 5);
        if (!flipped) throw new Error('Tx bytes missing');
        copy.transaction.raw = flipped;
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): Transaction bytes altered`);
      } else if (mode === 'receipt_bytes' && originalKind === 'tx') {
        const flipped = flipHexByte(copy.receipt?.raw, 5);
        if (!flipped) throw new Error('Receipt bytes missing');
        copy.receipt.raw = flipped;
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): Receipt bytes altered`);
      } else if (mode === 'header' && originalKind === 'tx') {
        copy.evm_header.gasUsed = '0x1';
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): EVM header forged`);
      } else if (mode === 'branch') {
        if (originalKind === 'tx' && copy.transaction?.proof?.[0]) {
          copy.transaction.proof[0] = flipHexByte(copy.transaction.proof[0], 0);
          await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): Transaction MPT proof corrupted`);
        } else if (fin?.execution_inclusion?.block_hash_proof?.branch?.[0]) {
          fin.execution_inclusion.block_hash_proof.branch[0] = flipHexByte(fin.execution_inclusion.block_hash_proof.branch[0], 0);
          await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): SSZ Merkle branch corrupted`);
        }
      } else if (mode === 'domain') {
        fin.fork_version = '0x00019481';
        if (originalKind === 'tx' && copy.finality_bundle) {
          copy.finality_bundle.fork_version = '0x00019481';
        }
        await applyTamper(copy, `TAMPERED COPY (from ${originalLabel}): Wrong fork domain`);
      }
    } catch (err) {
      const errBox = $('error-box');
      errBox.hidden = false;
      errBox.textContent = 'Tamper skipped: ' + (err instanceof Error ? err.message : String(err));
    }
  });
});

// ---- VIEW 2: STATE PROOFS (EIP-1186) ----
function clearStateView(bannerText = null, bodyObj = null) {
  const banner = $('state-banner');
  if (bannerText) {
    banner.hidden = false;
    banner.textContent = bannerText;
  } else {
    banner.hidden = true;
    banner.textContent = '';
  }
  $('state-result-json').textContent = bodyObj ? JSON.stringify(bodyObj, null, 2) : '{}';
}

async function runGenuineStateProof(pkg, label, opts) {
  const opId = ++activeStateOpId;
  clearStateView(`Verifying genuine state proof: ${label}…`, { status: 'verifying', synthetic: false, label });
  const res = await verifyStateProofStrict(pkg, opts);
  if (opId !== activeStateOpId) return;
  const statusWord = res.valid ? 'VERIFIED' : 'INVALID';
  clearStateView(
    `GENUINE FINALIZED STATE PROOF (${statusWord}): ${label} — verified offline against pinned genesis.ssz, hybrid finality, SSZ execution binding, header RLP/Keccak-256, and EIP-1186 MPT proofs. Historical only (does not imply current head).`,
    { synthetic: false, label, result: res },
  );
}

async function runStateDemo(absent) {
  const opId = ++activeStateOpId;
  clearStateView('Running synthetic state proof component test…', { status: 'verifying', synthetic: true });

  const addr = absent
    ? '0x9999999999999999999999999999999999999999'
    : '0x2222222222222222222222222222222222222222';
  const pkg = await buildSyntheticStateProofFixture({
    address: addr,
    nonce: absent ? 0n : 7n,
    balance: absent ? 0n : 5000000000000000000n,
    storageEntries: absent ? {} : { '0x0000000000000000000000000000000000000000000000000000000000000000': '0x2a' },
    bytecodeHex: absent ? '0x' : '0x6000600055',
    absent,
    baseHeader: block1721,
    finalityBundle: bundle1721,
  });
  const res = await verifyStateProofPackage(pkg, { expectedAddress: addr, expectedBlockNumber: '1721' });
  if (opId !== activeStateOpId) return;
  clearStateView(
    'SYNTHETIC COMPONENT TEST: Local state trie built from genuine block #1721 header with altered stateRoot, so finality ancestry MUST reject while account/storage MPT checks pass.',
    { synthetic: true, result: res },
  );
}

$('btn-state-genuine-inclusion').addEventListener('click', () =>
  runGenuineStateProof(stateInc5468, 'Block #5468 Fee Recipient Account Inclusion', {
    expectedAddress: stateInc5468.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
  }),
);
$('btn-state-genuine-exclusion').addEventListener('click', () =>
  runGenuineStateProof(stateExc5468, 'Block #5468 Absent Account Exclusion', {
    expectedAddress: stateExc5468.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
  }),
);
$('btn-state-genuine-contract').addEventListener('click', () =>
  runGenuineStateProof(stateContract5468, 'Block #5468 Deposit Contract Bytecode + Storage Proof', {
    expectedAddress: stateContract5468.account_proof.address,
    expectedBlockHash: '0x4484d77e04478c7c6c2b728316487816dec4ae6aac3f2b3682b3f3a70b938942',
    expectedBlockNumber: '5468',
    requireBytecode: true,
    expectedStorageSlots: {
      '0x0000000000000000000000000000000000000000000000000000000000000022':
        '0xf5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b',
      '0x0000000000000000000000000000000000000000000000000000000000000000': '0x0',
    },
  }),
);
$('btn-state-demo-present').addEventListener('click', () => runStateDemo(false));
$('btn-state-demo-absent').addEventListener('click', () => runStateDemo(true));
$('state-file-input').addEventListener('cancel', () => {
  activeStateOpId += 1;
  clearStateView('State proof import cancelled. Previous result was cleared.', { status: 'cancelled' });
});
$('state-file-input').addEventListener('change', async (ev) => {
  const inputEl = ev.target;
  const file = inputEl.files?.[0];
  if (!file) {
    activeStateOpId += 1;
    clearStateView('State proof import cancelled. Previous result was cleared.', { status: 'cancelled' });
    return;
  }
  const opId = ++activeStateOpId;

  // Immediately clear any prior successful banner/result before reading
  clearStateView(`Reading imported state file (${file.name})…`, { status: 'loading' });

  if (file.size > MAX_STATE_PROOF_BYTES) {
    inputEl.value = '';
    clearStateView(
      `IMPORT REJECTED: File exceeds maximum state proof size (${MAX_STATE_PROOF_BYTES} bytes). Previous result was cleared.`,
      { valid: false, status: 'invalid', error: `file_exceeds_max_size:${file.size}` },
    );
    return;
  }

  try {
    const text = await file.text();
    if (opId !== activeStateOpId) return;
    const parsed = JSON.parse(text);
    if (!isPlainObject(parsed)) {
      throw new Error('Imported state proof JSON must be a plain object');
    }
    const res = await verifyStateProofPackage(parsed);
    if (opId !== activeStateOpId) return;
    clearStateView(
      parsed.synthetic
        ? `Imported SYNTHETIC state proof fixture (${res.valid ? 'VALID' : 'INVALID'}).`
        : `Imported state proof file (${file.name}) — ${res.valid ? 'VERIFIED' : 'INVALID'}.`,
      res,
    );
  } catch (err) {
    if (opId !== activeStateOpId) return;
    clearStateView(
      `IMPORT REJECTED: Invalid state proof JSON (${file.name}). Previous result was cleared.`,
      { valid: false, status: 'invalid', error: err instanceof Error ? err.message : String(err) },
    );
  } finally {
    if (opId === activeStateOpId) inputEl.value = '';
  }
});

// ---- VIEW 3: BATCH VERIFIER ----
function clearBatchView(summaryText = null) {
  const summary = $('batch-summary');
  if (summaryText) {
    summary.hidden = false;
    summary.textContent = summaryText;
  } else {
    summary.hidden = true;
    summary.textContent = '';
  }
  $('batch-table-wrap').replaceChildren();
}

function renderBatchResult(batch) {
  const summary = $('batch-summary');
  summary.hidden = false;
  summary.textContent = `Batch complete (${batch.execution_mode}): ${batch.passed}/${batch.total} passed, ${batch.failed} failed · all_valid=${batch.all_valid} · ${batch.elapsed_ms} ms`;

  const wrap = $('batch-table-wrap');
  const table = document.createElement('table');
  table.className = 'data-table';
  const thead = document.createElement('thead');
  const headRow = document.createElement('tr');
  for (const h of ['ID', 'Kind', 'Status', 'Valid', 'Latency', 'Errors']) {
    const th = document.createElement('th');
    th.textContent = h;
    headRow.appendChild(th);
  }
  thead.appendChild(headRow);
  table.appendChild(thead);
  const tbody = document.createElement('tbody');
  for (const r of batch.results) {
    const tr = document.createElement('tr');
    const cells = [
      r.id,
      r.kind,
      r.status,
      r.valid ? 'PASS' : 'FAIL',
      `${r.elapsed_ms} ms`,
      r.errors?.join(', ') || '—',
    ];
    for (const val of cells) {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = String(val);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  wrap.replaceChildren(table);
}

$('btn-batch-run-genuine').addEventListener('click', async () => {
  const opId = ++activeBatchOpId;
  clearBatchView('Running genuine fixture batch…');
  const items = [
    { id: 'fin-1721', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
    { id: 'fin-3979', kind: 'finality', evidence: bundle3979, expectedExecutionBlockNumber: '3979' },
    { id: 'tx-186-direct', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '186' },
    { id: 'tx-186-ancestry', kind: 'transaction', evidence: tx186Ancestry, expectedTxHash: tx186Ancestry.tx_hash, expectedBlockNumber: '186' },
  ];
  const res = await verifyBatch(items, { concurrency: 2 });
  if (opId !== activeBatchOpId) return;
  renderBatchResult(res);
});

$('btn-batch-run-mixed').addEventListener('click', async () => {
  const opId = ++activeBatchOpId;
  clearBatchView('Running mixed valid + tampered batch…');
  const badFin = structuredClone(bundle1721);
  badFin.fork_version = '0x00019481';
  const items = [
    { id: 'fin-1721-ok', kind: 'finality', evidence: bundle1721, expectedExecutionBlockNumber: '1721' },
    { id: 'tx-186-ok', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '186' },
    { id: 'fin-wrong-domain', kind: 'finality', evidence: badFin, expectedExecutionBlockNumber: '1721' },
    { id: 'tx-wrong-block', kind: 'transaction', evidence: tx186Direct, expectedTxHash: tx186Direct.tx_hash, expectedBlockNumber: '9999' },
  ];
  const res = await verifyBatch(items, { concurrency: 2 });
  if (opId !== activeBatchOpId) return;
  renderBatchResult(res);
});

$('batch-file-input').addEventListener('cancel', () => {
  activeBatchOpId += 1;
  clearBatchView('Batch import cancelled. Previous results were cleared.');
});
$('batch-file-input').addEventListener('change', async (ev) => {
  const inputEl = ev.target;
  const file = inputEl.files?.[0];
  if (!file) {
    activeBatchOpId += 1;
    clearBatchView('Batch import cancelled. Previous results were cleared.');
    return;
  }
  const opId = ++activeBatchOpId;

  // Immediately clear any prior successful batch rows before reading
  clearBatchView(`Reading imported batch file (${file.name})…`);

  if (file.size > MAX_BATCH_FILE_BYTES) {
    inputEl.value = '';
    clearBatchView(`Batch import rejected: file exceeds ${MAX_BATCH_FILE_BYTES} bytes. Previous results cleared.`);
    return;
  }

  try {
    const text = await file.text();
    if (opId !== activeBatchOpId) return;
    const items = JSON.parse(text);
    if (!Array.isArray(items) || items.length === 0) {
      throw new Error('Batch JSON must be a non-empty array');
    }
    const res = await verifyBatch(items, { concurrency: 2 });
    if (opId !== activeBatchOpId) return;
    renderBatchResult(res);
  } catch (err) {
    if (opId !== activeBatchOpId) return;
    clearBatchView(`Batch import error: ${err instanceof Error ? err.message : String(err)} (previous results cleared)`);
  } finally {
    if (opId === activeBatchOpId) inputEl.value = '';
  }
});

// Clear prior valid verdict immediately when expected inputs change (preserve tampered state!)
function invalidateVerifyOnInputEdit() {
  if (!currentEvidence || !currentKind) return;
  activeOpId += 1;
  lastResultValid = false;
  $('verdict-badge').className = 'status-badge badge-neutral';
  $('verdict-badge').textContent = 'PENDING';
  $('verdict-status').textContent = currentIsTampered
    ? 'Tampered Proof — Expectations Changed (Re-verify Required)'
    : 'Expectations Changed — Re-verify Required';
  $('verdict-summary').textContent = 'Click Verify Locally to re-check the currently active proof against your updated expectation fields.';
  $('evidence-meta').textContent = '';
  $('kv-grid').replaceChildren();
  $('provenance-json').textContent = '{}';
  $('result-json').textContent = '{}';
  $('error-box').hidden = true;
  $('error-box').textContent = '';
  setModePill('');
  setReceiptSummary(null);
  resetCheckCards();
  updateButtons();
}
$('exp-hash').addEventListener('input', invalidateVerifyOnInputEdit);
$('exp-el-num').addEventListener('input', invalidateVerifyOnInputEdit);

// ---- VIEW 4: GATEWAY & INDEX (CONNECTED MODE — EXPLICIT USER ACTION ONLY) ----
const MAX_GATEWAY_RESPONSE_BYTES = 8 * 1024 * 1024;
const GATEWAY_TIMEOUT_MS = 12_000;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);
let lastBoundGwOrigin = null;

function isLoopbackHost(hostname) {
  return LOOPBACK_HOSTS.has(String(hostname || '').toLowerCase());
}

function gwBaseUrl() {
  const raw = $('gw-url').value.trim();
  if (!raw) {
    throw new Error('Gateway URL is required');
  }
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('Gateway URL is not a valid URL');
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('Gateway URL must use https:// (or http:// on loopback only)');
  }
  if (u.username || u.password) {
    throw new Error('Gateway URL must not contain embedded credentials');
  }
  if (u.search || u.hash) {
    throw new Error('Gateway URL must not contain query parameters or fragments');
  }
  if (u.pathname !== '/' && u.pathname !== '') {
    throw new Error('Gateway URL must be an origin only (no path)');
  }
  if (u.protocol === 'http:' && !isLoopbackHost(u.hostname)) {
    throw new Error('Plain HTTP is allowed only for loopback (127.0.0.1, localhost, [::1]); use HTTPS for remote origins');
  }
  return u.origin;
}

function gwHeaders(boundOrigin) {
  if (!boundOrigin || lastBoundGwOrigin !== boundOrigin) {
    return {};
  }
  const key = $('gw-key').value.trim();
  return key ? { 'X-Witness-API-Key': key } : {};
}

function bindGatewayOrigin(origin) {
  if (lastBoundGwOrigin !== null && lastBoundGwOrigin !== origin) {
    $('gw-key').value = '';
    setConnectedBadge(false, 'Disconnected (Origin Changed)');
  }
  lastBoundGwOrigin = origin;
}

$('gw-url').addEventListener('input', () => {
  activeGwAbort?.abort();
  activeGwOpId += 1;
  let nextOrigin = null;
  try {
    nextOrigin = gwBaseUrl();
  } catch {
    nextOrigin = null;
  }
  if (nextOrigin !== lastBoundGwOrigin) {
    $('gw-key').value = '';
    lastBoundGwOrigin = nextOrigin;
    setConnectedBadge(false, 'Disconnected (Offline Mode)');
    $('gw-error').hidden = true;
    $('gw-error').textContent = '';
  }
});

// Initialize bound origin from default loopback input
try {
  lastBoundGwOrigin = gwBaseUrl();
} catch {
  lastBoundGwOrigin = null;
}

function setConnectedBadge(state, text) {
  // state: true/'connected' | 'warn'/'degraded' | false/'offline'
  const tag = $('gw-status-tag');
  tag.textContent = text;
  const dot = $('mode-dot');
  const label = $('mode-label');
  label.replaceChildren();
  const strong = document.createElement('strong');

  if (state === true || state === 'connected') {
    tag.className = 'tag tag-ok';
    dot.className = 'dot dot-info';
    label.appendChild(document.createTextNode('Mode: '));
    strong.textContent = 'Connected Gateway';
    label.appendChild(strong);
    label.appendChild(document.createTextNode(' · Local re-verification ON'));
  } else if (state === 'warn' || state === 'degraded') {
    tag.className = 'tag tag-warn';
    dot.className = 'dot dot-ok';
    label.appendChild(document.createTextNode('Mode: '));
    strong.textContent = 'Gateway Degraded';
    label.appendChild(strong);
    label.appendChild(document.createTextNode(' · Local verification remains active'));
  } else {
    tag.className = 'tag tag-bad';
    dot.className = 'dot dot-ok';
    label.appendChild(document.createTextNode('Mode: '));
    strong.textContent = 'Standalone Offline';
    label.appendChild(strong);
    label.appendChild(document.createTextNode(' · Zero external requests'));
  }
}

async function readGatewayBodyWithLimit(res, maxBytes, signal) {
  const declaredLen = res.headers.get('content-length');
  if (declaredLen !== null) {
    const n = Number(declaredLen);
    if (Number.isFinite(n) && n > maxBytes) {
      throw new Error(`Gateway response exceeded safety limit (${maxBytes} bytes)`);
    }
  }
  if (res.body && typeof res.body.getReader === 'function') {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        if (signal?.aborted) {
          try { await reader.cancel(); } catch {}
          throw new Error('Gateway request cancelled or timed out');
        }
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) {
          try { await reader.cancel(); } catch {}
          throw new Error(`Gateway response exceeded safety limit (${maxBytes} bytes)`);
        }
        chunks.push(chunk);
      }
    } finally {
      reader.releaseLock?.();
    }
    const merged = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.byteLength;
    }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged);
  }
  const text = await res.text();
  if (new TextEncoder().encode(text).byteLength > maxBytes) {
    throw new Error(`Gateway response exceeded safety limit (${maxBytes} bytes)`);
  }
  return text;
}

function mapGatewayHttpStatusError(status) {
  if (status === 401) return 'Unauthorized (HTTP 401): valid API key required';
  if (status === 403) return 'Forbidden (HTTP 403): access denied by gateway';
  if (status === 404) return 'Not found (HTTP 404): endpoint unavailable on gateway';
  if (status === 422) return 'Validation failed (HTTP 422): request or proof rejected by gateway';
  if (status === 429) return 'Rate limited (HTTP 429): too many requests';
  if (status === 503) return 'Service unavailable (HTTP 503): gateway upstream not ready';
  if (status === 504) return 'Gateway timeout (HTTP 504)';
  return `Gateway returned HTTP ${status}`;
}

async function fetchGatewayJson(url, opts = {}, { allowStatus503 = false } = {}) {
  const controller = new AbortController();
  let timedOut = false;
  const externalSignal = opts.signal;
  const onExternalAbort = () => controller.abort();
  externalSignal?.addEventListener?.('abort', onExternalAbort, { once: true });
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, GATEWAY_TIMEOUT_MS);

  try {
    const res = await fetch(url, {
      ...opts,
      credentials: 'omit',
      redirect: 'error',
      signal: controller.signal,
    });

    if (res.status === 401 || res.status === 403) {
      throw new Error(mapGatewayHttpStatusError(res.status));
    }

    const rawText = await readGatewayBodyWithLimit(res, MAX_GATEWAY_RESPONSE_BYTES, controller.signal);
    let data = null;
    if (rawText.trim().length > 0) {
      try {
        data = JSON.parse(rawText);
      } catch {
        if (!res.ok) throw new Error(mapGatewayHttpStatusError(res.status));
        throw new Error(`Gateway returned malformed JSON (HTTP ${res.status})`);
      }
    }

    if (!res.ok && !(allowStatus503 && res.status === 503 && isPlainObject(data))) {
      throw new Error(mapGatewayHttpStatusError(res.status));
    }
    if (!isPlainObject(data)) {
      throw new Error(`Gateway returned unexpected response schema (HTTP ${res.status})`);
    }
    return { status: res.status, ok: res.ok, data };
  } catch (err) {
    if (timedOut) {
      throw new Error(`Gateway request timed out after ${GATEWAY_TIMEOUT_MS} ms`);
    }
    if (externalSignal?.aborted || err?.name === 'AbortError') {
      throw new Error('Gateway request cancelled');
    }
    throw err;
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener?.('abort', onExternalAbort);
  }
}

function isValidReadySchema(d) {
  return (
    isPlainObject(d) &&
    typeof d.ready === 'boolean' &&
    typeof d.offline_ready === 'boolean' &&
    typeof d.mode === 'string' &&
    isPlainObject(d.upstreams_configured)
  );
}

function isValidMetricsSchema(d) {
  return (
    isPlainObject(d) &&
    typeof d.version === 'string' &&
    isPlainObject(d.counters) &&
    isPlainObject(d.indexer)
  );
}

function isValidCoverageSchema(d) {
  return (
    isPlainObject(d) &&
    typeof d.schema_version === 'string' &&
    Array.isArray(d.authenticated_indexed_ranges) &&
    Array.isArray(d.gaps) &&
    Array.isArray(d.scanned_carrier_ranges) &&
    isPlainObject(d.historical_proof_availability)
  );
}

function beginGwOp() {
  activeGwAbort?.abort();
  activeGwAbort = new AbortController();
  const opId = ++activeGwOpId;
  $('gw-error').hidden = true;
  $('gw-error').textContent = '';
  return { opId, signal: activeGwAbort.signal };
}

$('btn-gw-connect').addEventListener('click', async () => {
  const { opId, signal } = beginGwOp();
  const errBox = $('gw-error');
  $('gw-output-json').textContent = JSON.stringify({ status: 'connecting' }, null, 2);
  try {
    const base = gwBaseUrl();
    bindGatewayOrigin(base);
    const headers = gwHeaders(base);
    const [readyResp, metricsResp] = await Promise.all([
      fetchGatewayJson(`${base}/v1/ready`, { headers, signal }, { allowStatus503: true }),
      fetchGatewayJson(`${base}/v1/metrics`, { headers, signal }),
    ]);
    if (opId !== activeGwOpId) return;

    if (!isValidReadySchema(readyResp.data)) {
      throw new Error('Gateway /v1/ready response did not match expected schema');
    }
    if (!isValidMetricsSchema(metricsResp.data)) {
      throw new Error('Gateway /v1/metrics response did not match expected schema');
    }

    $('gw-output-json').textContent = JSON.stringify(
      { ready: readyResp.data, metrics: metricsResp.data },
      null,
      2,
    );

    if (readyResp.ok && readyResp.data.ready === true) {
      setConnectedBadge(true, `Connected: ${base}`);
    } else {
      setConnectedBadge('degraded', `Degraded (HTTP ${readyResp.status}): ${base}`);
      errBox.hidden = false;
      errBox.textContent = 'Gateway is reachable and authorized, but configured upstream readiness check failed.';
    }
  } catch (err) {
    if (opId !== activeGwOpId) return;
    const msg = err instanceof Error ? err.message : String(err);
    const isAuth = /^(?:Unauthorized|Forbidden) \(HTTP 40[13]\)/i.test(msg);
    setConnectedBadge(false, isAuth ? 'Unauthorized (Offline Mode)' : 'Connection Failed (Offline)');
    errBox.hidden = false;
    errBox.textContent = `Gateway error: ${msg}`;
    $('gw-output-json').textContent = JSON.stringify({ connected: false, error: msg }, null, 2);
  }
});

$('btn-gw-search').addEventListener('click', async () => {
  const { opId, signal } = beginGwOp();
  const errBox = $('gw-error');
  $('gw-output-json').textContent = JSON.stringify({ status: 'searching' }, null, 2);
  try {
    const base = gwBaseUrl();
    bindGatewayOrigin(base);
    const q = $('gw-search-q').value.trim();
    const resp = await fetchGatewayJson(
      `${base}/v1/index/search?q=${encodeURIComponent(q)}&limit=25`,
      { headers: gwHeaders(base), signal },
    );
    if (opId !== activeGwOpId) return;
    if (!Array.isArray(resp.data.blocks) || !Array.isArray(resp.data.transactions)) {
      throw new Error('Gateway /v1/index/search response did not match expected schema');
    }
    $('gw-output-json').textContent = JSON.stringify(resp.data, null, 2);
  } catch (err) {
    if (opId !== activeGwOpId) return;
    const msg = err instanceof Error ? err.message : String(err);
    if (/^(?:Unauthorized|Forbidden) \(HTTP 40[13]\)/i.test(msg)) {
      setConnectedBadge(false, 'Unauthorized (Offline Mode)');
    }
    errBox.hidden = false;
    errBox.textContent = `Search error: ${msg}`;
    $('gw-output-json').textContent = JSON.stringify({ ok: false, error: msg }, null, 2);
  }
});

$('btn-gw-coverage')?.addEventListener('click', async () => {
  const { opId, signal } = beginGwOp();
  const errBox = $('gw-error');
  $('gw-output-json').textContent = JSON.stringify({ status: 'loading_coverage' }, null, 2);
  try {
    const base = gwBaseUrl();
    bindGatewayOrigin(base);
    const resp = await fetchGatewayJson(`${base}/v1/index/coverage`, { headers: gwHeaders(base), signal });
    if (opId !== activeGwOpId) return;
    if (!isValidCoverageSchema(resp.data)) {
      throw new Error('Gateway /v1/index/coverage response did not match expected schema');
    }
    $('gw-output-json').textContent = JSON.stringify(resp.data, null, 2);
  } catch (err) {
    if (opId !== activeGwOpId) return;
    const msg = err instanceof Error ? err.message : String(err);
    if (/^(?:Unauthorized|Forbidden) \(HTTP 40[13]\)/i.test(msg)) {
      setConnectedBadge(false, 'Unauthorized (Offline Mode)');
    }
    errBox.hidden = false;
    errBox.textContent = `Coverage error: ${msg}`;
    $('gw-output-json').textContent = JSON.stringify({ ok: false, error: msg }, null, 2);
  }
});

$('btn-gw-discover').addEventListener('click', async () => {
  const { opId, signal } = beginGwOp();
  const errBox = $('gw-error');
  $('gw-output-json').textContent = JSON.stringify({ status: 'discovering' }, null, 2);
  try {
    const base = gwBaseUrl();
    bindGatewayOrigin(base);
    const txHash = $('gw-discover-tx').value.trim();
    if (!/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
      throw new Error('Enter a valid 32-byte 0x-prefixed transaction hash');
    }
    const resp = await fetchGatewayJson(`${base}/v1/tx/discover`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...gwHeaders(base) },
      body: JSON.stringify({ txHash }),
      signal,
    });
    if (opId !== activeGwOpId) return;
    const serverRes = resp.data;
    if (typeof serverRes.status !== 'string') {
      throw new Error('Gateway /v1/tx/discover response did not match expected schema');
    }

    // Independent browser-side cryptographic re-verification!
    let localVerification = null;
    if (serverRes.package) {
      localVerification = await verifyTransactionFinalityStrict(serverRes.package, txHash);
      if (opId !== activeGwOpId) return;
    }
    $('gw-output-json').textContent = JSON.stringify(
      {
        authoritative_local_valid: Boolean(localVerification?.valid),
        historical_cached: Boolean(serverRes.historical_cached),
        implies_current_head: false,
        local_verification: localVerification,
        untrusted_server_response: {
          untrusted: true,
          http_status: resp.status,
          status: serverRes.status,
          source: typeof serverRes.source === 'string' ? serverRes.source : null,
          reason: typeof serverRes.reason === 'string' ? serverRes.reason.slice(0, 120) : null,
        },
      },
      null,
      2,
    );
  } catch (err) {
    if (opId !== activeGwOpId) return;
    const msg = err instanceof Error ? err.message : String(err);
    if (/^(?:Unauthorized|Forbidden) \(HTTP 40[13]\)/i.test(msg)) {
      setConnectedBadge(false, 'Unauthorized (Offline Mode)');
    }
    errBox.hidden = false;
    errBox.textContent = `Discovery error: ${msg}`;
    $('gw-output-json').textContent = JSON.stringify({ ok: false, error: msg }, null, 2);
  }
});

// Auto-load the complete genuine direct-finality transaction proof (100% offline)
loadOriginal(tx186Direct, 'Genuine Tx #186 (Direct Finality)');
