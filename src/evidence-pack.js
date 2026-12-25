import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from './validation.js';
import { verifyTransactionFinalityStrict } from './tx-evidence.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { sanitizeTransactionEvidencePackage } from './http-utils.js';

export const BUILDER_PACK_VERSION = '0.4.0-rc.5';

const FORBIDDEN_PATH_RE = /(?:^|[/\\])\.\.(?:[/\\]|$)|^[a-zA-Z]:[/\\]|^[/\\]/;

/**
 * Validates relative archive/pack entry names against path traversal and
 * absolute path injection.
 */
export function assertSafeRelativePath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0 || relPath.includes('\0') || FORBIDDEN_PATH_RE.test(relPath)) {
    throw new Error(`Unsafe relative path rejected: ${String(relPath)}`);
  }
  return relPath;
}

/**
 * Generates an exportable, credential-free Builder Evidence Pack containing:
 * - Portable transaction proof bundle
 * - Human-readable verification report (Markdown)
 * - Machine-readable verification result JSON
 * - Reproducible CLI verification commands
 * - Trust assumptions & explicit limitations
 * - SHA-256 manifest of every pack file (informational integrity only;
 *   cryptographic blockchain authentication comes from ML-DSA-44 + Ed25519 + SSZ + MPT)
 */
export async function generateBuilderEvidencePack(txEvidencePkg, expectedTxHash = null) {
  // 1. Verify the ORIGINAL evidence BEFORE any sanitization (never repair invalid proofs).
  const origTxHashToCheck = expectedTxHash ?? txEvidencePkg?.tx_hash;
  const origResult = await verifyTransactionFinalityStrict(txEvidencePkg, origTxHashToCheck);
  if (!origResult.valid) {
    throw new Error(
      `Cannot generate Builder Evidence Pack from invalid evidence (${origResult.status}): ${origResult.errors.join(', ')}`,
    );
  }

  // 2. Sanitize non-authenticated metadata only (strict allowlists, bytes preserved verbatim).
  const sanitizedPkg = sanitizeTransactionEvidencePackage(txEvidencePkg);

  // 3. Independently verify the SANITIZED package before exporting.
  const txHashToCheck = expectedTxHash ?? origResult.verified_transaction_hash;
  const result = await verifyTransactionFinalityStrict(sanitizedPkg, txHashToCheck);
  if (!result.valid) {
    throw new Error(
      `Cannot generate Builder Evidence Pack: sanitized evidence failed verification (${result.status}): ${result.errors.join(', ')}`,
    );
  }

  const encoder = new TextEncoder();
  const sha256Hex = (str) => bytesToHex(sha256(encoder.encode(str))).slice(2);

  const proofBundleJson = JSON.stringify(sanitizedPkg, null, 2);
  const resultJson = JSON.stringify(result, null, 2);
  const provenanceJson = JSON.stringify(result.unverified_provenance, null, 2);

  const reportMd = [
    '# QMS Witness — Builder Evidence Pack Report',
    '',
    `- **Pack Version:** \`${BUILDER_PACK_VERSION}\``,
    `- **Status:** \`${result.status}\` (\`valid: ${result.valid}\`)`,
    `- **Network:** \`${result.network}\` (chain ID \`${result.chain_id}\`)`,
    `- **Protocol / Trust Model:** \`${result.protocol}\` / \`${result.trust_model}\``,
    `- **Pinned Genesis SHA-256:** \`${QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256}\``,
    `- **Pinned Hybrid Finalizer Key SHA-256:** \`${QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256}\``,
    `- **Finality Binding Mode:** \`${result.finality_mode}\` (ancestry depth: \`${result.ancestry_length}\`)`,
    `- **Verified Transaction Hash:** \`${result.verified_transaction_hash}\``,
    `- **Verified Transaction Index / Type:** \`${result.verified_transaction_index}\` / type \`${result.verified_transaction_type}\``,
    `- **Verified Execution Block:** \`#${result.verified_block_number}\` (\`${result.verified_block_hash}\`)`,
    `- **Verified Transactions Root:** \`${result.verified_transactions_root}\``,
    `- **Verified Receipts Root:** \`${result.verified_receipts_root}\``,
    `- **Verified Receipt Status / Execution Succeeded:** \`${result.verified_receipt?.status}\` / \`${result.execution_succeeded}\``,
    `- **Verified Cumulative Gas Used:** \`${result.verified_receipt?.cumulative_gas_used}\``,
    `- **Verified Logs Count:** \`${result.verified_receipt?.logs?.length ?? 0}\``,
    `- **Finalized Beacon Root / Height:** \`${result.verified_beacon_root}\` / \`${result.verified_beacon_height}\``,
    `- **Finalized Execution Block:** \`#${result.verified_finalized_block_number}\` (\`${result.verified_finalized_block_hash}\`)`,
    '',
    '## Reproducible Offline Verification Commands',
    '',
    'Run from the **Witness project root directory**:',
    '',
    '```bash',
    `node src/cli.js verify-tx builder-pack/evidence-bundle.json --expected-tx-hash ${result.verified_transaction_hash} --expected-block-number ${result.verified_block_number}`,
    'node src/cli.js verify-header builder-pack/evm-header.json',
    'node src/cli.js verify-checkpoint builder-pack/checkpoint.json',
    '```',
    '',
    'To verify pack file integrity from inside `builder-pack/`:',
    '',
    '```bash',
    'cd builder-pack && sha256sum -c SHA256SUMS.txt',
    '```',
    '',
    '## Trust Assumptions & Explicit Limitations',
    '',
    '- Current QMS Testnet 2 finality is **CFT single-finalizer hybrid** (ML-DSA-44 + Ed25519). It is **not** trustless BFT quorum finality.',
    '- Key rotation is **unsupported** and explicitly rejected.',
    '- Afgjort BFT is **unsupported** and explicitly rejected.',
    '- A reverted transaction (`status: 0`) can still have a cryptographically valid inclusion proof.',
    '- Informational RPC fields (`from`, `gasUsed`, `effectiveGasPrice`, `contractAddress`) are separated under `provenance.json` and are **not** claimed as authenticated.',
    '- `SHA256SUMS.txt` provides file integrity only, **not** blockchain finality authentication.',
    '',
  ].join('\n');

  const commandsTxt = [
    `# Reproducible Witness v${BUILDER_PACK_VERSION} Offline Verification Commands`,
    '# Working directory: Witness project root',
    `node src/cli.js verify-tx builder-pack/evidence-bundle.json --expected-tx-hash ${result.verified_transaction_hash} --expected-block-number ${result.verified_block_number}`,
    'node src/cli.js verify-header builder-pack/evm-header.json',
    'node src/cli.js verify-checkpoint builder-pack/checkpoint.json',
    '',
    '# Working directory: builder-pack/',
    'sha256sum -c SHA256SUMS.txt',
    '',
  ].join('\n');

  const files = {
    'evidence-bundle.json': proofBundleJson,
    'verification-result.json': resultJson,
    'provenance.json': provenanceJson,
    'REPORT.md': reportMd,
    'COMMANDS.txt': commandsTxt,
  };

  if (sanitizedPkg.checkpoint) {
    files['checkpoint.json'] = JSON.stringify(sanitizedPkg.checkpoint, null, 2);
  }
  if (sanitizedPkg.evm_header) {
    files['evm-header.json'] = JSON.stringify(sanitizedPkg.evm_header, null, 2);
  }

  const manifestLines = Object.keys(files)
    .sort()
    .map((name) => {
      assertSafeRelativePath(name);
      return `${sha256Hex(files[name])}  ${name}`;
    });
  files['SHA256SUMS.txt'] = manifestLines.join('\n') + '\n';

  return {
    pack_version: BUILDER_PACK_VERSION,
    tx_hash: result.verified_transaction_hash,
    status: result.status,
    valid: result.valid,
    files,
  };
}
