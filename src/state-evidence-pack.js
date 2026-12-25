import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from './validation.js';
import { verifyStateProofStrict } from './state-proof.js';
import { assertSafeRelativePath } from './evidence-pack.js';
import { QMS_TESTNET2_TRUST_ANCHOR } from './trust-anchor.js';
import { sanitizeStateProofPackage } from './http-utils.js';

export const STATE_EVIDENCE_PACK_VERSION = '0.4.0-rc.5';

function sanitizeStatePackage(pkg) {
  return sanitizeStateProofPackage(pkg);
}

/**
 * Generates an exportable, credential-free Portable State Evidence Pack
 * containing independently verifiable EIP-1186 account, storage, and bytecode
 * evidence, verification report, CLI reproduction commands, and SHA-256 manifest.
 */
export async function generateStateEvidencePack(stateProofPkg, options = {}) {
  const expectedAddress = options.expectedAddress ?? stateProofPkg?.account_proof?.address;
  const expectedBlockHash = options.expectedBlockHash ?? null;
  const expectedBlockNumber =
    options.expectedBlockNumber ??
    (typeof stateProofPkg?.evm_header?.number === 'string' && /^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(stateProofPkg.evm_header.number)
      ? BigInt(stateProofPkg.evm_header.number).toString(10)
      : null);

  const verifyOpts = {
    expectedAddress,
    expectedBlockHash,
    expectedBlockNumber,
    ...(options.expectedStorageSlots !== undefined ? { expectedStorageSlots: options.expectedStorageSlots } : {}),
    ...(options.requiredStorageKeys !== undefined ? { requiredStorageKeys: options.requiredStorageKeys } : {}),
    ...(options.strictStorageMatch !== undefined ? { strictStorageMatch: options.strictStorageMatch } : {}),
    ...(options.requireBytecode !== undefined ? { requireBytecode: options.requireBytecode } : {}),
    ...(options.minFinalizedHeight !== undefined ? { minFinalizedHeight: options.minFinalizedHeight } : {}),
    ...(options.maxAncestryLength !== undefined ? { maxAncestryLength: options.maxAncestryLength } : {}),
  };

  // 1. Verify the ORIGINAL state proof BEFORE any sanitization (never repair invalid proofs).
  const origResult = await verifyStateProofStrict(stateProofPkg, verifyOpts);
  if (!origResult.valid) {
    throw new Error(
      `Cannot generate State Evidence Pack from invalid state proof (${origResult.status}): ${origResult.errors.join(', ')}`,
    );
  }

  // 2. Sanitize non-authenticated metadata only (strict allowlists, bytes preserved verbatim).
  const sanitizedPkg = sanitizeStatePackage(stateProofPkg);

  // 3. Independently verify the SANITIZED state proof before exporting.
  const result = await verifyStateProofStrict(sanitizedPkg, verifyOpts);
  if (!result.valid) {
    throw new Error(
      `Cannot generate State Evidence Pack: sanitized state proof failed verification (${result.status}): ${result.errors.join(', ')}`,
    );
  }

  const encoder = new TextEncoder();
  const sha256Hex = (str) => bytesToHex(sha256(encoder.encode(str))).slice(2);

  const stateJson = JSON.stringify(sanitizedPkg, null, 2);
  const resultJson = JSON.stringify(result, null, 2);

  const storageFlags = (result.verified_storage ?? [])
    .map((s) => `--expected-storage ${s.key}=${s.value_hex}`)
    .join(' ');
  const bytecodeFlag = result.bytecode_verified ? ' --require-bytecode' : '';
  const verifyCmd = `node src/cli.js verify-state state-pack/state-proof.json --expected-address ${result.verified_address} --expected-block-hash ${result.verified_block_hash} --expected-block-number ${result.verified_block_number} ${storageFlags}${bytecodeFlag} --strict`.replace(/\s+/g, ' ');

  const reportMd = [
    '# QMS Witness — Portable State Evidence Pack Report',
    '',
    `- **Pack Version:** \`${STATE_EVIDENCE_PACK_VERSION}\``,
    `- **Status:** \`${result.status}\` (\`valid: ${result.valid}\`)`,
    `- **Verification Scope:** \`${result.verification_scope}\``,
    `- **State Scope:** \`${result.state_scope}\` (end-of-block state, NOT per-transaction intermediate state)`,
    `- **Historical Only:** \`true\` (\`implies_current_head: false\`)`,
    `- **Network:** \`${result.network}\` (chain ID \`${result.chain_id}\`)`,
    `- **Protocol / Trust Model:** \`${result.protocol}\` / \`${result.trust_model}\``,
    `- **Pinned Genesis SHA-256:** \`${QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256}\``,
    `- **Pinned Hybrid Finalizer Key SHA-256:** \`${QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256}\``,
    `- **Verified Address:** \`${result.verified_address}\``,
    `- **Account Status:** \`${result.account_status}\``,
    `- **Verified Execution Block:** \`#${result.verified_block_number}\` (\`${result.verified_block_hash}\`)`,
    `- **Verified State Root:** \`${result.verified_state_root}\``,
    `- **Verified Storage Slots:** \`${result.verified_storage_count}\``,
    `- **Verified Bytecode Hash:** \`${result.verified_bytecode_hash ?? 'not_provided'}\``,
    '',
    '## Reproducible Offline Verification Command',
    '',
    '```bash',
    verifyCmd,
    '```',
    '',
    'To verify pack file integrity from inside `state-pack/`:',
    '',
    '```bash',
    'cd state-pack && sha256sum -c SHA256SUMS.txt',
    '```',
    '',
    '## Honest Boundaries',
    '',
    '- Offline verification authenticates committed historical state; it does NOT establish the current network head.',
    '- Current QMS Testnet 2 finality is CFT single-finalizer hybrid (ML-DSA-44 + Ed25519), not trustless BFT quorum finality.',
    '- `SHA256SUMS.txt` provides file integrity only, not blockchain finality authentication.',
    '',
  ].join('\n');

  const commandsTxt = [
    `# Reproducible Witness v${STATE_EVIDENCE_PACK_VERSION} State Evidence Pack Commands`,
    verifyCmd,
    '',
    '# Working directory: state-pack/',
    'sha256sum -c SHA256SUMS.txt',
    '',
  ].join('\n');

  const files = {
    'state-proof.json': stateJson,
    'verification-result.json': resultJson,
    'REPORT.md': reportMd,
    'COMMANDS.txt': commandsTxt,
  };

  const manifestLines = Object.keys(files)
    .sort()
    .map((name) => {
      assertSafeRelativePath(name);
      return `${sha256Hex(files[name])}  ${name}`;
    });
  files['SHA256SUMS.txt'] = manifestLines.join('\n') + '\n';

  return {
    pack_version: STATE_EVIDENCE_PACK_VERSION,
    address: result.verified_address,
    block_number: result.verified_block_number,
    status: result.status,
    verification_scope: result.verification_scope,
    valid: result.valid,
    historical_only: true,
    implies_current_head: false,
    files,
  };
}
