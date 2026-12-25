// Preserved v0.2.0-rc.2 APIs
export { verifyProofBundle, verifyExecutionBlockFinality, QMS_TESTNET2_TRUST_ANCHOR } from './verifier.js';
export { extractProofBundleFromCasimir } from './extract.js';
export { validateGenesisBytes } from './trust-anchor.js';
export {
  SSZ_GINDEX,
  SSZ_LIMITS,
  buildExecutionInclusionProofs,
  hashTreeRootBeaconBlockBody,
  hashTreeRootBeaconBlockHeader,
  hashTreeRootExecutionPayload,
  hashTreeRootFinalizationMessage,
  hashTreeRootFinalizedRoot,
  hashTreeRootOptionalFinalizationMessage,
  hashTreeRootTransactions,
  hashTreeRootWithdrawals,
  verifyFixedMerkleBranch,
} from './ssz.js';
export { parseCanonicalUint64, hexToBytesStrict, bytesToHex } from './validation.js';

// New v0.3.0-rc.1 EVM header, tx, receipt, and MPT modules
export {
  QMS_EVM_HEADER_FIELDS,
  QMS_EVM_HEADER_SCHEMA,
  encodeEvmHeaderRlp,
  normalizeEvmHeader,
  quantityToDecimalString,
  verifyEvmHeader,
} from './evm/header.js';
export {
  EIP7702_AUTH_MAGIC,
  EIP7702_DELEGATION_PREFIX,
  EIP7702_TX_TYPE,
  SUPPORTED_TX_TYPES,
  computeEip7702AuthorizationDigest,
  decodeSignedTransaction,
  inspectEip7702AuthorizationList,
  normalizeAuthorizationTuple,
  parseTxTypeNumber,
  serializeRpcTransaction,
} from './evm/transaction.js';
export { decodeReceipt, encodeReceipt } from './evm/receipt.js';
export {
  EMPTY_TRIE_ROOT,
  buildIndexedTrie,
  encodeTrieIndexKey,
  verifyIndexedMerkleProof,
} from './evm/mpt.js';

// v0.3.0-rc.2 Checkpoint, Ancestry, Collector, Tx Evidence & Builder Pack APIs
export { CHECKPOINT_VERSION, SUPPORTED_CHECKPOINT_VERSIONS, buildCheckpoint, verifyCheckpoint } from './checkpoint.js';
export { MAX_ANCESTRY_HEADERS, verifyHeaderAncestry } from './ancestry.js';
export {
  MAX_TX_EVIDENCE_BYTES,
  TX_EVIDENCE_VERSION,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
} from './tx-evidence.js';
export {
  buildTransactionEvidencePackage,
  collectTransactionEvidence,
  createRpcClient,
  sanitizeEndpointUrl,
} from './collector.js';
export {
  sanitizeCarrierBlockId,
  sanitizeCheckpoint,
  sanitizeEvmHeader,
  sanitizeFinalityBundle,
  sanitizeProvenance,
  sanitizeStateProofPackage,
  sanitizeTransactionEvidencePackage,
} from './http-utils.js';
export { BUILDER_PACK_VERSION, assertSafeRelativePath, generateBuilderEvidencePack } from './evidence-pack.js';

// v0.4.0-rc.1 Advanced Verification Infrastructure
export { WITNESS_ERROR_CODES, WitnessError } from './errors.js';
export { CACHE_SCHEMA_VERSION, ProofCache, computeCacheKey } from './cache.js';
export { INDEX_SCHEMA_VERSION, ProofIndexer } from './indexer.js';
export { DEFAULT_MAX_CARRIER_SCAN, discoverTransactionProof } from './discovery.js';
export {
  EMPTY_CODE_HASH,
  MAX_STATE_PROOF_BYTES,
  STATE_PROOF_VERSION,
  buildSyntheticStateProofFixture,
  collectStateProofPackage,
  verifyStateProofPackage,
  verifyStateProofStrict,
} from './state-proof.js';
export { STATE_EVIDENCE_PACK_VERSION, generateStateEvidencePack } from './state-evidence-pack.js';
export {
  EQUIVOCATION_EVIDENCE_VERSION,
  EQUIVOCATION_STORE_SCHEMA,
  EquivocationStore,
  detectEquivocation,
  verifyEquivocationEvidence,
  verifySyntheticEquivocationFixture,
} from './equivocation.js';
export {
  ERC20_TRANSFER_TOPIC0,
  PAYMENT_REPLAY_STORE_SCHEMA,
  PAYMENT_SDK_VERSION,
  FilePaymentReplayStore,
  addressToCanonicalTopic,
  computePaymentIdentity,
  evaluateErc20TransferPolicy,
  verifyAndRegisterErc20Payment,
} from './payment.js';
export {
  DEFAULT_BATCH_CONCURRENCY,
  DEFAULT_ITEM_TIMEOUT_MS,
  DEFAULT_MAX_BATCH_SIZE,
  verifyBatch,
} from './batch.js';
export { GATEWAY_VERSION, createProofGateway } from './gateway.js';
export { WitnessGatewayClient } from './client.js';
