import type { IncomingMessage, Server } from 'node:http';

export type VerificationStatus =
  | 'execution_bound'
  | 'consensus_verified'
  | 'incomplete'
  | 'invalid';

export type TxVerificationStatus = 'verified_finalized_transaction' | 'invalid';

export type StateVerificationStatus =
  | 'verified_account_state'
  | 'verified_absent_account'
  | 'invalid';

export type DiscoveryStatus =
  | 'discovered'
  | 'pending'
  | 'unavailable'
  | 'invalid'
  | 'error';

export type CacheEntryKind = 'finality' | 'checkpoint' | 'tx_evidence' | 'state_proof';

export type BatchItemKind = 'finality' | 'transaction' | 'state';

export type WitnessErrorCode =
  | 'INVALID_INPUT'
  | 'INVALID_PROOF'
  | 'UNSUPPORTED_PROTOCOL'
  | 'UNSUPPORTED_KEY_ROTATION'
  | 'UNSUPPORTED_TX_TYPE'
  | 'TRUST_ANCHOR_MISMATCH'
  | 'EXPECTED_INPUT_MISMATCH'
  | 'DUPLICATE_EVIDENCE_MISMATCH'
  | 'STATE_PROOF_UNAVAILABLE'
  | 'STATE_PROOF_INVALID'
  | 'INDEX_CONFLICT'
  | 'INDEX_CORRUPT'
  | 'CACHE_CORRUPT'
  | 'CACHE_INCOMPATIBLE'
  | 'DISCOVERY_PENDING'
  | 'DISCOVERY_UNAVAILABLE'
  | 'DISCOVERY_LIMIT_EXCEEDED'
  | 'BATCH_LIMIT_EXCEEDED'
  | 'BATCH_CANCELLED'
  | 'RATE_LIMITED'
  | 'QUEUE_FULL'
  | 'PAYLOAD_TOO_LARGE'
  | 'UNAUTHORIZED'
  | 'UPSTREAM_TIMEOUT'
  | 'UPSTREAM_ERROR'
  | 'SSRF_BLOCKED'
  | 'NOT_FOUND'
  | 'REQUEST_ABORTED'
  | 'PERSISTENCE_FAILED'
  | 'EQUIVOCATION_INVALID'
  | 'PAYMENT_REJECTED'
  | 'PAYMENT_REPLAY_DETECTED'
  | 'PAYMENT_ID_CONFLICT';

export const WITNESS_ERROR_CODES: Readonly<Record<WitnessErrorCode, WitnessErrorCode>>;

export class WitnessError extends Error {
  code: WitnessErrorCode;
  details: unknown;
  httpStatus: number;
  constructor(code: WitnessErrorCode, message: string, details?: unknown, httpStatus?: number);
  toJSON(): { error: WitnessErrorCode; message: string; details?: unknown };
}

export const QMS_TESTNET2_TRUST_ANCHOR: Readonly<{
  network: string;
  chainId: number;
  contextTypeFinalization: number;
  forkVersion: string;
  genesisStateRoot: string;
  genesisSszSha256: string;
  finalizerPublicKey: string;
  finalizerPublicKeySha256: string;
  mldsa44SigLen: number;
  ed25519SigLen: number;
  trustModel: string;
}>;

export const SSZ_GINDEX: Readonly<Record<string, number>>;
export const SSZ_LIMITS: Readonly<Record<string, number>>;
export const QMS_EVM_HEADER_FIELDS: readonly string[];
export const QMS_EVM_HEADER_SCHEMA: string;
export const SUPPORTED_TX_TYPES: readonly number[];
export const EIP7702_TX_TYPE: 4;
export const EIP7702_AUTH_MAGIC: 5;
export const EIP7702_DELEGATION_PREFIX: '0xef0100';

export interface Eip7702AuthorizationTupleInput {
  chainId: string | number | bigint;
  address: string;
  nonce: string | number | bigint;
  yParity?: string | number | bigint;
  v?: string | number | bigint;
  r: string | bigint;
  s: string | bigint;
}

export interface Eip7702AuthorizationInspection {
  index: number;
  chain_id: string;
  chain_id_matches_qms: boolean;
  address: string;
  clears_delegation: boolean;
  delegation_indicator: string | null;
  nonce: string;
  nonce_below_max_minus_one: boolean;
  y_parity: number;
  signature_low_s: boolean;
  authorization_digest: string;
  recovered_authority: string | null;
  recovery_error: string | null;
  structurally_eligible_for_execution: boolean;
  skip_reasons: string[];
  execution_verified: false;
  execution_note: string;
}

export interface Eip7702AuthorizationSummary {
  authorization_count: number;
  authorizations: Eip7702AuthorizationInspection[];
  execution_verified: false;
  note: string;
}

export function normalizeAuthorizationTuple(item: Eip7702AuthorizationTupleInput, idx?: number): Uint8Array[];
export function computeEip7702AuthorizationDigest(params: {
  chainId: string | number | bigint;
  address: string;
  nonce: string | number | bigint;
}): Uint8Array;
export function inspectEip7702AuthorizationList(
  authorizationListBytes: Uint8Array[][],
  expectedChainId?: number,
): Eip7702AuthorizationInspection[];
export const EMPTY_TRIE_ROOT: string;
export const EMPTY_CODE_HASH: string;
export const CHECKPOINT_VERSION: string;
export const SUPPORTED_CHECKPOINT_VERSIONS: readonly string[];
export const MAX_ANCESTRY_HEADERS: number;
export const MAX_TX_EVIDENCE_BYTES: number;
export const TX_EVIDENCE_VERSION: string;
export const BUILDER_PACK_VERSION: string;
export const CACHE_SCHEMA_VERSION: string;
export const SUPPORTED_CACHE_KINDS: readonly CacheEntryKind[];
export const INDEX_SCHEMA_VERSION: string;
export const DEFAULT_MAX_DB_BYTES: number;
export const DEFAULT_MAX_CONFLICTS: number;
export const DEFAULT_MAX_CARRIER_SCAN: number;
export const MAX_STATE_PROOF_BYTES: number;
export const STATE_PROOF_VERSION: string;
export const DEFAULT_BATCH_CONCURRENCY: number;
export const DEFAULT_ITEM_TIMEOUT_MS: number;
export const DEFAULT_MAX_BATCH_SIZE: number;
export const GATEWAY_VERSION: string;

export interface FinalizedRoot {
  root: string;
  height: string;
}

export interface SignedFinalizationMessage {
  message: {
    finalized_root: FinalizedRoot;
  };
  signature: string;
}

export interface BeaconBlockHeader {
  slot: string;
  parent_root: string;
  state_root: string;
  body_root: string;
}

export interface MerkleBranchProof {
  gindex: number;
  leaf: string;
  branch: string[];
}

export interface WitnessProofBundle {
  bundle_version?: string;
  protocol?: 'qms-cft-hybrid' | 'qms-afgjort-bft' | string;
  network?: string;
  chain_id?: number;
  source?: string;
  context_type?: number;
  fork_version?: string;
  genesis_state_root?: string;
  genesis_ssz_sha256?: string;
  finalizer_public_key?: string;
  carrier_slot?: string | number;
  finalization_message: SignedFinalizationMessage;
  target_header?: BeaconBlockHeader | null;
  execution_inclusion?: {
    body_root?: string;
    block_hash_proof: MerkleBranchProof;
    block_number_proof: MerkleBranchProof;
  } | null;
}

export interface VerifyOptions {
  protocol?: string;
  requireExecutionBinding?: boolean;
  expectedExecutionBlockHash?: string;
  expectedExecutionBlockNumber?: string | number | bigint;
  expectedPublicKey?: string;
}

export interface VerificationChecks {
  input_limits: boolean;
  schema: boolean;
  encoding: boolean;
  network_domain: boolean;
  key_authorized: boolean;
  mldsa44_signature: boolean;
  ed25519_signature: boolean;
  hybrid_signature: boolean;
  header_binding: boolean | null;
  execution_block_hash_inclusion: boolean | null;
  execution_block_number_inclusion: boolean | null;
  expected_execution_block_hash: boolean | null;
  expected_execution_block_number: boolean | null;
}

export interface UnverifiedProvenance {
  carrier_slot: string | null;
  source: string | null;
  verified: false;
}

export interface InclusionDiagnostics {
  inclusion_block_hash: string | null;
  inclusion_block_number: string | null;
}

export interface VerificationResult {
  status: VerificationStatus;
  valid: boolean;
  consensus_verified: boolean;
  execution_bound: boolean;
  protocol: string;
  network: string;
  chain_id: number;
  trust_model: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  finalized_height: string | null;
  finalized_root: string | null;
  verified_execution_block_hash: string | null;
  verified_execution_block_number: string | null;
  carrier_slot: string | null;
  carrier_slot_verified: false;
  provenance: UnverifiedProvenance;
  diagnostics: InclusionDiagnostics;
  context_hex: string | null;
  message_tree_hash: string | null;
  message_representative_len: number | null;
  checks: VerificationChecks;
  errors: string[];
  warnings: string[];
  error?: string;
  message?: string;
}

export interface QmsEvmHeader {
  parentHash: string;
  sha3Uncles: string;
  miner: string;
  stateRoot: string;
  transactionsRoot: string;
  receiptsRoot: string;
  logsBloom: string;
  difficulty: string;
  number: string;
  gasLimit: string;
  gasUsed: string;
  timestamp: string;
  extraData: string;
  mixHash: string;
  nonce: string;
  baseFeePerGas: string;
  withdrawalsRoot: string;
  blobGasUsed: string;
  excessBlobGas: string;
  parentBeaconBlockRoot: string;
  requestsHash: string;
  hash?: string;
}

export interface EvmHeaderVerificationResult {
  valid: boolean;
  schema: string;
  block_hash: string | null;
  block_number: string | null;
  parent_hash: string | null;
  transactions_root: string | null;
  receipts_root: string | null;
  state_root: string | null;
  withdrawals_root: string | null;
  computed_hash_diagnostic: string | null;
  normalized_header: QmsEvmHeader | null;
  header_rlp_bytes_len: number | null;
  checks: {
    schema: boolean;
    rlp_encoded: boolean;
    hash_matches_claimed: boolean | null;
    expected_block_hash: boolean | null;
    expected_block_number: boolean | null;
    expected_parent_hash: boolean | null;
  };
  errors: string[];
}

export interface WitnessCheckpoint {
  checkpoint_version: string;
  network: string;
  chain_id: number;
  protocol: string;
  trust_model: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  finalized_beacon_root: string;
  finalized_beacon_height: string;
  execution_block_hash: string;
  execution_block_number: string;
  finality_bundle: WitnessProofBundle;
}

export interface CheckpointVerificationResult {
  valid: boolean;
  network: string;
  chain_id: number;
  protocol: string;
  trust_model: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  finalized_beacon_root: string | null;
  finalized_beacon_height: string | null;
  execution_block_hash: string | null;
  execution_block_number: string | null;
  finality_result: VerificationResult | null;
  checks: {
    schema: boolean;
    network_identity: boolean;
    trust_anchor_pinned: boolean;
    finality_evidence: boolean;
    checkpoint_fields_match_proof: boolean;
  };
  errors: string[];
}

export interface VerifiedLog {
  address: string;
  topics: string[];
  data: string;
}

export interface VerifiedReceipt {
  type: number;
  status: number | null;
  execution_succeeded: boolean | null;
  post_state_root: string | null;
  cumulative_gas_used: string;
  logs_bloom: string;
  logs: VerifiedLog[];
}

export interface TransactionEvidencePackage {
  evidence_version: string;
  protocol: string;
  network: string;
  chain_id: number;
  tx_hash: string;
  tx_index: number;
  transaction: {
    type: number;
    raw: string;
    proof: string[];
  };
  receipt: {
    index: number;
    type: number;
    raw: string;
    proof: string[];
  };
  evm_header: QmsEvmHeader;
  ancestry_headers: QmsEvmHeader[];
  finality_bundle: WitnessProofBundle;
  checkpoint?: WitnessCheckpoint;
  unverified_provenance?: Record<string, unknown> | null;
}

export interface TransactionVerificationResult {
  status: TxVerificationStatus;
  valid: boolean;
  version: string;
  network: string;
  chain_id: number;
  protocol: string;
  trust_model: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  finality_mode: 'direct' | 'descendant_ancestry' | 'invalid' | null;
  ancestry_length: number;
  verified_transaction_hash: string | null;
  verified_transaction_index: number | null;
  verified_transaction_type: number | null;
  verified_block_hash: string | null;
  verified_block_number: string | null;
  verified_transactions_root: string | null;
  verified_receipts_root: string | null;
  verified_finalized_block_hash: string | null;
  verified_finalized_block_number: string | null;
  verified_beacon_root: string | null;
  verified_beacon_height: string | null;
  verified_receipt: VerifiedReceipt | null;
  execution_succeeded: boolean | null;
  eip7702_authorization_summary: Eip7702AuthorizationSummary | null;
  unverified_provenance: {
    note: string;
    data: Record<string, unknown> | null;
  };
  finality_result: VerificationResult | null;
  checks: {
    input_limits: boolean;
    schema: boolean;
    expected_tx_hash: boolean | null;
    expected_block_number: boolean | null;
    finality_proof: boolean;
    checkpoint: boolean | null;
    finality_consistency: boolean | null;
    ancestry: boolean | null;
    evm_header: boolean;
    transaction_encoding: boolean;
    transaction_hash_match: boolean;
    transaction_inclusion: boolean;
    receipt_encoding: boolean;
    receipt_inclusion: boolean;
    envelope_type_match: boolean;
  };
  errors: string[];
  warnings: string[];
}

export interface BuilderEvidencePack {
  pack_version: string;
  tx_hash: string;
  status: TxVerificationStatus;
  valid: boolean;
  files: Record<string, string>;
}

export interface StorageProofItem {
  key: string;
  value: string;
  proof: string[];
}

export interface StateProofPackage {
  synthetic?: boolean;
  state_proof_version?: string;
  protocol?: string;
  evm_header: QmsEvmHeader;
  ancestry_headers?: QmsEvmHeader[];
  finality_bundle?: WitnessProofBundle;
  checkpoint?: WitnessCheckpoint;
  account_proof: {
    address: string;
    nonce?: string;
    balance?: string;
    storageHash?: string;
    codeHash?: string;
    accountProof: string[];
    storageProof?: StorageProofItem[];
  };
  bytecode?: string | null;
}

export interface VerifyStateProofOptions {
  expectedAddress?: string;
  expectedBlockHash?: string;
  expectedBlockNumber?: string | number | bigint;
  expectedStorageSlots?: Record<string, string | number | bigint>;
  requiredStorageKeys?: string[];
  strictStorageMatch?: boolean;
  requireBytecode?: boolean;
  minFinalizedHeight?: string | number | bigint;
  maxAncestryLength?: number;
}

export interface VerifiedAccountState {
  exists: boolean;
  nonce: string;
  balance_wei: string;
  storage_root: string;
  code_hash: string;
}

export interface VerifiedStorageSlot {
  key: string;
  value_hex: string;
  exists: boolean;
}

export interface StateProofVerificationResult {
  status: StateVerificationStatus;
  valid: boolean;
  version: string;
  state_scope: 'end_of_block_state';
  state_scope_note: string;
  verification_scope: 'account_only' | 'account_and_storage' | 'account_and_bytecode' | 'complete_requested_state';
  requested_storage_count: number;
  verified_storage_count: number;
  require_bytecode: boolean;
  bytecode_verified: boolean;
  historical_only: true;
  implies_current_head: false;
  network: string;
  chain_id: number;
  protocol: string;
  trust_model: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  account_status: 'present' | 'absent' | 'unavailable';
  verified_address: string | null;
  verified_block_hash: string | null;
  verified_block_number: string | null;
  verified_state_root: string | null;
  verified_account: VerifiedAccountState | null;
  verified_storage: VerifiedStorageSlot[];
  verified_bytecode_hash: string | null;
  finality_mode: string | null;
  ancestry_length: number;
  checks: {
    input_limits: boolean;
    schema: boolean;
    expected_address: boolean | null;
    expected_block_hash: boolean | null;
    expected_block_number: boolean | null;
    min_finalized_height: boolean | null;
    finality_proof: boolean;
    ancestry: boolean | null;
    evm_header: boolean;
    account_proof: boolean;
    storage_proofs: boolean | null;
    bytecode_hash: boolean | null;
  };
  errors: string[];
  warnings: string[];
}

export interface ProofCacheOptions {
  maxEntries?: number;
  maxBytes?: number;
  ttlMs?: number;
  genesisSha256?: string;
  pkSha256?: string;
  protocol?: string;
}

export interface CachePutParams {
  kind: CacheEntryKind;
  payload: unknown;
  metadata?: Record<string, unknown>;
  aliasKey?: string | null;
  expectedTxHash?: string;
  expectedBlockNumber?: string | number | bigint;
  expectedAddress?: string;
  expectedBlockHash?: string;
}

export interface CacheEntry<T = unknown> {
  key: string;
  kind: CacheEntryKind;
  content_sha256: string;
  stored_at: number;
  byte_size: number;
  historical_cached: true;
  implies_current_head: false;
  metadata: Record<string, unknown>;
  payload: T;
}

export interface CacheStats {
  schema_version: string;
  entry_count: number;
  max_entries: number;
  total_bytes: number;
  max_bytes: number;
  utilization_ratio: number;
  trust_anchor_genesis_sha256: string;
  hits: number;
  misses: number;
  sets: number;
  deduped: number;
  evictions: number;
  corrupt_rejections: number;
  incompatible_rejections: number;
  invalid_proof_rejections: number;
  expired_evictions: number;
}

export interface CacheSnapshot {
  schema_version: string;
  checksum_sha256: string;
  data: {
    schema_version: string;
    protocol: string;
    trust_anchor_genesis_sha256: string;
    trust_anchor_pk_sha256: string;
    exported_at_iso: string;
    entries: Array<Record<string, unknown>>;
  };
}

export class ProofCache {
  constructor(options?: ProofCacheOptions);
  put(params: CachePutParams): Promise<{ key: string; deduplicated: boolean; content_sha256: string }>;
  get<T = unknown>(key: string): CacheEntry<T> | null;
  getByAlias<T = unknown>(kind: CacheEntryKind, aliasKey: string): CacheEntry<T> | null;
  stats(): CacheStats;
  exportSnapshot(): CacheSnapshot;
  importSnapshot(snapshot: CacheSnapshot): Promise<{ imported: number; total_entries: number }>;
  saveToFile(filePath: string): void;
  loadFromFile(filePath: string): Promise<{ imported: number; total_entries: number }>;
  clear(): void;
}

export interface IndexedFinalityRecord {
  execution_block_number: string;
  execution_block_hash: string;
  finalized_beacon_root: string;
  finalized_beacon_height: string;
  protocol: string;
  trust_anchor_genesis_sha256: string;
  trust_anchor_pk_sha256: string;
  finality_bundle: WitnessProofBundle;
  indexed_at_iso: string | null;
  unverified_carrier_provenance: Record<string, unknown> | null;
  historical_record: true;
  implies_current_head: false;
}

export interface IndexedTxLocation {
  tx_hash: string;
  tx_index: number | null;
  tx_block_number: string | null;
  tx_block_hash: string | null;
  finalized_block_number: string | null;
  finalized_block_hash: string | null;
  finality_mode: string | null;
  ancestry_length: number | null;
  execution_succeeded: boolean | null;
  location_ref: string | null;
  tx_evidence: TransactionEvidencePackage | null;
  verified_location: boolean;
  trust_status: 'verified' | 'pending_async_reverification' | 'untrusted_hint';
  indexed_at_iso: string | null;
  historical_record: true;
  implies_current_head: false;
}

export interface ProofIndexerOptions {
  filePath?: string | null;
  maxRecords?: number;
  maxTxLocations?: number;
  maxConflicts?: number;
  maxDbBytes?: number;
}

export interface IndexCoverageReport {
  schema_version: string;
  retention_policy: string;
  authenticated_indexed_ranges: Array<{ from: string; to: string; count: number }>;
  gaps: Array<{ from: string; to: string; missing_blocks: string }>;
  scanned_carrier_ranges: Array<Record<string, unknown>>;
  newest_verified_checkpoint: {
    execution_block_number: string;
    execution_block_hash: string;
    finalized_beacon_height: string;
    finalized_beacon_root: string;
    historical_record: true;
    implies_current_head: false;
  } | null;
  historical_proof_availability: {
    verified_block_count: number;
    verified_tx_evidence_count: number;
    pending_reverification_count: number;
    untrusted_hint_count: number;
    evicted_blocks_count: number;
    evicted_tx_locations_count: number;
    missing_proof_implies_unfinalized: false;
    note: string;
  };
  historical_only: true;
  implies_current_head: false;
}

export interface IndexStats {
  schema_version: string;
  retention_policy: string;
  indexed_blocks: number;
  max_records: number;
  indexed_transactions: number;
  conflicts_count: number;
  max_conflicts: number;
  max_db_bytes: number;
  evicted_blocks_count: number;
  evicted_tx_locations_count: number;
  cursor: {
    last_indexed_beacon_height: string | null;
    last_indexed_el_block: string | null;
    last_updated_iso: string | null;
  };
  disk_bytes: number;
  trust_anchor_genesis_sha256: string;
  coverage: IndexCoverageReport;
}

export interface IndexSearchResult {
  blocks: IndexedFinalityRecord[];
  transactions: IndexedTxLocation[];
  conflicts: number;
  conflict_records: Array<Record<string, unknown>>;
}

export class ProofIndexer {
  filePath: string | null;
  constructor(options?: ProofIndexerOptions);
  save(): boolean;
  load(): boolean;
  revalidateTransactionLocations(): Promise<{ verified: number; untrusted_hints: number }>;
  indexFinalityBundle(
    bundle: WitnessProofBundle,
    options?: { unverifiedProvenance?: Record<string, unknown> | null; persist?: boolean },
  ): { status: 'indexed' | 'duplicate'; execution_block_number: string; record: IndexedFinalityRecord };
  indexTransactionEvidence(
    pkg: TransactionEvidencePackage,
    options?: { expectedTxHash?: string | null; locationRef?: string | null; persistEvidence?: boolean; persist?: boolean },
  ): Promise<{
    status: 'indexed' | 'tx_location_indexed';
    tx_location: IndexedTxLocation;
    finality_record: IndexedFinalityRecord;
  }>;
  indexHistoricalRange(params: {
    beaconUrl: string;
    fromSlot: string | number | bigint;
    toSlot: string | number | bigint;
    maxSlots?: number;
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    maxResponseBytes?: number;
    signal?: AbortSignal | null;
    onProgress?: ((summary: Record<string, unknown>) => void) | null;
    persist?: boolean;
  }): Promise<{
    from_slot: string;
    to_slot: string;
    scanned: number;
    indexed: number;
    duplicates: number;
    skipped: number;
    conflicts: number;
    cancelled: boolean;
    last_processed_slot: string | null;
  }>;
  findByExecutionBlockNumber(num: string | number | bigint): IndexedFinalityRecord | null;
  findByExecutionBlockHash(hash: string): IndexedFinalityRecord | null;
  findByBeaconRoot(root: string): IndexedFinalityRecord | null;
  findByTransactionHash(txHash: string): IndexedTxLocation | null;
  findCoveringFinality(
    targetBlockNum: string | number | bigint,
    maxAncestryLength?: number,
  ): { mode: 'direct' | 'descendant_ancestry'; distance: number; record: IndexedFinalityRecord } | null;
  search(options?: { query?: string; limit?: number }): IndexSearchResult;
  getLatestRecord(): IndexedFinalityRecord | null;
  getCoverage(): IndexCoverageReport;
  stats(): IndexStats;
}

export interface DiscoverTransactionOptions {
  txHash: string;
  rpcUrl?: string | null;
  beaconUrl?: string | null;
  cache?: ProofCache | null;
  indexer?: ProofIndexer | null;
  carrierBlockId?: string | null;
  expectedBlockNumber?: string | number | bigint;
  maxAncestryLength?: number;
  maxCarrierScan?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxRetries?: number;
  maxResponseBytes?: number;
  signal?: AbortSignal | null;
}

export interface DiscoveryResult {
  status: DiscoveryStatus;
  valid: boolean;
  source: string | null;
  historical_cached: boolean;
  implies_current_head: false;
  index_status?: string;
  tx_hash: string;
  finality_mode?: 'direct' | 'descendant_ancestry' | 'invalid' | null;
  ancestry_length?: number;
  target_block_number?: string;
  latest_finalized_el_block?: string;
  package: TransactionEvidencePackage | null;
  verification: TransactionVerificationResult | null;
  errors?: string[];
  trace: string[];
  reason?: string;
  elapsed_ms: number;
}

export interface BatchItem {
  id?: string;
  kind: BatchItemKind;
  evidence: unknown;
  options?: { requireExecutionBinding?: boolean };
  expectedExecutionBlockHash?: string;
  expectedExecutionBlockNumber?: string | number | bigint;
  expectedTxHash?: string;
  expectedBlockNumber?: string | number | bigint;
  expectedAddress?: string;
  expectedBlockHash?: string;
  expectedStorageSlots?: Record<string, string | number | bigint>;
}

export interface VerifyBatchOptions {
  concurrency?: number;
  maxBatchSize?: number;
  itemTimeoutMs?: number;
  signal?: AbortSignal | null;
  useWorkerThreads?: boolean;
}

export interface BatchItemResult {
  index: number;
  id: string;
  kind: BatchItemKind | 'unknown';
  valid: boolean;
  status: string;
  elapsed_ms: number;
  errors: string[];
  result: VerificationResult | TransactionVerificationResult | StateProofVerificationResult | null;
}

export interface BatchVerificationResult {
  total: number;
  passed: number;
  failed: number;
  all_valid: boolean;
  cancelled: boolean;
  execution_mode: 'worker_threads' | 'cooperative_async';
  concurrency_used: number;
  elapsed_ms: number;
  results: BatchItemResult[];
}

export interface ProofGatewayOptions {
  host?: string;
  port?: number;
  allowNonLoopback?: boolean;
  rpcUrl?: string | null;
  beaconUrl?: string | null;
  apiKey?: string | null;
  fetchImpl?: typeof fetch;
  maxBodyBytes?: number;
  maxConcurrent?: number;
  maxQueue?: number;
  maxBatchSize?: number;
  maxBatchConcurrency?: number;
  maxAncestryLength?: number;
  maxCarrierScan?: number;
  rateLimitPerMin?: number;
  requestTimeoutMs?: number;
  logger?: (entry: Record<string, unknown>) => void;
  silent?: boolean;
  indexer?: ProofIndexer;
  indexerPath?: string | null;
  cache?: ProofCache;
  cacheOptions?: ProofCacheOptions;
  allowedOrigins?: string[];
}

export interface ProofGatewayHandle {
  server: Server<typeof IncomingMessage>;
  indexer: ProofIndexer;
  cache: ProofCache;
  getMetrics(): Record<string, unknown>;
  listen(listenPort?: number, listenHost?: string): Promise<{ host: string; port: number; url: string }>;
  close(): Promise<void>;
}

export interface WitnessGatewayClientOptions {
  apiKey?: string | null;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  independentVerify?: boolean;
}

export class WitnessGatewayClient {
  baseUrl: string;
  apiKey: string | null;
  independentVerify: boolean;
  constructor(baseUrl: string, options?: WitnessGatewayClientOptions);
  health(): Promise<{ status: string; version: string; uptime_seconds: number }>;
  ready(): Promise<{
    ready: boolean;
    offline_ready: boolean;
    mode: string;
    upstreams_configured: { execution_rpc: boolean; casimir_api: boolean };
    upstreams_reachable: { execution_rpc: boolean | null; casimir_api: boolean | null };
    network_identity_verified: { execution_chain_id: string | null; matches_qms_testnet2: boolean | null };
    trust_anchor_genesis_sha256: string;
  }>;
  metrics(): Promise<Record<string, unknown>>;
  indexCoverage(): Promise<IndexCoverageReport>;
  searchIndex(query?: string, limit?: number): Promise<IndexSearchResult & { historical_only: true; implies_current_head: false }>;
  cacheStats(): Promise<CacheStats>;
  latestCheckpoint(): Promise<Record<string, unknown>>;
  getTx(txHash: string, options?: { expectedBlockNumber?: string | number | bigint; signal?: AbortSignal | null }): Promise<Record<string, unknown>>;
  discoverTx(
    txHash: string,
    options?: {
      carrierBlockId?: string | null;
      expectedBlockNumber?: string | number | bigint;
      maxAncestryLength?: number;
      maxCarrierScan?: number;
    },
  ): Promise<Record<string, unknown>>;
  verifyTx(
    evidence: TransactionEvidencePackage,
    expectedTxHash: string,
    options?: { expectedBlockNumber?: string | number | bigint },
  ): Promise<TransactionVerificationResult>;
  verifyFinality(bundle: WitnessProofBundle, options?: VerifyOptions): Promise<VerificationResult>;
  verifyState(evidence: StateProofPackage, options?: VerifyStateProofOptions): Promise<StateProofVerificationResult>;
  batchVerify(items: BatchItem[], options?: VerifyBatchOptions): Promise<Record<string, unknown>>;
  exportPack(evidence: TransactionEvidencePackage, expectedTxHash?: string | null): Promise<BuilderEvidencePack>;
}

export function verifyProofBundle(bundle: WitnessProofBundle | string, options?: VerifyOptions): VerificationResult;
export function verifyExecutionBlockFinality(
  bundle: WitnessProofBundle | string,
  expectedExecutionBlockHash: string,
  expectedExecutionBlockNumber?: string | number | bigint,
): VerificationResult;
export function validateGenesisBytes(genesisBytes: Uint8Array): {
  valid: boolean;
  genesis_size_bytes: number;
  genesis_sha256: string;
  finalizer_public_key_sha256?: string;
  error: string | null;
};
export function extractProofBundleFromCasimir(params: {
  beaconUrl: string;
  carrierBlockId?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxRetries?: number;
  maxResponseBytes?: number;
  signal?: AbortSignal | null;
}): Promise<WitnessProofBundle>;

export function verifyEvmHeader(
  header: Record<string, unknown>,
  expectations?: {
    expectedBlockHash?: string;
    expectedBlockNumber?: string | number | bigint;
    expectedParentHash?: string;
  },
): EvmHeaderVerificationResult;
export function encodeEvmHeaderRlp(header: Record<string, unknown>): Uint8Array;
export function normalizeEvmHeader(header: Record<string, unknown>): QmsEvmHeader;
export function quantityToDecimalString(val: unknown, fieldName?: string): string;

export function buildCheckpoint(finalityBundle: WitnessProofBundle): WitnessCheckpoint;
export function verifyCheckpoint(checkpoint: WitnessCheckpoint): CheckpointVerificationResult;

export function verifyHeaderAncestry(params: {
  targetBlockHash: string;
  targetBlockNumber: string | number | bigint;
  finalizedBlockHash: string;
  finalizedBlockNumber: string | number | bigint;
  descendantHeaders?: Record<string, unknown>[];
  maxLength?: number;
}): { valid: boolean; mode: string; chain_length: number; errors: string[] };

export function verifyTransactionEvidence(
  input: TransactionEvidencePackage | string,
  options?: {
    expectedTxHash?: string;
    expectedBlockNumber?: string | number | bigint;
    requireExpectedTxHash?: boolean;
    maxAncestryLength?: number;
  },
): Promise<TransactionVerificationResult>;
export function verifyTransactionFinalityStrict(
  input: TransactionEvidencePackage | string,
  expectedTxHash: string,
  options?: {
    expectedBlockNumber?: string | number | bigint;
    maxAncestryLength?: number;
  },
): Promise<TransactionVerificationResult>;

export function buildTransactionEvidencePackage(params: {
  txHash: string;
  block: Record<string, unknown>;
  receipts: Record<string, unknown>[];
  finalityBundle: WitnessProofBundle;
  descendantHeaders?: Record<string, unknown>[];
  includeCheckpoint?: boolean;
  provenance?: Record<string, unknown>;
}): Promise<{ package: TransactionEvidencePackage; verification: TransactionVerificationResult }>;

export function collectTransactionEvidence(params: {
  txHash: string;
  rpcUrl: string;
  beaconUrl: string;
  carrierBlockId?: string;
  maxAncestryLength?: number;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxRetries?: number;
  maxResponseBytes?: number;
}): Promise<{ package: TransactionEvidencePackage; verification: TransactionVerificationResult }>;

export function createRpcClient(
  rpcUrl: string,
  options?: {
    fetchImpl?: typeof fetch;
    timeoutMs?: number;
    maxRetries?: number;
    maxResponseBytes?: number;
    signal?: AbortSignal | null;
  },
): { sanitizedUrl: string; call(method: string, params?: unknown[]): Promise<unknown> };

export function sanitizeEndpointUrl(rawUrl: string): string;
export function sanitizeCarrierBlockId(value: unknown): string;
export function sanitizeEvmHeader(header: QmsEvmHeader): QmsEvmHeader;
export function sanitizeProvenance(input: unknown): Record<string, unknown> | null;
export function sanitizeFinalityBundle(bundle: WitnessProofBundle): WitnessProofBundle;
export function sanitizeCheckpoint(checkpoint: WitnessCheckpoint): WitnessCheckpoint;
export function sanitizeTransactionEvidencePackage(pkg: TransactionEvidencePackage): TransactionEvidencePackage;
export function sanitizeStateProofPackage(pkg: StateProofPackage): StateProofPackage;
export function assertSafeRelativePath(relPath: string): string;
export function generateBuilderEvidencePack(
  txEvidencePkg: TransactionEvidencePackage,
  expectedTxHash?: string | null,
): Promise<BuilderEvidencePack>;

export function computeCacheKey(params: {
  kind: CacheEntryKind;
  payload: unknown;
  protocol?: string;
  genesisSha256?: string;
  pkSha256?: string;
}): string;

export function discoverTransactionProof(options: DiscoverTransactionOptions): Promise<DiscoveryResult>;
export function verifyStateProofPackage(
  input: StateProofPackage | string,
  options?: VerifyStateProofOptions,
): Promise<StateProofVerificationResult>;
export function verifyStateProofStrict(
  input: StateProofPackage | string,
  options: VerifyStateProofOptions & { expectedAddress: string },
): Promise<StateProofVerificationResult>;
export function collectStateProofPackage(params: {
  address: string;
  storageKeys?: string[];
  includeBytecode?: boolean;
  rpcUrl: string;
  beaconUrl: string;
  carrierBlockId?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  maxRetries?: number;
  maxResponseBytes?: number;
}): Promise<{ package: StateProofPackage; verification: StateProofVerificationResult }>;
export function buildSyntheticStateProofFixture(params: {
  address: string;
  nonce?: bigint | number;
  balance?: bigint | number;
  storageEntries?: Record<string, string | number | bigint>;
  bytecodeHex?: string;
  absent?: boolean;
  baseHeader: Record<string, unknown>;
  finalityBundle: WitnessProofBundle;
  ancestryHeaders?: Record<string, unknown>[];
}): Promise<StateProofPackage>;

export function verifyBatch(items: BatchItem[], options?: VerifyBatchOptions): Promise<BatchVerificationResult>;
export function createProofGateway(options?: ProofGatewayOptions): ProofGatewayHandle;

export function parseCanonicalUint64(value: unknown, fieldName?: string): bigint;
export function hexToBytesStrict(hex: string, expectedLen: number, fieldName?: string): Uint8Array;
export function bytesToHex(bytes: Uint8Array): string;

// v0.4.0-rc.5 State Evidence Pack, Equivocation Evidence & Official Payment Verification SDK
export const STATE_EVIDENCE_PACK_VERSION: string;
export interface StateEvidencePack {
  pack_version: string;
  address: string;
  block_number: string;
  status: StateVerificationStatus;
  verification_scope: 'account_only' | 'account_and_storage' | 'account_and_bytecode' | 'complete_requested_state';
  valid: boolean;
  historical_only: true;
  implies_current_head: false;
  files: Record<string, string>;
}
export function generateStateEvidencePack(
  stateProofPkg: StateProofPackage,
  options?: VerifyStateProofOptions,
): Promise<StateEvidencePack>;

export const EQUIVOCATION_EVIDENCE_VERSION: string;
export const EQUIVOCATION_STORE_SCHEMA: string;
export interface EquivocationEvidence {
  evidence_version: string;
  synthetic: boolean;
  incident_class: 'finalizer_equivocation';
  network: string;
  chain_id: number;
  protocol: string;
  trust_model: string;
  domain: {
    context_type: number;
    fork_version: string;
    genesis_state_root: string;
    genesis_ssz_sha256: string;
  };
  trust_anchor_genesis_sha256: string;
  authorized_signer_pk_sha256: string;
  finalized_height: string;
  root_a: string;
  root_b: string;
  signature_a: string;
  signature_b: string;
  bundle_a_sha256: string;
  bundle_b_sha256: string;
  bundle_a: WitnessProofBundle;
  bundle_b: WitnessProofBundle;
  evidence_sha256: string;
}
export function detectEquivocation(
  bundleA: WitnessProofBundle,
  bundleB: WitnessProofBundle,
): {
  equivocation_detected: boolean;
  classification: string;
  errors: string[];
  evidence: EquivocationEvidence | null;
};
export function verifyEquivocationEvidence(input: EquivocationEvidence | string): {
  valid: boolean;
  genuine_qms_incident: boolean;
  classification: string;
  finalized_height?: string;
  root_a?: string;
  root_b?: string;
  authorized_signer_pk_sha256?: string;
  trust_anchor_genesis_sha256?: string;
  evidence_sha256: string | null;
  errors: string[];
};
export function verifySyntheticEquivocationFixture(input: Record<string, unknown> | string): {
  valid: boolean;
  synthetic: boolean;
  genuine_qms_incident: false;
  incident_scope: string;
  finalized_height?: string | null;
  root_a?: string | null;
  root_b?: string | null;
  evidence_sha256?: string | null;
  errors: string[];
};
export class EquivocationStore {
  filePath: string | null;
  maxRecords: number;
  maxBytes: number;
  constructor(options?: { filePath?: string | null; maxRecords?: number; maxBytes?: number });
  save(): boolean;
  load(): boolean;
  put(
    evidence: EquivocationEvidence,
    options?: { persist?: boolean },
  ): { stored: boolean; duplicate: boolean; evidence_sha256: string };
  get(evidenceSha256: string): EquivocationEvidence | null;
  list(): EquivocationEvidence[];
}

export const PAYMENT_SDK_VERSION: string;
export const ERC20_TRANSFER_TOPIC0: string;
export const PAYMENT_REPLAY_STORE_SCHEMA: string;
export interface Erc20TransferPolicy {
  expectedNetwork: string;
  expectedChainId: number;
  expectedTxHash: string;
  expectedBlockNumber?: string | number | bigint;
  expectedPaymentId: string;
  expectedAssetContract: string;
  expectedRecipient: string;
  expectedAmountUnits: string | bigint;
  amountMatchMode?: 'exact' | 'at_least';
  expectedSender?: string | null;
  expectedLogPosition?: number | null;
  minFinalizedHeight?: string | number | bigint | null;
}
export interface Erc20PolicyResult {
  policy_authorized: boolean;
  reasons: string[];
  payment_id: string | null;
  payment_identity: string | null;
  receipt_local_log_index: number | null;
  asset_contract: string | null;
  sender: string | null;
  recipient: string | null;
  amount_base_units: string | null;
  amount_match_mode: 'exact' | 'at_least' | null;
  event_scope: 'authenticated_receipt_log_only';
  balance_change_verified: false;
  evm_execution_reverified: false;
}
export function computePaymentIdentity(params: {
  genesisSha256?: string;
  chainId?: number;
  txHash: string;
  receiptLocalLogIndex: number;
}): string;
export function addressToCanonicalTopic(address: string): string;
export function evaluateErc20TransferPolicy(params: {
  verification: TransactionVerificationResult;
  policy: Erc20TransferPolicy;
}): Erc20PolicyResult;
export class FilePaymentReplayStore {
  filePath: string;
  lockPath: string;
  maxEntries: number;
  constructor(options: { filePath: string; maxEntries?: number });
  register(record: {
    payment_identity: string;
    payment_id: string;
    tx_hash: string;
    receipt_local_log_index: number;
    asset_contract: string;
    recipient: string;
    amount_base_units: string;
    block_number: string;
  }): Promise<{
    registered: boolean;
    idempotent_duplicate: boolean;
    conflict: boolean;
    authorize_credit: boolean;
    code: WitnessErrorCode | null;
    reason: string | null;
    entry?: Record<string, unknown>;
  }>;
  count(): number;
}
export function verifyAndRegisterErc20Payment(params: {
  evidence: TransactionEvidencePackage | string;
  policy: Erc20TransferPolicy;
  replayStore: FilePaymentReplayStore;
}): Promise<{
  stage: 'cryptographic_verification' | 'policy_evaluation' | 'durable_registration';
  cryptographic_valid: boolean;
  policy_authorized: boolean;
  registered: boolean;
  idempotent_duplicate: boolean;
  conflict: boolean;
  authorize_credit: boolean;
  payment_id?: string | null;
  payment_identity?: string | null;
  receipt_local_log_index?: number | null;
  amount_base_units?: string | null;
  amount_match_mode?: 'exact' | 'at_least' | null;
  reasons: string[];
  code?: WitnessErrorCode | null;
  balance_change_verified: false;
  evm_execution_reverified?: false;
  external_accounting_note: string;
  policy_result?: Erc20PolicyResult;
  verification: TransactionVerificationResult;
}>;
