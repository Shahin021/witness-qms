import {
  FilePaymentReplayStore,
  ProofCache,
  ProofIndexer,
  WITNESS_ERROR_CODES,
  WitnessError,
  WitnessGatewayClient,
  buildSyntheticStateProofFixture,
  computeCacheKey,
  createProofGateway,
  detectEquivocation,
  discoverTransactionProof,
  evaluateErc20TransferPolicy,
  generateStateEvidencePack,
  verifyAndRegisterErc20Payment,
  verifyBatch,
  verifyEquivocationEvidence,
  verifyExecutionBlockFinality,
  verifyProofBundle,
  verifyStateProofPackage,
  verifyStateProofStrict,
  verifyTransactionEvidence,
  verifyTransactionFinalityStrict,
  type BatchItem,
  type BatchVerificationResult,
  type DiscoveryResult,
  type Erc20TransferPolicy,
  type IndexCoverageReport,
  type StateProofPackage,
  type StateProofVerificationResult,
  type TransactionEvidencePackage,
  type TransactionVerificationResult,
  type VerificationResult,
  type WitnessProofBundle,
} from '../src/index.js';

export async function consumerSmokeTest(
  bundle: WitnessProofBundle,
  txPkg: TransactionEvidencePackage,
  statePkg: StateProofPackage,
  replayFile: string,
): Promise<{
  fin: VerificationResult;
  execFin: VerificationResult;
  tx: TransactionVerificationResult;
  txStrict: TransactionVerificationResult;
  disc: DiscoveryResult;
  batch: BatchVerificationResult;
  coverage: IndexCoverageReport;
  errCode: string;
}> {
  const err = new WitnessError(WITNESS_ERROR_CODES.INVALID_INPUT, 'bad input', null, 400);
  const fin = verifyProofBundle(bundle, { requireExecutionBinding: true });
  const execFin = verifyExecutionBlockFinality(bundle, '0x' + '00'.repeat(32), '1721');
  const tx = await verifyTransactionEvidence(txPkg, { expectedTxHash: txPkg.tx_hash, expectedBlockNumber: '186' });
  const txStrict = await verifyTransactionFinalityStrict(txPkg, txPkg.tx_hash, { expectedBlockNumber: '186' });

  const cache = new ProofCache({ maxEntries: 10 });
  const key = computeCacheKey({ kind: 'finality', payload: bundle });
  await cache.put({ kind: 'finality', payload: bundle });
  const _hit = cache.get<WitnessProofBundle>(key);
  void _hit;

  const idx = new ProofIndexer();
  await idx.indexTransactionEvidence(txPkg, { persist: false });
  await idx.revalidateTransactionLocations();
  const coverage = idx.getCoverage();

  const disc = await discoverTransactionProof({ txHash: txPkg.tx_hash, cache, indexer: idx });
  const items: BatchItem[] = [{ id: 'f1', kind: 'finality', evidence: bundle, expectedExecutionBlockNumber: '1721' }];
  const batch = await verifyBatch(items, { concurrency: 2, useWorkerThreads: false });

  const stateFixture = await buildSyntheticStateProofFixture({
    address: '0x2222222222222222222222222222222222222222',
    baseHeader: txPkg.evm_header as unknown as Record<string, unknown>,
    finalityBundle: bundle,
  });
  const _stateRes: StateProofVerificationResult = await verifyStateProofPackage(stateFixture, {
    expectedAddress: '0x2222222222222222222222222222222222222222',
    requireBytecode: false,
    minFinalizedHeight: '100',
  });
  void _stateRes;
  const _strictState = await verifyStateProofStrict(statePkg, {
    expectedAddress: statePkg.account_proof.address,
    expectedBlockNumber: '5468',
    requireBytecode: true,
  });
  void _strictState;
  const _statePack = await generateStateEvidencePack(statePkg, { expectedAddress: statePkg.account_proof.address });
  void _statePack;

  const eq = detectEquivocation(bundle, bundle);
  if (eq.evidence) {
    verifyEquivocationEvidence(eq.evidence);
  }

  const policy: Erc20TransferPolicy = {
    expectedNetwork: 'qms-testnet-2',
    expectedChainId: 19480,
    expectedTxHash: txPkg.tx_hash,
    expectedPaymentId: 'inv-1',
    expectedAssetContract: '0x000000000000000000000000000000000000dEaD',
    expectedRecipient: '0x1111111111111111111111111111111111111111',
    expectedAmountUnits: '100',
  };
  evaluateErc20TransferPolicy({ verification: txStrict, policy });
  const replayStore = new FilePaymentReplayStore({ filePath: replayFile });
  await verifyAndRegisterErc20Payment({ evidence: txPkg, policy, replayStore });

  const gw = createProofGateway({ host: '127.0.0.1', allowedOrigins: ['http://127.0.0.1:4173'], silent: true });
  void gw;
  const client = new WitnessGatewayClient('http://127.0.0.1:8787', { independentVerify: true });
  void client;

  return { fin, execFin, tx, txStrict, disc, batch, coverage, errCode: err.code };
}
