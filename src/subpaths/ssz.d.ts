export { SSZ_GINDEX, SSZ_LIMITS } from '../index.js';
export function buildExecutionInclusionProofs(params: Record<string, unknown>): Record<string, unknown>;
export function hashTreeRootBeaconBlockBody(body: Record<string, unknown>): Uint8Array;
export function hashTreeRootBeaconBlockHeader(header: Record<string, unknown>): { root: Uint8Array; leaves: Uint8Array[] };
export function hashTreeRootExecutionPayload(payload: Record<string, unknown>): Uint8Array;
export function hashTreeRootFinalizationMessage(msg: Record<string, unknown>): Uint8Array;
export function hashTreeRootFinalizedRoot(rootBytes: Uint8Array, height: bigint | string | number): Uint8Array;
export function hashTreeRootOptionalFinalizationMessage(msg: Record<string, unknown> | null): Uint8Array;
export function hashTreeRootTransactions(txs: unknown[]): Uint8Array;
export function hashTreeRootWithdrawals(withdrawals: unknown[]): Uint8Array;
export function verifyFixedMerkleBranch(
  leaf: Uint8Array,
  branch: string[],
  gindex: number,
  depth: number,
  root: Uint8Array,
): boolean;
