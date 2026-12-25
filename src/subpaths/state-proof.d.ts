export {
  EMPTY_CODE_HASH,
  MAX_STATE_PROOF_BYTES,
  STATE_PROOF_VERSION,
  buildSyntheticStateProofFixture,
  collectStateProofPackage,
  verifyStateProofPackage,
  verifyStateProofStrict,
} from '../index.js';
export type {
  StateProofPackage,
  StateProofVerificationResult,
  VerifyStateProofOptions,
  VerifiedAccountState,
  VerifiedStorageSlot,
  StorageProofItem,
} from '../index.js';
