import { createBaseVerificationResult } from '../result.js';

/**
 * Modular protocol adapter contract for QMS finality verification.
 */
export class ProtocolAdapter {
  constructor(id) {
    this.id = id;
  }

  verify(_bundle, _options) {
    return createBaseVerificationResult(this.id, {
      errors: ['not_implemented'],
    });
  }
}

export class AfgjortBftPlaceholderAdapter extends ProtocolAdapter {
  constructor() {
    super('qms-afgjort-bft');
  }

  verify(_bundle, _options) {
    return createBaseVerificationResult(this.id, {
      error: 'unsupported_protocol',
      errors: ['unsupported_protocol'],
      message:
        'Afgjort BFT finality is not active on QMS Testnet 2 (bundle-2). Current live finality uses CFT single-finalizer hybrid signatures.',
    });
  }
}
