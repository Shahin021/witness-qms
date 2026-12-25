import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, constantTimeEqual, hexToBytesStrict } from './validation.js';

/**
 * Immutable, independently pinned QMS Testnet 2 (bundle-2) trust anchor.
 * Extracted from official genesis.ssz (SHA-256 verified against bundle-2 release)
 * and cross-verified against Casimir v0.2.1 (bb36afd9e7).
 *
 * SECURITY: Proof files can NEVER override this trust anchor.
 */
export const QMS_TESTNET2_GENESIS_FINALIZER_PK =
  '0x547a602c2f4f3f57677dbb833f6725fc103b88724ca7cefa7efe98c45ebb51f50c4e038b9e563c3bbf6e9a231f472c8ab6777d93ceb8ece31f62a08f34caabec0833cbbf7be1a34de70ee2efef5d199a77ee6a63b6d41b35d4864d9d0061b220c2c22e1b825f2c595003417b5b293e3ec74694beca091f0aa42ee3b92fb6a76e20f523a9611459e8af86b2a3cc999cdcd834f67c241ef63adadca72a9c7cbf5d5f38ea9a5284063326c2ddbc2318168c5207eedc02739937877c1d97396fe927aaf1375adf3c20a3f595a13b4a742632db184e906df00a8b4d1a6c8ecbb627dc433b9a0f09b8bbc20da1fccca7888e8d439fef6869e37285d836e041f76e32fd77b626beb26a7ed7f9b0fce203c7a045fa626b660e1da99211feffe5b254eaa80e581a50b9efcff285f641417905c4d29a49b0f3fd73c534b9b088b65f2eb703c9cb8421d5d04a921969386f4a81520846a020815f130f6b7aa4178614c84d3d4ad783142155d82b93cd40978097dc1d365f786faffae8ab2e8e75c5187a5b61bd16425c62b8cb3276f46f09c740a88af523461d00bbdf334d81cae369101961d5426e9b97b9926ec99be3de84bd1a2f072308e8a05fd55f37d0eadc670cffbd68003febd1c9a681672d46279251b314cfe8d5240430236429c23921aafcb122ea92877813f558be998e7dfa9fbb3b1cb7f036c7ab777449212553444e580ce6a823e14d3657e3d4767806028b2722ca51d5e90cc9fdcde6f7d0af80a75347465ac346ddd8c9505fd19dc7d63f75759de43002dcd292d8e7c59a1a5365e83ac57d9897fdbba2d31bc89ac66df3e67d0ca3e3a1bdf349b7ecc778e43ad5e53cbcc62c2b56a02559cedade74c576243a35639b955f58222efae350020963a5eb72434c3f0a60824b51c90398d10b3cca08a82fbf131454ca45dba1b151b1e7572999589f5b41bc71efcbcf0467e3faab253bf54bafbb6c6d85c57bb47883b09fc685b368321d7589f4b6c81582a99372ab66c81f66451f91cdda1d4c5e2bf15b71079c1c027c11bf48208dc2c026d063ca92dfac6d4285f66f85a3b5243b9e9ba00dd23ce3f4467886c221dd7ea877a26ef511952129984f2cff78d79fa0263ad1a203704ef3455e8f74e1865004b98f2b4f25a60279e33abaced0376f8e3739df2088ee9b77aaf1a2f0e05ea5c01a52cab61524fb68fdf4c51324af53733984c4fb5b717d0c6b823796b37b686948eba274d9305eb7bafca7e1ebf57d738bab36029c0f8e7b08eb8b59f41608734d7af35011bdd0a7f7c5fcd43a3e28515488800f76f8f4fd836859664367d3a45635087b2d80db8438ba1c08d6f310ee7e22a13d2d656f2e5ead5f48071b181f41db5065590484a5782bc4533384a42a31fec0b266e67927931a0e5e7460626a9acf7bf3d66b39f2d3e720e180b7941ec48198b5416ffd79fb6768c727d4afa6c8d794731b2d1d01c10d5090d010d3674f908db7983e061acec5e14ead7f74f8703f086dff5a8e371c75ccb40c8eb692e882f4e9aa3a20c898fdc65979a71c739c752f25934268ce9fdb7cf81aa77cdae646cf60a244eb0589e07ce8acbf2ebba338dac704e45c963fbcab489df2c5afaab383b39f244164e50f499abea9f506f8c9f2afd2ea7b1d63926f2c136407ea6442b69ec9788b375adc54de9e703960d5baaf3dcf590dfc07c5e49f234b87492b978a1fecf649e7a3a3d0588c8915181dfb908399547900c8a791929e28f4aa56c738f26a1b6f39b8aa88bffe1ed1b1d0a30370cac4aece18a88c0f4344cb6490b2ace636f5b9042e2e6a252ab52e5919eb3e105ab5b0c5d21da5147aaedcfa1f0f9e2357d9ac0ea7f088ac97eb5bb5afa93741f2417e0f33cfb2e011405e3842e92f';

export const QMS_TESTNET2_TRUST_ANCHOR = Object.freeze({
  network: 'qms-testnet-2',
  chainId: 19480,
  bundleTag: 'bundle-2',
  contextTypeFinalization: 0,
  forkVersion: '0x00019480',
  genesisSszSizeBytes: 526492,
  genesisSszSha256: 'a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1',
  genesisStateRoot: '0x41916cc15361969ff60b5173c294e332cd5269a7523f946222f2e2e28b818a22',
  genesisBlockRoot: '0xe203e862980b88f562c27e3e218ce1673acf6edb8b641f2cef1f02b1de421fb3',
  elGenesisBlockHash: '0xd6cc3645464c52b28689279443579352b41211474f0ed14b1fb9115b341cc8dc',
  genesisFinalizerKeyOffset: 524468,
  finalizerPkLen: 1344,
  mldsa44PkLen: 1312,
  ed25519PkLen: 32,
  finalizerSigLen: 2484,
  mldsa44SigLen: 2420,
  ed25519SigLen: 64,
  finalizerPublicKey: QMS_TESTNET2_GENESIS_FINALIZER_PK,
  finalizerPublicKeySha256: '8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc',
  mldsa44PublicKeySha256: '604af71c2d0fbaad46e535f02b90630f62309e61fd76915005ac8dd20606c981',
  ed25519PublicKey: '0x2357d9ac0ea7f088ac97eb5bb5afa93741f2417e0f33cfb2e011405e3842e92f',
  compositePrefix: 'CompositeAlgorithmSignatures2025',
  compositeLabel: 'COMPSIG-MLDSA44-Ed25519-SHA512',
  trustModel: 'cft_single_authorized_finalizer',
});

// Self-verify pinned anchor hash at module load (fail closed if tampered)
const _pkBytes = hexToBytesStrict(QMS_TESTNET2_GENESIS_FINALIZER_PK, 1344, 'pinned.finalizerPublicKey');
const _pkSha = bytesToHex(sha256(_pkBytes)).slice(2);
if (_pkSha !== QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256) {
  throw new Error('Pinned QMS Testnet 2 finalizer public key SHA-256 integrity check failed');
}

/**
 * Validates raw genesis.ssz bytes against the pinned QMS Testnet 2 trust anchor
 * and extracts the verified authorized finalizer public key.
 */
export function validateGenesisBytes(genesisBytes) {
  if (!(genesisBytes instanceof Uint8Array)) {
    throw new Error('genesisBytes must be a Uint8Array');
  }
  const sizeOk = genesisBytes.length === QMS_TESTNET2_TRUST_ANCHOR.genesisSszSizeBytes;
  const genesisSha = bytesToHex(sha256(genesisBytes)).slice(2);
  const shaOk = genesisSha === QMS_TESTNET2_TRUST_ANCHOR.genesisSszSha256;
  if (!sizeOk || !shaOk) {
    return {
      valid: false,
      genesis_size_bytes: genesisBytes.length,
      genesis_sha256: genesisSha,
      error: !sizeOk ? 'genesis_size_mismatch' : 'genesis_sha256_mismatch',
    };
  }
  const off = QMS_TESTNET2_TRUST_ANCHOR.genesisFinalizerKeyOffset;
  const keySlice = genesisBytes.subarray(off, off + QMS_TESTNET2_TRUST_ANCHOR.finalizerPkLen);
  const keySha = bytesToHex(sha256(keySlice)).slice(2);
  const keyMatch = constantTimeEqual(keySlice, _pkBytes) && keySha === QMS_TESTNET2_TRUST_ANCHOR.finalizerPublicKeySha256;
  return {
    valid: keyMatch,
    genesis_size_bytes: genesisBytes.length,
    genesis_sha256: genesisSha,
    finalizer_public_key_sha256: keySha,
    error: keyMatch ? null : 'genesis_key_mismatch',
  };
}
