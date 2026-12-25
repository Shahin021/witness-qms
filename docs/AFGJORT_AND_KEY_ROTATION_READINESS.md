# Afgjort BFT and Key Rotation Readiness (`v0.4.0-rc.4`)

## Status: Fail-Closed Unsupported (No Speculative Verifier Implemented)

Witness `v0.4.0-rc.4` preserves the pinned QMS Testnet 2 (`bundle-2`) trust anchor and keeps both `qms-afgjort-bft` and `key_rotation` **explicitly rejected fail-closed** (`unsupported_protocol` / `unsupported_key_rotation`).

No generic BFT verifier has been implemented or relabelled as QMS Afgjort.

## Verified Official Sources Checked (2026-12-23)

| Source | Verified Finding |
|---|---|
| `https://docs.qms.finance/overview/how-qms-works-at-a-glance/` | Describes the four layers (network, PoUW consensus, finality, EVM execution). States the finality layer launches with a known, permissioned finalizer set without staking using hybrid **ML-DSA-44 + Ed25519** signatures, and opens to stake-based finalizers as the network matures. |
| `https://docs.qms.finance/overview/releases/` | Lists **QMS v1** as live on Testnet (PoUW random problems, PQ finality layer, EVM execution, blobs deactivated). **QMS v2** focuses on the useful-work marketplace. No Afgjort BFT wire specification or key-rotation release is published. |
| `https://docs.qms.finance/for-developers/evm-compatibility/` | Confirms `safe` and `finalized` tags both return the last finalized block, hard fork is Osaka from genesis (including Prague), legacy `0x0`, access-list `0x1`, EIP-1559 `0x2`, and EIP-7702 `0x4` are supported, and blob `0x3` is rejected with `-32003 transaction type not supported`. |
| `https://github.com/qmsfinance/qms-testnet` (`bundle-2`, commit `d50a8e66c9`) | Only public network-config repository alongside `qmsfinance/PoWFaucet`. Publishes `genesis.json`, `genesis.ssz` (`526,492` bytes, SHA-256 `a259d9f5...d778b1`), `config.yaml`, and container image tags (`casimir bb36afd9e7` / `v0.2.1`, `reth 868b200a11` / `v2.11.0-qms.1`). Neither client source code nor Afgjort BFT specs are publicly released in the org. |
| Local `genesis.ssz` & Casimir `v0.2.1` (`bb36afd9e7`) | Active live finality is `qms-cft-hybrid`: single authorized 1,344-byte composite key (`ML-DSA-44` 1,312 bytes + `Ed25519` 32 bytes) at offset `524,468`, SHA-256 `8d9ce711...1cbc`, signing `CompositeAlgorithmSignatures2025 || COMPSIG-MLDSA44-Ed25519-SHA512 || len(ctx) || ctx || SHA-512(ssz_root(FinalizedRoot))`. |

## Current Testnet 2 Trust Anchor (Unchanged)

- **Network / Chain ID:** `qms-testnet-2` / `19480` (`0x4c18`)
- **Bundle Tag:** `bundle-2`
- **Genesis SSZ SHA-256:** `a259d9f51f788811e97a52eec7a5d08c2c7dbb172d9c0bffb2d6109cbfd778b1`
- **EL Genesis Hash:** `0xd6cc3645464c52b28689279443579352b41211474f0ed14b1fb9115b341cc8dc`
- **Finalizer Public Key SHA-256:** `8d9ce71167ab1ab73e271db8e99945923b309e9f13532ff4698054c61a0f1cbc`
- **Trust Model:** `cft_single_authorized_finalizer` (NOT Byzantine-fault-tolerant quorum finality)

## Exact Specifications Required from QMS Team Before Implementing Afgjort or Key Rotation

Witness can safely add a production `qms-afgjort-bft` adapter and key-rotation verifier **only after** the QMS team publishes:

1. **Authoritative wire formats (SSZ/RLP schemas):**
   - Exact container definitions and generalized indices (`gindex`) for validator-set registry, stake weights, finality votes/certificates, and rotation messages.
   - Exact REST API endpoints on Casimir exposing finality certificates and validator-set transitions.
2. **Signature & domain-separation rules:**
   - Exact composite signature label, `context_type` values, `fork_version` schedule, and whether multi-validator signatures are individually concatenated or aggregated.
   - Exact message digest signed during consensus finality vs validator-set/key rotation.
3. **Membership & quorum transition rules:**
   - Quorum threshold formula (e.g., `> 2/3` total active stake vs validator count), rounding, and minimum active weight.
   - Exact epoch/height activation boundary for key rotations and validator additions/exits.
   - Light-client bridge rule for verifying a transition from set `V_k` to `V_{k+1}` without trusting an RPC server (e.g., checkpoint sync root or signed transition certificate).
4. **Safety & equivocation rules:**
   - Handling of conflicting certificates at the same height/round, finality stalls, and emergency governance/operator key overrides.
5. **Official conformance vectors:**
   - Genuine or officially published positive vectors (single-epoch finality, multi-validator quorum certificate, and key/validator-set rotation transition).
   - Negative vectors (insufficient quorum weight, duplicate signer double-counting, wrong fork/epoch domain, expired/revoked key, mismatched component of hybrid signature).

## Current Enforcement in Witness

- `src/adapters/protocol-adapter.js`: `AfgjortBftPlaceholderAdapter` always returns `status: 'invalid'`, `error: 'unsupported_protocol'`.
- `src/adapters/qms-cft-hybrid.js`: rejects any `protocol !== 'qms-cft-hybrid'`, rejects any non-null `key_rotation` payload with `unsupported_key_rotation`, and rejects any caller attempt to substitute an unpinned `expectedPublicKey` / `authorizedPublicKey`.
