# Third-Party Dependencies & Brand Asset Inventory (`v0.4.0-rc.11`)

> **Project License Status:** **Apache-2.0** (`"private": true` in `package.json` to prevent accidental npm publication). See [LICENSE](../LICENSE) and [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) for the complete license inventory including transitive and bundled dependencies.

## Runtime Dependencies (Exact Pinned Versions in `package.json`)

| Package | Version | Purpose in Witness | Notes |
|---|---|---|---|
| `@ethereumjs/common` | `10.2.0` | EVM chain/hardfork parameter handling | Pinned exact |
| `@ethereumjs/mpt` | `10.2.0` | Merkle Patricia Trie verification (tx/receipt/state) | Pinned exact |
| `@ethereumjs/rlp` | `10.2.0` | RLP encoding/decoding for headers, accounts, proofs | Pinned exact |
| `@ethereumjs/tx` | `10.2.0` | Typed transaction decoding (`0x0`/`0x1`/`0x2`/`0x4`) | Pinned exact |
| `@ethereumjs/util` | `10.2.0` | Byte/hex/address utilities | Explicitly pinned exact |
| `@noble/curves` | `2.5.2` | Ed25519 (`zip215: false`) and secp256k1 recovery | Pinned exact |
| `@noble/hashes` | `2.5.1` | SHA-256, SHA-512, Keccak-256 | Pinned exact |
| `@noble/post-quantum` | `0.8.1` | Pure external ML-DSA-44 (FIPS 204) verification | Pinned exact |

## Development Dependencies (Build & Typecheck Only)

| Package | Version | Purpose |
|---|---|---|
| `@types/node` | `22.15.3` | Node.js TypeScript type checking |
| `esbuild` | `0.25.0` | Deterministic browser bundle builds (`site/seal.js`, `web/dist/witness.js`) |
| `typescript` | `5.8.3` | Strict TypeScript declaration checking (`tsc --noEmit`) |

All transitive dependencies are pinned in `package-lock.json` (`lockfileVersion: 3`). Check individual upstream package licenses in `node_modules/<pkg>/LICENSE` before public redistribution or selecting an incompatible license.

## Visual Brand Marks (`home/marks/` -> `site/marks/`)

The homepage technology ribbon includes local static copies of the following marks (zero remote CDN fetches):

| File | Project / Brand | Attribution & Redistribution Review Needed |
|---|---|---|
| `qms.svg` | QMS Network | Confirm permission/trademark guidelines with QMS Network before public redistribution. |
| `ethereum.svg` | Ethereum | Review Ethereum Foundation brand/logo usage guidelines. |
| `ethjs.png` | EthereumJS | Review EthereumJS project attribution/trademark terms. |
| `nodedotjs.svg` | Node.js | Review OpenJS Foundation Node.js trademark policy. |
| `typescript.svg` | TypeScript | Review Microsoft TypeScript brand guidelines. |
| `reth.png` | Reth | Review Paradigm Reth brand/logo usage guidelines. |
| `docker.svg` | Docker | Review Docker brand guidelines for logo display. |

**Note:** No redistribution permission is fabricated or assumed here. The owner should verify trademark/attribution compliance before publishing the static demo site publicly.
