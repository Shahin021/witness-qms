# Witness v0.4.0-rc.2 Benchmarks

Measured locally on `win32/x64` (`13th Gen Intel Core i9-13900K`, `32` cores, `31.81 GiB` RAM, Node `v24.18.0`).
Repeated fixtures are used for verifier micro-benchmarking; verifier throughput is **not** blockchain TPS.

## Package Sizes
| Artifact | Bytes |
|---|---:|
| Finality bundle (`1724 → 1721`) | `10,071` |
| Tx + receipt evidence (`#186` direct) | `52,534` |
| Tx + receipt evidence (`#186` ancestry via `#187`) | `54,122` |
| Synthetic EIP-1186 state proof | `13,019` |
| Index snapshot (`2` blocks, `1` tx) | `75,533` |

## Single Verification Latency
| Operation | Runs | p50 | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| Hybrid finality (`1724 → 1721`) | 50 | `1.36 ms` | `2.78 ms` | `1.14 ms` | `17.07 ms` |
| Tx + receipt (`#186` direct) | 20 | `3.67 ms` | `6.72 ms` | `3.31 ms` | `6.72 ms` |
| State proof (synthetic EIP-1186) | 20 | `1.46 ms` | `2.25 ms` | `1.35 ms` | `2.25 ms` |

## Batch Verification: Cooperative Async vs CPU Worker Threads (`concurrency: 4`)
| Batch | Execution Mode | Elapsed | Passed |
|---|---|---:|---:|
| `n = 1` | `cooperative_async` | `1.55 ms` | 1/1 |
| `n = 10` | `cooperative_async` | `12.10 ms` | 10/10 |
| `n = 100` | `cooperative_async` | `115.13 ms` | 100/100 |
| `n = 100` | `worker_threads` | `199.16 ms` | 100/100 |

Note: For ~100 tiny ~1.3 ms finality proofs, Node.js worker thread startup overhead outweighs parallelism; `worker_threads` is advantageous for heavier batches or keeping the gateway event loop responsive.

## Cache Cold vs Warm
- **Cold verify + store (cryptographically verified on admission):** `5.57 ms`
- **Warm SHA-256-verified hit (50 runs):** p50 `0.05 ms`, p95 `0.06 ms`
- **Peak RSS:** `193.62 MiB` (includes 4 spawned worker threads during `worker_threads_100`)
