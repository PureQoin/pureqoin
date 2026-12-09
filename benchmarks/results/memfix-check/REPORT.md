# Benchmark report `memfix-check`

All validator processes ran on ONE machine (virtual nodes). WAN = application-layer emulation. Energy unmeasured.

## L1 (finalized payments)

| validators | RTT ms | loss % | offered TPS | finalized TPS | admitted/offered | p50 ms | p95 ms | p99 ms | block interval p50 ms | backlog slope tx/s | stable |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 32 | 0 | 0 | 500 | 13.08 | 49144/60000 | 3965 | 5692 | 5824 | 2332 | 117.56 | no |

## L2 (bilateral channels — CONDITIONAL updates, not L1 finality)

| channels | updates | aggregate updates/s | ack p50 ms | ack p95 ms | ack p99 ms |
|---:|---:|---:|---:|---:|---:|
| 1 | 200 | 1405.5 | 0.7 | 1.2 | 1.5 |
| 8 | 1600 | 9393.4 | 0.8 | 1.3 | 1.6 |
| 32 | 6400 | 13171.7 | 1.8 | 4.4 | 7.4 |
| 128 | 25600 | 13771.1 | 1.6 | 12.7 | 191.8 |
