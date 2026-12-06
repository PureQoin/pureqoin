# Benchmark report `smoke`

All validator processes ran on ONE machine (virtual nodes). WAN = application-layer emulation. Energy unmeasured.

## L1 (finalized payments)

| validators | RTT ms | loss % | offered TPS | finalized TPS | admitted/offered | p50 ms | p95 ms | p99 ms | block interval p50 ms | backlog slope tx/s | stable |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 4 | 0 | 0 | 10 | 9.14 | 600/600 | 3518 | 4933 | 5106 | 3234 | 0.14 | no |
| 4 | 0 | 0 | 50 | 44.71 | 3000/3000 | 4867 | 6767 | 7249 | 4180 | 1.34 | no |

## L2 (bilateral channels — CONDITIONAL updates, not L1 finality)

| channels | updates | aggregate updates/s | ack p50 ms | ack p95 ms | ack p99 ms |
|---:|---:|---:|---:|---:|---:|
| 8 | 1600 | 96.9 | 78.0 | 114.6 | 135.4 |
