# Benchmark report `tvk2-smoke`

All validator processes ran on ONE machine (virtual nodes). WAN = application-layer emulation. Energy unmeasured.

## L1 (finalized payments)

| validators | RTT ms | loss % | offered TPS | finalized TPS | admitted/offered | p50 ms | p95 ms | p99 ms | block interval p50 ms | backlog slope tx/s | stable |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| 4 | 0 | 0 | 100 | 99.03 | 6000/6000 | 607 | 941 | 975 | 741 | 0.10 | no |
| 4 | 0 | 0 | 500 | 497.04 | 30000/30000 | 728 | 1104 | 1140 | 840 | 0.37 | no |
| 4 | 0 | 0 | 1000 | 988.15 | 60000/60000 | 989 | 1461 | 1517 | 1045 | 1.96 | no |

## L2 (bilateral channels — CONDITIONAL updates, not L1 finality)

| channels | updates | aggregate updates/s | ack p50 ms | ack p95 ms | ack p99 ms |
|---:|---:|---:|---:|---:|---:|
| 1 | 200 | 1347.9 | 0.7 | 1.2 | 1.5 |
| 8 | 1600 | 9082.0 | 0.8 | 1.5 | 2.3 |
| 32 | 6400 | 12434.8 | 2.3 | 3.2 | 4.6 |
| 128 | 25600 | 13458.6 | 2.6 | 7.7 | 185.5 |
