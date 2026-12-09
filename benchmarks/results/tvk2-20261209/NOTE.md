# tvk2-20261209 (incomplete)

Laptop matrix (Apple M4 Max, 36 GB; all validators on ONE machine; WAN emulated
in the node's application layer). Git 0ba1272.

Complete: 4 validators x {0, 20, 80, 150 ms; 20 ms + 1% loss} x {100, 500, 1000} TPS;
8 validators x {0, 80 ms} x {100, 500, 1000}; 16 validators 0 ms 500 TPS;
32 validators 0 ms 100 TPS.

Missing:
* other 16-validator cells: the harness waited a fixed 6 s before starting the load
  generator, which panicked when a node's HTTP API was not up yet (harness bug,
  not a node failure; fixed in scripts/benchmark.sh with a status wait).
* 32 validators 0 ms 500 TPS: the Mac ran out of memory (32 nodes ~42 GiB) and
  hard-reset at 13:38 NZDT. Cause: unbounded per-peer outbound queues and
  unbudgeted decoding of re-gossiped proposals; fixed afterwards (see
  ../memfix-check). No result recorded for this cell.

Per-transaction CSVs are gzipped (txs.csv.gz).
