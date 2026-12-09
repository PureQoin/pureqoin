# memfix-check (single cell after the memory fix)

32 validators, 0 ms, 500 TPS, 120 s, all on one Mac (36 GB), with the memory
budgets of scripts/benchmark.sh (per node: --net-buffer-mb 132 --mempool-mb 132).
Before the fix this cell crashed the machine (see ../tvk2-20261209/NOTE.md).

Result: the run completed; summed node RSS levelled off at ~11.7 GB (watchdog limit
22 GB). Throughput collapsed to 13 TPS finalized (p95 5.7 s; 49,144 of 60,000
admitted, the rest refused with 429 "mempool full"): 32 validators verifying every
block on 14 shared cores is CPU-bound. A memory check, not a throughput result.
(The L2 cells in this directory ran as a side effect of the harness defaults.)
