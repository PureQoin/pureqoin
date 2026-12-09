# oci-20261209b

Node image: pureqoin:testnet built from eeb06f4 ("node: survive overload").
Load generator: pqn-bench from branch `loadgen-window` (fe9ef14), which stops sending
when the offered window closes; payments still queued 2 s after the window are counted
as `not_sent_generator_behind` (code 998) instead of being sent late.

Replaces oci-20261209 (stopped 13:00 NZDT, kept in ~/.pureqoin-data/superseded-results):
with the old generator an overloaded 5-minute cell kept sending for 40-80 minutes.
Rates add 150 TPS to find the 1-core limit.

Status: incomplete. Done at 0 ms: 100, 150 and 200 TPS. The 300 TPS cell died when
the driving Mac crashed (13:38 NZDT); no WAN (20/80/150 ms) cells were run in this
series. A 20 ms / 100 TPS cell from the superseded run oci-20261209 (old generator,
not overloaded at that rate) gave 99.6 TPS, p95 2.5 s.
