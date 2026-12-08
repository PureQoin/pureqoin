"""Merge the four per-server pqn-bench results of one remote-bench run.

usage: merge_clients.py <run dir> <cpu snapshot before> <cpu snapshot after> <chain kB list> <rate> <duration>
Writes <run dir>/summary.json and prints one line. Also reads, when present,
<run dir>/load-c<i>.txt (lines "unix_s <status json>" sampled every 5 s on each
server) and <run dir>/restarts.txt (node container restarts per server during
the run); a run in which any node restarted is never "stable".
"""
import os
import csv
import json
import sys

o, c0, c1, disk, rate, dur = sys.argv[1:]
rate, dur = int(rate), int(dur)


def busy(a, b):
    x = [int(v) for v in a.split()[1:]]
    y = [int(v) for v in b.split()[1:]]
    d = [j - i for i, j in zip(x, y)]
    tot, idle = sum(d), d[3] + d[4]
    return round(100 * (tot - idle) / tot, 1) if tot else None


def q(a, p):
    return a[min(len(a) - 1, int(p * len(a)))] if a else None


cpu = [busy(a, b) for a, b in zip(c0.splitlines(), c1.splitlines())]
rows, subs = [], []
for i in range(4):
    try:
        subs.append(json.load(open(f"{o}/client{i}/summary.json")))
        rows += list(csv.DictReader(open(f"{o}/client{i}/txs.csv")))
    except FileNotFoundError:
        print(f"   client {i}: no result", file=sys.stderr)

def load_stats(i):
    rows = []
    try:
        for line in open(f"{o}/load-c{i}.txt"):
            _, _, js = line.partition(" ")
            try:
                rows.append(json.loads(js)["load"])
            except (ValueError, KeyError):
                pass
    except FileNotFoundError:
        return None
    if not rows:
        return None
    mx = lambda k: max(r[k] for r in rows)
    return {"samples": len(rows), "max_rss_mb": round(mx("rss_kb") / 1024), "max_events_queued": mx("events_queued"),
            "max_out_queued_mb": round(mx("out_queued_bytes") / 2**20, 1), "max_in_flight_mb": round(mx("in_flight_kib") / 1024, 1),
            "out_dropped_frames": rows[-1]["out_dropped"] - rows[0]["out_dropped"]}


load = [load_stats(i) for i in range(4)]
restarts = [int(x) for x in open(f"{o}/restarts.txt").read().split()] if os.path.exists(f"{o}/restarts.txt") else None

lat = sorted(int(r["latency_ms"]) for r in rows if r["final_ms"])
lag = sorted(int(r["submitted_ms"]) - int(r["offered_ms"]) for r in rows if r["submitted_ms"])
chain = sorted(int(r["final_ms"]) - int(r["submitted_ms"]) for r in rows if r["final_ms"] and r["submitted_ms"])
# Each client scans the same finalized blocks and counts every payment in its
# window, so the per-client figures are the chain's throughput, not shares.
fin_win = sum(s["tps"]["finalized_in_window"] for s in subs) / len(subs) if subs else 0.0
offered = sum(s["counts"]["offered"] for s in subs)
s = {
    "kind": "L1 finalized payments; 4 servers; load generator on every server (rate/4 each, local node)",
    "rate_offered_tps": rate,
    "duration_s": dur,
    "clients": len(subs),
    "counts": {
        "offered": offered,
        "admitted_202": sum(s["counts"]["admitted_202"] for s in subs),
        "finalized": len(lat),
        "finalized_within_5s": sum(1 for x in lat if x <= 5000),
    },
    "tps": {"finalized_in_window": round(fin_win, 2)},
    "latency_ms_offer_to_final": {"p50": q(lat, .5), "p95": q(lat, .95), "p99": q(lat, .99), "samples": len(lat)},
    "client_lag_ms_offer_to_submit": {"p50": q(lag, .5), "p95": q(lag, .95)},
    "chain_ms_submit_to_final": {"p50": q(chain, .5), "p95": q(chain, .95), "p99": q(chain, .99)},
    "blocks_seen_by_client0": subs[0].get("blocks") if subs else None,
    "stable": bool(offered) and len(lat) >= 0.99 * offered and (q(lat, .95) or 1e9) < 5000 and not any(restarts or []),
    "node_restarts_during_run": restarts,
    "node_load": load,
    "hardware": {
        "servers": 4,
        "per_server": "Oracle VM.Standard.A1.Flex 1 OCPU / 6 GB, Ubuntu 24.04 aarch64",
        "note": "four separate virtual machines in one region; one validator and one quarter of the load generator per server",
        "server_cpu_busy_pct_during_run": cpu,
        "server_chain_kb_after_run": [int(x) for x in disk.split()],
    },
}
json.dump(s, open(o + "/summary.json", "w"), indent=1)
print("   finalized TPS %.2f  offer->final p50 %s p95 %s ms | chain p95 %s ms | client lag p95 %s ms | CPU %s %% | stable %s" % (
    fin_win, s["latency_ms_offer_to_final"]["p50"], s["latency_ms_offer_to_final"]["p95"],
    s["chain_ms_submit_to_final"]["p95"], s["client_lag_ms_offer_to_submit"]["p95"], cpu, s["stable"]))
print("   node memory max %s MB | restarts %s | dropped frames %s" % (
    [x and x["max_rss_mb"] for x in load], restarts, [x and x["out_dropped_frames"] for x in load]))
