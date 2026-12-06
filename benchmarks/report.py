"""Aggregate a benchmark run directory into CSV + Markdown (stdout)."""
import json, os, sys, glob

res = sys.argv[1]
rows = []
for p in sorted(glob.glob(os.path.join(res, "v*-rtt*-loss*", "rate*", "summary.json"))):
    d = json.load(open(p))
    tag = p.split(os.sep)[-3]
    v, rtt, loss = tag.split("-")
    rows.append({
        "validators": int(v[1:]), "rtt_ms": int(rtt[3:]), "loss_pct": float(loss[4:]), "rate": d["rate_offered_tps"],
        "offered": d["counts"]["offered"], "admitted": d["counts"]["admitted_202"], "finalized": d["counts"]["finalized"],
        "rejected": d["counts"]["rejected_by_code"], "fin_tps": round(d["tps"]["finalized_in_window"], 2),
        "p50_ms": d["latency_ms_offer_to_final"]["p50"], "p95_ms": d["latency_ms_offer_to_final"]["p95"], "p99_ms": d["latency_ms_offer_to_final"]["p99"],
        "block_ms_p50": d["blocks"]["interval_ms_p50"], "max_txs_block": d["blocks"]["max_txs"],
        "backlog_slope": d["backlog"]["mempool_slope_last5min_tx_per_s"], "net_mb": round((d["network_bytes_all_nodes"]["out"]) / 1e6, 1),
        "storage_mb": round(d["storage_growth_bytes"] / 1e6, 1), "cpu_pct_mean": round(d["resources"]["cpu_pct_sum_mean"], 0),
        "stable": d["stable_load_criterion"]["pass"],
    })
rows.sort(key=lambda r: (r["validators"], r["rtt_ms"], r["loss_pct"], r["rate"]))
if rows:
    keys = list(rows[0].keys())
    with open(os.path.join(res, "l1_summary.csv"), "w") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(str(r[k]).replace(",", ";") for k in keys) + "\n")
print(f"# Benchmark report `{os.path.basename(res)}`\n")
print("All validator processes ran on ONE machine (virtual nodes). WAN = application-layer emulation. Energy unmeasured.\n")
print("## L1 (finalized payments)\n")
print("| validators | RTT ms | loss % | offered TPS | finalized TPS | admitted/offered | p50 ms | p95 ms | p99 ms | block interval p50 ms | backlog slope tx/s | stable |")
print("|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|:---:|")
for r in rows:
    print(f"| {r['validators']} | {r['rtt_ms']} | {r['loss_pct']:g} | {r['rate']:g} | {r['fin_tps']} | {r['admitted']}/{r['offered']} | {r['p50_ms']:.0f} | {r['p95_ms']:.0f} | {r['p99_ms']:.0f} | {r['block_ms_p50']:.0f} | {r['backlog_slope']:.2f} | {'yes' if r['stable'] else 'no'} |")
l2 = []
for p in sorted(glob.glob(os.path.join(res, "l2", "pairs*", "summary.json"))):
    d = json.load(open(p))
    l2.append(d)
if l2:
    print("\n## L2 (bilateral channels — CONDITIONAL updates, not L1 finality)\n")
    print("| channels | updates | aggregate updates/s | ack p50 ms | ack p95 ms | ack p99 ms |")
    print("|---:|---:|---:|---:|---:|---:|")
    for d in sorted(l2, key=lambda d: d["pairs"]):
        a = d["ack_latency_ms"]
        print(f"| {d['pairs']} | {d['conditional_updates']} | {d['aggregate_updates_per_s']:.1f} | {a['p50']:.1f} | {a['p95']:.1f} | {a['p99']:.1f} |")
