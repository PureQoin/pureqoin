"""Energy MODEL (UNMEASURED) for PureQoin benchmark runs.

No wall meter or calibrated power sensor was available (macOS `powermetrics`
needs root). We therefore MODEL electricity from measured CPU utilization:

    P(t) = P_idle + (cpu_pct_sum(t) / 100) * P_core
    E    = mean(P) * duration        Wh per finalized L1 tx = E / finalized

Parameters are stated assumptions for the Apple M4 Max test host, not
measurements: P_idle = 7 W (whole-machine idle), P_core = 4.5 W per fully
busy CPU core. All validator processes share one machine, so this is the
energy of the WHOLE simulated network (N virtual validators), not per node.
The same-volume comparison uses the whitepaper's reference figures and is an
accounting scenario, not a security-equivalence claim.

Usage: python3 -I benchmarks/energy_model.py RESULTS_DIR
"""
import glob, json, os, sys

P_IDLE_W = 7.0
P_CORE_W = 4.5
BTC_WH_PER_TX = 138e12 / (515_720 * 365)        # Cambridge 138 TWh/yr, 515,720 tx/day (whitepaper v0.4 volume)
ETH_WH_PER_TX = 2.601e9 / (2_129_000 * 365)      # CCRI 2.601 GWh/yr, 2,129,000 tx/day

res = sys.argv[1]
print("# Energy model (UNMEASURED — modeled from CPU utilization)\n")
print(f"Assumptions: P_idle={P_IDLE_W} W, P_core={P_CORE_W} W/busy core, single host running all validators. "
      f"Reference: Bitcoin {BTC_WH_PER_TX/1000:.0f} kWh/tx, Ethereum {ETH_WH_PER_TX:.2f} Wh/tx (allocation of annual energy, historical volumes).\n")
print("| run | offered TPS | finalized txs | mean CPU % (all nodes) | modeled host W | modeled Wh / finalized tx (single host) | scenario: N x 30 W mini-PCs, Wh/tx | Ethereum ref Wh/tx |")
print("|---|---:|---:|---:|---:|---:|---:|---:|")
for p in sorted(glob.glob(os.path.join(res, "v*", "rate*", "summary.json"))):
    d = json.load(open(p))
    cpu = d["resources"]["cpu_pct_sum_mean"]
    w = P_IDLE_W + cpu / 100.0 * P_CORE_W
    dur = d["duration_s"]
    fin = max(d["counts"]["finalized"], 1)
    wh = w * dur / 3600.0 / fin
    tag = p.split(os.sep)[-3] + "/" + p.split(os.sep)[-2]
    n = int(tag.split("-")[0][1:])
    scen = n * 30.0 * dur / 3600.0 / fin
    print(f"| {tag} | {d['rate_offered_tps']:g} | {d['counts']['finalized']} | {cpu:.0f} | {w:.1f} | {wh:.5f} | {scen:.4f} | {ETH_WH_PER_TX:.2f} |")
print("\nInterpretation limits: CPU-share model ignores memory, SSD, network, display and PSU losses; "
      "virtual validators on one host are not independent operators; idle draw of N real machines is not included.")
