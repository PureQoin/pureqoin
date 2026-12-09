//! pqn-bench: reproducible PureQoin TVK/2 benchmarks with real signatures
//! (ML-DSA-44 everyday accounts; ML-DSA-87 votes; SLH-DSA anchors).
//!
//!   accounts  — generate, register and fund K suite-3 sender accounts (tree funding)
//!   l1        — offered-rate L1 payment load; per-tx CSV, per-second CSV, summary JSON
//!   channels  — P independent funded bilateral channels; off-chain updates over local
//!               TCP between party threads; stale close + challenge; settlement; totals
//!   hops      — multi-hop hash-locked payments A -> hub -> B (4 joint states per
//!               payment), optional on-chain dispute resolved by a preimage reveal
//!
//! Nothing here bypasses verification: every tx is fully signed and goes through
//! POST /v1/tx and consensus; finality is read from finalized blocks with QCs.

use clap::{Parser, Subcommand};
use serde_json::{json, Value as J};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tvk::codec::{self, Value};
use tvk::crypto::{Policy, Suite};
use tvk::keyfile::Identity;
use tvk::ledger::{self, ChanState, Kind, Tx};

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Accounts {
        #[arg(long)]
        node: String,
        /// Funded wallet dirs (e.g. validator keys).
        #[arg(long = "funder")]
        funders: Vec<PathBuf>,
        #[arg(long)]
        count: usize,
        /// Atoms each leaf account should hold.
        #[arg(long, default_value_t = 2_000_000)]
        amount: u64,
        /// Secret output file (keep out of evidence!).
        #[arg(long)]
        out: PathBuf,
    },
    L1 {
        /// Comma-separated node API URLs (submissions round-robin).
        #[arg(long)]
        nodes: String,
        #[arg(long)]
        accounts: PathBuf,
        #[arg(long)]
        rate: f64,
        #[arg(long)]
        duration: u64,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 12)]
        threads: usize,
        /// Node pid files to sample CPU/RSS.
        #[arg(long = "pid")]
        pids: Vec<PathBuf>,
        /// Data dirs to measure storage growth.
        #[arg(long = "data")]
        datas: Vec<PathBuf>,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long, default_value_t = 60)]
        drain: u64,
    },
    Channels {
        #[arg(long)]
        node: String,
        #[arg(long = "funder")]
        funders: Vec<PathBuf>,
        #[arg(long)]
        pairs: usize,
        #[arg(long)]
        updates: u64,
        #[arg(long, default_value_t = 1_000_000)]
        deposit: u64,
        #[arg(long)]
        out: PathBuf,
        /// Close one channel with a stale state and challenge it.
        #[arg(long)]
        dispute: bool,
        /// Skip the close/settle phase (pure L2 throughput sweep).
        #[arg(long)]
        no_settle: bool,
        #[arg(long, default_value = "")]
        label: String,
    },
    Hops {
        #[arg(long)]
        node: String,
        #[arg(long = "funder")]
        funders: Vec<PathBuf>,
        #[arg(long, default_value_t = 200)]
        payments: u64,
        #[arg(long, default_value_t = 1000)]
        amount: u64,
        #[arg(long, default_value_t = 10_000_000)]
        deposit: u64,
        #[arg(long)]
        out: PathBuf,
        /// Leave the last payment's locks unresolved; settle it on chain via a preimage reveal.
        #[arg(long)]
        dispute: bool,
        #[arg(long, default_value = "")]
        label: String,
    },
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

fn jv(j: &J) -> Value {
    match j {
        J::String(s) => Value::Str(s.clone()),
        J::Array(a) => Value::List(a.iter().map(jv).collect()),
        _ => panic!("not canonical"),
    }
}

#[derive(Clone)]
struct Http {
    agent: ureq::Agent,
}
impl Http {
    fn new() -> Http {
        Http { agent: ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(30))).build().into() }
    }
    fn get(&self, url: &str) -> Option<J> {
        let mut r = self.agent.get(url).call().ok()?;
        if r.status() != 200 {
            return None;
        }
        serde_json::from_slice(&r.body_mut().with_config().limit(1 << 31).read_to_vec().ok()?).ok()
    }
    fn post(&self, base: &str, t: &Value) -> (u16, String) {
        match self.agent.post(&format!("{base}/v1/tx")).send(&codec::encode(t)[..]) {
            Ok(mut r) => (r.status().as_u16(), r.body_mut().read_to_string().unwrap_or_default()),
            Err(e) => (0, e.to_string()),
        }
    }
    fn height(&self, base: &str) -> u64 {
        self.get(&format!("{base}/v1/status")).and_then(|s| s["height"].as_u64()).unwrap_or(0)
    }
    fn chain(&self, base: &str) -> String {
        self.get(&format!("{base}/v1/status")).unwrap()["chain"].as_str().unwrap().to_string()
    }
    fn account(&self, base: &str, id: &str) -> Option<(u64, u64, u64)> {
        let a = self.get(&format!("{base}/v1/account/{id}"))?;
        Some((a["nonce"].as_str()?.parse().ok()?, a["policy_version"].as_str()?.parse().ok()?, a["liquid"].as_str()?.parse().ok()?))
    }
    fn tx_final(&self, base: &str, txid: &str) -> Option<u64> {
        let j = self.get(&format!("{base}/v1/tx/{txid}"))?;
        if j["status"] == "finalized" {
            j["height"].as_u64()
        } else {
            None
        }
    }
    /// Wait until all txids are finalized; returns heights.
    fn wait_all(&self, base: &str, txids: &[String], timeout: Duration) -> Vec<u64> {
        let t0 = Instant::now();
        let mut out = vec![0u64; txids.len()];
        let mut left: Vec<usize> = (0..txids.len()).collect();
        while !left.is_empty() {
            if t0.elapsed() > timeout {
                panic!("{} txs not finalized within {:?}", left.len(), timeout);
            }
            left.retain(|&i| match self.tx_final(base, &txids[i]) {
                Some(h) => {
                    out[i] = h;
                    false
                }
                None => true,
            });
            if !left.is_empty() {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        out
    }
}

fn load_identities(p: &PathBuf) -> Vec<Identity> {
    std::fs::read_to_string(p).unwrap().lines().filter(|l| !l.is_empty()).map(|l| Identity::from_secret_value(&codec::decode(l.as_bytes()).unwrap()).unwrap()).collect()
}

fn gen_identities(n: usize, suites: &[Suite]) -> Vec<Identity> {
    let suites = suites.to_vec();
    let per = n.div_ceil(12).max(1);
    let mut out = Vec::new();
    std::thread::scope(|sc| {
        let hs: Vec<_> = (0..n).collect::<Vec<_>>().chunks(per).map(|c| c.len()).map(|k| {
            let s = suites.clone();
            sc.spawn(move || (0..k).map(|_| Identity::generate(&s).unwrap()).collect::<Vec<_>>())
        }).collect();
        for h in hs {
            out.extend(h.join().unwrap());
        }
    });
    out
}

fn register_all(http: &Http, node: &str, chain: &str, ids: &[Identity]) {
    let h = http.height(node);
    let mut txids = Vec::new();
    for id in ids {
        let u = Tx::unsigned(Kind::Register, &id.id, 0, h + 900, 0, vec![id.policy().to_value(), Value::s("none")]);
        let t = ledger::sign_tx(&id.keys, chain, u.clone(), Value::empty()).unwrap();
        let (c, b) = http.post(node, &t);
        assert!(c == 202 || c == 409, "register failed {c} {b}");
        txids.push(ledger::txid(chain, &u));
    }
    eprintln!("registering {} accounts (<=16 per block)...", ids.len());
    http.wait_all(node, &txids, Duration::from_secs(3600));
}

/// Fund `targets` with `amount` each, using a doubling tree rooted at `funders`.
fn fund_tree(http: &Http, node: &str, chain: &str, funders: &[Identity], targets: &[Identity], amount: u64) {
    let fee = ledger::FEE;
    let n = targets.len();
    // Assign each target a parent; rounds double the funded set.
    let mut funded: Vec<(usize, bool)> = (0..funders.len()).map(|i| (i, true)).collect(); // (idx, is_funder)
    let mut next = 0usize;
    let mut rounds: Vec<Vec<((usize, bool), usize)>> = Vec::new();
    while next < n {
        let mut r = Vec::new();
        let cur = funded.clone();
        for p in cur {
            if next >= n {
                break;
            }
            r.push((p, next));
            funded.push((next, false));
            next += 1;
        }
        rounds.push(r);
    }
    // Subtree sizes to compute amounts.
    let mut children: HashMap<(usize, bool), Vec<usize>> = HashMap::new();
    for r in &rounds {
        for (p, c) in r {
            children.entry(*p).or_default().push(*c);
        }
    }
    fn need(node: (usize, bool), ch: &HashMap<(usize, bool), Vec<usize>>, amount: u64, fee: u64) -> u64 {
        let kids = ch.get(&node).cloned().unwrap_or_default();
        let own = if node.1 { 0 } else { amount };
        own + kids.iter().map(|k| need((*k, false), ch, amount, fee) + fee).sum::<u64>()
    }
    for (ri, r) in rounds.iter().enumerate() {
        let h = http.height(node);
        let mut txids = Vec::new();
        for (p, c) in r {
            let payer = if p.1 { &funders[p.0] } else { &targets[p.0] };
            let (nonce, pv, _) = http.account(node, &payer.id).expect("payer");
            let amt = need((*c, false), &children, amount, fee);
            let u = Tx::unsigned(Kind::Pay, &payer.id, nonce + 1, h + 200, pv, vec![Value::s(&targets[*c].id), Value::u(amt)]);
            let t = ledger::sign_tx(&payer.keys, chain, u.clone(), Value::empty()).unwrap();
            let (code, b) = http.post(node, &t);
            assert_eq!(code, 202, "fund failed: {b}");
            txids.push(ledger::txid(chain, &u));
        }
        http.wait_all(node, &txids, Duration::from_secs(600));
        eprintln!("funding round {}/{} done ({} payments)", ri + 1, rounds.len(), r.len());
    }
}

fn percentile(v: &mut [f64], p: f64) -> f64 {
    if v.is_empty() {
        return f64::NAN;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let i = ((p / 100.0) * (v.len() - 1) as f64).round() as usize;
    v[i]
}

fn hw() -> J {
    let sh = |c: &str| String::from_utf8_lossy(&std::process::Command::new("sh").arg("-c").arg(c).output().map(|o| o.stdout).unwrap_or_default()).trim().to_string();
    json!({
        "cpu": sh("sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"),
        "ncpu": sh("sysctl -n hw.ncpu 2>/dev/null || nproc"),
        "mem_bytes": sh("sysctl -n hw.memsize 2>/dev/null || grep MemTotal /proc/meminfo"),
        "os": sh("uname -srm"),
        "openssl": tvk::crypto::openssl_version(),
        "rustc": sh("rustc --version"),
        "node_count_physical": 1,
        "note": "all validator processes on ONE physical machine (virtual nodes, not independent operators)",
        "energy": "UNMEASURED: no wall meter; see benchmarks/ENERGY.md model"
    })
}

fn du(p: &PathBuf) -> u64 {
    fn walk(p: &std::path::Path) -> u64 {
        let Ok(rd) = std::fs::read_dir(p) else { return 0 };
        rd.filter_map(|e| e.ok()).map(|e| {
            let m = e.metadata().unwrap();
            if m.is_dir() { walk(&e.path()) } else { m.len() }
        }).sum()
    }
    walk(p)
}

fn ps(pids: &[PathBuf]) -> (f64, u64) {
    let mut cpu = 0.0;
    let mut rss = 0u64;
    for p in pids {
        let Ok(pid) = std::fs::read_to_string(p) else { continue };
        let out = std::process::Command::new("ps").args(["-o", "%cpu=,rss=", "-p", pid.trim()]).output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
        let f: Vec<&str> = out.split_whitespace().collect();
        if f.len() == 2 {
            cpu += f[0].parse::<f64>().unwrap_or(0.0);
            rss += f[1].parse::<u64>().unwrap_or(0) * 1024;
        }
    }
    (cpu, rss)
}

// ------------------------------------------------------------------- L1 ---

#[allow(clippy::too_many_arguments)]
/// How long after the offered window a queued payment may still be sent.
const WINDOW_GRACE_MS: u64 = 2_000;

fn l1(nodes: Vec<String>, accounts: PathBuf, rate: f64, duration: u64, out: PathBuf, seed: u64, threads: usize, pids: Vec<PathBuf>, datas: Vec<PathBuf>, label: String, drain: u64) {
    std::fs::create_dir_all(&out).unwrap();
    let http = Http::new();
    let chain = http.chain(&nodes[0]);
    let ids = Arc::new(load_identities(&accounts));
    let k = ids.len();
    eprintln!("L1 load: rate {rate}/s for {duration}s over {k} senders, {} nodes, seed {seed}", nodes.len());
    // Per-sender next nonce + policy version.
    let state: Arc<Vec<Mutex<(u64, u64)>>> = Arc::new(ids.iter().map(|i| {
        let (n, pv, _) = http.account(&nodes[0], &i.id).expect("sender not registered");
        Mutex::new((n + 1, pv))
    }).collect());
    let bytes0: Vec<(u64, u64)> = nodes.iter().map(|n| http.get(&format!("{n}/v1/status")).map(|s| (s["bytes_in"].as_u64().unwrap_or(0), s["bytes_out"].as_u64().unwrap_or(0))).unwrap_or((0, 0))).collect();
    let store0: u64 = datas.iter().map(du).sum();
    let h0 = http.height(&nodes[0]);
    // Records: idx -> (sender, nonce, offered_ms, submit_ms, http, txid)
    #[derive(Clone)]
    struct Rec {
        sender: usize,
        offered: u64,
        submitted: u64,
        code: u16,
        txid: String,
    }
    let recs: Arc<Mutex<Vec<Option<Rec>>>> = Arc::new(Mutex::new(Vec::new()));
    let total = (rate * duration as f64).round() as usize;
    recs.lock().unwrap().resize(total, None);
    // Current height for tx expiry, refreshed by the finality tracker (avoids a
    // status request per transaction).
    let cur_h = Arc::new(AtomicU64::new(h0));
    let (jtx, jrx) = mpsc::sync_channel::<(usize, u64)>(100_000);
    let jrx = Arc::new(Mutex::new(jrx));
    let mut workers = Vec::new();
    let rr = Arc::new(AtomicU64::new(0));
    // End of the offered window (wall-clock ms). A payment still queued when the
    // window has closed is recorded as not sent (code 998) instead of being sent
    // late: an open-loop generator must not keep loading the chain after its
    // window, or an overloaded run stretches far past its duration.
    let window_end = Arc::new(AtomicU64::new(u64::MAX));
    for _ in 0..threads {
        let (jrx, ids, state, recs, nodes, chain, rr, cur_h, window_end) = (jrx.clone(), ids.clone(), state.clone(), recs.clone(), nodes.clone(), chain.clone(), rr.clone(), cur_h.clone(), window_end.clone());
        workers.push(std::thread::spawn(move || {
            let http = Http::new();
            let mut lcg = seed;
            loop {
                let job = jrx.lock().unwrap().recv();
                let Ok((i, offered)) = job else { break };
                let s = i % ids.len();
                if now_ms() > window_end.load(Ordering::Relaxed) {
                    recs.lock().unwrap()[i] = Some(Rec { sender: s, offered, submitted: 0, code: 998, txid: String::new() });
                    continue;
                }
                lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407 + i as u64);
                let mut to = (lcg >> 33) as usize % ids.len();
                if to == s {
                    to = (to + 1) % ids.len();
                }
                let mut st = state[s].lock().unwrap();
                let h = cur_h.load(Ordering::Relaxed);
                let u = Tx::unsigned(Kind::Pay, &ids[s].id, st.0, h + 500, st.1, vec![Value::s(&ids[to].id), Value::u(1)]);
                let t = ledger::sign_tx(&ids[s].keys, &chain, u.clone(), Value::empty()).unwrap();
                let node = &nodes[rr.fetch_add(1, Ordering::Relaxed) as usize % nodes.len()];
                let (code, _) = http.post(node, &t);
                if code == 202 {
                    st.0 += 1;
                }
                drop(st);
                recs.lock().unwrap()[i] = Some(Rec { sender: s, offered, submitted: now_ms(), code, txid: ledger::txid(&chain, &u) });
            }
        }));
    }
    // Finality tracker: scan finalized blocks, map txid -> (height, commit ts).
    let finals: Arc<Mutex<HashMap<String, (u64, u64)>>> = Arc::new(Mutex::new(HashMap::new()));
    let blockinfo: Arc<Mutex<Vec<(u64, u64, usize, usize)>>> = Arc::new(Mutex::new(Vec::new())); // h, ts, txs, bytes
    let stop = Arc::new(AtomicU64::new(0));
    let tracker = {
        let (finals, blockinfo, stop, node, chain, cur_h) = (finals.clone(), blockinfo.clone(), stop.clone(), nodes[0].clone(), chain.clone(), cur_h.clone());
        std::thread::spawn(move || {
            let http = Http::new();
            let mut next = h0 + 1;
            while stop.load(Ordering::Relaxed) == 0 {
                let tip = http.height(&node);
                cur_h.store(tip.max(cur_h.load(Ordering::Relaxed)), Ordering::Relaxed);
                while next <= tip {
                    if let Some(b) = http.get(&format!("{node}/v1/block/{next}")) {
                        let ts = b["ts_ms"].as_u64().unwrap();
                        let txs = b["block"][1].as_array().unwrap();
                        let bytes = codec::encode(&jv(&b["block"])).len();
                        let mut f = finals.lock().unwrap();
                        for t in txs {
                            let u = jv(&t[0]);
                            f.insert(ledger::txid(&chain, &u), (next, ts));
                        }
                        blockinfo.lock().unwrap().push((next, ts, txs.len(), bytes));
                        next += 1;
                    } else {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        })
    };
    // Sampler: per-second backlog and resources.
    let series: Arc<Mutex<Vec<J>>> = Arc::new(Mutex::new(Vec::new()));
    let sampler = {
        let (series, stop, nodes, pids) = (series.clone(), stop.clone(), nodes.clone(), pids.clone());
        std::thread::spawn(move || {
            let http = Http::new();
            let t0 = Instant::now();
            let mut tick = 0u64;
            while stop.load(Ordering::Relaxed) == 0 {
                let mp: Vec<u64> = nodes.iter().map(|n| http.get(&format!("{n}/v1/status")).and_then(|s| s["mempool"].as_u64()).unwrap_or(0)).collect();
                let (cpu, rss) = if tick % 5 == 0 { ps(&pids) } else { (f64::NAN, 0) };
                series.lock().unwrap().push(json!({"t": t0.elapsed().as_secs_f64(), "ts_ms": now_ms(), "height": http.height(&nodes[0]), "mempool": mp, "cpu_pct_sum": if cpu.is_nan() { J::Null } else { json!(cpu) }, "rss_bytes_sum": rss}));
                tick += 1;
                std::thread::sleep(Duration::from_millis(1000));
            }
        })
    };
    // Offered-load schedule.
    let start = Instant::now();
    let start_ms = now_ms();
    window_end.store(start_ms + duration * 1000 + WINDOW_GRACE_MS, Ordering::Relaxed);
    for i in 0..total {
        let at = Duration::from_secs_f64(i as f64 / rate);
        let el = start.elapsed();
        if at > el {
            std::thread::sleep(at - el);
        }
        if jtx.try_send((i, start_ms + at.as_millis() as u64)).is_err() {
            recs.lock().unwrap()[i] = Some(Rec { sender: i % k, offered: start_ms + at.as_millis() as u64, submitted: 0, code: 999, txid: String::new() });
        }
    }
    drop(jtx);
    for w in workers {
        w.join().unwrap();
    }
    let offered_end = now_ms();
    // Drain: wait for finality of admitted txs.
    let t_drain = Instant::now();
    loop {
        let r = recs.lock().unwrap();
        let f = finals.lock().unwrap();
        let pending = r.iter().flatten().filter(|x| x.code == 202 && !f.contains_key(&x.txid)).count();
        drop((r, f));
        if pending == 0 || t_drain.elapsed() > Duration::from_secs(drain) {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    stop.store(1, Ordering::Relaxed);
    tracker.join().unwrap();
    sampler.join().unwrap();
    // Outputs.
    let recs = recs.lock().unwrap().clone();
    let finals = finals.lock().unwrap().clone();
    let mut csv = String::from("idx,sender,offered_ms,submitted_ms,http,final_height,final_ms,latency_ms\n");
    let mut lat = Vec::new();
    let (mut admitted, mut rejected, mut fin, mut within5) = (0usize, HashMap::<u16, usize>::new(), 0usize, 0usize);
    for (i, r) in recs.iter().enumerate() {
        let Some(r) = r else { continue };
        let fe = finals.get(&r.txid);
        if r.code == 202 {
            admitted += 1;
        } else {
            *rejected.entry(r.code).or_default() += 1;
        }
        let (fh, fms, l) = match fe {
            Some((h, ts)) if r.code == 202 => {
                fin += 1;
                let l = ts.saturating_sub(r.offered) as f64;
                lat.push(l);
                if l <= 5000.0 {
                    within5 += 1;
                }
                (h.to_string(), ts.to_string(), format!("{l}"))
            }
            _ => (String::new(), String::new(), String::new()),
        };
        csv.push_str(&format!("{i},{},{},{},{},{fh},{fms},{l}\n", r.sender, r.offered, r.submitted, r.code));
    }
    std::fs::write(out.join("txs.csv"), csv).unwrap();
    let series = series.lock().unwrap().clone();
    let mut sc = String::from("t_s,ts_ms,height,mempool_total,cpu_pct_sum,rss_bytes_sum\n");
    for s in &series {
        let mp: u64 = s["mempool"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).sum();
        sc.push_str(&format!("{:.1},{},{},{},{},{}\n", s["t"].as_f64().unwrap(), s["ts_ms"], s["height"], mp, s["cpu_pct_sum"], s["rss_bytes_sum"]));
    }
    std::fs::write(out.join("timeseries.csv"), sc).unwrap();
    let bi = blockinfo.lock().unwrap().clone();
    let mut bc = String::from("height,commit_ms,txs,block_bytes\n");
    for (h, ts, n, b) in &bi {
        bc.push_str(&format!("{h},{ts},{n},{b}\n"));
    }
    std::fs::write(out.join("blocks.csv"), bc).unwrap();
    // Backlog slope over the last 5 minutes of the offered window (txs/s).
    let window_start = offered_end.saturating_sub(300_000).max(start_ms);
    let pts: Vec<(f64, f64)> = series
        .iter()
        .filter(|s| s["ts_ms"].as_u64().unwrap() >= window_start && s["ts_ms"].as_u64().unwrap() <= offered_end)
        .map(|s| (s["t"].as_f64().unwrap(), s["mempool"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap() as f64).sum::<f64>() / nodes.len() as f64))
        .collect();
    let slope = if pts.len() > 2 {
        let n = pts.len() as f64;
        let (sx, sy) = pts.iter().fold((0.0, 0.0), |a, p| (a.0 + p.0, a.1 + p.1));
        let (mx, my) = (sx / n, sy / n);
        let num: f64 = pts.iter().map(|p| (p.0 - mx) * (p.1 - my)).sum();
        let den: f64 = pts.iter().map(|p| (p.0 - mx).powi(2)).sum();
        if den > 0.0 { num / den } else { 0.0 }
    } else {
        f64::NAN
    };
    let blocks_in_window: Vec<&(u64, u64, usize, usize)> = bi.iter().filter(|b| b.1 >= start_ms && b.1 <= offered_end).collect();
    let fin_in_window: usize = blocks_in_window.iter().map(|b| b.2).sum();
    let win_s = (offered_end - start_ms) as f64 / 1000.0;
    let intervals: Vec<f64> = bi.windows(2).map(|w| (w[1].1 - w[0].1) as f64).collect();
    let mut iv = intervals.clone();
    let bytes1: Vec<(u64, u64)> = nodes.iter().map(|n| http.get(&format!("{n}/v1/status")).map(|s| (s["bytes_in"].as_u64().unwrap_or(0), s["bytes_out"].as_u64().unwrap_or(0))).unwrap_or((0, 0))).collect();
    let net_in: u64 = bytes1.iter().zip(&bytes0).map(|(a, b)| a.0.saturating_sub(b.0)).sum();
    let net_out: u64 = bytes1.iter().zip(&bytes0).map(|(a, b)| a.1.saturating_sub(b.1)).sum();
    let store1: u64 = datas.iter().map(du).sum();
    let cpu: Vec<f64> = series.iter().filter_map(|s| s["cpu_pct_sum"].as_f64()).collect();
    let rss: Vec<u64> = series.iter().map(|s| s["rss_bytes_sum"].as_u64().unwrap_or(0)).filter(|x| *x > 0).collect();
    let mut l2 = lat.clone();
    let p50 = percentile(&mut l2, 50.0);
    let p95 = percentile(&mut l2, 95.0);
    let p99 = percentile(&mut l2, 99.0);
    let offered_n = recs.iter().flatten().count();
    let frac_fin = fin as f64 / offered_n.max(1) as f64;
    let summary = json!({
        "label": label, "kind": "L1 finalized payments", "seed": seed, "rate_offered_tps": rate, "duration_s": duration,
        "senders": k, "submit_nodes": nodes.len(), "threads": threads, "drain_s": drain,
        "counts": {"offered": offered_n, "admitted_202": admitted, "rejected_by_code": rejected, "not_sent_generator_behind": rejected.get(&998).copied().unwrap_or(0), "finalized": fin, "finalized_within_5s": within5},
        "tps": {"offered": offered_n as f64 / win_s, "admitted": admitted as f64 / win_s, "finalized_in_window": fin_in_window as f64 / win_s},
        "latency_ms_offer_to_final": {"p50": p50, "p95": p95, "p99": p99, "samples": lat.len()},
        "blocks": {"count": bi.len(), "interval_ms_p50": percentile(&mut iv.clone(), 50.0), "interval_ms_p95": percentile(&mut iv, 95.0), "max_txs": bi.iter().map(|b| b.2).max(), "mean_block_bytes": if bi.is_empty() { 0.0 } else { bi.iter().map(|b| b.3 as f64).sum::<f64>() / bi.len() as f64 }},
        "backlog": {"mempool_slope_last5min_tx_per_s": slope, "final_mempool": series.last().map(|s| s["mempool"].clone())},
        "network_bytes_all_nodes": {"in": net_in, "out": net_out}, "storage_growth_bytes": store1.saturating_sub(store0),
        "resources": {"cpu_pct_sum_mean": if cpu.is_empty() { 0.0 } else { cpu.iter().sum::<f64>() / cpu.len() as f64 }, "cpu_pct_sum_max": cpu.iter().cloned().fold(0.0, f64::max), "rss_bytes_sum_max": rss.iter().max()},
        "stable_load_criterion": {
            "backlog_non_increasing": slope <= 0.05,
            "ge_99pct_finalized": frac_fin >= 0.99,
            "p95_lt_5s": p95 < 5000.0,
            "pass": slope <= 0.05 && frac_fin >= 0.99 && p95 < 5000.0
        },
        "hardware": hw(),
        "methodology": "offered schedule i/rate; latency = finalizing node commit wall-clock (block ts_ms) - scheduled offer time; payments of 1 atom between random sender pairs, single-suite ML-DSA-44 sender policies; submissions round-robin across nodes; finality = inclusion in a block with a verified QC; a payment still queued 2 s after the offered window is not sent (code 998, not_sent_generator_behind)"
    });
    std::fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&summary).unwrap());
}

// ------------------------------------------------------------- channels ---

fn send_frame(s: &mut std::net::TcpStream, v: &Value) {
    let b = codec::encode(v);
    s.write_all(&(b.len() as u32).to_be_bytes()).unwrap();
    s.write_all(&b).unwrap();
}
fn recv_frame(s: &mut std::net::TcpStream) -> Value {
    let mut l = [0u8; 4];
    s.read_exact(&mut l).unwrap();
    let n = u32::from_be_bytes(l) as usize;
    assert!(n > 0 && n <= 4 << 20);
    let mut b = vec![0u8; n];
    s.read_exact(&mut b).unwrap();
    codec::decode(&b).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn channels(node: String, funder_dirs: Vec<PathBuf>, pairs: usize, updates: u64, deposit: u64, out: PathBuf, dispute: bool, no_settle: bool, label: String) {
    std::fs::create_dir_all(&out).unwrap();
    let http = Http::new();
    let chain = http.chain(&node);
    let funders: Vec<Identity> = funder_dirs.iter().map(|d| Identity::load(d).unwrap()).collect();
    eprintln!("channels: {pairs} pairs x {updates} off-chain updates, deposit {deposit}");
    let ids = gen_identities(pairs * 2, &[Suite::MlDsa44]);
    register_all(&http, &node, &chain, &ids);
    fund_tree(&http, &node, &chain, &funders, &ids, deposit + 20 * ledger::FEE);
    let liquid0: Vec<u64> = ids.iter().map(|i| http.account(&node, &i.id).unwrap().2).collect();
    // Open channels (A = even index).
    let h = http.height(&node);
    let mut opens = Vec::new();
    for p in 0..pairs {
        let (a, b) = (&ids[2 * p], &ids[2 * p + 1]);
        let (n, pv, _) = http.account(&node, &a.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelOpen, &a.id, n + 1, h + 200, pv, vec![Value::s(&b.id), Value::u(deposit)]);
        let t = ledger::sign_tx(&a.keys, &chain, u.clone(), Value::empty()).unwrap();
        assert_eq!(http.post(&node, &t).0, 202);
        opens.push(ledger::txid(&chain, &u));
    }
    let t_open = Instant::now();
    http.wait_all(&node, &opens, Duration::from_secs(600));
    eprintln!("{pairs} channels open (L1 finalized in {:?})", t_open.elapsed());
    let cids = opens.clone();
    // Off-chain: each pair = two threads talking over local TCP.
    let ids = Arc::new(ids);
    let t_l2 = Instant::now();
    let results: Vec<(Vec<f64>, Vec<(Value, Value)>)> = std::thread::scope(|sc| {
        let hs: Vec<_> = (0..pairs)
            .map(|p| {
                let (ids, chain, cid) = (ids.clone(), chain.clone(), cids[p].clone());
                sc.spawn(move || {
                    let a = &ids[2 * p];
                    let b = &ids[2 * p + 1];
                    let (pa, pb): (Policy, Policy) = (a.policy(), b.policy());
                    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let addr = l.local_addr().unwrap();
                    let (pa2, cid2, chain2) = (pa.clone(), cid.clone(), chain.clone());
                    let bkeys = tvk::crypto::KeySet(b.keys.0.iter().map(|k| tvk::crypto::SecretKey::from_raw(k.suite, k.raw()).unwrap()).collect());
                    // Party B: verifies A's signature and the increment, countersigns.
                    let bt = std::thread::spawn(move || {
                        let (mut s, _) = l.accept().unwrap();
                        s.set_nodelay(true).ok();
                        let (mut seq, mut ba, mut bb) = (0u64, deposit, 0u64);
                        loop {
                            let m = recv_frame(&mut s);
                            let f = m.as_list().unwrap();
                            if f.is_empty() {
                                break;
                            }
                            let c = ChanState::parse(&f[0]).unwrap();
                            let wa = &f[1];
                            let ok = c.id == cid2 && c.seq == seq + 1 && c.bal_a + 1 == ba && c.bal_b == bb + 1 && pa2.verify("channel", &chain2, &f[0], wa);
                            if !ok {
                                send_frame(&mut s, &Value::l(vec![Value::s("reject")]));
                                continue;
                            }
                            let wb = ledger::sign_channel(&bkeys, &chain2, &f[0]).unwrap();
                            seq = c.seq;
                            ba = c.bal_a;
                            bb = c.bal_b;
                            send_frame(&mut s, &Value::l(vec![wb]));
                        }
                    });
                    let mut s = std::net::TcpStream::connect(addr).unwrap();
                    s.set_nodelay(true).ok();
                    let mut lat = Vec::new();
                    let mut states = Vec::new();
                    for k in 1..=updates {
                        let t0 = Instant::now();
                        let c = ChanState::make(&cid, k, deposit - k, k, &[]);
                        let wa = ledger::sign_channel(&a.keys, &chain, &c).unwrap();
                        send_frame(&mut s, &Value::l(vec![c.clone(), wa.clone()]));
                        let r = recv_frame(&mut s);
                        let wb = r.as_list().unwrap()[0].clone();
                        assert!(pb.verify("channel", &chain, &c, &wb), "B signature invalid");
                        lat.push(t0.elapsed().as_secs_f64() * 1000.0);
                        // Keep seq 1 (stale) and the latest joint state.
                        if k == 1 || k == updates {
                            states.push((c, Value::l(vec![wa, wb])));
                        }
                    }
                    send_frame(&mut s, &Value::empty());
                    bt.join().unwrap();
                    (lat, states)
                })
            })
            .collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let l2_secs = t_l2.elapsed().as_secs_f64();
    let mut lat: Vec<f64> = results.iter().flat_map(|r| r.0.clone()).collect();
    let n_updates = lat.len();
    let mut csv = String::from("pair,update,ack_latency_ms\n");
    for (p, r) in results.iter().enumerate() {
        for (k, l) in r.0.iter().enumerate() {
            csv.push_str(&format!("{p},{},{l:.3}\n", k + 1));
        }
    }
    std::fs::write(out.join("channel_updates.csv"), csv).unwrap();
    let (p50, p95, p99) = (percentile(&mut lat, 50.0), percentile(&mut lat, 95.0), percentile(&mut lat, 99.0));
    eprintln!("L2: {n_updates} conditional updates in {l2_secs:.2}s = {:.1} updates/s aggregate; ack p50 {p50:.1}ms p95 {p95:.1}ms", n_updates as f64 / l2_secs);
    let mut summary = json!({
        "label": label, "kind": "L2 bilateral channel updates (CONDITIONAL, not globally final)", "pairs": pairs, "updates_per_pair": updates, "deposit": deposit,
        "conditional_updates": n_updates, "wall_s": l2_secs, "aggregate_updates_per_s": n_updates as f64 / l2_secs,
        "ack_latency_ms": {"p50": p50, "p95": p95, "p99": p99},
        "transport": "local TCP between party threads on one host (same model/signature costs: every update = 2 ML-DSA-44 signatures + 2 verifications)",
        "hardware": hw(),
    });
    if no_settle {
        std::fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap()).unwrap();
        println!("{}", serde_json::to_string(&summary).unwrap());
        return;
    }
    // Close: A closes with the latest state; with --dispute pair 0 closes with
    // the STALE seq-1 state and B challenges with the latest.
    let mut txids = Vec::new();
    let h = http.height(&node);
    for p in 0..pairs {
        let a = &ids[2 * p];
        let (stale, latest) = (&results[p].1[0], results[p].1.last().unwrap());
        let use_state = if dispute && p == 0 { stale } else { latest };
        let (n, pv, _) = http.account(&node, &a.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelClose, &a.id, n + 1, h + 200, pv, vec![Value::s(&cids[p]), use_state.0.clone(), use_state.1.clone()]);
        let t = ledger::sign_tx(&a.keys, &chain, u.clone(), Value::empty()).unwrap();
        assert_eq!(http.post(&node, &t).0, 202);
        txids.push(ledger::txid(&chain, &u));
    }
    let close_heights = http.wait_all(&node, &txids, Duration::from_secs(600));
    let t_close = Instant::now();
    let mut challenge = J::Null;
    if dispute && updates > 1 {
        let b = &ids[1];
        let latest = results[0].1.last().unwrap();
        let ch = http.get(&format!("{node}/v1/channels/{}", cids[0])).unwrap();
        eprintln!("pair 0 closed with stale seq {} by A; B challenges with seq {updates}", ch["channel"][6]);
        let h = http.height(&node);
        let (n, pv, _) = http.account(&node, &b.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelChallenge, &b.id, n + 1, h + 50, pv, vec![Value::s(&cids[0]), latest.0.clone(), latest.1.clone()]);
        let t = ledger::sign_tx(&b.keys, &chain, u.clone(), Value::empty()).unwrap();
        let code = http.post(&node, &t).0;
        let ch_h = http.wait_all(&node, &[ledger::txid(&chain, &u)], Duration::from_secs(300))[0];
        let after = http.get(&format!("{node}/v1/channels/{}", cids[0])).unwrap();
        challenge = json!({"stale_seq_closed": 1, "challenge_seq": updates, "http": code, "challenge_height": ch_h, "close_height_deadline": after["channel"][9], "seq_after": after["channel"][6]});
        // A stale re-challenge (seq 1) must now be rejected by the node.
        let a = &ids[0];
        let (n, pv, _) = http.account(&node, &a.id).unwrap();
        let stale = &results[0].1[0];
        let u = Tx::unsigned(Kind::ChannelChallenge, &a.id, n + 1, http.height(&node) + 50, pv, vec![Value::s(&cids[0]), stale.0.clone(), stale.1.clone()]);
        let t = ledger::sign_tx(&a.keys, &chain, u, Value::empty()).unwrap();
        let (c2, b2) = http.post(&node, &t);
        challenge["stale_rechallenge_rejected"] = json!({"http": c2, "body": b2});
        // Settle before the deadline must be rejected.
        let (n, pv, _) = http.account(&node, &b.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelSettle, &b.id, n + 1, http.height(&node) + 50, pv, vec![Value::s(&cids[0])]);
        let (c3, b3) = http.post(&node, &ledger::sign_tx(&b.keys, &chain, u, Value::empty()).unwrap());
        challenge["early_settle_rejected"] = json!({"http": c3, "body": b3});
    }
    // Wait for the dispute window (time-based in TVK/2) then settle all.
    let _ = &close_heights;
    let deadline = cids.iter().filter_map(|c| http.get(&format!("{node}/v1/channels/{c}"))).filter_map(|j| j["channel"][9].as_str().and_then(|x| x.parse::<u64>().ok())).max().unwrap_or(0);
    wait_chain_time(&http, &node, deadline);
    let h = http.height(&node);
    let mut settles = Vec::new();
    for p in 0..pairs {
        let b = &ids[2 * p + 1];
        let (n, pv, _) = http.account(&node, &b.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelSettle, &b.id, n + 1, h + 200, pv, vec![Value::s(&cids[p])]);
        let t = ledger::sign_tx(&b.keys, &chain, u.clone(), Value::empty()).unwrap();
        assert_eq!(http.post(&node, &t).0, 202);
        settles.push(ledger::txid(&chain, &u));
    }
    http.wait_all(&node, &settles, Duration::from_secs(600));
    let settle_wall = t_close.elapsed().as_secs_f64();
    // Totals: final liquid = initial - fees +/- channel balances.
    let mut ok = true;
    let mut sum_dep = 0u64;
    let mut sum_final = 0u64;
    for p in 0..pairs {
        let (a, b) = (&ids[2 * p], &ids[2 * p + 1]);
        let la = http.account(&node, &a.id).unwrap().2;
        let lb = http.account(&node, &b.id).unwrap().2;
        let fees_a = 2 * ledger::FEE + if dispute && p == 0 { 0 } else { 0 };
        let fees_b = ledger::FEE * if dispute && p == 0 { 2 } else { 1 };
        let exp_a = liquid0[2 * p] - deposit - fees_a + (deposit - updates);
        let exp_b = liquid0[2 * p + 1] - fees_b + updates;
        if la != exp_a || lb != exp_b {
            ok = false;
            eprintln!("pair {p}: A {la} expected {exp_a}; B {lb} expected {exp_b}");
        }
        sum_dep += deposit;
        sum_final += (la + deposit + fees_a - liquid0[2 * p]) + (lb + fees_b - liquid0[2 * p + 1]);
    }
    let st = http.get(&format!("{node}/v1/status")).unwrap();
    summary["settlement"] = json!({
        "l1_txs": {"open": pairs, "close": pairs, "challenge": if dispute { 1 } else { 0 }, "settle": pairs},
        "dispute": challenge, "dispute_deadline_time": deadline, "close_to_settle_wall_s": settle_wall,
        "totals_ok": ok, "sum_deposits": sum_dep, "sum_settled_balances": sum_final,
        "chain_supply_after": st["supply"], "open_channels_after": "all settled"
    });
    std::fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&summary).unwrap());
    if !ok {
        std::process::exit(1);
    }
}

/// Wait until the chain's finalized time exceeds `t` (ms). Heartbeat blocks
/// advance chain time even without transactions.
fn wait_chain_time(http: &Http, node: &str, t: u64) {
    eprintln!("waiting for chain time > {t} (dispute window)");
    loop {
        let ct: u64 = http.get(&format!("{node}/v1/status")).and_then(|s| s["time"].as_str().and_then(|x| x.parse().ok())).unwrap_or(0);
        if ct > t {
            return;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Sign a channel state with both parties and verify both halves.
fn joint(c: &Value, ka: &Identity, kb: &Identity, chain: &str) -> (Value, Value) {
    let wa = ledger::sign_channel(&ka.keys, chain, c).unwrap();
    let wb = ledger::sign_channel(&kb.keys, chain, c).unwrap();
    assert!(ka.policy().verify("channel", chain, c, &wa) && kb.policy().verify("channel", chain, c, &wb));
    (c.clone(), Value::l(vec![wa, wb]))
}

/// Multi-hop hash-locked payments A -> hub -> B over two channels.
#[allow(clippy::too_many_arguments)]
fn hops(node: String, funder_dirs: Vec<PathBuf>, payments: u64, amount: u64, deposit: u64, out: PathBuf, dispute: bool, label: String) {
    use tvk::state::{lock_hash, Lock};
    std::fs::create_dir_all(&out).unwrap();
    let http = Http::new();
    let chain = http.chain(&node);
    let g = tvk::state::Genesis::parse(&jv(&http.get(&format!("{node}/v1/genesis")).unwrap())).unwrap();
    let dispute_ms = g.params.dispute_ms;
    let funders: Vec<Identity> = funder_dirs.iter().map(|d| Identity::load(d).unwrap()).collect();
    let ids = gen_identities(3, &[Suite::MlDsa44]);
    let (a, hub, b) = (&ids[0], &ids[1], &ids[2]);
    register_all(&http, &node, &chain, &ids);
    fund_tree(&http, &node, &chain, &funders, &ids, deposit + 20 * ledger::FEE);
    let liquid0: Vec<u64> = ids.iter().map(|i| http.account(&node, &i.id).unwrap().2).collect();
    // Channel 1: A opens to hub. Channel 2: hub opens to B.
    let h = http.height(&node);
    let mut opens = Vec::new();
    for (x, y) in [(a, hub), (hub, b)] {
        let (n, pv, _) = http.account(&node, &x.id).unwrap();
        let u = Tx::unsigned(Kind::ChannelOpen, &x.id, n + 1, h + 200, pv, vec![Value::s(&y.id), Value::u(deposit)]);
        assert_eq!(http.post(&node, &ledger::sign_tx(&x.keys, &chain, u.clone(), Value::empty()).unwrap()).0, 202);
        opens.push(ledger::txid(&chain, &u));
    }
    http.wait_all(&node, &opens, Duration::from_secs(600));
    let (c1, c2) = (opens[0].clone(), opens[1].clone());
    let t_now: u64 = http.get(&format!("{node}/v1/status")).unwrap()["time"].as_str().unwrap().parse().unwrap();
    // Expiries: downstream (hub->B) shorter than upstream (A->hub) so the hub can
    // always claim upstream after learning the preimage downstream.
    let (exp2, exp1) = (t_now + 4 * dispute_ms + 120_000, t_now + 6 * dispute_ms + 240_000);
    let (mut s1, mut s2) = ((0u64, deposit, 0u64), (0u64, deposit, 0u64)); // (seq, bal_a, bal_b)
    let mut last1 = None;
    let mut last2 = None;
    let mut lat = Vec::new();
    let mut pending: Option<(String, String)> = None;
    let t_l2 = Instant::now();
    for k in 1..=payments {
        let t0 = Instant::now();
        let pre = hex::encode(tvk::crypto::random_bytes::<32>()); // B's invoice secret
        let hash = lock_hash(&pre);
        let l1 = Lock { hash: hash.clone(), ab: true, amount, expiry: exp1 };
        let l2 = Lock { hash: hash.clone(), ab: true, amount, expiry: exp2 };
        s1 = (s1.0 + 1, s1.1 - amount, s1.2);
        last1 = Some(joint(&ChanState::make(&c1, s1.0, s1.1, s1.2, std::slice::from_ref(&l1)), a, hub, &chain));
        s2 = (s2.0 + 1, s2.1 - amount, s2.2);
        last2 = Some(joint(&ChanState::make(&c2, s2.0, s2.1, s2.2, std::slice::from_ref(&l2)), hub, b, &chain));
        if dispute && k == payments {
            pending = Some((pre, hash));
            break; // hub disappears: locks stay open on both channels
        }
        assert_eq!(lock_hash(&pre), hash); // B reveals the preimage to the hub
        s2 = (s2.0 + 1, s2.1, s2.2 + amount);
        last2 = Some(joint(&ChanState::make(&c2, s2.0, s2.1, s2.2, &[]), hub, b, &chain));
        s1 = (s1.0 + 1, s1.1, s1.2 + amount);
        last1 = Some(joint(&ChanState::make(&c1, s1.0, s1.1, s1.2, &[]), a, hub, &chain));
        lat.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let l2_secs = t_l2.elapsed().as_secs_f64();
    let done = lat.len();
    let (p50, p95) = (percentile(&mut lat.clone(), 50.0), percentile(&mut lat, 95.0));
    eprintln!("hops: {done} routed payments in {l2_secs:.2}s ({:.1}/s), p50 {p50:.2} ms p95 {p95:.2} ms", done as f64 / l2_secs);
    // On chain: close both channels with the latest joint states.
    let send = |who: &Identity, kind: Kind, args: Vec<Value>| -> String {
        let (n, pv, _) = http.account(&node, &who.id).unwrap();
        let u = Tx::unsigned(kind, &who.id, n + 1, http.height(&node) + 200, pv, args);
        let (code, body) = http.post(&node, &ledger::sign_tx(&who.keys, &chain, u.clone(), Value::empty()).unwrap());
        assert_eq!(code, 202, "{kind:?}: {body}");
        let id = ledger::txid(&chain, &u);
        http.wait_all(&node, &[id.clone()], Duration::from_secs(600));
        id
    };
    let (cs1, w1) = last1.unwrap();
    let (cs2, w2) = last2.unwrap();
    // B closes channel 2 and (dispute) reveals the preimage on chain; the hub
    // learns it there and claims upstream on channel 1.
    send(b, Kind::ChannelClose, vec![Value::s(&c2), cs2, w2]);
    send(hub, Kind::ChannelClose, vec![Value::s(&c1), cs1, w1]);
    let mut reveal = J::Null;
    if let Some((pre, hash)) = &pending {
        send(b, Kind::ChannelReveal, vec![Value::s(&c2), Value::s(pre)]);
        let ch = http.get(&format!("{node}/v1/channels/{c2}")).unwrap();
        let learned = ch["channel"][11].as_array().map(|r| r.iter().any(|x| x.as_str() == Some(hash))).unwrap_or(false);
        send(hub, Kind::ChannelReveal, vec![Value::s(&c1), Value::s(pre)]);
        reveal = json!({"preimage_revealed_on_chain": learned, "hub_claimed_upstream": true});
    }
    let deadline = [&c1, &c2].iter().filter_map(|c| http.get(&format!("{node}/v1/channels/{c}"))).filter_map(|j| j["channel"][9].as_str().and_then(|x| x.parse::<u64>().ok())).max().unwrap();
    wait_chain_time(&http, &node, deadline);
    send(b, Kind::ChannelSettle, vec![Value::s(&c2)]);
    send(hub, Kind::ChannelSettle, vec![Value::s(&c1)]);
    let total = payments * amount;
    let fin: Vec<u64> = ids.iter().map(|i| http.account(&node, &i.id).unwrap().2).collect();
    // Fees: A open(1); hub open+close+settle (+reveal); B close+settle (+reveal).
    let rv = if dispute { 1 } else { 0 };
    let exp = [liquid0[0] - ledger::FEE - total, liquid0[1] - (3 + rv) * ledger::FEE, liquid0[2] - (2 + rv) * ledger::FEE + total];
    let ok = fin == exp;
    let summary = json!({
        "label": label, "kind": "L2 multi-hop hash-locked payments A->hub->B (CONDITIONAL until settled)",
        "payments": payments, "routed_off_chain": done, "amount": amount, "wall_s": l2_secs, "payments_per_s": done as f64 / l2_secs,
        "latency_ms": {"p50": p50, "p95": p95}, "per_payment": "4 joint channel states = 8 ML-DSA-44 signatures + 8 verifications (in-process parties, no network)",
        "dispute": dispute, "reveal": reveal, "totals_ok": ok, "final_liquid": fin, "expected": exp, "hardware": hw(),
    });
    std::fs::write(out.join("summary.json"), serde_json::to_string_pretty(&summary).unwrap()).unwrap();
    println!("{}", serde_json::to_string(&summary).unwrap());
    if !ok {
        eprintln!("totals mismatch: {fin:?} vs {exp:?}");
        std::process::exit(1);
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Accounts { node, funders, count, amount, out } => {
            let http = Http::new();
            let chain = http.chain(&node);
            let f: Vec<Identity> = funders.iter().map(|d| Identity::load(d).unwrap()).collect();
            let ids = gen_identities(count, &[Suite::MlDsa44]);
            register_all(&http, &node, &chain, &ids);
            fund_tree(&http, &node, &chain, &f, &ids, amount);
            let mut s = String::new();
            for i in &ids {
                s.push_str(&String::from_utf8(codec::encode(&i.secret_value())).unwrap());
                s.push('\n');
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&out).unwrap();
                f.write_all(s.as_bytes()).unwrap();
            }
            println!("{}", json!({"accounts": count, "file": out}));
        }
        Cmd::L1 { nodes, accounts, rate, duration, out, seed, threads, pids, datas, label, drain } => {
            l1(nodes.split(',').map(|s| s.to_string()).collect(), accounts, rate, duration, out, seed, threads, pids, datas, label, drain)
        }
        Cmd::Channels { node, funders, pairs, updates, deposit, out, dispute, no_settle, label } => channels(node, funders, pairs, updates, deposit, out, dispute, no_settle, label),
        Cmd::Hops { node, funders, payments, amount, deposit, out, dispute, label } => hops(node, funders, payments, amount, deposit, out, dispute, label),
    }
}
