//! pqn-worker: useful work for PureQoin TVK/2 (test networks only).
//!
//! `run`     polls the node for jobs reserved for this wallet and executes only
//!           allowlisted executors: sum-v1 (data aggregation), sat-v1 (WalkSAT;
//!           the chain checks the assignment) and infer-v1 (greedy decoding with a
//!           pinned open-weight model; spot-checked by a verifier). Each result is
//!           self-verified by a second code path before claiming.
//! `verify`  acts as the designated verifier for infer-v1 jobs in `verifying`:
//!           one teacher-forced pass, then a pass/fail verdict on chain.
//! `model-id`, `tokenize`, `generate`, `bench-infer`: model tooling.
//!
//! One JSON metrics line per job. Electricity is NOT measured here.

mod infer;

use clap::{Parser, Subcommand};
use serde_json::{json, Value as J};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tvk::codec::{self, Value};
use tvk::keyfile::Identity;
use tvk::ledger::{self, Kind, Tx};
use tvk::state::{self, Job, JobStatus, Task};

#[derive(Parser)]
struct Args {
    #[arg(long, global = true, default_value = "http://127.0.0.1:27600")]
    node: String,
    #[arg(long, global = true, default_value = "wallet")]
    wallet: PathBuf,
    /// Model bundle directory (config.json, model.safetensors, tokenizer.json).
    #[arg(long, global = true)]
    model: Option<PathBuf>,
    #[arg(long, global = true, default_value_t = 8)]
    threads: usize,
    /// Append metrics JSON lines here.
    #[arg(long, global = true)]
    metrics: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Worker loop (default).
    Run {
        #[arg(long)]
        once: bool,
        #[arg(long, default_value_t = 1000)]
        poll_ms: u64,
        /// DEMO ONLY: submit a tampered inference output (to show the verifier catching it).
        #[arg(long)]
        cheat: bool,
    },
    /// Verifier loop for infer-v1 jobs assigned to this wallet.
    Verify {
        #[arg(long)]
        once: bool,
        #[arg(long, default_value_t = 1000)]
        poll_ms: u64,
    },
    /// Print the model bundle ID (256 hex).
    ModelId,
    /// Tokenize a user prompt with the chat template; prints comma-separated IDs.
    Tokenize { text: String },
    /// Generate locally (no chain) and print text and token IDs.
    Generate {
        text: String,
        #[arg(long, default_value_t = 32)]
        max_tokens: usize,
    },
    /// Write a random 3-SAT instance with a planted solution (DIMACS) for demos.
    SatGen {
        #[arg(long, default_value_t = 400)]
        n: u64,
        /// Clause/variable ratio x100 (426 ~ the hard threshold for 3-SAT).
        #[arg(long, default_value_t = 420)]
        ratio: u64,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Literals per clause.
        #[arg(long, default_value_t = 3)]
        k: usize,
        #[arg(long)]
        out: PathBuf,
    },
    /// Measure generation vs. teacher-forced verification cost.
    BenchInfer {
        text: String,
        #[arg(long, default_value_t = 64)]
        max_tokens: usize,
    },
}

const MAX_ROWS: usize = 4096;

fn cpu_us() -> u64 {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    (r.ru_utime.tv_sec as u64 * 1_000_000 + r.ru_utime.tv_usec as u64) + (r.ru_stime.tv_sec as u64 * 1_000_000 + r.ru_stime.tv_usec as u64)
}

fn jv(j: &J) -> Value {
    match j {
        J::String(s) => Value::Str(s.clone()),
        J::Array(a) => Value::List(a.iter().map(jv).collect()),
        _ => panic!("not canonical"),
    }
}

/// Independent second code path for sum-v1 (fold, u128).
fn verify_sum(rows: &[(String, u64)], r: &Value) -> bool {
    let (mut c, mut s, mut lo, mut hi) = (0u128, 0u128, u128::MAX, 0u128);
    for (_, v) in rows {
        let v = *v as u128;
        c += 1;
        s += v;
        lo = lo.min(v);
        hi = hi.max(v);
    }
    let want = [c, s, lo, hi].map(|x| x.to_string());
    r.as_list().map(|l| l.len() == 4 && l.iter().zip(want.iter()).all(|(a, b)| a.as_str().ok() == Some(b.as_str()))).unwrap_or(false)
}

fn toks_value(t: &[u32]) -> Value {
    Value::l(t.iter().map(|x| Value::u(*x as u64)).collect())
}

struct Node {
    base: String,
    agent: ureq::Agent,
}

impl Node {
    fn new(base: &str) -> Node {
        Node { base: base.to_string(), agent: ureq::Agent::config_builder().http_status_as_error(false).build().into() }
    }
    fn get(&self, p: &str) -> Option<J> {
        let mut r = self.agent.get(&format!("{}{}", self.base, p)).call().ok()?;
        if r.status() != 200 {
            return None;
        }
        serde_json::from_slice(&r.body_mut().with_config().limit(1 << 30).read_to_vec().ok()?).ok()
    }
    /// Sign and submit a tx from `me`; wait for finality. (http, txid, final height)
    fn send(&self, me: &Identity, kind: Kind, args: Vec<Value>) -> (u16, String, Option<u64>, u32) {
        let st = self.get("/v1/status").expect("node");
        let chain = st["chain"].as_str().unwrap().to_string();
        let height = st["height"].as_u64().unwrap();
        let acct = self.get(&format!("/v1/account/{}", me.id)).expect("account must be registered");
        let nonce: u64 = acct["nonce"].as_str().unwrap().parse::<u64>().unwrap() + 1;
        let pv: u64 = acct["policy_version"].as_str().unwrap().parse().unwrap();
        let u = Tx::unsigned(kind, &me.id, nonce, height + 100, pv, args);
        let t = ledger::sign_tx(&me.keys, &chain, u, Value::empty()).expect("sign");
        let txid = ledger::txid(&chain, &t.as_list().unwrap()[0]);
        let mut retries = 0;
        let code = loop {
            let r = self.agent.post(&format!("{}/v1/tx", self.base)).send(&codec::encode(&t)[..]).map(|r| r.status().as_u16()).unwrap_or(0);
            if r == 429 && retries < 5 {
                retries += 1;
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            break r;
        };
        let tf = Instant::now();
        let mut final_h = None;
        while tf.elapsed() < Duration::from_secs(180) && code == 202 {
            if let Some(s) = self.get(&format!("/v1/tx/{txid}")) {
                if s["status"] == "finalized" {
                    final_h = s["height"].as_u64();
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        (code, txid, final_h, retries)
    }
    fn jobs(&self) -> Vec<Job> {
        self.get("/v1/jobs").and_then(|j| j["jobs"].as_array().cloned()).unwrap_or_default().iter().filter_map(|j| Job::parse(&jv(j)).ok()).collect()
    }
    fn time(&self) -> u64 {
        self.get("/v1/status").and_then(|s| s["time"].as_str().and_then(|x| x.parse().ok())).unwrap_or(0)
    }
}

fn emit(a: &Args, m: &J) {
    println!("{m}");
    if let Some(p) = &a.metrics {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
        writeln!(f, "{m}").unwrap();
    }
}

fn load_model(a: &Args) -> infer::Model {
    let dir = a.model.as_ref().expect("--model DIR required for inference");
    let t0 = Instant::now();
    let m = infer::Model::load(dir, a.threads).unwrap_or_else(|e| panic!("model: {e}"));
    eprintln!("model loaded in {:?}: bundle {}..", t0.elapsed(), &m.id[..24]);
    m
}

fn main() {
    let a = Args::parse();
    match a.cmd.as_ref().unwrap_or(&Cmd::Run { once: false, poll_ms: 1000, cheat: false }) {
        Cmd::SatGen { n, ratio, seed, k, out } => {
            let m = (*n * *ratio / 100) as usize;
            let (cl, _sol) = tvk::sat::planted(*n, m, *k, *seed);
            std::fs::write(out, tvk::sat::to_dimacs(*n, &cl)).unwrap();
            let (c0, t0) = (cpu_us(), Instant::now());
            let solved = tvk::sat::solve(*n, &cl, 0x5eed).is_some();
            println!("{}", json!({"vars": n, "clauses": m, "file": out, "local_solve_ms": t0.elapsed().as_millis(), "local_solve_cpu_ms": (cpu_us() - c0) / 1000, "solvable_here": solved}));
        }
        Cmd::ModelId => {
            let dir = a.model.as_ref().expect("--model DIR");
            println!("{}", infer::bundle_id(dir).unwrap());
        }
        Cmd::Tokenize { text } => {
            let tk = infer::Tokenizer::load(a.model.as_ref().expect("--model DIR")).unwrap();
            let ids = tk.chat_prompt(text);
            println!("{}", ids.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(","));
        }
        Cmd::Generate { text, max_tokens } => {
            let m = load_model(&a);
            let tk = infer::Tokenizer::load(a.model.as_ref().unwrap()).unwrap();
            let p = tk.chat_prompt(text);
            let t0 = Instant::now();
            let out = m.generate(&p, *max_tokens);
            println!("{}", json!({"prompt_tokens": p.len(), "output_tokens": out.len(), "ms": t0.elapsed().as_millis(), "text": tk.decode(&out), "ids": out}));
        }
        Cmd::BenchInfer { text, max_tokens } => {
            let m = load_model(&a);
            let tk = infer::Tokenizer::load(a.model.as_ref().unwrap()).unwrap();
            let p = tk.chat_prompt(text);
            let (c0, t0) = (cpu_us(), Instant::now());
            let out = m.generate(&p, *max_tokens);
            let (gen_ms, gen_cpu) = (t0.elapsed().as_secs_f64() * 1e3, cpu_us() - c0);
            let (c1, t1) = (cpu_us(), Instant::now());
            let r = m.verify(&p, &out, *max_tokens);
            let (ver_ms, ver_cpu) = (t1.elapsed().as_secs_f64() * 1e3, cpu_us() - c1);
            let mut bad = out.clone();
            let mid = bad.len() / 2;
            bad[mid] = (bad[mid] + 1) % m.cfg.vocab as u32;
            let rb = m.verify(&p, &bad, *max_tokens);
            println!(
                "{}",
                json!({
                    "prompt_tokens": p.len(), "output_tokens": out.len(), "text": tk.decode(&out),
                    "generate_ms": gen_ms, "generate_cpu_ms": gen_cpu / 1000, "verify_ms": ver_ms, "verify_cpu_ms": ver_cpu / 1000,
                    "verify_cpu_vs_generate": ver_cpu as f64 / gen_cpu.max(1) as f64,
                    "honest_verdict": r.map(|g| format!("pass (max gap {g})")).unwrap_or_else(|e| format!("fail: {e}")),
                    "tampered_verdict": rb.map(|g| format!("pass (max gap {g})")).unwrap_or_else(|e| format!("fail: {e}")),
                    "threads": a.threads, "electricity_wh": "unmeasured"
                })
            );
        }
        Cmd::Run { once, poll_ms, cheat } => run(&a, *once, *poll_ms, *cheat),
        Cmd::Verify { once, poll_ms } => verify_loop(&a, *once, *poll_ms),
    }
}

fn run(a: &Args, once: bool, poll_ms: u64, cheat: bool) {
    let me = Identity::load(&a.wallet).expect("load wallet");
    let node = Node::new(&a.node);
    let mut model: Option<infer::Model> = None;
    let mut done = std::collections::HashSet::new();
    eprintln!("pqn-worker {} executors=[sum-v1, sat-v1, infer-v1] cheat={cheat}", &me.id[..16]);
    loop {
        let now = node.time();
        let todo: Vec<Job> = node.jobs().into_iter().filter(|j| j.worker == me.id && !done.contains(&j.id) && j.deadline > now).collect();
        for job in todo {
            let (c0, t0) = (cpu_us(), Instant::now());
            let (result, detail): (Value, J) = match &job.task {
                Task::Sum(rows) => {
                    if rows.len() > MAX_ROWS {
                        continue;
                    }
                    let r = state::sum_v1(rows);
                    if !verify_sum(rows, &r) {
                        eprintln!("self-verification failed; not claiming");
                        continue;
                    }
                    (r, json!({"rows": rows.len()}))
                }
                Task::Sat(n, cl) => {
                    let Some(s) = tvk::sat::solve(*n, cl, 0x5eed) else {
                        eprintln!("sat-v1 {}: no assignment found within budget", &job.id[..16]);
                        done.insert(job.id.clone());
                        continue;
                    };
                    if !state::sat_check(*n, cl, &s) {
                        continue;
                    }
                    (Value::s(&s), json!({"vars": n, "clauses": cl.len()}))
                }
                Task::Infer(i) => {
                    let m = model.get_or_insert_with(|| load_model(a));
                    if m.id != i.model {
                        eprintln!("infer-v1 {}: model bundle mismatch (job wants {}..), skipping", &job.id[..16], &i.model[..16]);
                        done.insert(job.id.clone());
                        continue;
                    }
                    if job.status == JobStatus::Open {
                        let (code, _, fh, _) = node.send(&me, Kind::JobAccept, vec![Value::s(&job.id)]);
                        eprintln!("accepted {} (collateral {}): http {code} final {fh:?}", &job.id[..16], state::fmt_pqn(i.collateral));
                        if fh.is_none() {
                            continue;
                        }
                    } else if job.status != JobStatus::Accepted {
                        continue;
                    }
                    let mut out = m.generate(&i.prompt, i.max_tokens as usize);
                    if cheat && out.len() > 1 {
                        let k = out.len() / 2;
                        out[k] = (out[k] + 7) % m.cfg.vocab as u32; // a cheaper, wrong answer
                    }
                    (toks_value(&out), json!({"prompt_tokens": i.prompt.len(), "output_tokens": out.len(), "tampered": cheat}))
                }
            };
            let exec_ms = t0.elapsed().as_millis();
            let exec_cpu_ms = (cpu_us() - c0) / 1000;
            let (code, txid, final_h, retries) = node.send(&me, Kind::JobClaim, vec![Value::s(&job.id), result]);
            done.insert(job.id.clone());
            emit(
                a,
                &json!({
                    "role": "worker", "job": job.id, "executor": job.task.name(), "detail": detail,
                    "exec_ms": exec_ms, "exec_cpu_ms": exec_cpu_ms, "retries": retries, "http": code, "claim_txid": txid, "finalized_height": final_h,
                    "reward": state::fmt_pqn(job.reward + job.matching), "gpu": "none", "electricity_wh": "unmeasured",
                    "customer_payment": "sponsor-funded test atoms (no market value)"
                }),
            );
        }
        if once {
            break;
        }
        std::thread::sleep(Duration::from_millis(poll_ms));
    }
}

fn verify_loop(a: &Args, once: bool, poll_ms: u64) {
    let me = Identity::load(&a.wallet).expect("load wallet");
    let node = Node::new(&a.node);
    let m = load_model(a);
    let mut done = std::collections::HashSet::new();
    eprintln!("pqn-worker verifier {} model {}..", &me.id[..16], &m.id[..16]);
    loop {
        let todo: Vec<Job> = node.jobs().into_iter().filter(|j| j.status == JobStatus::Verifying && !done.contains(&j.id)).collect();
        for job in todo {
            let Some(i) = job.task.infer() else { continue };
            if i.verifier != me.id {
                continue;
            }
            let Some((out, _, _)) = &job.claim else { continue };
            let (c0, t0) = (cpu_us(), Instant::now());
            let verdict = if i.model != m.id { Err("model bundle mismatch".to_string()) } else { m.verify(&i.prompt, out, i.max_tokens as usize) };
            let (ms, cpu) = (t0.elapsed().as_millis(), (cpu_us() - c0) / 1000);
            let v = if verdict.is_ok() { "pass" } else { "fail" };
            let (code, txid, final_h, _) = node.send(&me, Kind::JobVerify, vec![Value::s(&job.id), Value::s(v)]);
            done.insert(job.id.clone());
            emit(
                a,
                &json!({
                    "role": "verifier", "job": job.id, "verdict": v, "reason": verdict.err(), "verify_ms": ms, "verify_cpu_ms": cpu,
                    "output_tokens": out.len(), "http": code, "verify_txid": txid, "finalized_height": final_h, "fee": state::fmt_pqn(i.verify_fee),
                    "note": "teacher-forced spot check: probabilistic, economically enforced; not a proof of computation"
                }),
            );
        }
        if once {
            break;
        }
        std::thread::sleep(Duration::from_millis(poll_ms));
    }
}
