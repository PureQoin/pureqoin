//! pqn-worker: polls the local node for jobs reserved for this wallet, runs the
//! allowlisted `sum-v1` executor (no downloaded code, no network/file access
//! inside the executor, row and time caps), independently re-verifies the
//! result with a second code path, and submits `job_claim`. Emits one JSON
//! metrics line per job: duration, CPU, verifier cost, retries, payment.
//! Electricity is NOT measured here (reported as "unmeasured").

use clap::Parser;
use serde_json::{json, Value as J};
use std::time::{Duration, Instant};
use tvk::codec::{self, Value};
use tvk::keyfile::Identity;
use tvk::ledger::{self, Kind, Tx};
use tvk::state::{self, Job};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "http://127.0.0.1:27600")]
    node: String,
    #[arg(long, default_value = "wallet")]
    wallet: std::path::PathBuf,
    /// Exit after processing currently open jobs.
    #[arg(long)]
    once: bool,
    #[arg(long, default_value_t = 1000)]
    poll_ms: u64,
    /// Append metrics JSON lines here.
    #[arg(long)]
    metrics: Option<std::path::PathBuf>,
}

const ALLOWLIST: &[&str] = &["sum-v1"];
const MAX_ROWS: usize = 4096;
const MAX_EXEC: Duration = Duration::from_secs(5);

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

/// Independent second code path for verification (fold, u128).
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

fn main() {
    let a = Args::parse();
    let me = Identity::load(&a.wallet).expect("load wallet");
    let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).build().into();
    let get = |p: &str| -> Option<J> {
        let mut r = agent.get(&format!("{}{}", a.node, p)).call().ok()?;
        if r.status() != 200 {
            return None;
        }
        serde_json::from_slice(&r.body_mut().with_config().limit(1 << 30).read_to_vec().ok()?).ok()
    };
    let mut done = std::collections::HashSet::new();
    eprintln!("pqn-worker {} executors={ALLOWLIST:?} max_rows={MAX_ROWS}", &me.id[..16]);
    loop {
        let Some(st) = get("/v1/status") else {
            std::thread::sleep(Duration::from_millis(a.poll_ms));
            continue;
        };
        let chain = st["chain"].as_str().unwrap().to_string();
        let height = st["height"].as_u64().unwrap();
        let jobs = get("/v1/jobs").map(|j| j["jobs"].as_array().cloned().unwrap_or_default()).unwrap_or_default();
        let mine: Vec<Job> = jobs.iter().filter_map(|j| Job::parse(&jv(j)).ok()).filter(|j| j.worker == me.id && !done.contains(&j.id)).collect();
        for job in mine {
            if job.deadline < height + 1 {
                continue;
            }
            let executor = "sum-v1"; // the only task type in this profile
            if !ALLOWLIST.contains(&executor) || job.rows.len() > MAX_ROWS {
                eprintln!("skipping job {}: not allowlisted / over caps", &job.id[..16]);
                continue;
            }
            let (c0, t0) = (cpu_us(), Instant::now());
            let result = state::sum_v1(&job.rows);
            let exec = t0.elapsed();
            let exec_cpu = cpu_us() - c0;
            if exec > MAX_EXEC {
                eprintln!("job {} exceeded time cap", &job.id[..16]);
                continue;
            }
            let t1 = Instant::now();
            let ok = verify_sum(&job.rows, &result);
            let verify = t1.elapsed();
            if !ok {
                eprintln!("self-verification failed; not claiming");
                continue;
            }
            let acct = get(&format!("/v1/account/{}", me.id)).expect("worker account must be registered");
            let nonce: u64 = acct["nonce"].as_str().unwrap().parse::<u64>().unwrap() + 1;
            let pv: u64 = acct["policy_version"].as_str().unwrap().parse().unwrap();
            let u = Tx::unsigned(Kind::JobClaim, &me.id, nonce, height + 50, pv, vec![Value::s(&job.id), result.clone()]);
            let ts = Instant::now();
            let t = ledger::sign_tx(&me.keys, &chain, u, Value::empty()).expect("sign");
            let sign = ts.elapsed();
            let txid = ledger::txid(&chain, &t.as_list().unwrap()[0]);
            let mut retries = 0;
            let code = loop {
                let r = agent.post(&format!("{}/v1/tx", a.node)).send(&codec::encode(&t)[..]).map(|r| r.status().as_u16()).unwrap_or(0);
                if r == 429 && retries < 5 {
                    retries += 1;
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }
                break r;
            };
            let tf = Instant::now();
            let mut final_h = None;
            while tf.elapsed() < Duration::from_secs(120) && code == 202 {
                if let Some(s) = get(&format!("/v1/tx/{txid}")) {
                    if s["status"] == "finalized" {
                        final_h = s["height"].as_u64();
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            done.insert(job.id.clone());
            let m = json!({
                "job": job.id, "executor": executor, "rows": job.rows.len(), "result": codec::encode(&result).iter().map(|b| *b as char).collect::<String>(),
                "exec_us": exec.as_micros(), "exec_cpu_us": exec_cpu, "verify_us": verify.as_micros(), "sign_ms": sign.as_millis(),
                "retries": retries, "http": code, "claim_txid": txid, "finalized_height": final_h,
                "reward_atoms": job.reward, "match_atoms": job.matching, "payment_pqn": state::fmt_pqn(job.reward + job.matching),
                "gpu": "none", "electricity_wh": "unmeasured", "carbon_intensity": "unmeasured", "customer_payment": "sponsor-funded test atoms (no market value)"
            });
            println!("{m}");
            if let Some(p) = &a.metrics {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
                writeln!(f, "{m}").unwrap();
            }
        }
        if a.once {
            break;
        }
        std::thread::sleep(Duration::from_millis(a.poll_ms));
    }
}
