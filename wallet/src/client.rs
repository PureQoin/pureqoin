//! Minimal HTTP client for the local node read API (plain HTTP to localhost; no
//! TLS stack is linked).

use serde_json::Value as J;
use std::path::Path;
use std::time::{Duration, Instant};
use tvk::codec::{self, Value};

pub struct Client {
    base: String,
    agent: ureq::Agent,
}

/// JSON array-of-strings -> canonical Value.
pub fn jv(j: &J) -> Value {
    match j {
        J::String(s) => Value::Str(s.clone()),
        J::Array(a) => Value::List(a.iter().map(jv).collect()),
        _ => panic!("not a canonical object"),
    }
}

fn die<T>(m: impl std::fmt::Display) -> T {
    eprintln!("error: {m}");
    std::process::exit(1)
}

impl Client {
    pub fn new(base: &str) -> Client {
        let agent: ureq::Agent = ureq::Agent::config_builder().http_status_as_error(false).timeout_global(Some(Duration::from_secs(60))).build().into();
        Client { base: base.trim_end_matches('/').to_string(), agent }
    }

    pub fn get_status(&self, path: &str) -> Option<(u16, J)> {
        let mut r = self.agent.get(&format!("{}{}", self.base, path)).call().ok()?;
        let code = r.status().as_u16();
        let b = r.body_mut().with_config().limit(1 << 31).read_to_vec().ok()?;
        Some((code, serde_json::from_slice(&b).ok()?))
    }

    pub fn get(&self, path: &str) -> Option<J> {
        match self.get_status(path) {
            Some((200, j)) => Some(j),
            _ => None,
        }
    }

    pub fn try_status(&self) -> Option<J> {
        self.get("/v1/status")
    }

    pub fn status(&self) -> J {
        self.try_status().unwrap_or_else(|| die(format!("node {} unreachable", self.base)))
    }

    pub fn chain(&self) -> String {
        self.status()["chain"].as_str().unwrap().to_string()
    }

    pub fn account(&self, id: &str) -> Option<J> {
        self.get(&format!("/v1/account/{id}"))
    }

    /// (next nonce, policy_version, finalized height)
    pub fn next_nonce(&self, id: &str) -> (u64, u64, u64) {
        let a = self.account(id).unwrap_or_else(|| die("sender account not registered/finalized"));
        // Use the canonical account array (INTEROP) so this works against any client:
        // [id, liquid, bond, nonce, policy_version, policy, exit_height, recovery, vkeys].
        let acct = tvk::state::Account::parse(&jv(&a["account"])).unwrap_or_else(|e| die(format!("bad account object: {e}")));
        let h = a["height"].as_u64().unwrap_or_else(|| self.status()["height"].as_u64().unwrap());
        (acct.nonce + 1, acct.policy_version, h)
    }

    /// Like post_tx, but a transport failure is returned instead of exiting
    /// (for long-running services such as the faucet).
    pub fn try_post_tx(&self, t: &Value) -> Result<(u16, J), String> {
        let body = codec::encode(t);
        let mut r = self.agent.post(&format!("{}/v1/tx", self.base)).content_type("application/json").send(&body[..]).map_err(|e| e.to_string())?;
        let code = r.status().as_u16();
        let b = r.body_mut().read_to_vec().unwrap_or_default();
        Ok((code, serde_json::from_slice(&b).unwrap_or(J::Null)))
    }

    pub fn post_tx(&self, t: &Value) -> (u16, J) {
        let body = codec::encode(t);
        match self.agent.post(&format!("{}/v1/tx", self.base)).content_type("application/json").send(&body[..]) {
            Ok(mut r) => {
                let code = r.status().as_u16();
                let b = r.body_mut().read_to_vec().unwrap_or_default();
                (code, serde_json::from_slice(&b).unwrap_or(J::Null))
            }
            Err(e) => die(format!("submit failed: {e}")),
        }
    }

    /// Wait until a finalized transaction is also covered by an anchor certificate.
    pub fn wait_anchored(&self, txid: &str, timeout: Duration) -> Option<J> {
        let t0 = Instant::now();
        while t0.elapsed() < timeout {
            if let Some(j) = self.get(&format!("/v1/tx/{txid}")) {
                if j["finality"] == "anchored" {
                    return Some(j);
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        None
    }

    pub fn wait_final(&self, txid: &str, timeout: Duration) -> Option<J> {
        let t0 = Instant::now();
        while t0.elapsed() < timeout {
            if let Some(j) = self.get(&format!("/v1/tx/{txid}")) {
                if j["status"] == "finalized" {
                    return Some(j);
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        None
    }

    /// Submit; print PENDING (admitted, not final) and, with `wait`, FINALIZED
    /// only after the tx is in a finalized block with a QC.
    pub fn submit_and_report(&self, t: &Value, wait: bool) -> String {
        let txid = tvk::ledger::txid(&self.chain(), &t.as_list().unwrap()[0]);
        let (code, j) = self.post_tx(t);
        if code != 202 {
            println!("{}", serde_json::json!({"txid": txid, "http": code, "status": "REJECTED", "reason": j["error"]}));
            std::process::exit(3);
        }
        eprintln!("PENDING  {txid} (admitted to mempool — not final)");
        if wait {
            match self.wait_final(&txid, Duration::from_secs(600)) {
                Some(f) => {
                    let n = f["qc"].as_array().map(|a| a.len()).unwrap_or(0);
                    println!("{}", serde_json::json!({"txid": txid, "status": "FINALIZED", "finality": f["finality"], "height": f["height"], "block_id": f["block_id"], "qc_signatures": n}));
                }
                None => {
                    println!("{}", serde_json::json!({"txid": txid, "status": "PENDING", "note": "not finalized within timeout"}));
                    std::process::exit(4);
                }
            }
        } else {
            println!("{}", serde_json::json!({"txid": txid, "status": "PENDING"}));
        }
        txid
    }

    pub fn export(&self, out: &Path, genesis: &Path) {
        std::fs::create_dir_all(out.join("blocks")).unwrap();
        std::fs::create_dir_all(out.join("states")).unwrap();
        std::fs::copy(genesis, out.join("genesis.json")).unwrap_or_else(|e| die(e));
        let tip = self.status()["height"].as_u64().unwrap();
        for h in 1..=tip {
            let b = self.get(&format!("/v1/block/{h}")).unwrap_or_else(|| die(format!("block {h} missing")));
            let v = Value::l(vec![jv(&b["block"]), jv(&b["qc"])]);
            tvk::keyfile::write_line(&out.join(format!("blocks/{h:08}.tvk")), &v, false).unwrap();
        }
        // Nodes keep periodic snapshots only; the full state is exported at the tip.
        if let Some(s) = self.get(&format!("/v1/state/{tip}")) {
            if s.get("state").is_some() {
                tvk::keyfile::write_line(&out.join(format!("states/{tip:08}.tvk")), &jv(&s["state"]), false).unwrap();
            }
        }
        println!("{}", serde_json::json!({"exported_blocks": tip, "dir": out}));
    }
}
