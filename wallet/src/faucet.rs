//! `pqn faucet`: a small HTTP faucet for PureQoin TEST networks.
//!
//! It pays a fixed amount of test PQN from its own wallet to a registered
//! account, at most once per window per account and per client IP, and never
//! more than a rolling 24-hour cap in total. It binds localhost by default and
//! is meant to sit behind a reverse proxy or tunnel (e.g. Cloudflare Tunnel),
//! which supplies the client IP in `CF-Connecting-IP`.
//!
//! Privacy: client IPs are never stored; only a salted hash is kept, and only
//! for the length of the window. Test PQN has no value; there is no mainnet.

use crate::client::{jv, Client};
use serde_json::{json, Value as J};
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use tvk::codec::{self, Value};
use tvk::keyfile::Identity;
use tvk::ledger::{self, Kind, Tx};
use tvk::state;

pub struct Cfg {
    pub listen: String,
    pub amount: u64,
    pub window_ms: u64,
    pub daily_cap: u64,
    pub state_path: PathBuf,
    /// Take the client IP from CF-Connecting-IP (only safe behind Cloudflare).
    pub trust_cf: bool,
    /// Public node API base URL, used for the status link in responses (optional).
    pub public_api: Option<String>,
}

const DAY_MS: u64 = 86_400_000;
const MAX_BODY: u64 = 2048;

#[derive(Default)]
struct Book {
    salt: String,
    addr: HashMap<String, u64>,
    ip: HashMap<String, u64>,
    grants: Vec<(u64, u64)>,
}

impl Book {
    fn load(p: &PathBuf) -> Book {
        let Ok(b) = std::fs::read(p) else {
            return Book { salt: tvk::crypto::random_id(), ..Default::default() };
        };
        let j: J = serde_json::from_slice(&b).unwrap_or(J::Null);
        let map = |k: &str| -> HashMap<String, u64> {
            j[k].as_object().map(|o| o.iter().filter_map(|(k, v)| v.as_u64().map(|v| (k.clone(), v))).collect()).unwrap_or_default()
        };
        let grants = j["grants"].as_array().map(|a| a.iter().filter_map(|g| Some((g[0].as_u64()?, g[1].as_u64()?))).collect()).unwrap_or_default();
        let salt = j["salt"].as_str().map(str::to_string).unwrap_or_else(tvk::crypto::random_id);
        Book { salt, addr: map("addr"), ip: map("ip"), grants }
    }

    fn save(&self, p: &PathBuf) {
        let j = json!({ "salt": self.salt, "addr": self.addr, "ip": self.ip, "grants": self.grants.iter().map(|g| json!([g.0, g.1])).collect::<Vec<_>>() });
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, j.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, p);
        }
    }

    fn prune(&mut self, now: u64, window: u64) {
        self.addr.retain(|_, t| now.saturating_sub(*t) < window);
        self.ip.retain(|_, t| now.saturating_sub(*t) < window);
        self.grants.retain(|g| now.saturating_sub(g.0) < DAY_MS);
    }

    fn ip_key(&self, ip: &str) -> String {
        codec::h(&Value::l(vec![Value::s("faucet-ip"), Value::s(&self.salt), Value::s(ip)]))
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

fn reply(req: tiny_http::Request, code: u16, body: J) {
    let h = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
    let _ = req.respond(tiny_http::Response::from_string(body.to_string()).with_status_code(code).with_header(h));
}

fn page(req: tiny_http::Request, cfg: &Cfg, chain: &str) {
    let amount = state::fmt_pqn(cfg.amount);
    let hours = cfg.window_ms / 3_600_000;
    let html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PureQoin testnet faucet</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:40rem;margin:3rem auto;padding:0 1rem;color:#14213d}}input{{width:100%;font:14px monospace;padding:.5rem}}button{{margin-top:.5rem;padding:.5rem 1rem;font-size:1rem}}pre{{background:#f3f4f6;padding:.75rem;overflow:auto}}.warn{{color:#9a3412}}</style></head>
<body><h1>PureQoin testnet faucet</h1>
<p class="warn"><b>Test coins only.</b> Test PQN has no value and the test network may be reset at any time.</p>
<p>Get {amount} once every {hours} hours. Your account must be registered first:</p>
<pre>pqn keygen --out wallet
pqn --node https://testnet.pureqoin.com register --wait
pqn address</pre>
<form id="f"><label for="a">Account ID or tvkt: address</label><input id="a" name="address" required autocomplete="off" spellcheck="false" placeholder="tvkt:{c16}…">
<button>Send me test PQN</button></form><pre id="out" hidden></pre>
<script>
document.getElementById('f').onsubmit = async (e) => {{
  e.preventDefault();
  const o = document.getElementById('out'); o.hidden = false; o.textContent = 'Sending…';
  try {{
    const r = await fetch('claim', {{method:'POST', headers:{{'content-type':'application/json'}}, body: JSON.stringify({{address: document.getElementById('a').value.trim()}})}});
    o.textContent = JSON.stringify(await r.json(), null, 2);
  }} catch (err) {{ o.textContent = 'Request failed: ' + err; }}
}};
</script></body></html>"#,
        c16 = &chain[..16.min(chain.len())]
    );
    let h = tiny_http::Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
    let _ = req.respond(tiny_http::Response::from_string(html).with_header(h));
}

fn parse_target(body: &str, chain: &str) -> Result<String, String> {
    let raw = match serde_json::from_str::<J>(body) {
        Ok(j) => j["address"].as_str().unwrap_or("").to_string(),
        Err(_) => body.split('&').find_map(|kv| kv.strip_prefix("address=")).unwrap_or("").replace("%3A", ":").replace("%3a", ":"),
    };
    let raw = raw.trim();
    if raw.starts_with("tvkt:") {
        state::parse_address(raw, chain)
    } else {
        codec::check_hex(raw, Some(32)).map_err(|e| format!("address: {e}"))?;
        Ok(raw.to_string())
    }
}

pub fn run(c: Client, w: Identity, cfg: Cfg) {
    let chain = c.chain();
    let server = tiny_http::Server::http(&cfg.listen).unwrap_or_else(|e| {
        eprintln!("error: cannot listen on {}: {e}", cfg.listen);
        std::process::exit(1)
    });
    let mut book = Book::load(&cfg.state_path);
    book.save(&cfg.state_path);
    // Next nonce to use: max(finalized nonce + 1, last submitted + 1).
    let mut last_sent: u64 = 0;
    eprintln!(
        "faucet: {} on {} pays {} per {} h per account/IP, cap {} per 24 h; chain {}..",
        state::address(&chain, &w.id),
        cfg.listen,
        state::fmt_pqn(cfg.amount),
        cfg.window_ms / 3_600_000,
        state::fmt_pqn(cfg.daily_cap),
        &chain[..16]
    );
    for mut req in server.incoming_requests() {
        let path = req.url().split('?').next().unwrap_or("").to_string();
        let method = req.method().clone();
        match (method, path.as_str()) {
            (tiny_http::Method::Get, "/") => page(req, &cfg, &chain),
            (tiny_http::Method::Get, "/health") => {
                let bal = c.account(&w.id).and_then(|a| a["liquid"].as_str().and_then(|x| x.parse::<u64>().ok())).unwrap_or(0);
                let ok = bal >= cfg.amount + ledger::FEE;
                reply(req, if ok { 200 } else { 503 }, json!({ "ok": ok, "faucet": state::address(&chain, &w.id), "balance": state::fmt_pqn(bal) }));
            }
            (tiny_http::Method::Post, "/claim") => {
                let ip = {
                    let cf = if cfg.trust_cf { req.headers().iter().find(|h| h.field.equiv("CF-Connecting-IP")).map(|h| h.value.as_str().to_string()) } else { None };
                    cf.or_else(|| req.remote_addr().map(|a| a.ip().to_string())).unwrap_or_default()
                };
                let mut body = String::new();
                if req.as_reader().take(MAX_BODY).read_to_string(&mut body).is_err() {
                    reply(req, 400, json!({ "error": "bad request body" }));
                    continue;
                }
                let r = claim(&c, &w, &cfg, &chain, &mut book, &mut last_sent, &ip, &body);
                match r {
                    Ok(j) => reply(req, 200, j),
                    Err((code, m)) => reply(req, code, json!({ "error": m })),
                }
            }
            _ => reply(req, 404, json!({ "error": "not found" })),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn claim(c: &Client, w: &Identity, cfg: &Cfg, chain: &str, book: &mut Book, last_sent: &mut u64, ip: &str, body: &str) -> Result<J, (u16, String)> {
    let to = parse_target(body, chain).map_err(|e| (400, e))?;
    if to == w.id {
        return Err((400, "that is the faucet's own account".into()));
    }
    let now = now_ms();
    book.prune(now, cfg.window_ms);
    let wait = |t: u64| format!("already claimed; try again in about {} minutes", (cfg.window_ms.saturating_sub(now.saturating_sub(t)) / 60_000).max(1));
    if let Some(t) = book.addr.get(&to) {
        return Err((429, wait(*t)));
    }
    let ipk = book.ip_key(ip);
    if !ip.is_empty() {
        if let Some(t) = book.ip.get(&ipk) {
            return Err((429, wait(*t)));
        }
    }
    let given: u64 = book.grants.iter().map(|g| g.1).sum();
    if given.saturating_add(cfg.amount) > cfg.daily_cap {
        return Err((429, "the faucet has reached its 24-hour limit; try again later".into()));
    }
    if c.account(&to).is_none() {
        return Err((400, "account not registered (or not yet finalized): run `pqn register --wait` first".into()));
    }
    let me = c.account(&w.id).ok_or((503, "faucet account not available".to_string()))?;
    let acct = state::Account::parse(&jv(&me["account"])).map_err(|e| (503, format!("faucet account: {e}")))?;
    if acct.liquid < cfg.amount + ledger::FEE {
        return Err((503, "the faucet is empty; please tell the operators".into()));
    }
    let h = me["height"].as_u64().unwrap_or(0);
    // Re-sync the local nonce if our queue looks lost (expired or rejected).
    if *last_sent <= acct.nonce || *last_sent > acct.nonce + 64 {
        *last_sent = acct.nonce;
    }
    let mut tries = 0;
    let txid = loop {
        let nonce = *last_sent + 1;
        let u = Tx::unsigned(Kind::Pay, &w.id, nonce, h + 100, acct.policy_version, vec![Value::s(&to), Value::u(cfg.amount)]);
        let t = ledger::sign_tx(&w.keys, chain, u.clone(), Value::empty()).map_err(|e| (500, e.to_string()))?;
        let (code, j) = c.try_post_tx(&t).map_err(|e| (503, format!("node unreachable: {e}")))?;
        if code == 202 {
            *last_sent = nonce;
            break ledger::txid(chain, &u);
        }
        tries += 1;
        let reason = j["error"].as_str().unwrap_or("rejected").to_string();
        if tries < 2 && (reason.contains("nonce") || code == 409) {
            *last_sent = acct.nonce; // fall back to the finalized nonce and retry once
            continue;
        }
        return Err((502, format!("node rejected the payment: {reason}")));
    };
    book.addr.insert(to.clone(), now);
    if !ip.is_empty() {
        book.ip.insert(ipk, now);
    }
    book.grants.push((now, cfg.amount));
    book.save(&cfg.state_path);
    eprintln!("faucet: paid {} to {}.. tx {}..", state::fmt_pqn(cfg.amount), &to[..16], &txid[..16]);
    let mut out = json!({
        "status": "pending",
        "txid": txid,
        "amount": state::fmt_pqn(cfg.amount),
        "to": state::address(chain, &to),
        "note": "admitted to the mempool; final in about a second. Check with: pqn tx status <txid>",
    });
    if let Some(e) = &cfg.public_api {
        out["status_url"] = J::String(format!("{}/v1/tx/{txid}", e.trim_end_matches('/')));
    }
    Ok(out)
}
