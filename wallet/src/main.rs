//! `pqn` — PureQoin command-line wallet and tools (TVK/1, test networks only).
//!
//! Secrets stay in the local wallet directory (mode 0600) and are never sent to
//! a node. "Admitted" (HTTP 202) is shown as PENDING; only a finalized block
//! with a quorum certificate is shown as FINALIZED.

mod backup;
mod client;
mod verify;

use clap::{Parser, Subcommand};
use client::Client;
use serde_json::Value as J;
use std::path::{Path, PathBuf};
use tvk::codec::{self, Value};
use tvk::crypto::Suite;
use tvk::keyfile::Identity;
use tvk::ledger::{self, ChanState, Kind, Tx};
use tvk::state::{self, Job};

#[derive(Parser)]
#[command(name = "pqn", about = "PureQoin (PQN) wallet & tools — TVK/1 test networks only", version)]
struct Cli {
    /// Node read API.
    #[arg(long, global = true, default_value = "http://127.0.0.1:27600", env = "PQN_NODE")]
    node: String,
    /// Wallet directory (identity.pub + secret.key).
    #[arg(long, global = true, default_value = "wallet", env = "PQN_WALLET")]
    wallet: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a fresh random account ID and keys (OS CSPRNG).
    Keygen {
        #[arg(long)]
        out: PathBuf,
        /// Suites: 1 (SLH-DSA-SHA2-256f), 2 (SLH-DSA-SHAKE-256s) or 1,2.
        #[arg(long, default_value = "1,2")]
        suites: String,
    },
    /// Assemble a genesis manifest from four identity.pub files.
    Genesis {
        #[arg(long)]
        label: String,
        #[arg(long)]
        out: PathBuf,
        pubs: Vec<PathBuf>,
    },
    /// Show chain status.
    Status,
    /// Print this wallet's address.
    Address,
    /// Register this wallet's account on chain (free, needs a finalized block).
    Register {
        #[arg(long)]
        wait: bool,
    },
    /// Show finalized balance.
    Balance { id: Option<String> },
    /// Pay PQN to an account ID or tvkt: address.
    Send {
        #[arg(long)]
        to: String,
        /// Atoms (integer) or "<x>PQN".
        #[arg(long)]
        amount: String,
        #[arg(long)]
        wait: bool,
    },
    Bond {
        #[arg(long)]
        amount: String,
        #[arg(long)]
        wait: bool,
    },
    Unbond {
        #[arg(long)]
        wait: bool,
    },
    /// Add a second signature suite (single -> dual) or switch suite.
    Rotate {
        /// Resulting suites, e.g. "1,2".
        #[arg(long)]
        to: String,
        #[arg(long)]
        wait: bool,
    },
    #[command(subcommand)]
    Job(JobCmd),
    #[command(subcommand)]
    Channel(ChanCmd),
    #[command(subcommand)]
    Tx(TxCmd),
    /// Encrypted backup of the wallet (Argon2id + AES-256-GCM).
    Backup {
        #[arg(long)]
        out: PathBuf,
    },
    /// Restore a wallet from an encrypted backup.
    Restore {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export the finalized chain (genesis + blocks + QCs) from a node.
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        genesis: PathBuf,
    },
    /// Replay and verify an exported chain from genesis (QCs, roots, supply).
    Verify { dir: PathBuf },
    /// Print a payment-request URI and render it as a QR code in the terminal.
    Invoice {
        #[arg(long)]
        amount: String,
    },
    /// Localhost-only signing helper for the browser explorer. Every request is
    /// shown here and needs an explicit "y" before the wallet signs.
    SignHelper {
        #[arg(long, default_value = "127.0.0.1:27700")]
        listen: String,
    },
    /// TEST TOOL: sign two CONFLICTING prevotes for (height, round) with this
    /// (validator) wallet, printing them as canonical lines. Used by the fault
    /// suite to demonstrate equivocation detection and slashing evidence.
    DebugEquivocate {
        #[arg(long)]
        height: u64,
        #[arg(long, default_value_t = 0)]
        round: u64,
    },
    /// Wait until the chain reaches a height.
    WaitHeight {
        height: u64,
        #[arg(long, default_value_t = 600)]
        timeout_s: u64,
    },
}

#[derive(Subcommand)]
enum JobCmd {
    /// Sponsor a sum-v1 job for a reserved worker.
    Open {
        #[arg(long)]
        worker: String,
        /// JSON file: [["label","value"],...] sorted by label.
        #[arg(long)]
        rows: PathBuf,
        #[arg(long)]
        reward: String,
        #[arg(long, default_value = "0")]
        matching: String,
        #[arg(long, default_value_t = 200)]
        deadline_blocks: u64,
        #[arg(long)]
        wait: bool,
    },
    /// Compute the job locally (allowlisted executor sum-v1) and claim it.
    Work {
        #[arg(long)]
        job: String,
        /// Submit this result instead of the computed one (negative tests).
        #[arg(long)]
        force_result: Option<String>,
        #[arg(long)]
        wait: bool,
    },
    Refund {
        #[arg(long)]
        job: String,
        #[arg(long)]
        wait: bool,
    },
    List,
}

#[derive(Subcommand)]
enum ChanCmd {
    Open {
        #[arg(long)]
        peer: String,
        #[arg(long)]
        deposit: String,
        #[arg(long)]
        wait: bool,
    },
    /// Sign a channel state C=[id,seq,balA,balB] (one half of a joint witness).
    Sign {
        #[arg(long)]
        channel: String,
        #[arg(long)]
        seq: u64,
        #[arg(long)]
        a: u64,
        #[arg(long)]
        b: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Combine two half-signatures into a joint state file.
    Join {
        #[arg(long)]
        a: PathBuf,
        #[arg(long)]
        b: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    Close {
        #[arg(long)]
        channel: String,
        /// Joint state file; omit for the initial refund close (A only).
        #[arg(long)]
        state: Option<PathBuf>,
        #[arg(long)]
        wait: bool,
    },
    Challenge {
        #[arg(long)]
        channel: String,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        wait: bool,
    },
    Settle {
        #[arg(long)]
        channel: String,
        #[arg(long)]
        wait: bool,
    },
    Show { channel: String },
}

#[derive(Subcommand)]
enum TxCmd {
    /// Build an UNSIGNED payment for offline signing.
    BuildPay {
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Offline signer: display and check every field, then sign.
    Sign {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Expected chain ID (trusted, entered on the offline device).
        #[arg(long)]
        chain: String,
        #[arg(long)]
        yes: bool,
    },
    /// Submit a signed transaction file.
    Submit {
        file: PathBuf,
        #[arg(long)]
        wait: bool,
    },
    /// Show a transaction's status.
    Status { txid: String },
}

fn die<T>(m: impl std::fmt::Display) -> T {
    eprintln!("error: {m}");
    std::process::exit(1)
}

pub fn parse_amount(s: &str) -> u64 {
    let s = s.trim();
    if let Some(p) = s.strip_suffix("PQN").or_else(|| s.strip_suffix("pqn")) {
        let p = p.trim();
        let (i, f) = p.split_once('.').unwrap_or((p, ""));
        if f.len() > 8 {
            die::<()>("at most 8 decimals");
        }
        let i: u64 = i.parse().unwrap_or_else(|_| die("bad amount"));
        let f: u64 = if f.is_empty() { 0 } else { format!("{f:0<8}").parse().unwrap_or_else(|_| die("bad amount")) };
        i.checked_mul(state::ATOMS_PER_PQN).and_then(|x| x.checked_add(f)).unwrap_or_else(|| die("amount overflow"))
    } else {
        codec::parse_u64(s).unwrap_or_else(|_| die("amount must be atoms (integer) or <x>PQN"))
    }
}

fn load_wallet(dir: &Path) -> Identity {
    Identity::load(dir).unwrap_or_else(|e| die(format!("cannot load wallet {}: {e}", dir.display())))
}

/// Accept a raw 64-hex ID or a tvkt: address (checksum + chain verified).
fn parse_recipient(s: &str, chain: &str) -> String {
    if s.starts_with("tvkt:") {
        state::parse_address(s, chain).unwrap_or_else(|e| die(e))
    } else {
        codec::check_hex(s, Some(32)).unwrap_or_else(|e| die(format!("recipient: {e}")));
        s.to_string()
    }
}

fn main() {
    let cli = Cli::parse();
    let c = Client::new(&cli.node);
    match cli.cmd {
        Cmd::Keygen { out, suites } => {
            let su = parse_suites(&suites);
            let id = Identity::generate(&su).unwrap_or_else(|e| die(e));
            id.save(&out).unwrap_or_else(|e| die(e));
            println!("{}", serde_json::json!({"id": id.id, "suites": suites, "identity": out.join("identity.pub"), "note": "share the address only after registration is finalized"}));
        }
        Cmd::Genesis { label, out, mut pubs } => {
            if pubs.len() != 4 {
                die::<()>("exactly four identity.pub files required");
            }
            pubs.sort();
            let mut vals: Vec<(String, Value)> = pubs
                .iter()
                .map(|p| {
                    let (id, pol) = tvk::keyfile::read_public(p).unwrap_or_else(|e| die(e));
                    (id, pol.to_value())
                })
                .collect();
            vals.sort_by(|a, b| a.0.cmp(&b.0));
            let gv = Value::l(vec![Value::s("1"), Value::s(&label), Value::l(vals.into_iter().map(|(id, p)| Value::l(vec![Value::s(id), p])).collect())]);
            let g = state::Genesis::parse(&gv).unwrap_or_else(|e| die(format!("invalid genesis: {e}")));
            tvk::keyfile::write_line(&out, &gv, false).unwrap_or_else(|e| die(e));
            println!("{}", serde_json::json!({"chain": g.chain, "label": g.label, "genesis": out, "validators": g.validators.iter().map(|v| v.0.clone()).collect::<Vec<_>>()}));
        }
        Cmd::Status => println!("{}", serde_json::to_string_pretty(&c.status()).unwrap()),
        Cmd::Address => {
            let w = load_wallet(&cli.wallet);
            let chain = c.chain();
            println!("{}", state::address(&chain, &w.id));
        }
        Cmd::Register { wait } => {
            let w = load_wallet(&cli.wallet);
            let st = c.status();
            let h: u64 = st["height"].as_u64().unwrap();
            let u = Tx::unsigned(Kind::Register, &w.id, 0, h + 100, 0, vec![w.policy().to_value()]);
            let t = ledger::sign_tx(&w.keys, &c.chain(), u, Value::empty()).unwrap_or_else(|e| die(e));
            c.submit_and_report(&t, wait);
        }
        Cmd::Balance { id } => {
            let id = id.unwrap_or_else(|| load_wallet(&cli.wallet).id);
            let a = c.account(&id).unwrap_or_else(|| die("account not found (not registered or not finalized)"));
            println!("{}", serde_json::to_string_pretty(&a).unwrap());
        }
        Cmd::Send { to, amount, wait } => {
            let w = load_wallet(&cli.wallet);
            let chain = c.chain();
            let to = parse_recipient(&to, &chain);
            let amt = parse_amount(&amount);
            send(&c, &w, Kind::Pay, vec![Value::s(&to), Value::u(amt)], wait);
        }
        Cmd::Bond { amount, wait } => {
            let w = load_wallet(&cli.wallet);
            send(&c, &w, Kind::Bond, vec![Value::u(parse_amount(&amount))], wait);
        }
        Cmd::Unbond { wait } => {
            let w = load_wallet(&cli.wallet);
            send(&c, &w, Kind::Unbond, vec![], wait);
        }
        Cmd::Rotate { to, wait } => rotate(&c, &cli.wallet, &to, wait),
        Cmd::Job(j) => job(&c, &cli.wallet, j),
        Cmd::Channel(ch) => channel(&c, &cli.wallet, ch),
        Cmd::Tx(t) => txcmd(&c, &cli.wallet, t),
        Cmd::Backup { out } => backup::backup(&cli.wallet, &out),
        Cmd::Restore { input, out } => backup::restore(&input, &out),
        Cmd::Export { out, genesis } => c.export(&out, &genesis),
        Cmd::Verify { dir } => {
            let ok = verify::verify_export(&dir);
            std::process::exit(if ok { 0 } else { 1 });
        }
        Cmd::Invoice { amount } => {
            let w = load_wallet(&cli.wallet);
            let chain = c.chain();
            let uri = format!("{}?amount={}", state::address(&chain, &w.id), parse_amount(&amount));
            let code = qrcode::QrCode::new(uri.as_bytes()).unwrap_or_else(|e| die(e));
            println!("{}", code.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build());
            println!("{uri}\n(amount in atoms; payer must verify chain and checksum; invoice is a request, not a payment)");
        }
        Cmd::SignHelper { listen } => sign_helper(&c, &cli.wallet, &listen),
        Cmd::DebugEquivocate { height, round } => {
            let w = load_wallet(&cli.wallet);
            let chain = c.chain();
            for t in ["a".repeat(256), "nil".to_string()] {
                let target = if t == "nil" { None } else { Some(t.as_str()) };
                let obj = ledger::Vote::sign_obj(height, round, false, target, &w.id);
                let wit = w.keys.sign("vote", &chain, &obj).unwrap_or_else(|e| die(e));
                let mut f = obj.as_list().unwrap().to_vec();
                f.push(wit);
                println!("{}", String::from_utf8(codec::encode(&Value::l(f))).unwrap());
            }
        }
        Cmd::WaitHeight { height, timeout_s } => {
            let t0 = std::time::Instant::now();
            loop {
                let h = c.try_status().and_then(|s| s["height"].as_u64()).unwrap_or(0);
                if h >= height {
                    println!("{h}");
                    break;
                }
                if t0.elapsed().as_secs() > timeout_s {
                    die::<()>(format!("timeout waiting for height {height} (at {h})"));
                }
                std::thread::sleep(std::time::Duration::from_millis(300));
            }
        }
    }
}

fn parse_suites(s: &str) -> Vec<Suite> {
    s.split(',').map(|x| Suite::from_str(x.trim()).unwrap_or_else(|e| die(e))).collect()
}

/// Build, sign and submit a non-registration transaction from the wallet.
fn send(c: &Client, w: &Identity, kind: Kind, args: Vec<Value>, wait: bool) -> String {
    let t = build_signed(c, w, kind, args, Value::empty());
    c.submit_and_report(&t, wait)
}

fn build_signed(c: &Client, w: &Identity, kind: Kind, args: Vec<Value>, extra: Value) -> Value {
    let (nonce, pv, h) = c.next_nonce(&w.id);
    let u = Tx::unsigned(kind, &w.id, nonce, h + 100, pv, args);
    ledger::sign_tx(&w.keys, &c.chain(), u, extra).unwrap_or_else(|e| die(e))
}

fn rotate(c: &Client, dir: &Path, to: &str, wait: bool) {
    let w = load_wallet(dir);
    let want = parse_suites(to);
    // Keep existing keys for suites that remain; generate keys for new suites.
    let mut keys = Vec::new();
    for s in &want {
        match w.keys.0.iter().find(|k| k.suite == *s) {
            Some(k) => keys.push(tvk::crypto::SecretKey::from_raw(k.suite, k.raw()).unwrap()),
            None => keys.push(tvk::crypto::SecretKey::generate(*s).unwrap_or_else(|e| die(e))),
        }
    }
    keys.sort_by_key(|k| k.suite);
    let new = Identity { id: w.id.clone(), keys: tvk::crypto::KeySet(keys) };
    // Save the pending new keys BEFORE submitting so they cannot be lost.
    let pend = dir.join("pending-rotation");
    new.save(&pend).unwrap_or_else(|e| die(e));
    let (nonce, pv, h) = c.next_nonce(&w.id);
    let t = ledger::sign_rotate(&w.keys, &new.keys, &c.chain(), &w.id, nonce, h + 100, pv).unwrap_or_else(|e| die(e));
    let txid = c.submit_and_report(&t, true);
    let _ = (wait, txid);
    // Finalized: archive the old key, activate the new policy.
    let old = dir.join(format!("secret.key.v{pv}"));
    std::fs::rename(dir.join("secret.key"), &old).unwrap_or_else(|e| die(e));
    new.save(dir).unwrap_or_else(|e| die(e));
    std::fs::remove_dir_all(&pend).ok();
    println!("{}", serde_json::json!({"rotated": true, "policy_version": pv + 1, "suites": to, "old_key_archived": old}));
}

fn job(c: &Client, dir: &Path, j: JobCmd) {
    match j {
        JobCmd::Open { worker, rows, reward, matching, deadline_blocks, wait } => {
            let w = load_wallet(dir);
            let rv: J = serde_json::from_slice(&std::fs::read(&rows).unwrap_or_else(|e| die(e))).unwrap_or_else(|e| die(e));
            let rows_v = Value::l(
                rv.as_array()
                    .unwrap_or_else(|| die("rows must be a JSON array"))
                    .iter()
                    .map(|r| Value::l(vec![Value::s(r[0].as_str().unwrap()), Value::s(r[1].as_str().unwrap())]))
                    .collect(),
            );
            state::parse_rows(&rows_v).unwrap_or_else(|e| die(format!("rows: {e}")));
            let chain = c.chain();
            let worker = parse_recipient(&worker, &chain);
            let h = c.status()["height"].as_u64().unwrap();
            let args = vec![Value::s(&worker), Value::u(h + 1 + deadline_blocks), Value::u(parse_amount(&reward)), Value::u(parse_amount(&matching)), rows_v];
            send(c, &w, Kind::JobOpen, args, wait);
        }
        JobCmd::Work { job, force_result, wait } => {
            let w = load_wallet(dir);
            let jobs = c.get("/v1/jobs").unwrap_or_else(|| die("node unreachable"));
            let found = jobs["jobs"].as_array().unwrap().iter().find(|x| x[0].as_str() == Some(job.as_str())).cloned();
            let Some(jv) = found else {
                // Job closed/unknown: with --force-result submit anyway so the
                // NODE (not this client) demonstrates the rejection.
                let r = force_result.unwrap_or_else(|| die("job not open"));
                send(c, &w, Kind::JobClaim, vec![Value::s(&job), codec::strs(&r.split(',').collect::<Vec<_>>())], wait);
                return;
            };
            let rec = Job::parse(&client::jv(&jv)).unwrap_or_else(|e| die(e));
            if rec.worker != w.id {
                eprintln!("warning: this wallet is not the designated worker; the claim will be rejected");
            }
            let t0 = std::time::Instant::now();
            let result = state::sum_v1(&rec.rows);
            let dt = t0.elapsed();
            let submitted = match force_result {
                Some(r) => codec::strs(&r.split(',').collect::<Vec<_>>()),
                None => result.clone(),
            };
            eprintln!("sum-v1 over {} rows = {} ({:?})", rec.rows.len(), String::from_utf8(codec::encode(&result)).unwrap(), dt);
            send(c, &w, Kind::JobClaim, vec![Value::s(&job), submitted], wait);
        }
        JobCmd::Refund { job, wait } => {
            let w = load_wallet(dir);
            send(c, &w, Kind::JobRefund, vec![Value::s(&job)], wait);
        }
        JobCmd::List => println!("{}", serde_json::to_string_pretty(&c.get("/v1/jobs").unwrap()).unwrap()),
    }
}

fn read_value(p: &Path) -> Value {
    let b = std::fs::read(p).unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
    codec::decode(b.strip_suffix(b"\n").unwrap_or(&b)).unwrap_or_else(|e| die(e))
}

fn channel(c: &Client, dir: &Path, ch: ChanCmd) {
    match ch {
        ChanCmd::Open { peer, deposit, wait } => {
            let w = load_wallet(dir);
            let peer = parse_recipient(&peer, &c.chain());
            send(c, &w, Kind::ChannelOpen, vec![Value::s(&peer), Value::u(parse_amount(&deposit))], wait);
        }
        ChanCmd::Sign { channel, seq, a, b, out } => {
            let w = load_wallet(dir);
            // Verify against the on-chain record: party, deposit, monotonic seq.
            let rec = c.get(&format!("/v1/channels/{channel}")).unwrap_or_else(|| die("channel not open"));
            let r = state::Channel::parse(&client::jv(&rec["channel"])).unwrap_or_else(|e| die(e));
            if w.id != r.a && w.id != r.b {
                die::<()>("this wallet is not a party to the channel");
            }
            if a.checked_add(b) != Some(r.deposit) || seq < 1 || seq <= r.seq {
                die::<()>("refusing: balances must sum to deposit and seq must exceed the on-chain seq");
            }
            let cv = ChanState::make(&channel, seq, a, b);
            let wit = ledger::sign_channel(&w.keys, &c.chain(), &cv).unwrap_or_else(|e| die(e));
            let side = if w.id == r.a { "A" } else { "B" };
            tvk::keyfile::write_line(&out, &Value::l(vec![Value::s(side), cv, wit]), false).unwrap();
            println!("{}", serde_json::json!({"signed": side, "seq": seq, "a": a, "b": b, "note": "conditional off-chain state; not globally final"}));
        }
        ChanCmd::Join { a, b, out } => {
            let (va, vb) = (read_value(&a), read_value(&b));
            let (fa, fb) = (va.tuple(3).unwrap(), vb.tuple(3).unwrap());
            if fa[1] != fb[1] {
                die::<()>("the two halves sign different states");
            }
            let (wa, wb) = match (fa[0].as_str().unwrap(), fb[0].as_str().unwrap()) {
                ("A", "B") => (fa[2].clone(), fb[2].clone()),
                ("B", "A") => (fb[2].clone(), fa[2].clone()),
                _ => die("need one A half and one B half"),
            };
            tvk::keyfile::write_line(&out, &Value::l(vec![fa[1].clone(), Value::l(vec![wa, wb])]), false).unwrap();
            println!("joint state written to {}", out.display());
        }
        ChanCmd::Close { channel, state: sf, wait } => {
            let w = load_wallet(dir);
            let (cv, wv) = match sf {
                Some(p) => {
                    let v = read_value(&p);
                    let f = v.tuple(2).unwrap();
                    (f[0].clone(), f[1].clone())
                }
                None => {
                    let rec = c.get(&format!("/v1/channels/{channel}")).unwrap_or_else(|| die("channel not open"));
                    let r = state::Channel::parse(&client::jv(&rec["channel"])).unwrap();
                    (ChanState::make(&channel, 0, r.deposit, 0), Value::empty())
                }
            };
            send(c, &w, Kind::ChannelClose, vec![Value::s(&channel), cv, wv], wait);
        }
        ChanCmd::Challenge { channel, state: sf, wait } => {
            let w = load_wallet(dir);
            let v = read_value(&sf);
            let f = v.tuple(2).unwrap();
            send(c, &w, Kind::ChannelChallenge, vec![Value::s(&channel), f[0].clone(), f[1].clone()], wait);
        }
        ChanCmd::Settle { channel, wait } => {
            let w = load_wallet(dir);
            send(c, &w, Kind::ChannelSettle, vec![Value::s(&channel)], wait);
        }
        ChanCmd::Show { channel } => println!("{}", serde_json::to_string_pretty(&c.get(&format!("/v1/channels/{channel}")).unwrap_or(J::Null)).unwrap()),
    }
}

fn txcmd(c: &Client, dir: &Path, t: TxCmd) {
    match t {
        TxCmd::BuildPay { from, to, amount, out } => {
            let chain = c.chain();
            let to = parse_recipient(&to, &chain);
            let (nonce, pv, h) = c.next_nonce(&from);
            let a = c.account(&from).unwrap_or_else(|| die("unknown sender"));
            let u = Tx::unsigned(Kind::Pay, &from, nonce, h + 200, pv, vec![Value::s(&to), Value::u(parse_amount(&amount))]);
            // Unsigned request: [chain, U, sender_policy_snapshot]. Online device, no secrets.
            let req = Value::l(vec![Value::s(&chain), u, client::jv(&a["account"])]);
            tvk::keyfile::write_line(&out, &req, false).unwrap();
            println!("unsigned transaction written to {} (move to the offline signer)", out.display());
        }
        TxCmd::Sign { input, out, chain, yes } => {
            let w = load_wallet(dir);
            let req = read_value(&input);
            let f = req.tuple(3).unwrap_or_else(|e| die(e));
            let rchain = f[0].as_str().unwrap();
            if rchain != chain {
                die::<()>("REFUSING: request is for a different chain than the trusted chain ID");
            }
            let u = &f[1];
            let uf = u.tuple(8).unwrap_or_else(|e| die(e));
            let acct = state::Account::parse(&f[2]).unwrap_or_else(|e| die(e));
            let kind = uf[1].as_str().unwrap();
            let sender = uf[2].as_str().unwrap();
            if sender != w.id || acct.id != w.id {
                die::<()>("REFUSING: sender is not this offline wallet");
            }
            if acct.policy != w.policy() {
                die::<()>("REFUSING: snapshot policy does not match the offline keys");
            }
            if uf[5].as_u64().unwrap() != acct.policy_version {
                die::<()>("REFUSING: policy version mismatch");
            }
            let fee = uf[6].as_u64().unwrap();
            if fee != ledger::FEE {
                die::<()>("REFUSING: fee is not exactly 1000 atoms");
            }
            let args = uf[7].as_list().unwrap();
            eprintln!("=== OFFLINE SIGNER: verify on this trusted display ===");
            eprintln!("chain     : {rchain}");
            eprintln!("type      : {kind}");
            eprintln!("from      : {}", state::address(rchain, sender));
            if kind == "pay" {
                eprintln!("to        : {}", state::address(rchain, args[0].as_str().unwrap()));
                eprintln!("amount    : {}", state::fmt_pqn(args[1].as_u64().unwrap()));
            }
            eprintln!("fee       : {}", state::fmt_pqn(fee));
            eprintln!("nonce     : {}   expiry height: {}", uf[3].as_str().unwrap(), uf[4].as_str().unwrap());
            eprintln!("policy    : v{} suites {:?}", acct.policy_version, acct.policy.suites().iter().map(|s| s.display()).collect::<Vec<_>>());
            eprintln!("note      : offline signing is NOT offline settlement; finality requires the network");
            if !yes {
                eprint!("sign? [y/N] ");
                let mut l = String::new();
                std::io::stdin().read_line(&mut l).ok();
                if !l.trim().eq_ignore_ascii_case("y") {
                    die::<()>("aborted");
                }
            }
            let t = ledger::sign_tx(&w.keys, rchain, u.clone(), Value::empty()).unwrap_or_else(|e| die(e));
            tvk::keyfile::write_line(&out, &t, false).unwrap();
            println!("signed transaction written to {}", out.display());
        }
        TxCmd::Submit { file, wait } => {
            let t = read_value(&file);
            c.submit_and_report(&t, wait);
        }
        TxCmd::Status { txid } => println!("{}", serde_json::to_string_pretty(&c.get(&format!("/v1/tx/{txid}")).unwrap()).unwrap()),
    }
}

/// Minimal localhost HTTP helper: POST /sign {"to","amount"} from the explorer.
fn sign_helper(c: &Client, dir: &Path, listen: &str) {
    use std::io::{BufRead, BufReader, Read, Write};
    let w = load_wallet(dir);
    if !(listen.starts_with("127.0.0.1:") || listen.starts_with("localhost:")) {
        die::<()>("sign-helper only binds to localhost");
    }
    let l = std::net::TcpListener::bind(listen).unwrap_or_else(|e| die(e));
    eprintln!("signing helper for {} on http://{listen} — Ctrl-C to stop", &w.id[..16]);
    for s in l.incoming().flatten() {
        let mut rd = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        if rd.read_line(&mut line).is_err() {
            continue;
        }
        let (mut len, mut origin) = (0usize, String::new());
        loop {
            let mut h = String::new();
            if rd.read_line(&mut h).is_err() || h == "\r\n" || h.is_empty() {
                break;
            }
            let hl = h.to_ascii_lowercase();
            if let Some(v) = hl.strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0).min(4096);
            }
            if let Some(v) = h.strip_prefix("Origin:").or_else(|| h.strip_prefix("origin:")) {
                origin = v.trim().to_string();
            }
        }
        let local_origin = origin.is_empty() || origin.starts_with("http://127.0.0.1:") || origin.starts_with("http://localhost:");
        let mut out = s;
        let cors = if local_origin && !origin.is_empty() { format!("Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Headers: content-type\r\nAccess-Control-Allow-Methods: POST\r\n") } else { String::new() };
        let reply = |out: &mut std::net::TcpStream, code: &str, body: serde_json::Value| {
            let b = body.to_string();
            let _ = write!(out, "HTTP/1.1 {code}\r\nContent-Type: application/json\r\n{cors}Content-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len());
        };
        if line.starts_with("OPTIONS") {
            reply(&mut out, "204 No Content", serde_json::json!({}));
            continue;
        }
        if !line.starts_with("POST /sign") || !local_origin {
            reply(&mut out, "403 Forbidden", serde_json::json!({"error": "only POST /sign from a localhost page"}));
            continue;
        }
        let mut body = vec![0u8; len];
        let _ = rd.read_exact(&mut body);
        let req: J = serde_json::from_slice(&body).unwrap_or(J::Null);
        let (to, amount) = (req["to"].as_str().unwrap_or(""), req["amount"].as_str().unwrap_or(""));
        let chain = c.chain();
        let to_id = if to.starts_with("tvkt:") { state::parse_address(to, &chain) } else { codec::check_hex(to, Some(32)).map(|_| to.to_string()).map_err(|e| e.to_string()) };
        let Ok(to_id) = to_id else {
            reply(&mut out, "400 Bad Request", serde_json::json!({"error": "bad recipient (wrong chain or checksum?)"}));
            continue;
        };
        let atoms = match codec::parse_u64(amount).ok().or_else(|| amount.strip_suffix("PQN").map(|_| parse_amount(amount))) {
            Some(a) if a > 0 => a,
            _ => {
                reply(&mut out, "400 Bad Request", serde_json::json!({"error": "bad amount"}));
                continue;
            }
        };
        eprintln!("\n=== SIGN REQUEST from {origin} ===\nchain  {}..\nto     {}\namount {}\nfee    0.00001000 PQN\nsign and submit? [y/N] ", &chain[..24], state::address(&chain, &to_id), state::fmt_pqn(atoms));
        let mut ans = String::new();
        std::io::stdin().read_line(&mut ans).ok();
        if !ans.trim().eq_ignore_ascii_case("y") {
            reply(&mut out, "403 Forbidden", serde_json::json!({"error": "declined by wallet owner"}));
            continue;
        }
        let t = build_signed(c, &w, Kind::Pay, vec![Value::s(&to_id), Value::u(atoms)], Value::empty());
        let (code, j) = c.post_tx(&t);
        let txid = ledger::txid(&chain, &t.as_list().unwrap()[0]);
        reply(&mut out, "200 OK", serde_json::json!({"status": if code == 202 { "PENDING" } else { "REJECTED" }, "txid": txid, "node": j}));
    }
}
