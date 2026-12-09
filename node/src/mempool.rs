//! Advisory mempool (TVK/2 §4: "mempool admission is advisory"). Bounded;
//! per-sender nonce queues so one sender can have several pending txs that
//! land in successive blocks (one tx per sender per block).

use std::collections::{BTreeMap, HashMap};
use std::time::Instant;
use tvk::ledger::{Args, Kind, Tx, EXPIRY_WINDOW, FEE};
use tvk::state::State;

pub const MAX_POOL: usize = 50_000;
pub const MAX_PER_SENDER: usize = 128;
/// Default memory budget (`--mempool-mb`). A parsed TVK/2 tx holds its
/// encoding plus a decoded copy of the witness: about twice its wire size.
pub const DEFAULT_BYTES: usize = 256 << 20;

/// Estimated resident size of a pending tx (parsed copies + indexes).
fn mem_size(t: &Tx) -> usize {
    2 * t.size + 512
}

pub struct Mempool {
    pub txs: HashMap<String, (Tx, Instant)>,
    by_sender: HashMap<String, BTreeMap<u64, String>>,
    bytes: usize,
    pub max_bytes: usize,
}

#[derive(Debug)]
pub enum Reject {
    Invalid(String),
    Duplicate(String),
    Full,
}

impl Mempool {
    /// `max_bytes`: memory budget (DEFAULT_BYTES if 0).
    pub fn new(max_bytes: usize) -> Mempool {
        Mempool { txs: HashMap::new(), by_sender: HashMap::new(), bytes: 0, max_bytes: if max_bytes == 0 { DEFAULT_BYTES } else { max_bytes } }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    /// Estimated memory held by pending transactions.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Admission against the latest finalized state (next height `h`).
    pub fn admit(&mut self, tx: Tx, st: &State, h: u64, params: &tvk::state::ChainParams, hist: &dyn tvk::ledger::History) -> Result<(), Reject> {
        let chain = params.chain.as_str();
        if self.txs.contains_key(&tx.txid) {
            return Err(Reject::Duplicate("already pending".into()));
        }
        if tx.expiry < h || tx.expiry > h + EXPIRY_WINDOW {
            return Err(Reject::Invalid("expiry outside [h, h+1000]".into()));
        }
        match &tx.args {
            Args::Register(pol, _) => {
                if st.accounts.contains_key(&tx.sender) {
                    return Err(Reject::Duplicate("account exists".into()));
                }
                if tx.nonce != 0 || tx.fee != 0 || tx.policy_version != 0 {
                    return Err(Reject::Invalid("register requires nonce=0 fee=0 policy_version=0".into()));
                }
                if !pol.verify_live(&st.sunset, "tx", chain, &tx.u, &tx.witness) {
                    return Err(Reject::Invalid("bad witness".into()));
                }
            }
            _ => {
                let a = st.accounts.get(&tx.sender).ok_or_else(|| Reject::Invalid("unknown sender".into()))?;
                if tx.nonce <= a.nonce {
                    return Err(Reject::Duplicate("stale nonce".into()));
                }
                if tx.nonce > a.nonce + MAX_PER_SENDER as u64 {
                    return Err(Reject::Invalid("nonce too far ahead".into()));
                }
                if tx.policy_version != a.policy_version {
                    return Err(Reject::Duplicate("stale policy version".into()));
                }
                if tx.fee != FEE {
                    return Err(Reject::Invalid("fee must be 1000".into()));
                }
                if a.liquid < FEE {
                    return Err(Reject::Invalid("cannot pay fee".into()));
                }
                let auth = tx.authorizing_policy(st).ok_or_else(|| Reject::Invalid("unknown sender".into()))?;
                if !auth.verify_live(&st.sunset, "tx", chain, &tx.u, &tx.witness) {
                    return Err(Reject::Invalid("bad witness (policy sunset? use recover)".into()));
                }
                // Dry-run the less common kinds against the finalized state when
                // the tx is next in line, so users get an explicit rejection.
                if !matches!(tx.kind, Kind::Pay) && tx.nonce == a.nonce + 1 {
                    let mut scratch = st.clone();
                    let cx = tvk::ledger::Ctx { p: params, height: h, time: crate::node::now_ms().max(st.time + 1), hist };
                    if let Err(e) = tvk::ledger::apply_tx(&mut scratch, &tx, &cx) {
                        return Err(Reject::Invalid(e.to_string()));
                    }
                }
            }
        }
        let q = self.by_sender.entry(tx.sender.clone()).or_default();
        if q.contains_key(&tx.nonce) {
            return Err(Reject::Duplicate("nonce already pending".into()));
        }
        if self.txs.len() >= MAX_POOL || q.len() >= MAX_PER_SENDER || self.bytes + mem_size(&tx) > self.max_bytes {
            if q.is_empty() {
                self.by_sender.remove(&tx.sender);
            }
            return Err(Reject::Full);
        }
        self.bytes += mem_size(&tx);
        q.insert(tx.nonce, tx.txid.clone());
        self.txs.insert(tx.txid.clone(), (tx, Instant::now()));
        Ok(())
    }

    /// For each sender, the tx whose nonce is next; bounded.
    pub fn candidates(&self, st: &State, h: u64, max: usize) -> Vec<Tx> {
        let mut out = Vec::new();
        for (sender, q) in &self.by_sender {
            let next = match st.accounts.get(sender) {
                Some(a) => a.nonce + 1,
                None => 0,
            };
            if let Some(id) = q.get(&next) {
                let t = &self.txs[id].0;
                if t.expiry >= h && t.expiry <= h + EXPIRY_WINDOW {
                    out.push(t.clone());
                }
            }
            if out.len() >= max {
                break;
            }
        }
        out
    }

    /// Drop included, stale and expired transactions after a commit.
    pub fn on_commit(&mut self, st: &State, next_h: u64) -> Vec<String> {
        let mut drop = Vec::new();
        for (id, (t, _)) in &self.txs {
            let stale = match st.accounts.get(&t.sender) {
                Some(a) => t.kind == Kind::Register || t.nonce <= a.nonce || t.policy_version != a.policy_version,
                None => false,
            };
            if stale || t.expiry < next_h {
                drop.push(id.clone());
            }
        }
        for id in &drop {
            if let Some((t, _)) = self.txs.remove(id) {
                self.bytes -= mem_size(&t);
                if let Some(q) = self.by_sender.get_mut(&t.sender) {
                    q.remove(&t.nonce);
                    if q.is_empty() {
                        self.by_sender.remove(&t.sender);
                    }
                }
            }
        }
        drop
    }
}
