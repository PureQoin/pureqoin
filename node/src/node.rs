//! The node event loop: owns finalized state, the consensus engine for the
//! next height, the mempool and storage. Everything consensus-critical runs on
//! this single task; signing runs on blocking threads AFTER the intent has
//! been persisted.

use crate::mempool::{Mempool, Reject};
use crate::p2p::{Frame, Net, NetEvent, PeerId};
use crate::store::Store;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tvk::codec::{self, Value};
use tvk::consensus::*;
use tvk::keyfile::Identity;
use tvk::ledger::{self, apply_block, build_block, Block, History, Tx, Vote};
use tvk::state::{ChainParams, Genesis, State, Validator};

pub enum Ev {
    Net(NetEvent),
    Timer { h: u64, r: u64, kind: TimeoutKind },
    StartHeight(u64),
    SignedVote { h: u64, r: u64, precommit: bool, wire: Value },
    SignedProposal { h: u64, r: u64, wire: Value, prop: EProposal },
    SignedTx(Value),
    SignedAnchor { height: u64, id: String, wire: Value },
    PaceCheck(u64),
    Api(ApiReq),
    Tick,
}

pub enum ApiReq {
    SubmitTx(Value, oneshot::Sender<(u16, String)>),
}

/// Read-only view published for the HTTP API after every change.
#[derive(Clone, Default)]
pub struct Shared {
    pub chain: String,
    pub height: u64,
    pub block_id: String,
    pub state: Option<Arc<State>>,
    pub root: String,
    pub peers: usize,
    pub mempool: usize,
    pub pending: Arc<HashSet<String>>,
    pub round: u64,
    pub halted: Option<String>,
    pub last_commit_ms: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// Resource counters (refreshed every tick) for operators and benchmarks.
    pub load: Load,
}

#[derive(Default, Clone, Debug)]
pub struct Load {
    pub rss_kb: u64,
    pub events_queued: usize,
    pub out_queued_bytes: usize,
    /// Encoded outbound bytes alive (each frame once) and the limit.
    pub out_live_bytes: usize,
    pub out_budget_bytes: usize,
    pub out_dropped: u64,
    pub in_dup_skipped: u64,
    pub in_flight_kib: usize,
    pub future_msgs: usize,
    pub future_bytes: usize,
    pub round_blocks: usize,
    pub mempool_bytes: usize,
    pub mempool_budget_bytes: usize,
}

/// Messages for a height not started yet: at most this many, and this many bytes.
const FUTURE_MAX: usize = 1024;
const FUTURE_BYTES: usize = 64 << 20;

/// Resident memory of this process (Linux; 0 elsewhere).
fn rss_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()))
        .unwrap_or(0)
}

pub struct Config {
    pub data: PathBuf,
    /// Validator key directory, re-read when the chain lists this node as a
    /// validator whose keys are not loaded (e.g. after `pqn validator-keys`).
    pub key_dir: Option<PathBuf>,
    /// Minimum gap between a local commit and the next round 0 (ms).
    pub min_block_ms: u64,
    /// Heartbeat: start the next height after this long even with no transactions (ms).
    pub heartbeat_ms: u64,
    pub relay: bool,
    /// Mempool memory budget (bytes, estimated in-memory size).
    pub mempool_bytes: usize,
}

struct HistCache(Vec<(u64, Vec<Validator>)>); // (from_height_of_state, set)
impl HistCache {
    fn push(&mut self, state_height: u64, set: &[Validator]) {
        if self.0.last().map(|l| l.1.as_slice() != set).unwrap_or(true) {
            self.0.push((state_height, set.to_vec()));
        }
    }
}
impl History for HistCache {
    /// Set that voted at height h = validators of state h-1.
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        let sh = h - 1;
        self.0.iter().rev().find(|(from, _)| *from <= sh).map(|(_, s)| s.clone())
    }
}

struct Entry {
    block: Block,
    result: Option<Result<State, String>>,
}

struct Oracle<'a> {
    prior: &'a State,
    parent: &'a str,
    params: &'a ChainParams,
    hist: &'a HistCache,
    blocks: &'a mut HashMap<String, Entry>,
}

impl tvk::consensus::Oracle for Oracle<'_> {
    fn validity(&mut self, id: &BlockId) -> Option<bool> {
        let e = self.blocks.get_mut(id)?;
        if e.result.is_none() {
            ledger::prewarm(self.prior, &e.block.txs, &self.params.chain, 8);
            e.result = Some(apply_block(self.prior, self.parent, &e.block, self.params, self.hist).map_err(|x| x.to_string()));
            if let Some(Err(m)) = &e.result {
                log(&format!("invalid block {} at h={}: {m}", &id[..12], e.block.header.height));
            }
        }
        Some(e.result.as_ref().unwrap().is_ok())
    }
}

/// Honest-clock voting rule (T5): reject fresh proposals this far in the future.
const MAX_FUTURE_MS: u64 = 2000;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

const PENDING_EVERY: Duration = Duration::from_millis(250);

pub fn log(m: &str) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    eprintln!("[{}.{:03}] {m}", t.as_secs(), t.subsec_millis());
}

pub struct Node {
    pub chain: String,
    /// Cached published view of the finalized state (rebuilt only on commit:
    /// hashing/cloning a large state on every event throttled admission).
    st_arc: Arc<State>,
    root: String,
    pending_len: usize,
    pending_at: Instant,
    params: ChainParams,
    /// Anchor signatures collected per target: (height, id) -> validator -> witness.
    anchor_pool: HashMap<(u64, String), std::collections::BTreeMap<String, Value>>,
    anchor_signed: HashSet<(u64, String)>,
    me: Option<Arc<Identity>>,
    /// Height at which a key mismatch was last reported (log once per height).
    key_warned: Option<u64>,
    net: Net,
    store: Store,
    cfg: Config,
    st: State,
    tip_id: String,
    engine: Engine,
    hist: HistCache,
    blocks: HashMap<String, Entry>,
    wire_votes: HashMap<(u64, bool, String), Value>,
    wire_props: HashMap<u64, Value>,
    /// Proposals for this height, encoded once: re-sent while a height stalls
    /// without a fresh multi-megabyte copy per tick (counted in the net budget).
    prop_frames: HashMap<u64, Arc<Frame>>,
    future: VecDeque<(PeerId, String, Value)>,
    future_ids: HashSet<String>,
    future_bytes: usize,
    mempool: Mempool,
    seen: HashSet<String>,
    seen_order: VecDeque<String>,
    pending_decide: Option<(u64, BlockId, Vec<EVote>)>,
    started: bool,
    halted: Option<String>,
    last_progress: Instant,
    sync_req: HashMap<PeerId, (u64, Instant)>,
    peer_tips: HashMap<PeerId, u64>,
    evidence_sent: HashSet<String>,
    pending_evidence: Vec<(Value, Value, u64)>,
    shared: Arc<RwLock<Shared>>,
    tx: mpsc::Sender<Ev>,
    last_commit: Instant,
}

fn engine_vals(st: &State) -> Vec<(String, u64)> {
    st.validators.iter().map(|v| (v.id.clone(), v.weight)).collect()
}

fn ev_to_value(v: &EVote) -> Value {
    Value::l(vec![
        Value::u(v.round),
        Value::s(if v.precommit { "precommit" } else { "prevote" }),
        Value::s(v.target.as_deref().unwrap_or("nil")),
        Value::s(&v.validator),
    ])
}
fn ev_from_value(v: &Value) -> Option<EVote> {
    let f = v.tuple(4).ok()?;
    Some(EVote {
        round: f[0].as_u64().ok()?,
        precommit: f[1].as_str().ok()? == "precommit",
        target: match f[2].as_str().ok()? {
            "nil" => None,
            t => Some(t.to_string()),
        },
        validator: f[3].as_str().ok()?.to_string(),
    })
}

fn persisted_to_value(p: &Persisted) -> Value {
    let step = match p.step {
        Step::Propose => "propose",
        Step::Prevote => "prevote",
        Step::Precommit => "precommit",
    };
    Value::l(vec![
        Value::u(p.height),
        Value::u(p.round),
        Value::s(step),
        match &p.locked {
            Some((id, r)) => Value::l(vec![Value::s(id), Value::u(*r)]),
            None => Value::empty(),
        },
        match &p.valid {
            Some((id, r, pol)) => Value::l(vec![Value::s(id), Value::u(*r), Value::l(pol.iter().map(ev_to_value).collect())]),
            None => Value::empty(),
        },
        Value::l(
            p.sent
                .iter()
                .map(|((r, pc), t)| Value::l(vec![Value::u(*r), Value::s(if *pc { "precommit" } else { "prevote" }), Value::s(t.as_deref().unwrap_or("nil"))]))
                .collect(),
        ),
        Value::l(p.proposed.iter().map(|(r, id)| Value::l(vec![Value::u(*r), Value::s(id)])).collect()),
    ])
}

fn persisted_from_value(v: &Value) -> Option<Persisted> {
    let f = v.tuple(7).ok()?;
    let step = match f[2].as_str().ok()? {
        "propose" => Step::Propose,
        "prevote" => Step::Prevote,
        _ => Step::Precommit,
    };
    let locked = match f[3].as_list().ok()? {
        [] => None,
        [id, r] => Some((id.as_str().ok()?.to_string(), r.as_u64().ok()?)),
        _ => return None,
    };
    let valid = match f[4].as_list().ok()? {
        [] => None,
        [id, r, pol] => Some((id.as_str().ok()?.to_string(), r.as_u64().ok()?, pol.as_list().ok()?.iter().filter_map(ev_from_value).collect())),
        _ => return None,
    };
    let mut sent = std::collections::BTreeMap::new();
    for s in f[5].as_list().ok()? {
        let g = s.tuple(3).ok()?;
        let t = match g[2].as_str().ok()? {
            "nil" => None,
            t => Some(t.to_string()),
        };
        sent.insert((g[0].as_u64().ok()?, g[1].as_str().ok()? == "precommit"), t);
    }
    let mut proposed = std::collections::BTreeMap::new();
    for s in f[6].as_list().ok()? {
        let g = s.tuple(2).ok()?;
        proposed.insert(g[0].as_u64().ok()?, g[1].as_str().ok()?.to_string());
    }
    Some(Persisted { height: f[0].as_u64().ok()?, round: f[1].as_u64().ok()?, step, locked, valid, sent, proposed })
}

impl Node {
    pub fn new(g: &Genesis, me: Option<Identity>, net: Net, mut store: Store, cfg: Config, shared: Arc<RwLock<Shared>>, tx: mpsc::Sender<Ev>) -> Node {
        let chain = g.chain.clone();
        let gst = g.state();
        store.put_genesis(&gst.to_value(), &gst.root(), gst.supply, gst.time, &tvk::state::validators_value(&gst.validators)).expect("db");
        let mut hist = HistCache(vec![]);
        for (hh, vb) in store.sets().expect("db") {
            let vals = codec::decode(&vb).ok().and_then(|v| v.as_list().ok().map(|l| l.iter().map(|x| Validator::parse(x).unwrap()).collect::<Vec<_>>())).expect("stored set");
            hist.push(hh, &vals);
        }
        let (st, tip_id) = match store.tip().expect("db") {
            None => (gst, g.genesis_block_id()),
            Some((h, id)) => {
                // Load the newest snapshot and replay stored blocks to the tip,
                // re-verifying every block (signatures, transitions, roots).
                let (sh, sb) = store.snapshot_at_or_below(h).expect("db").expect("snapshot missing");
                let mut s = State::parse(&codec::decode(&sb).unwrap()).expect("stored snapshot");
                let mut parent = if sh == 0 { g.genesis_block_id() } else { store.block(sh).unwrap().unwrap().0 };
                for hh in sh + 1..=h {
                    let (bid, bb, _) = store.block(hh).unwrap().expect("block missing");
                    let b = Block::parse(&codec::decode(&bb).unwrap(), &chain).unwrap();
                    s = apply_block(&s, &parent, &b, &g.params, &hist).expect("stored block failed to replay");
                    parent = bid;
                }
                assert_eq!(parent, id, "replayed tip id mismatch");
                assert!(s.supply_ok(), "supply invariant violated in stored state");
                if sh < h {
                    log(&format!("restored from snapshot h={sh}, replayed {} blocks", h - sh));
                }
                (s, id)
            }
        };
        let me_id = me.as_ref().map(|i| i.id.clone());
        let mempool_bytes = cfg.mempool_bytes;
        let engine = Engine::new(me_id, st.height + 1, engine_vals(&st));
        let st_arc = Arc::new(st.clone());
        let root = st.root();
        let mut n = Node {
            chain,
            st_arc,
            root,
            pending_len: usize::MAX,
            pending_at: Instant::now(),
            params: g.params.clone(),
            anchor_pool: HashMap::new(),
            anchor_signed: HashSet::new(),
            me: me.map(Arc::new),
            key_warned: None,
            net,
            store,
            cfg,
            st,
            tip_id,
            engine,
            hist,
            blocks: HashMap::new(),
            wire_votes: HashMap::new(),
            wire_props: HashMap::new(),
            prop_frames: HashMap::new(),
            future: VecDeque::new(),
            future_ids: HashSet::new(),
            future_bytes: 0,
            mempool: Mempool::new(mempool_bytes),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            pending_decide: None,
            started: false,
            halted: None,
            last_progress: Instant::now(),
            sync_req: HashMap::new(),
            peer_tips: HashMap::new(),
            evidence_sent: HashSet::new(),
            pending_evidence: Vec::new(),
            shared,
            tx,
            last_commit: Instant::now(),
        };
        n.restore_consensus();
        n.publish();
        log(&format!("node up: chain {}.. height {} root {}..", &n.chain[..16], n.st.height, &n.root[..16]));
        n
    }

    fn h(&self) -> u64 {
        self.st.height + 1
    }

    /// Restore engine state + signed-vote log for the next height after a restart.
    fn restore_consensus(&mut self) {
        let h = self.h();
        for b in self.store.pending_blocks(h).unwrap_or_default() {
            if let Ok(v) = codec::decode(&b) {
                if let Ok(blk) = Block::parse(&v, &self.chain) {
                    self.blocks.insert(blk.id.clone(), Entry { block: blk, result: None });
                }
            }
        }
        if let Ok(Some(b)) = self.store.kv_get("engine") {
            if let Some(p) = codec::decode(&b).ok().and_then(|v| persisted_from_value(&v)) {
                if p.height == h {
                    log(&format!("restoring consensus state h={} r={} step={:?} locked={:?}", p.height, p.round, p.step, p.locked.as_ref().map(|l| (&l.0[..12], l.1))));
                    self.engine.restore(p);
                    self.started = true;
                    self.engine.resume_timers();
                }
            }
        }
        // Re-sign (same bytes) any intent that crashed before its signature.
        if let (Some(me), Ok(log_)) = (self.me.clone(), self.store.signlog(h)) {
            for (r, phase, _target, bytes, signed) in log_ {
                let pc = phase == "precommit";
                match signed {
                    Some(w) => {
                        if let Ok(v) = codec::decode(&w) {
                            self.wire_votes.insert((r, pc, me.id.clone()), v);
                        }
                    }
                    None => self.spawn_vote_sign(h, r, pc, bytes),
                }
            }
        }
        if self.started {
            let acts = self.engine.take_actions();
            self.process(acts);
        }
    }

    pub fn publish(&mut self) {
        let mut s = self.shared.write().unwrap();
        if s.height != self.st.height || s.state.is_none() {
            s.chain = self.chain.clone();
            s.root = self.root.clone();
            s.block_id = self.tip_id.clone();
            s.state = Some(self.st_arc.clone());
            s.height = self.st.height;
        }
        s.peers = self.net.peer_count();
        s.mempool = self.mempool.len();
        // The API's pending-txid set is a full copy of the mempool's keys. It was
        // rebuilt after every event (every admitted or gossiped tx): O(mempool)
        // per tx, which saturated a small server near 500 TPS. Now at most
        // every PENDING_EVERY (a tick publishes too, so it never goes stale).
        if self.pending_len != self.mempool.len() && self.pending_at.elapsed() >= PENDING_EVERY {
            self.pending_len = self.mempool.len();
            self.pending_at = Instant::now();
            s.pending = Arc::new(self.mempool.txs.keys().cloned().collect());
        }
        s.round = self.engine.round;
        s.halted = self.halted.clone();
        s.bytes_in = self.net.bytes_in.load(std::sync::atomic::Ordering::Relaxed);
        s.bytes_out = self.net.bytes_out.load(std::sync::atomic::Ordering::Relaxed);
    }

    fn schedule(&self, after: Duration, ev: Ev) {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(after).await;
            let _ = tx.send(ev).await;
        });
    }

    pub fn boot(&mut self) {
        self.ensure_keys();
        if !self.started {
            self.schedule(Duration::from_millis(self.cfg.min_block_ms), Ev::PaceCheck(self.h()));
        }
        self.sign_anchor_if_due();
    }

    /// Adaptive pacing (T6, non-normative): enter round 0 once the minimum gap
    /// has passed and a transaction is waiting, or at the heartbeat.
    fn pace_check(&mut self, h: u64, reschedule: bool) {
        if h != self.h() || self.started {
            return;
        }
        let el = self.last_commit.elapsed();
        if (el >= Duration::from_millis(self.cfg.min_block_ms) && self.mempool.len() > 0) || el >= Duration::from_millis(self.cfg.heartbeat_ms) {
            self.handle(Ev::StartHeight(h));
        } else if reschedule {
            self.schedule(Duration::from_millis(50), Ev::PaceCheck(h));
        }
    }

    /// A peer already started this height: join it once our own minimum gap passed.
    fn join_if_peer_started(&mut self, h: u64) {
        if h == self.h() && !self.started && self.last_commit.elapsed() >= Duration::from_millis(self.cfg.min_block_ms) {
            self.handle(Ev::StartHeight(h));
        }
    }

    /// The keys this node must sign with as a validator (T6): the vote keys while
    /// the vote policy is live, else the anchor keys. None if this node is not in
    /// the set or its loaded keys do not match the keys declared on chain.
    /// Returns the identity and whether to use its anchor keys.
    fn signing_keys(&self) -> Option<(Arc<Identity>, bool)> {
        let me = self.me.clone()?;
        let v = self.st.validator(&me.id)?;
        let anchor = !v.vote.live(&self.st.sunset);
        let (have, want) = if anchor { (me.anchor.as_ref(), &v.anchor) } else { (me.vote.as_ref(), &v.vote) };
        have.is_some_and(|k| k.policy() == *want).then_some((me, anchor))
    }

    /// If the chain lists this node as a validator but the matching keys are not
    /// loaded (they were declared with `pqn validator-keys` after the node
    /// started), re-read the key file. Never panics: without matching keys the
    /// node stays a non-signing full node and says so once per change.
    fn ensure_keys(&mut self) {
        let Some(me) = self.me.clone() else { return };
        let Some(v) = self.st.validator(&me.id).cloned() else { return };
        let ok = |m: &Identity| m.vote.as_ref().is_some_and(|k| k.policy() == v.vote) && m.anchor.as_ref().is_some_and(|k| k.policy() == v.anchor);
        if ok(&me) {
            return;
        }
        if let Some(dir) = &self.cfg.key_dir {
            match Identity::load(dir) {
                Ok(m) if m.id == me.id && ok(&m) => {
                    log("validator keys reloaded from the key file (they match the keys declared on chain)");
                    self.me = Some(Arc::new(m));
                    return;
                }
                Ok(_) => {}
                Err(e) => log(&format!("cannot re-read the key file: {e}")),
            }
        }
        if self.key_warned != Some(self.h()) {
            self.key_warned = Some(self.h());
            log("WARNING: this node is in the validator set but its key file does not hold the vote/anchor keys declared on chain; it will not sign");
        }
    }

    /// Validators sign the pending anchor target with their hash-based anchor keys.
    fn sign_anchor_if_due(&mut self) {
        let Some(me) = self.me.clone() else { return };
        let Some(v) = self.st.validator(&me.id) else { return };
        if !me.anchor.as_ref().is_some_and(|k| k.policy() == v.anchor) {
            return;
        }
        let Some((th, tid)) = self.st.anchor.pending.clone() else { return };
        if !self.anchor_signed.insert((th, tid.clone())) {
            return;
        }
        let bytes = codec::d("anchor", &self.chain, &ledger::AnchorCert::signed_obj(th, &tid));
        let tx = self.tx.clone();
        tokio::task::spawn_blocking(move || {
            let Some(Ok(w)) = me.anchor.as_ref().map(|k| k.sign_bytes(&bytes)) else {
                log("anchor signing failed");
                return;
            };
            let w = w.to_value();
            let wire = Value::l(vec![Value::u(th), Value::s(&tid), Value::s(&me.id), w]);
            let _ = tx.blocking_send(Ev::SignedAnchor { height: th, id: tid, wire });
        });
    }

    fn on_anchor_sig(&mut self, from: Option<PeerId>, payload: Value) {
        let Ok(f) = payload.tuple(4) else { return };
        let (Ok(th), Ok(tid), Ok(vid)) = (f[0].as_u64(), f[1].as_hex(128), f[2].as_id()) else { return };
        if self.st.anchor.pending.as_ref() != Some(&(th, tid.to_string())) {
            return;
        }
        let key = (th, tid.to_string());
        if self.anchor_pool.get(&key).is_some_and(|m| m.contains_key(vid)) {
            return;
        }
        let Some(v) = self.st.validator(vid) else { return };
        let bytes = codec::d("anchor", &self.chain, &ledger::AnchorCert::signed_obj(th, tid));
        if !v.anchor.live(&self.st.sunset) || !v.anchor.verify_bytes(&bytes, &f[3]) {
            return;
        }
        self.anchor_pool.entry(key).or_default().insert(vid.to_string(), f[3].clone());
        if from.is_none() || self.cfg.relay {
            self.net.broadcast("anchor_sig", payload, from);
        }
    }

    /// A certificate for the pending anchor target, if we hold quorum weight.
    fn anchor_cert(&self) -> Option<ledger::AnchorCert> {
        let (th, tid) = self.st.anchor.pending.clone()?;
        let sigs = self.anchor_pool.get(&(th, tid.clone()))?;
        let w: u64 = sigs.keys().filter_map(|id| self.st.validator(id)).map(|v| v.weight).sum();
        if !self.st.quorum(w) {
            return None;
        }
        Some(ledger::AnchorCert { height: th, id: tid, sigs: sigs.iter().map(|(k, v)| (k.clone(), v.clone())).collect() })
    }

    fn drive(&mut self, f: impl FnOnce(&mut Engine, &mut dyn tvk::consensus::Oracle)) {
        if self.halted.is_some() {
            return;
        }
        let mut o = Oracle { prior: &self.st, parent: &self.tip_id, params: &self.params, hist: &self.hist, blocks: &mut self.blocks };
        f(&mut self.engine, &mut o);
        let acts = self.engine.take_actions();
        self.process(acts);
    }

    fn content_id(kind: &str, payload: &Value) -> String {
        codec::h(&Value::l(vec![Value::s(kind), payload.clone()]))
    }

    fn is_seen(&self, kind: &str, payload: &Value) -> bool {
        self.seen.contains(&Self::content_id(kind, payload))
    }

    /// Buffer a message for a height we have not started yet (bounded, deduped).
    fn buffer(&mut self, p: PeerId, kind: &str, payload: Value) {
        let id = if kind == "proposal" {
            // (h, r, leader, witness prefix) identifies a signed proposal cheaply.
            let f = payload.as_list().map(|f| f.to_vec()).unwrap_or_default();
            let hr = f.first().and_then(|pv| pv.as_list().ok().map(|x| format!("{:?}{:?}", x.first(), x.get(1)))).unwrap_or_default();
            let w = f.get(2).map(|w| codec::encode(w)[..64.min(codec::encode(w).len())].to_vec()).unwrap_or_default();
            format!("P{hr}{:?}{}", f.get(1), hex::encode(w))
        } else {
            Self::content_id(kind, &payload)
        };
        let n = codec::encoded_len(&payload);
        if self.future.len() < FUTURE_MAX && self.future_bytes + n <= FUTURE_BYTES && self.future_ids.insert(id) {
            self.future_bytes += n;
            self.future.push_back((p, kind.to_string(), payload));
        }
    }

    fn seen(&mut self, kind: &str, payload: &Value) -> bool {
        let id = Self::content_id(kind, payload);
        if self.seen.contains(&id) {
            return true;
        }
        self.seen.insert(id.clone());
        self.seen_order.push_back(id);
        while self.seen_order.len() > 20_000 {
            let old = self.seen_order.pop_front().unwrap();
            self.seen.remove(&old);
        }
        false
    }

    pub fn handle(&mut self, ev: Ev) {
        match ev {
            Ev::Net(NetEvent::Connected(p, addr)) => {
                log(&format!("peer {p} connected ({addr})"));
                self.net.send(p, "get_tip", Value::empty());
                self.resend_own(Some(p));
            }
            Ev::Net(NetEvent::Disconnected(p)) => {
                self.peer_tips.remove(&p);
                self.sync_req.remove(&p);
            }
            Ev::Net(NetEvent::Frame(p, kind, payload, _permit)) => self.on_frame(p, &kind, payload),
            Ev::StartHeight(h) => {
                if h == self.h() && !self.started {
                    self.started = true;
                    self.drive(|e, o| e.start(o));
                    // Replay messages for this height that arrived early.
                    let buf: Vec<_> = self.future.drain(..).collect();
                    self.future_ids.clear();
                    self.future_bytes = 0;
                    for (p, k, v) in buf {
                        self.on_frame(p, &k, v);
                    }
                }
            }
            Ev::Timer { h, r, kind } => {
                if h == self.h() {
                    self.drive(|e, o| e.on_timeout(kind, r, o));
                }
            }
            Ev::SignedVote { h, r, precommit, wire } => {
                let phase = if precommit { "precommit" } else { "prevote" };
                self.store.record_signed(h, r, phase, &codec::encode(&wire)).expect("db");
                if h == self.h() {
                    let me = self.me.as_ref().unwrap().id.clone();
                    self.wire_votes.insert((r, precommit, me), wire.clone());
                    self.seen("vote", &wire);
                    self.net.broadcast("vote", wire, None);
                    if let Some((r, b, qc)) = self.pending_decide.take() {
                        self.try_commit(r, b, qc);
                    }
                }
            }
            Ev::SignedProposal { h, r, wire, prop } => {
                // Hold a fresh round-0 proposal until the minimum gap after the local commit.
                let hold = Duration::from_millis(self.cfg.min_block_ms).saturating_sub(self.last_commit.elapsed());
                if h == self.h() && r == 0 && !hold.is_zero() {
                    self.schedule(hold, Ev::SignedProposal { h, r, wire, prop });
                    return;
                }
                if h == self.h() {
                    self.wire_props.insert(r, wire.clone());
                    self.seen("proposal", &wire);
                    let f = self.net.frame_kept("proposal", wire);
                    self.net.broadcast_frame(&f, None);
                    self.prop_frames.insert(r, f);
                    self.drive(|e, o| e.own_proposal(prop, o));
                }
            }
            Ev::SignedTx(t) => {
                let (code, m) = self.submit_tx(t, None);
                log(&format!("own tx: {code} {m}"));
            }
            Ev::SignedAnchor { height, id, wire } => {
                log(&format!("signed anchor for h={height} {}..", &id[..12]));
                self.on_anchor_sig(None, wire);
            }
            Ev::PaceCheck(h) => self.pace_check(h, true),
            Ev::Api(ApiReq::SubmitTx(t, reply)) => {
                let r = self.submit_tx(t, None);
                let _ = reply.send(r);
            }
            Ev::Tick => self.tick(),
        }
        self.publish();
    }

    fn tick(&mut self) {
        {
            let load = Load {
                rss_kb: rss_kb(),
                events_queued: self.tx.max_capacity() - self.tx.capacity(),
                out_queued_bytes: self.net.out_queued(),
                out_live_bytes: self.net.out_live.load(std::sync::atomic::Ordering::Relaxed),
                out_budget_bytes: self.net.out_budget,
                out_dropped: self.net.out_dropped.load(std::sync::atomic::Ordering::Relaxed),
                in_dup_skipped: self.net.in_dup_skipped.load(std::sync::atomic::Ordering::Relaxed),
                in_flight_kib: self.net.in_flight_kib - self.net.in_flight.available_permits(),
                future_msgs: self.future.len(),
                future_bytes: self.future_bytes,
                round_blocks: self.blocks.len(),
                mempool_bytes: self.mempool.bytes(),
                mempool_budget_bytes: self.mempool.max_bytes,
            };
            self.shared.write().unwrap().load = load;
        }
        // Ask peers for their tip; rebroadcast our current votes if stalled.
        self.net.broadcast("get_tip", Value::empty(), None);
        if self.last_progress.elapsed() > Duration::from_secs(3) && self.started {
            // Stalled: re-gossip every vote we hold for the current and previous
            // round (not only our own) plus current proposals, so a message that
            // reached only some honest nodes eventually reaches all of them
            // (Tendermint's gossip assumption; finding from the Go client team).
            let r = self.engine.round;
            let msgs: Vec<Value> = self.wire_votes.iter().filter(|((vr, _, _), _)| *vr + 1 >= r).map(|(_, w)| w.clone()).collect();
            for w in msgs {
                self.net.broadcast("vote", w, None);
            }
            self.resend_own(None);
        }
    }

    fn resend_own(&mut self, to: Option<PeerId>) {
        let Some(me) = self.me.clone() else { return };
        let mut msgs: Vec<(&str, Value)> = Vec::new();
        for ((_, _, v), w) in &self.wire_votes {
            if *v == me.id {
                msgs.push(("vote", w.clone()));
            }
        }
        // Proposals (ours and peers': Tendermint's gossip assumption) go out
        // from one cached encoding per round. A peer's proposal is encoded on
        // first re-send, within the network budget; rounds no longer re-sent
        // leave the cache.
        let rounds: Vec<u64> = self.wire_props.keys().copied().filter(|r| *r == self.engine.round || self.engine.proposal(*r).is_some()).collect();
        self.prop_frames.retain(|r, _| rounds.contains(r));
        let mut frames: Vec<Arc<Frame>> = Vec::new();
        for r in rounds {
            if !self.prop_frames.contains_key(&r) {
                if let Some(f) = self.net.frame("proposal", self.wire_props[&r].clone()) {
                    self.prop_frames.insert(r, f);
                }
            }
            if let Some(f) = self.prop_frames.get(&r) {
                frames.push(f.clone());
            }
        }
        for (k, v) in msgs {
            match to {
                Some(p) => self.net.send(p, k, v),
                None => self.net.broadcast(k, v, None),
            }
        }
        for f in frames {
            match to {
                Some(p) => self.net.send_frame(p, &f),
                None => self.net.broadcast_frame(&f, None),
            }
        }
    }

    pub fn submit_tx(&mut self, t: Value, from: Option<PeerId>) -> (u16, String) {
        let tx = match Tx::parse(&t, &self.chain) {
            Ok(x) => x,
            Err(e) => return (400, e.to_string()),
        };
        let txid = tx.txid.clone();
        if self.store.db.query_row("SELECT 1 FROM txs WHERE txid=?1", [&txid], |_| Ok(())).is_ok() {
            return (409, "already finalized".into());
        }
        let h = self.h();
        match self.mempool.admit(tx, &self.st, h, &self.params, &self.hist) {
            Ok(()) => {
                if from.is_none() || self.cfg.relay {
                    self.net.broadcast("tx", t, from);
                }
                self.pace_check(h, false);
                (202, txid)
            }
            Err(Reject::Invalid(m)) => (400, m),
            Err(Reject::Duplicate(m)) => (409, m),
            Err(Reject::Full) => (429, "mempool full".into()),
        }
    }

    // ------------------------------------------------------------ frames --

    fn on_frame(&mut self, p: PeerId, kind: &str, payload: Value) {
        match kind {
            "tx" => {
                if !self.seen("tx", &payload) {
                    self.submit_tx(payload, Some(p));
                }
            }
            "vote" => self.on_vote(p, payload),
            "proposal" => self.on_proposal(p, payload),
            "commit" | "block" => self.on_commit_msg(p, kind, payload),
            "get_tip" => {
                let tip = Value::l(vec![Value::u(self.st.height), Value::s(&self.tip_id), Value::s(&self.root)]);
                self.net.send(p, "tip", tip);
            }
            "tip" => {
                if let Ok(f) = payload.tuple(3) {
                    if let Ok(th) = f[0].as_u64() {
                        self.peer_tips.insert(p, th);
                        if th > self.st.height {
                            self.request_next(p);
                        }
                    }
                }
            }
            "get_block" => {
                if let Some(h) = payload.tuple(1).ok().and_then(|f| f[0].as_u64().ok()) {
                    match self.store.block(h) {
                        Ok(Some((_, b, q))) => {
                            let v = Value::l(vec![codec::decode(&b).unwrap(), codec::decode(&q).unwrap()]);
                            self.net.send(p, "block", v);
                        }
                        _ => self.net.send(p, "error", Value::l(vec![Value::s("not_found")])),
                    }
                }
            }
            "get_peers" => self.net.send(p, "peers", Value::empty()),
            "anchor_sig" => self.on_anchor_sig(Some(p), payload),
            "job_result" | "channel_state" | "peers" | "error" => {}
            _ => {}
        }
    }

    fn request_next(&mut self, p: PeerId) {
        let want = self.st.height + 1;
        if let Some((h, at)) = self.sync_req.get(&p) {
            if *h == want && at.elapsed() < Duration::from_secs(5) {
                return;
            }
        }
        self.sync_req.insert(p, (want, Instant::now()));
        self.net.send(p, "get_block", Value::l(vec![Value::u(want)]));
    }

    /// Verify a vote's signature against the active set for the current height.
    fn auth_vote(&self, payload: &Value) -> Option<Vote> {
        let v = Vote::parse(payload).ok()?;
        let val = self.st.validator(&v.validator)?;
        if !v.verify(&self.chain, val, &self.st.sunset) {
            return None;
        }
        Some(v)
    }

    fn on_vote(&mut self, p: PeerId, payload: Value) {
        if self.is_seen("vote", &payload) {
            return;
        }
        let Ok(v) = Vote::parse(&payload) else { return };
        let h = self.h();
        if v.height == h {
            self.join_if_peer_started(h);
        }
        if v.height == h + 1 || (v.height == h && !self.started) {
            self.buffer(p, "vote", payload);
            return;
        }
        if v.height != h {
            return;
        }
        self.seen("vote", &payload);
        if v.round > self.engine.round + MAX_FUTURE_ROUNDS {
            return;
        }
        let Some(v) = self.auth_vote(&payload) else { return };
        if self.cfg.relay {
            self.net.broadcast("vote", payload.clone(), Some(p));
        }
        let key = (v.round, v.precommit, v.validator.clone());
        if let Some(prev) = self.wire_votes.get(&key) {
            if prev != &payload {
                let pv = Vote::parse(prev).unwrap();
                if pv.target != v.target {
                    self.on_equivocation(prev.clone(), payload.clone(), &v);
                }
            }
            return;
        }
        self.wire_votes.insert(key, payload);
        let ev = EVote { round: v.round, precommit: v.precommit, target: v.target.clone(), validator: v.validator.clone() };
        self.drive(|e, o| e.on_vote(ev, o));
    }

    fn on_equivocation(&mut self, a: Value, b: Value, v: &Vote) {
        let oid = format!("{}:{}:{}:{}", v.validator, v.height, v.round, v.phase());
        log(&format!("EQUIVOCATION detected: validator {}.. h={} r={} {}", &v.validator[..12], v.height, v.round, v.phase()));
        let dir = self.cfg.data.join("evidence");
        std::fs::create_dir_all(&dir).ok();
        let ev = Value::l(vec![a.clone(), b.clone()]);
        let _ = std::fs::write(dir.join(format!("equivocation-{}-{}-{}-{}.tvk", &v.validator[..16], v.height, v.round, v.phase())), codec::encode(&ev));
        // A validator with fee funds submits the evidence transaction itself,
        // once the offending height is finalized (evidence requires h_old < h).
        if self.me.is_none() || !self.evidence_sent.insert(oid) || self.me.as_ref().unwrap().id == v.validator {
            return;
        }
        self.pending_evidence.push((a, b, v.height));
        self.submit_evidence();
    }

    fn submit_evidence(&mut self) {
        let Some(me) = self.me.clone() else { return };
        let next = self.h();
        let ready: Vec<(Value, Value, u64)> = self.pending_evidence.iter().filter(|e| e.2 < next).cloned().collect();
        self.pending_evidence.retain(|e| e.2 >= next);
        for (a, b, hold) in ready {
            let Some(acct) = self.st.accounts.get(&me.id).cloned() else { return };
            if acct.liquid < ledger::FEE {
                log("cannot submit evidence: no fee funds");
                continue;
            }
            log(&format!("submitting evidence tx for offence at h={hold}"));
            let u = Tx::unsigned(ledger::Kind::Evidence, &me.id, acct.nonce + 1, next + 50, acct.policy_version, vec![a, b]);
            let chain = self.chain.clone();
            let tx = self.tx.clone();
            let me2 = me.clone();
            tokio::task::spawn_blocking(move || {
                if let Ok(t) = ledger::sign_tx(&me2.keys, &chain, u, Value::empty()) {
                    let _ = tx.blocking_send(Ev::SignedTx(t));
                }
            });
        }
    }

    fn on_proposal(&mut self, p: PeerId, payload: Value) {
        let parsed = (|| -> Option<(u64, u64, Option<u64>, Value, Vec<Value>, String, Value)> {
            let f = payload.tuple(3).ok()?;
            let pv = f[0].tuple(5).ok()?;
            let h = pv[0].as_u64().ok()?;
            let r = pv[1].as_u64().ok()?;
            let vr = match pv[2].as_str().ok()? {
                "none" => None,
                x => Some(codec::parse_u64(x).ok()?),
            };
            let pol = pv[4].as_list().ok()?.to_vec();
            Some((h, r, vr, pv[3].clone(), pol, f[1].as_id().ok()?.to_string(), f[2].clone()))
        })();
        let Some((h, r, vr, bv, pol, leader, wit)) = parsed else { return };
        if h == self.h() {
            self.join_if_peer_started(h);
        }
        if h == self.h() + 1 || (h == self.h() && !self.started) {
            self.buffer(p, "proposal", payload);
            return;
        }
        // Dedup by (round) for the current height: the first authenticated
        // proposal per round wins (a second one is ignored by the engine anyway).
        if h == self.h() && self.wire_props.contains_key(&r) {
            return;
        }
        if h != self.h() || r > self.engine.round + MAX_FUTURE_ROUNDS || leader != self.engine.proposer(r) {
            return;
        }
        let Some(lv) = self.st.validator(&leader) else { return };
        let f = payload.as_list().unwrap();
        let signed = Value::l(vec![f[0].clone(), f[1].clone()]);
        if !lv.signing(&self.st.sunset).verify_live(&self.st.sunset, "proposal", &self.chain, &signed, &wit) {
            return;
        }
        let Ok(block) = Block::parse(&bv, &self.chain) else { return };
        // Honest-clock voting rule (T5): ignore a fresh proposal from the future;
        // the propose timeout then yields a nil prevote.
        if vr.is_none() && block.header.time > now_ms() + MAX_FUTURE_MS {
            log(&format!("ignoring proposal h={h} r={r}: block time {} ms ahead of local clock", block.header.time - now_ms()));
            return;
        }
        // pol: sorted by validator id, unique, authenticated prevotes.
        let mut epol = Vec::new();
        let mut last: Option<String> = None;
        for pvv in &pol {
            let Some(v) = self.auth_vote(pvv) else { return };
            if v.height != h || v.precommit || last.as_ref().is_some_and(|l| l.as_bytes() >= v.validator.as_bytes()) {
                return;
            }
            last = Some(v.validator.clone());
            self.wire_votes.entry((v.round, false, v.validator.clone())).or_insert(pvv.clone());
            epol.push(EVote { round: v.round, precommit: false, target: v.target.clone(), validator: v.validator.clone() });
        }
        if self.cfg.relay {
            self.net.broadcast("proposal", payload.clone(), Some(p));
        }
        self.wire_props.entry(r).or_insert(payload);
        let id = block.id.clone();
        self.blocks.entry(id.clone()).or_insert(Entry { block, result: None });
        let prop = EProposal { round: r, valid_round: vr, block: id, pol: epol };
        self.drive(|e, o| e.on_proposal(&leader, prop, o));
    }

    /// `commit` / `block` [B,QC]: verify full QC and transition; finalize.
    fn on_commit_msg(&mut self, p: PeerId, kind: &str, payload: Value) {
        let Ok(f) = payload.tuple(2) else { return };
        let Ok(hf) = f[0].tuple(3).and_then(|b| b[0].tuple(11)) else { return };
        let Ok(bh) = hf[1].as_u64() else { return };
        if bh <= self.st.height {
            return; // already final here: no need to hash/verify
        }
        if bh > self.h() {
            self.request_next(p);
            return;
        }
        let Ok(block) = Block::parse(&f[0], &self.chain) else { return };
        let Some((round, evs)) = self.verify_qc(&block, &f[1]) else {
            log(&format!("rejecting {kind} for h={bh}: invalid QC"));
            return;
        };
        if kind == "commit" && self.cfg.relay {
            self.net.broadcast("commit", payload.clone(), Some(p));
        }
        let id = block.id.clone();
        self.blocks.entry(id.clone()).or_insert(Entry { block, result: None });
        // Validate execution through the oracle (cached), then commit.
        let mut o = Oracle { prior: &self.st, parent: &self.tip_id, params: &self.params, hist: &self.hist, blocks: &mut self.blocks };
        match tvk::consensus::Oracle::validity(&mut o, &id) {
            Some(true) => {
                for (v, w) in evs.iter().zip(f[1].as_list().unwrap()) {
                    self.wire_votes.insert((v.round, true, v.validator.clone()), w.clone());
                }
                self.finalize(round, id, f[1].clone());
                // Keep syncing if the peer is further ahead.
                if self.peer_tips.get(&p).copied().unwrap_or(0) > self.st.height {
                    self.request_next(p);
                }
            }
            _ => {
                let m = format!("valid QC for invalid block at h={bh}: halting");
                log(&format!("CRITICAL {m}"));
                self.halt(m, &payload);
            }
        }
    }

    fn halt(&mut self, m: String, ev: &Value) {
        self.halted = Some(m);
        let dir = self.cfg.data.join("evidence");
        std::fs::create_dir_all(&dir).ok();
        let _ = std::fs::write(dir.join(format!("halt-{}.tvk", self.h())), codec::encode(ev));
    }

    /// QC: sorted unique precommits, same (h, r, block_id), valid signatures,
    /// weighted quorum under the active set (validators of the current state).
    fn verify_qc(&self, block: &Block, qc: &Value) -> Option<(u64, Vec<EVote>)> {
        let votes = qc.as_list().ok()?;
        let mut w: u128 = 0;
        let mut last: Option<String> = None;
        let mut round = None;
        let mut evs = Vec::new();
        for vv in votes {
            let v = self.auth_vote(vv)?;
            if !v.precommit || v.height != block.header.height || v.target.as_ref() != Some(&block.id) {
                return None;
            }
            if *round.get_or_insert(v.round) != v.round {
                return None;
            }
            if last.as_ref().is_some_and(|l| l.as_bytes() >= v.validator.as_bytes()) {
                return None;
            }
            last = Some(v.validator.clone());
            w += self.st.validator(&v.validator)?.weight as u128;
            evs.push(EVote { round: v.round, precommit: true, target: v.target, validator: v.validator });
        }
        let total: u128 = self.st.validators.iter().map(|v| v.weight as u128).sum();
        if 3 * w > 2 * total {
            Some((round?, evs))
        } else {
            None
        }
    }

    // ----------------------------------------------------------- actions --

    fn process(&mut self, acts: Vec<Action>) {
        for a in acts {
            match a {
                Action::Timeout { kind, round, ms } => {
                    let h = self.h();
                    self.schedule(Duration::from_millis(ms), Ev::Timer { h, r: round, kind });
                }
                Action::Vote { round, precommit, target } => self.sign_vote(round, precommit, target),
                Action::Propose { round, reuse } => self.propose(round, reuse),
                Action::Decide { round, block, qc } => self.try_commit(round, block, qc),
                Action::NeedBlock(id) => {
                    let _ = id; // proposals/commits carry blocks; peers re-send on tick
                }
                Action::Equivocation(..) => {}
                Action::Halt(m) => {
                    log(&format!("CRITICAL {m}"));
                    self.halt(m, &Value::empty());
                }
            }
        }
    }

    fn persist_engine(&mut self, intent: Option<(u64, u64, &str, &str, &[u8])>) {
        let snap = codec::encode(&persisted_to_value(&self.engine.persisted()));
        let mut keep = Vec::new();
        let ids: Vec<String> = self.engine.locked.iter().map(|l| l.0.clone()).chain(self.engine.valid.iter().map(|v| v.0.clone())).collect();
        for id in ids {
            if let Some(e) = self.blocks.get(&id) {
                keep.push((id.clone(), e.block.header.height, codec::encode(&e.block.value)));
            }
        }
        self.store.persist_intent(&snap, intent, &keep).expect("db: cannot persist consensus state");
    }

    fn sign_vote(&mut self, round: u64, precommit: bool, target: Option<BlockId>) {
        let Some(me) = self.me.clone() else { return };
        let h = self.h();
        let obj = Vote::sign_obj(h, round, precommit, target.as_deref(), &me.id);
        let bytes = codec::d("vote", &self.chain, &obj);
        let phase = if precommit { "precommit" } else { "prevote" };
        // Persist engine state + intent (fsync) BEFORE signing.
        self.persist_engine(Some((h, round, phase, target.as_deref().unwrap_or("nil"), &bytes)));
        self.spawn_vote_sign(h, round, precommit, bytes);
    }

    fn spawn_vote_sign(&self, h: u64, r: u64, precommit: bool, bytes: Vec<u8>) {
        let tx = self.tx.clone();
        let Some((me, anchor)) = self.signing_keys() else {
            log(&format!("not signing vote h={h} r={r}: validator keys not loaded"));
            return;
        };
        tokio::task::spawn_blocking(move || {
            let keys = if anchor { me.anchor.as_ref() } else { me.vote.as_ref() };
            let Some(Ok(w)) = keys.map(|k| k.sign_bytes(&bytes)) else {
                log("vote signing failed");
                return;
            };
            let w = w.to_value();
            // Reconstruct V from the signed bytes: D = ["TVK2","vote",chain,obj].
            let d = codec::decode(&bytes).unwrap();
            let obj = d.as_list().unwrap()[3].clone();
            let mut f = obj.as_list().unwrap().to_vec();
            f.push(w);
            let _ = tx.blocking_send(Ev::SignedVote { h, r, precommit, wire: Value::l(f) });
        });
    }

    fn propose(&mut self, round: u64, reuse: Option<(BlockId, u64, Vec<EVote>)>) {
        let Some(me) = self.me.clone() else { return };
        let h = self.h();
        let (block, vr, pol_wire, pol) = match reuse {
            Some((id, vr, pol)) => {
                let Some(e) = self.blocks.get(&id) else {
                    log("cannot re-propose: valid block missing");
                    return;
                };
                let mut pw: Vec<Value> = pol.iter().filter_map(|v| self.wire_votes.get(&(v.round, false, v.validator.clone())).cloned()).collect();
                pw.sort_by(|a, b| a.as_list().unwrap()[4].as_str().unwrap().cmp(b.as_list().unwrap()[4].as_str().unwrap()));
                (e.block.clone(), Some(vr), pw, pol)
            }
            None => {
                let cands = self.mempool.candidates(&self.st, h, ledger::MAX_TXS * 2);
                ledger::prewarm(&self.st, &cands, &self.chain, 8);
                let cert = self.anchor_cert();
                let (b, st) = build_block(&self.st, &self.tip_id, &cands, &self.params, &self.hist, now_ms(), cert);
                let id = b.id.clone();
                self.blocks.insert(id, Entry { block: b.clone(), result: Some(Ok(st)) });
                (b, None, vec![], vec![])
            }
        };
        let pv = Value::l(vec![
            Value::u(h),
            Value::u(round),
            Value::s(vr.map(|x| x.to_string()).unwrap_or("none".into())),
            block.value.clone(),
            Value::l(pol_wire),
        ]);
        let signed = Value::l(vec![pv.clone(), Value::s(&me.id)]);
        let bytes = codec::d("proposal", &self.chain, &signed);
        self.persist_engine(None);
        let prop = EProposal { round, valid_round: vr, block: block.id.clone(), pol };
        log(&format!("proposing h={h} r={round} txs={} vr={vr:?}", block.txs.len()));
        let tx = self.tx.clone();
        let Some((me, anchor)) = self.signing_keys() else {
            log(&format!("not proposing h={h} r={round}: validator keys not loaded"));
            return;
        };
        tokio::task::spawn_blocking(move || {
            let keys = if anchor { me.anchor.as_ref() } else { me.vote.as_ref() };
            let Some(Ok(w)) = keys.map(|k| k.sign_bytes(&bytes)) else {
                log("proposal signing failed");
                return;
            };
            let w = w.to_value();
            let wire = Value::l(vec![pv, Value::s(&me.id), w]);
            let _ = tx.blocking_send(Ev::SignedProposal { h, r: round, wire, prop });
        });
    }

    fn try_commit(&mut self, round: u64, block: BlockId, qc: Vec<EVote>) {
        let mut wires: Vec<Value> = qc.iter().filter_map(|v| self.wire_votes.get(&(round, true, v.validator.clone())).cloned()).collect();
        wires.sort_by(|a, b| a.as_list().unwrap()[4].as_str().unwrap().cmp(b.as_list().unwrap()[4].as_str().unwrap()));
        let w: u128 = wires.iter().map(|v| self.st.validator(v.as_list().unwrap()[4].as_str().unwrap()).map(|x| x.weight).unwrap_or(0) as u128).sum();
        let total: u128 = self.st.validators.iter().map(|v| v.weight as u128).sum();
        if 3 * w > 2 * total {
            self.finalize(round, block, Value::l(wires));
        } else {
            self.pending_decide = Some((round, block, qc)); // our own signature still in flight
        }
    }

    fn finalize(&mut self, round: u64, id: BlockId, qc: Value) {
        let Some(e) = self.blocks.remove(&id) else { return };
        let Some(Ok(st)) = e.result else { return };
        let b = e.block;
        let h = b.header.height;
        let txids: Vec<String> = b.txs.iter().map(|t| t.txid.clone()).collect();
        let root = st.root();
        let snapshot = (h % crate::store::SNAPSHOT_EVERY == 0).then(|| st.to_value());
        let set_changed = (st.validators != self.st.validators).then(|| tvk::state::validators_value(&st.validators));
        // Durable before anything is announced.
        self.store
            .commit_block(h, &id, &b.value, &qc, (&root, st.supply, st.time, st.anchor.last_height), snapshot.as_ref(), set_changed.as_ref(), &txids)
            .expect("db: commit failed");
        let commit_msg = Value::l(vec![b.value.clone(), qc]);
        self.net.broadcast("commit", commit_msg, None);
        let dt = self.last_commit.elapsed().as_millis();
        self.last_commit = Instant::now();
        log(&format!(
            "COMMIT h={h} r={round} id={}.. txs={} supply={} ({} atoms) anchored={} +{dt}ms",
            &id[..12],
            b.txs.len(),
            tvk::state::fmt_pqn(st.supply),
            st.supply,
            st.anchor.last_height
        ));
        self.hist.push(h, &st.validators);
        self.root = root.clone();
        self.st_arc = Arc::new(st.clone());
        self.st = st;
        self.tip_id = id;
        self.mempool.on_commit(&self.st, h + 1);
        self.blocks.clear();
        self.wire_votes.clear();
        self.wire_props.clear();
        self.prop_frames.clear();
        self.pending_decide = None;
        self.ensure_keys();
        let me = self.me.as_ref().map(|m| m.id.clone());
        self.engine = Engine::new(me, h + 1, engine_vals(&self.st));
        self.started = false;
        self.last_progress = Instant::now();
        {
            let mut s = self.shared.write().unwrap();
            s.last_commit_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        }
        self.submit_evidence();
        // Adaptive pacing: next round 0 after the minimum gap if transactions
        // wait, else at the heartbeat (see pace_check).
        self.schedule(Duration::from_millis(self.cfg.min_block_ms), Ev::PaceCheck(h + 1));
        // Anchors: drop signatures for old targets, sign the new one.
        let pend = self.st.anchor.pending.clone();
        self.anchor_pool.retain(|k, _| Some(k) == pend.as_ref());
        self.sign_anchor_if_due();
        // Drop buffered messages that are now stale.
        let next = h + 1;
        self.future.retain(|(_, k, v)| msg_height(k, v).is_none_or(|x| x >= next));
        self.future_ids = self.future.iter().map(|(_, k, v)| Self::content_id(k, v)).collect();
        self.future_bytes = self.future.iter().map(|(_, _, v)| codec::encoded_len(v)).sum();
    }
}

fn msg_height(kind: &str, v: &Value) -> Option<u64> {
    match kind {
        "vote" => v.as_list().ok()?.first()?.as_u64().ok(),
        "proposal" => v.as_list().ok()?.first()?.as_list().ok()?.first()?.as_u64().ok(),
        _ => None,
    }
}
