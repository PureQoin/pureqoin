//! TCP transport (TVK/1 section 10): 4-byte big-endian length prefix, then
//! E(["TVK2", chain, kind, payload]). Lengths are checked before allocation;
//! frames are decoded strictly (non-canonical => disconnect). `hello` must be
//! the first frame. Bounded queues everywhere; per-peer rate limiting of `tx`.
//!
//! Public-network hardening (testnet; not consensus): inbound connections are
//! limited per IP address, the first frame must be a small `hello` that arrives
//! within HELLO_TIMEOUT, and an inbound address that breaks the framing or
//! encoding rules (or speaks for another chain) is banned for BAN_TIME.
//! Loopback addresses are exempt so local devnets and benchmarks are unchanged.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tvk::codec::{self, Value};

pub const MAX_FRAME: usize = 67_108_864;
pub const MAX_CONNS: usize = 32;
/// Inbound connections allowed from one (non-loopback) IP address.
pub const MAX_INBOUND_PER_IP: usize = 4;
/// Largest acceptable first frame (`hello` is ~250 bytes).
pub const HELLO_MAX: usize = 4096;
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
pub const BAN_TIME: Duration = Duration::from_secs(600);
const OUT_QUEUE: usize = 512;
/// Bytes that may wait in one peer's outbound queue. A frame that would go past
/// it is dropped for that peer (gossip, votes and proposals are re-sent while a
/// height stalls). Counting frames alone let a peer that stopped reading pin
/// 512 full blocks (~11 MB each): about 5.6 GB, more than a small server has.
pub const OUT_QUEUE_BYTES: usize = 48 << 20;
/// Default memory for network buffers (`--net-buffer-mb`): encoded outbound
/// frames alive in any peer queue, counted once however many peers share them.
/// The per-peer caps alone scaled with the peer count: a 32-validator mesh on
/// one machine queued ~1 GB per node within 20 s of overload (2026-12-09).
pub const NET_BUFFER_DEFAULT: usize = 256 << 20;
/// Received bytes that may wait for the node's event loop (all connections
/// together) are at most this, and at most half the network buffer. When it is
/// used up, readers stop reading (TCP backpressure) until the node catches up.
pub const IN_FLIGHT_MAX_KIB: usize = 96 << 10;
/// Frames up to this size (votes, tips, control) may use SMALL_HEADROOM_PCT
/// more than the budget, so large proposals or tx gossip cannot starve votes.
const SMALL_FRAME: usize = 64 << 10;
const SMALL_HEADROOM_PCT: usize = 25;
/// Share of the budget that transaction gossip may use (consensus first).
const TX_SHARE_PCT: usize = 50;
/// A received frame over SMALL_FRAME takes its in-flight permit before its
/// body is read, sized for the raw bytes, the decoded tree and the canonical
/// re-encode. Before (2026-12-09) the permit came after decoding, so 31 peers
/// re-gossiping one multi-MB proposal held ~31 unbudgeted decoded copies.
const DECODE_FACTOR: usize = 3;
/// An exact copy of a large frame received within this window (from any peer)
/// is skipped before decoding. Stalled heights re-gossip every proposal to
/// every peer each tick; the node would drop the copies anyway. Later copies
/// still get through, so eventual delivery is unchanged.
const DUP_WINDOW: Duration = Duration::from_secs(3);

/// A peer's outbound queue and the bytes now waiting in it.
#[derive(Clone)]
struct PeerTx {
    tx: mpsc::Sender<Out>,
    queued: Arc<AtomicUsize>,
}

/// An encoded outbound frame. Its bytes count toward the node's network budget
/// from creation until the last queue (or cache) holding it lets go.
pub struct Frame {
    bytes: Vec<u8>,
    live: Arc<AtomicUsize>,
}
impl std::ops::Deref for Frame {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}
impl Drop for Frame {
    fn drop(&mut self) {
        self.live.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

pub type PeerId = u64;

/// An outbound frame and the time it was queued. The WAN emulator delays a
/// frame relative to when it was queued, so frames on one link overlap in
/// flight as they do on real TCP (they are not serialized one delay apart).
type Out = (tokio::time::Instant, Arc<Frame>);

#[derive(Debug)]
pub enum NetEvent {
    Connected(PeerId, String),
    /// The permit holds the frame's share of the in-flight budget until the event is handled.
    Frame(PeerId, String, Value, OwnedSemaphorePermit),
    Disconnected(PeerId),
}

#[derive(Clone)]
pub struct Net {
    pub chain: String,
    pub node_id: String,
    peers: Arc<Mutex<HashMap<PeerId, PeerTx>>>,
    next: Arc<AtomicU64>,
    pub conns: Arc<AtomicUsize>,
    pub bytes_in: Arc<AtomicU64>,
    pub bytes_out: Arc<AtomicU64>,
    /// Frames dropped because a peer's queue was full or the budget was used up.
    pub out_dropped: Arc<AtomicU64>,
    /// Bytes of encoded outbound frames now alive (each counted once).
    pub out_live: Arc<AtomicUsize>,
    /// Limit for `out_live` (bytes); see NET_BUFFER_DEFAULT.
    pub out_budget: usize,
    /// Received bytes (KiB permits) not yet handled by the node.
    pub in_flight: Arc<Semaphore>,
    pub in_flight_kib: usize,
    /// Large frames skipped as exact recent duplicates (before decoding).
    pub in_dup_skipped: Arc<AtomicU64>,
    recent_large: Arc<Mutex<HashMap<[u8; 32], Instant>>>,
    events: mpsc::Sender<NetEvent>,
    /// Application-layer WAN emulation (benchmarks only; labeled as such):
    /// one-way delay per frame and TCP-retransmission stalls for "lost" frames.
    pub emu_one_way: Duration,
    pub emu_loss: f64,
    /// Inbound connection count per remote IP, and temporary bans.
    per_ip: Arc<Mutex<HashMap<IpAddr, usize>>>,
    bans: Arc<Mutex<HashMap<IpAddr, Instant>>>,
}

/// Why a frame could not be read: the connection ended or failed (`Io`), or
/// the peer broke the wire rules (`Proto`, grounds for a temporary ban).
#[derive(Debug)]
pub enum FrameErr {
    Io(String),
    Proto(String),
}
impl std::fmt::Display for FrameErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameErr::Io(m) => write!(f, "io: {m}"),
            FrameErr::Proto(m) => write!(f, "protocol: {m}"),
        }
    }
}

pub fn encode_frame(chain: &str, kind: &str, payload: Value) -> Vec<u8> {
    let f = Value::l(vec![Value::s("TVK2"), Value::s(chain), Value::s(kind), payload]);
    let body = codec::encode(&f);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

impl Net {
    /// `net_buffer`: bytes for outbound frames (NET_BUFFER_DEFAULT if 0).
    pub fn new(chain: String, events: mpsc::Sender<NetEvent>, net_buffer: usize) -> Net {
        let out_budget = if net_buffer == 0 { NET_BUFFER_DEFAULT } else { net_buffer };
        let in_flight_kib = (out_budget / 2 / 1024).clamp(4 << 10, IN_FLIGHT_MAX_KIB);
        Net {
            chain,
            node_id: tvk::crypto::random_id(),
            peers: Arc::new(Mutex::new(HashMap::new())),
            next: Arc::new(AtomicU64::new(1)),
            conns: Arc::new(AtomicUsize::new(0)),
            bytes_in: Arc::new(AtomicU64::new(0)),
            bytes_out: Arc::new(AtomicU64::new(0)),
            out_dropped: Arc::new(AtomicU64::new(0)),
            out_live: Arc::new(AtomicUsize::new(0)),
            out_budget,
            in_flight: Arc::new(Semaphore::new(in_flight_kib)),
            in_flight_kib,
            in_dup_skipped: Arc::new(AtomicU64::new(0)),
            recent_large: Arc::new(Mutex::new(HashMap::new())),
            events,
            emu_one_way: Duration::ZERO,
            emu_loss: 0.0,
            per_ip: Arc::new(Mutex::new(HashMap::new())),
            bans: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Is this inbound address currently banned? (Expired bans are dropped.)
    pub fn is_banned(&self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return false;
        }
        let mut b = self.bans.lock().unwrap();
        let now = Instant::now();
        b.retain(|_, until| *until > now);
        b.contains_key(&ip)
    }

    /// Ban an inbound address for BAN_TIME (never loopback).
    pub fn ban(&self, ip: IpAddr, why: &str) {
        if ip.is_loopback() {
            return;
        }
        crate::node::log(&format!("p2p: banning {ip} for {} s ({why})", BAN_TIME.as_secs()));
        self.bans.lock().unwrap().insert(ip, Instant::now() + BAN_TIME);
    }

    /// Bytes waiting in the outbound queues of connected peers.
    pub fn out_queued(&self) -> usize {
        self.peers.lock().unwrap().values().map(|p| p.queued.load(Ordering::Relaxed)).sum()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    /// Encode a frame and count it in the budget, or None (counted as dropped)
    /// if it does not fit: transaction gossip may use TX_SHARE_PCT of the
    /// budget, other frames all of it, and small frames a little more.
    pub fn frame(&self, kind: &str, payload: Value) -> Option<Arc<Frame>> {
        let n = codec::encoded_len(&payload) + kind.len() + self.chain.len() + 20;
        let limit = if kind == "tx" {
            self.out_budget / 100 * TX_SHARE_PCT
        } else if n <= SMALL_FRAME {
            self.out_budget / 100 * (100 + SMALL_HEADROOM_PCT)
        } else {
            self.out_budget
        };
        let live = self.out_live.load(Ordering::Relaxed);
        if live > 0 && live + n > limit {
            self.out_dropped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.wrap(encode_frame(&self.chain, kind, payload)))
    }

    /// Count already-encoded bytes in the budget (no limit check).
    fn wrap(&self, bytes: Vec<u8>) -> Arc<Frame> {
        self.out_live.fetch_add(bytes.len(), Ordering::Relaxed);
        Arc::new(Frame { bytes, live: self.out_live.clone() })
    }

    /// A frame the caller keeps and may send again (e.g. its own proposal):
    /// always created, and counted in the budget while it is held.
    pub fn frame_kept(&self, kind: &str, payload: Value) -> Arc<Frame> {
        self.wrap(encode_frame(&self.chain, kind, payload))
    }

    pub fn send(&self, peer: PeerId, kind: &str, payload: Value) {
        if let Some(f) = self.frame(kind, payload) {
            self.send_frame(peer, &f);
        }
    }

    pub fn send_frame(&self, peer: PeerId, f: &Arc<Frame>) {
        let p = self.peers.lock().unwrap().get(&peer).cloned();
        if let Some(p) = p {
            self.enqueue(&p, tokio::time::Instant::now(), f.clone());
        }
    }

    /// Backpressure: drop for a slow peer rather than block consensus, and
    /// never hold more than OUT_QUEUE_BYTES (or the whole budget, if smaller)
    /// for one peer (one frame always fits an empty queue).
    fn enqueue(&self, p: &PeerTx, now: tokio::time::Instant, f: Arc<Frame>) {
        let n = f.len();
        let q = p.queued.load(Ordering::Relaxed);
        if q > 0 && q + n > OUT_QUEUE_BYTES.min(self.out_budget) {
            self.out_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if p.tx.try_send((now, f)).is_ok() {
            p.queued.fetch_add(n, Ordering::Relaxed);
        } else {
            self.out_dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn broadcast(&self, kind: &str, payload: Value, except: Option<PeerId>) {
        if self.peer_count() == 0 || (except.is_some() && self.peer_count() == 1) {
            return;
        }
        if let Some(f) = self.frame(kind, payload) {
            self.broadcast_frame(&f, except);
        }
    }

    pub fn broadcast_frame(&self, f: &Arc<Frame>, except: Option<PeerId>) {
        let peers: Vec<(PeerId, PeerTx)> = self.peers.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        let now = tokio::time::Instant::now();
        for (id, p) in peers {
            if Some(id) != except {
                self.enqueue(&p, now, f.clone());
            }
        }
    }

    pub async fn listen(self, addr: String) {
        let l = TcpListener::bind(&addr).await.unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        loop {
            if let Ok((s, a)) = l.accept().await {
                let ip = a.ip();
                if self.conns.load(Ordering::SeqCst) >= MAX_CONNS || self.is_banned(ip) {
                    drop(s);
                    continue;
                }
                if !ip.is_loopback() {
                    let mut m = self.per_ip.lock().unwrap();
                    let n = m.entry(ip).or_insert(0);
                    if *n >= MAX_INBOUND_PER_IP {
                        drop(s);
                        continue;
                    }
                    *n += 1;
                }
                let me = self.clone();
                tokio::spawn(async move {
                    me.clone().run_conn(s, a.to_string(), Some(ip)).await;
                    if !ip.is_loopback() {
                        let mut m = me.per_ip.lock().unwrap();
                        if let Some(n) = m.get_mut(&ip) {
                            *n -= 1;
                            if *n == 0 {
                                m.remove(&ip);
                            }
                        }
                    }
                });
            }
        }
    }

    /// Keep an outbound connection to `addr` alive with backoff.
    pub async fn dial(self, addr: String) {
        let mut backoff = Duration::from_millis(300);
        loop {
            match TcpStream::connect(&addr).await {
                Ok(s) => {
                    backoff = Duration::from_millis(300);
                    self.clone().run_conn(s, addr.clone(), None).await;
                }
                Err(_) => {}
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }

    /// `inbound` is the remote IP for accepted connections (bannable); None for
    /// connections we dialed ourselves.
    async fn run_conn(self, s: TcpStream, addr: String, inbound: Option<IpAddr>) {
        s.set_nodelay(true).ok();
        self.conns.fetch_add(1, Ordering::SeqCst);
        let (mut rd, mut wr) = s.into_split();
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel::<Out>(OUT_QUEUE);
        let ptx = PeerTx { tx, queued: Arc::new(AtomicUsize::new(0)) };
        let held = ptx.queued.clone();
        let (one_way, loss) = (self.emu_one_way, self.emu_loss);
        // hello first.
        let hello = encode_frame(&self.chain, "hello", Value::l(vec![Value::s("1"), Value::s(&self.node_id), Value::s(tvk::crypto::random_id())]));
        if wr.write_all(&hello).await.is_err() {
            self.conns.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let bytes_out = self.bytes_out.clone();
        let writer = tokio::spawn(async move {
            let mut last_release = tokio::time::Instant::now();
            while let Some((queued, f)) = rx.recv().await {
                if !one_way.is_zero() || loss > 0.0 {
                    // In-order (TCP-like) release: queue time + one-way delay, plus a
                    // retransmission stall (max(200ms, 2*RTT)) for a "lost" frame.
                    // Measured from the queue time, so frames pipeline like TCP.
                    let mut rel = (queued + one_way).max(last_release);
                    let r = u32::from_le_bytes(tvk::crypto::random_bytes::<4>()) as f64 / u32::MAX as f64;
                    if r < loss {
                        rel += (one_way * 4).max(Duration::from_millis(200));
                    }
                    tokio::time::sleep_until(rel).await;
                    last_release = rel;
                }
                let failed = tokio::time::timeout(Duration::from_secs(30), wr.write_all(&f)).await.map(|r| r.is_err()).unwrap_or(true);
                held.fetch_sub(f.len(), Ordering::Relaxed);
                if failed {
                    break;
                }
                bytes_out.fetch_add(f.len() as u64, Ordering::Relaxed);
            }
        });
        let mut got_hello = false;
        let mut bucket = TokenBucket::new(4000.0, 8000.0); // TVK/2 txs are ~3-5 KB; 1000 TPS needs headroom
        loop {
            let frame = if got_hello {
                read_frame(&mut rd, &self.chain, MAX_FRAME, Some(&self)).await
            } else {
                match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut rd, &self.chain, HELLO_MAX, None)).await {
                    Ok(r) => r,
                    Err(_) => Err(FrameErr::Io("no hello within timeout".into())),
                }
            };
            let frame = match frame {
                Ok(Some(f)) => f,
                Ok(None) => continue, // recent duplicate, skipped undecoded
                Err(FrameErr::Proto(m)) => {
                    if let Some(ip) = inbound {
                        self.ban(ip, &m);
                    }
                    break;
                }
                Err(FrameErr::Io(_)) => break,
            };
            self.bytes_in.fetch_add(frame.2 as u64, Ordering::Relaxed);
            let (kind, payload) = (frame.0, frame.1);
            if !got_hello {
                if kind != "hello" || !valid_hello(&payload) {
                    if let Some(ip) = inbound {
                        self.ban(ip, "first frame is not a valid hello");
                    }
                    break;
                }
                if payload.as_list().unwrap()[1].as_str().unwrap() == self.node_id {
                    break; // connected to ourselves
                }
                got_hello = true;
                self.peers.lock().unwrap().insert(id, ptx.clone());
                let _ = self.events.send(NetEvent::Connected(id, addr.clone())).await;
                continue;
            }
            if kind == "hello" {
                break;
            }
            if kind == "tx" && !bucket.take() {
                if let Some(f) = self.frame("error", Value::l(vec![Value::s("rate_limited")])) {
                    self.enqueue(&ptx, tokio::time::Instant::now(), f);
                }
                continue;
            }
            let permit = match frame.3 {
                Some(p) => p,
                None => {
                    let kib = (frame.2.div_ceil(1024) as u32).min(self.in_flight_kib as u32);
                    let Ok(p) = self.in_flight.clone().acquire_many_owned(kib).await else { break };
                    p
                }
            };
            if self.events.send(NetEvent::Frame(id, kind, payload, permit)).await.is_err() {
                break;
            }
        }
        writer.abort();
        if got_hello {
            self.peers.lock().unwrap().remove(&id);
            let _ = self.events.send(NetEvent::Disconnected(id)).await;
        }
        self.conns.fetch_sub(1, Ordering::SeqCst);
    }
}

fn valid_hello(p: &Value) -> bool {
    p.tuple(3).is_ok_and(|f| f[0].as_lit("1").is_ok() && f[1].as_id().is_ok() && f[2].as_id().is_ok())
}

/// Read one frame of at most `max` bytes: (kind, payload, total_bytes, permit).
/// Errors close the connection; `Proto` errors may also ban the sender.
/// With `net`, a frame over SMALL_FRAME first takes its in-flight permit (see
/// DECODE_FACTOR), and an exact recent copy of one is skipped: `Ok(None)`.
pub async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R, chain: &str, max: usize, net: Option<&Net>) -> Result<Option<Read>, FrameErr> {
    let io = |e: std::io::Error| FrameErr::Io(e.to_string());
    let proto = |e: &dyn std::fmt::Display| FrameErr::Proto(e.to_string());
    let mut lb = [0u8; 4];
    rd.read_exact(&mut lb).await.map_err(io)?;
    let len = u32::from_be_bytes(lb) as usize;
    if len == 0 || len > max.min(MAX_FRAME) {
        return Err(FrameErr::Proto(format!("bad frame length {len}")));
    }
    let large = net.filter(|_| len > SMALL_FRAME);
    let permit = match large {
        Some(n) => {
            let kib = ((len * DECODE_FACTOR).div_ceil(1024) as u32).min(n.in_flight_kib as u32);
            Some(n.in_flight.clone().acquire_many_owned(kib).await.map_err(|_| FrameErr::Io("closing".into()))?)
        }
        None => None,
    };
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(120), rd.read_exact(&mut buf)).await.map_err(|_| FrameErr::Io("read timeout".into()))?.map_err(io)?;
    if let Some(n) = large {
        if n.recent_duplicate(&buf) {
            return Ok(None);
        }
    }
    let v = codec::decode_limited(&buf, MAX_FRAME).map_err(|e| proto(&e))?;
    drop(buf);
    let f = v.tuple(4).map_err(|e| proto(&e))?;
    f[0].as_lit("TVK2").map_err(|e| proto(&e))?;
    if f[1].as_str().map_err(|e| proto(&e))? != chain {
        return Err(FrameErr::Proto("chain mismatch".into()));
    }
    let kind = f[2].as_str().map_err(|e| proto(&e))?.to_string();
    let Value::List(mut items) = v else { unreachable!("tuple(4) checked") };
    let payload = items.pop().expect("tuple(4) checked");
    Ok(Some((kind, payload, len + 4, permit)))
}

/// A received frame: (kind, payload, total_bytes, in-flight permit if taken).
pub type Read = (String, Value, usize, Option<OwnedSemaphorePermit>);

impl Net {
    /// Was this exact large frame received within DUP_WINDOW? Records it if not.
    fn recent_duplicate(&self, bytes: &[u8]) -> bool {
        use sha2::{Digest, Sha256};
        let key: [u8; 32] = Sha256::digest(bytes).into();
        let now = Instant::now();
        let mut m = self.recent_large.lock().unwrap();
        if m.len() > 256 {
            m.retain(|_, t| now.duration_since(*t) < DUP_WINDOW);
        }
        match m.get(&key) {
            Some(t) if now.duration_since(*t) < DUP_WINDOW => {
                self.in_dup_skipped.fetch_add(1, Ordering::Relaxed);
                true
            }
            _ => {
                m.insert(key, now);
                false
            }
        }
    }
}

struct TokenBucket {
    rate: f64,
    cap: f64,
    tokens: f64,
    last: Instant,
}
impl TokenBucket {
    fn new(rate: f64, cap: f64) -> Self {
        TokenBucket { rate, cap, tokens: cap, last: Instant::now() }
    }
    fn take(&mut self) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.cap);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}
