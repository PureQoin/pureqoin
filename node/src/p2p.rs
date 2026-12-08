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
/// Bytes of received frames that may wait for the node's event loop, across
/// all connections. When it is used up, readers stop reading (TCP backpressure)
/// until the node catches up.
pub const IN_FLIGHT_KIB: usize = 96 << 10;

/// A peer's outbound queue and the bytes now waiting in it.
#[derive(Clone)]
struct PeerTx {
    tx: mpsc::Sender<Out>,
    queued: Arc<AtomicUsize>,
}

pub type PeerId = u64;

/// An outbound frame and the time it was queued. The WAN emulator delays a
/// frame relative to when it was queued, so frames on one link overlap in
/// flight as they do on real TCP (they are not serialized one delay apart).
type Out = (tokio::time::Instant, Arc<Vec<u8>>);

#[derive(Debug)]
pub enum NetEvent {
    Connected(PeerId, String),
    /// The permit holds the frame's share of IN_FLIGHT_KIB until the event is handled.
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
    /// Frames dropped because a peer's queue was full.
    pub out_dropped: Arc<AtomicU64>,
    /// Received bytes (KiB permits) not yet handled by the node.
    pub in_flight: Arc<Semaphore>,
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

pub fn encode_frame(chain: &str, kind: &str, payload: Value) -> Arc<Vec<u8>> {
    let f = Value::l(vec![Value::s("TVK2"), Value::s(chain), Value::s(kind), payload]);
    let body = codec::encode(&f);
    let mut out = Vec::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Arc::new(out)
}

impl Net {
    pub fn new(chain: String, events: mpsc::Sender<NetEvent>) -> Net {
        Net {
            chain,
            node_id: tvk::crypto::random_id(),
            peers: Arc::new(Mutex::new(HashMap::new())),
            next: Arc::new(AtomicU64::new(1)),
            conns: Arc::new(AtomicUsize::new(0)),
            bytes_in: Arc::new(AtomicU64::new(0)),
            bytes_out: Arc::new(AtomicU64::new(0)),
            out_dropped: Arc::new(AtomicU64::new(0)),
            in_flight: Arc::new(Semaphore::new(IN_FLIGHT_KIB)),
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

    pub fn send(&self, peer: PeerId, kind: &str, payload: Value) {
        let f = encode_frame(&self.chain, kind, payload);
        self.send_raw(peer, f);
    }

    fn send_raw(&self, peer: PeerId, f: Arc<Vec<u8>>) {
        let p = self.peers.lock().unwrap().get(&peer).cloned();
        if let Some(p) = p {
            self.enqueue(&p, tokio::time::Instant::now(), f);
        }
    }

    /// Backpressure: drop for a slow peer rather than block consensus, and
    /// never hold more than OUT_QUEUE_BYTES for one peer (one frame always fits
    /// an empty queue).
    fn enqueue(&self, p: &PeerTx, now: tokio::time::Instant, f: Arc<Vec<u8>>) {
        let n = f.len();
        let q = p.queued.load(Ordering::Relaxed);
        if q > 0 && q + n > OUT_QUEUE_BYTES {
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
        let f = encode_frame(&self.chain, kind, payload);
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
                read_frame(&mut rd, &self.chain, MAX_FRAME).await
            } else {
                match tokio::time::timeout(HELLO_TIMEOUT, read_frame(&mut rd, &self.chain, HELLO_MAX)).await {
                    Ok(r) => r,
                    Err(_) => Err(FrameErr::Io("no hello within timeout".into())),
                }
            };
            let frame = match frame {
                Ok(f) => f,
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
                self.enqueue(&ptx, tokio::time::Instant::now(), encode_frame(&self.chain, "error", Value::l(vec![Value::s("rate_limited")])));
                continue;
            }
            let kib = (frame.2.div_ceil(1024) as u32).min(IN_FLIGHT_KIB as u32);
            let Ok(permit) = self.in_flight.clone().acquire_many_owned(kib).await else { break };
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

/// Read one frame of at most `max` bytes: (kind, payload, total_bytes).
/// Errors close the connection; `Proto` errors may also ban the sender.
pub async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R, chain: &str, max: usize) -> Result<(String, Value, usize), FrameErr> {
    let io = |e: std::io::Error| FrameErr::Io(e.to_string());
    let proto = |e: &dyn std::fmt::Display| FrameErr::Proto(e.to_string());
    let mut lb = [0u8; 4];
    rd.read_exact(&mut lb).await.map_err(io)?;
    let len = u32::from_be_bytes(lb) as usize;
    if len == 0 || len > max.min(MAX_FRAME) {
        return Err(FrameErr::Proto(format!("bad frame length {len}")));
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(120), rd.read_exact(&mut buf)).await.map_err(|_| FrameErr::Io("read timeout".into()))?.map_err(io)?;
    let v = codec::decode_limited(&buf, MAX_FRAME).map_err(|e| proto(&e))?;
    let f = v.tuple(4).map_err(|e| proto(&e))?;
    f[0].as_lit("TVK2").map_err(|e| proto(&e))?;
    if f[1].as_str().map_err(|e| proto(&e))? != chain {
        return Err(FrameErr::Proto("chain mismatch".into()));
    }
    let kind = f[2].as_str().map_err(|e| proto(&e))?.to_string();
    Ok((kind, f[3].clone(), len + 4))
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
