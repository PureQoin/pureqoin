//! TCP transport (TVK/1 section 10): 4-byte big-endian length prefix, then
//! E(["TVK2", chain, kind, payload]). Lengths are checked before allocation;
//! frames are decoded strictly (non-canonical => disconnect). `hello` must be
//! the first frame. Bounded queues everywhere; per-peer rate limiting of `tx`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tvk::codec::{self, Value};

pub const MAX_FRAME: usize = 67_108_864;
pub const MAX_CONNS: usize = 32;
const OUT_QUEUE: usize = 512;

pub type PeerId = u64;

#[derive(Debug)]
pub enum NetEvent {
    Connected(PeerId, String),
    Frame(PeerId, String, Value),
    Disconnected(PeerId),
}

#[derive(Clone)]
pub struct Net {
    pub chain: String,
    pub node_id: String,
    peers: Arc<Mutex<HashMap<PeerId, mpsc::Sender<Arc<Vec<u8>>>>>>,
    next: Arc<AtomicU64>,
    pub conns: Arc<AtomicUsize>,
    pub bytes_in: Arc<AtomicU64>,
    pub bytes_out: Arc<AtomicU64>,
    events: mpsc::Sender<NetEvent>,
    /// Application-layer WAN emulation (benchmarks only; labeled as such):
    /// one-way delay per frame and TCP-retransmission stalls for "lost" frames.
    pub emu_one_way: Duration,
    pub emu_loss: f64,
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
            events,
            emu_one_way: Duration::ZERO,
            emu_loss: 0.0,
        }
    }

    pub fn peer_count(&self) -> usize {
        self.peers.lock().unwrap().len()
    }

    pub fn send(&self, peer: PeerId, kind: &str, payload: Value) {
        let f = encode_frame(&self.chain, kind, payload);
        self.send_raw(peer, f);
    }

    fn send_raw(&self, peer: PeerId, f: Arc<Vec<u8>>) {
        let tx = self.peers.lock().unwrap().get(&peer).cloned();
        if let Some(tx) = tx {
            // Backpressure: drop for a slow peer rather than block consensus.
            let _ = tx.try_send(f);
        }
    }

    pub fn broadcast(&self, kind: &str, payload: Value, except: Option<PeerId>) {
        let f = encode_frame(&self.chain, kind, payload);
        let peers: Vec<(PeerId, mpsc::Sender<Arc<Vec<u8>>>)> = self.peers.lock().unwrap().iter().map(|(k, v)| (*k, v.clone())).collect();
        for (id, tx) in peers {
            if Some(id) != except {
                let _ = tx.try_send(f.clone());
            }
        }
    }

    pub async fn listen(self, addr: String) {
        let l = TcpListener::bind(&addr).await.unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        loop {
            if let Ok((s, a)) = l.accept().await {
                if self.conns.load(Ordering::SeqCst) >= MAX_CONNS {
                    drop(s);
                    continue;
                }
                let me = self.clone();
                tokio::spawn(async move { me.run_conn(s, a.to_string()).await });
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
                    self.clone().run_conn(s, addr.clone()).await;
                }
                Err(_) => {}
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }

    async fn run_conn(self, s: TcpStream, addr: String) {
        s.set_nodelay(true).ok();
        self.conns.fetch_add(1, Ordering::SeqCst);
        let (mut rd, mut wr) = s.into_split();
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let (tx, mut rx) = mpsc::channel::<Arc<Vec<u8>>>(OUT_QUEUE);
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
            while let Some(f) = rx.recv().await {
                if !one_way.is_zero() || loss > 0.0 {
                    // In-order (TCP-like) release: arrival + one-way delay, plus a
                    // retransmission stall (max(200ms, 2*RTT)) for a "lost" frame.
                    let mut rel = (tokio::time::Instant::now() + one_way).max(last_release);
                    let r = u32::from_le_bytes(tvk::crypto::random_bytes::<4>()) as f64 / u32::MAX as f64;
                    if r < loss {
                        rel += (one_way * 4).max(Duration::from_millis(200));
                    }
                    tokio::time::sleep_until(rel).await;
                    last_release = rel;
                }
                if tokio::time::timeout(Duration::from_secs(30), wr.write_all(&f)).await.map(|r| r.is_err()).unwrap_or(true) {
                    break;
                }
                bytes_out.fetch_add(f.len() as u64, Ordering::Relaxed);
            }
        });
        let mut got_hello = false;
        let mut bucket = TokenBucket::new(4000.0, 8000.0); // TVK/2 txs are ~3-5 KB; 1000 TPS needs headroom
        loop {
            let frame = match read_frame(&mut rd, &self.chain).await {
                Ok(f) => f,
                Err(_) => break,
            };
            self.bytes_in.fetch_add(frame.2 as u64, Ordering::Relaxed);
            let (kind, payload) = (frame.0, frame.1);
            if !got_hello {
                if kind != "hello" || !valid_hello(&payload) {
                    break;
                }
                if payload.as_list().unwrap()[1].as_str().unwrap() == self.node_id {
                    break; // connected to ourselves
                }
                got_hello = true;
                self.peers.lock().unwrap().insert(id, tx.clone());
                let _ = self.events.send(NetEvent::Connected(id, addr.clone())).await;
                continue;
            }
            if kind == "hello" {
                break;
            }
            if kind == "tx" && !bucket.take() {
                let _ = tx.try_send(encode_frame(&self.chain, "error", Value::l(vec![Value::s("rate_limited")])));
                continue;
            }
            if self.events.send(NetEvent::Frame(id, kind, payload)).await.is_err() {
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

/// Read one frame: (kind, payload, total_bytes). Errors close the connection.
pub async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R, chain: &str) -> Result<(String, Value, usize), String> {
    let mut lb = [0u8; 4];
    rd.read_exact(&mut lb).await.map_err(|e| e.to_string())?;
    let len = u32::from_be_bytes(lb) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err("bad frame length".into());
    }
    let mut buf = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(120), rd.read_exact(&mut buf)).await.map_err(|_| "read timeout".to_string())?.map_err(|e| e.to_string())?;
    let v = codec::decode_limited(&buf, MAX_FRAME).map_err(|e| e.to_string())?;
    let f = v.tuple(4).map_err(|e| e.to_string())?;
    f[0].as_lit("TVK2").map_err(|e| e.to_string())?;
    if f[1].as_str().map_err(|e| e.to_string())? != chain {
        return Err("chain mismatch".into());
    }
    let kind = f[2].as_str().map_err(|e| e.to_string())?.to_string();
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
