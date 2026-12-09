//! pqn-node: PureQoin TVK/2 full node / validator.

mod api;
mod mempool;
mod node;
mod p2p;
mod store;

use clap::Parser;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::mpsc;
use tvk::state::Genesis;

#[derive(Parser)]
#[command(name = "pqn-node", about = "PureQoin (PQN) TVK/2 node — test networks only")]
struct Args {
    /// Genesis manifest (canonical bytes).
    #[arg(long)]
    genesis: PathBuf,
    /// P2P listen address.
    #[arg(long, default_value = "127.0.0.1:26600")]
    listen: String,
    /// Explicit peer host:port (repeatable).
    #[arg(long = "peer")]
    peers: Vec<String>,
    /// Validator key directory (secret.key). Omit for a non-voting full node.
    #[arg(long)]
    key: Option<PathBuf>,
    /// Data directory (SQLite, evidence).
    #[arg(long)]
    data: PathBuf,
    /// HTTP read API bind address (localhost by default).
    #[arg(long, default_value = "127.0.0.1:27600")]
    http: String,
    /// Serve the static explorer from this directory.
    #[arg(long)]
    explorer: Option<PathBuf>,
    /// Minimum gap after a local commit before the next round 0 (ms). Not a consensus rule.
    #[arg(long, default_value_t = 500)]
    min_block_ms: u64,
    /// Heartbeat: produce a block after this long even without transactions (ms).
    #[arg(long, default_value_t = 30_000)]
    heartbeat_ms: u64,
    /// Do not relay gossip (full-mesh benchmark topologies).
    #[arg(long)]
    no_relay: bool,
    /// Memory for outbound network frames (MiB; each frame counted once however
    /// many peers it goes to). Received frames waiting for the node use at most
    /// half as much (max 96). When used up, gossip is dropped (consensus messages
    /// are re-sent while a height stalls). Not a consensus rule.
    #[arg(long, default_value_t = 256)]
    net_buffer_mb: usize,
    /// Memory budget for pending transactions (MiB, estimated); past it,
    /// submissions get 429 "mempool full". Not a consensus rule.
    #[arg(long, default_value_t = 256)]
    mempool_mb: usize,
    /// BENCHMARK ONLY: emulated round-trip time added to every link (ms).
    #[arg(long, default_value_t = 0)]
    emulate_rtt_ms: u64,
    /// BENCHMARK ONLY: emulated packet-loss percentage (as TCP retransmit stalls).
    #[arg(long, default_value_t = 0.0)]
    emulate_loss_pct: f64,
}

#[tokio::main]
async fn main() {
    let a = Args::parse();
    if let Err(e) = tvk::crypto::check_openssl() {
        eprintln!("{e}");
        std::process::exit(2);
    }
    let gb = std::fs::read(&a.genesis).expect("read genesis");
    let g = Genesis::from_bytes(&gb).expect("invalid genesis manifest");
    let me = a.key.as_ref().map(|k| tvk::keyfile::Identity::load(k).expect("load key"));
    if let Some(m) = &me {
        if !g.validators.iter().any(|(id, _, _)| *id == m.id) {
            node::log("note: key is not a genesis validator (will vote only if admitted to the active set)");
        }
    }
    node::log(&format!("PureQoin TVK/2 node; OpenSSL {}; chain {}..; label {}", tvk::crypto::openssl_version(), &g.chain[..16], g.label));
    let (tx, mut rx) = mpsc::channel::<node::Ev>(8192);
    let (ntx, mut nrx) = mpsc::channel(4096);
    let mut net = p2p::Net::new(g.chain.clone(), ntx, a.net_buffer_mb.max(8) << 20);
    net.emu_one_way = std::time::Duration::from_millis(a.emulate_rtt_ms / 2);
    net.emu_loss = a.emulate_loss_pct / 100.0;
    if a.emulate_rtt_ms > 0 || a.emulate_loss_pct > 0.0 {
        node::log(&format!("WAN EMULATION (application layer): rtt {} ms, loss {}%", a.emulate_rtt_ms, a.emulate_loss_pct));
    }
    node::log(&format!("memory budgets: network buffers {} MiB, mempool {} MiB", a.net_buffer_mb.max(8), a.mempool_mb.max(8)));
    let store = store::Store::open(&a.data).expect("open store");
    let shared = Arc::new(RwLock::new(node::Shared::default()));
    let cfg = node::Config { data: a.data.clone(), key_dir: a.key.clone(), min_block_ms: a.min_block_ms, heartbeat_ms: a.heartbeat_ms, relay: !a.no_relay, mempool_bytes: a.mempool_mb.max(8) << 20 };
    let mut n = node::Node::new(&g, me, net.clone(), store, cfg, shared.clone(), tx.clone());

    tokio::spawn(net.clone().listen(a.listen.clone()));
    for p in &a.peers {
        tokio::spawn(net.clone().dial(p.clone()));
    }
    // Forward network events into the main loop.
    let tx2 = tx.clone();
    tokio::spawn(async move {
        while let Some(e) = nrx.recv().await {
            if tx2.send(node::Ev::Net(e)).await.is_err() {
                break;
            }
        }
    });
    let tx3 = tx.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            if tx3.send(node::Ev::Tick).await.is_err() {
                break;
            }
        }
    });
    let api = api::Api { shared, tx: tx.clone(), db: a.data.join("chain.sqlite"), explorer: a.explorer.clone(), genesis: Arc::new(gb.clone()) };
    let listener = tokio::net::TcpListener::bind(&a.http).await.expect("bind http");
    tokio::spawn(async move { axum::serve(listener, api::router(api)).await.unwrap() });

    n.boot();
    while let Some(ev) = rx.recv().await {
        n.handle(ev);
    }
}
