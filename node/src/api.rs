//! Local read API (TVK/2 §10; not consensus). Binds localhost by default.
//! Canonical objects are returned as JSON arrays inside small JSON wrappers.
//! No admin endpoints, no secrets.

use crate::node::{ApiReq, Ev, Shared};
use axum::body::Bytes;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value as J};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use tokio::sync::{mpsc, oneshot};
use crate::store::unpack;
use tvk::codec::{self, Value};

#[derive(Clone)]
pub struct Api {
    pub shared: Arc<RwLock<Shared>>,
    pub tx: mpsc::Sender<Ev>,
    pub db: PathBuf,
    pub explorer: Option<PathBuf>,
    pub genesis: Arc<Vec<u8>>,
}

/// Canonical Value -> JSON (arrays of strings are valid JSON as-is).
pub fn vj(v: &Value) -> J {
    match v {
        Value::Str(s) => J::String(s.clone()),
        Value::List(l) => J::Array(l.iter().map(vj).collect()),
    }
}

fn ok(j: J) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], j.to_string()).into_response()
}
fn err(code: StatusCode, m: &str) -> Response {
    (code, [(header::CONTENT_TYPE, "application/json")], json!({ "error": m }).to_string()).into_response()
}

/// A node is healthy if it is not halted and committed a block within this
/// window (the default heartbeat is 30 s). For uptime monitors.
pub const HEALTH_STALE_MS: u64 = 120_000;

pub fn router(api: Api) -> Router {
    Router::new()
        .route("/v1/status", get(status))
        .route("/v1/health", get(health))
        .route("/v1/account/{id}", get(account))
        .route("/v1/block/{height}", get(block))
        .route("/v1/blocks", get(blocks))
        .route("/v1/state/{height}", get(state_at))
        .route("/v1/tx/{id}", get(tx_status))
        .route("/v1/jobs", get(jobs))
        .route("/v1/channels/{id}", get(channel))
        .route("/v1/tx", post(submit))
        .route("/v1/openapi.json", get(openapi))
        .route("/v1/genesis", get(genesis))
        .route("/", get(explorer_index))
        .route("/{*path}", get(explorer_file))
        .with_state(api)
        // Public read data: let browser pages on other origins (the explorer,
        // pureqoin.com) read it. No cookies or credentials are used.
        .layer(axum::middleware::map_response(|mut r: Response| async move {
            r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, header::HeaderValue::from_static("*"));
            r
        }))
}

async fn health(AxState(api): AxState<Api>) -> Response {
    let s = snapshot(&api);
    let now = crate::node::now_ms();
    let since = if s.last_commit_ms == 0 { None } else { Some(now.saturating_sub(s.last_commit_ms)) };
    let healthy = s.state.is_some() && s.halted.is_none() && since.is_some_and(|d| d < HEALTH_STALE_MS);
    let body = json!({
        "ok": healthy,
        "height": s.height,
        "ms_since_commit": since,
        "stale_after_ms": HEALTH_STALE_MS,
        "peer_count": s.peers,
        "halted": s.halted,
    });
    if healthy {
        ok(body)
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, [(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response()
    }
}

fn snapshot(api: &Api) -> Shared {
    api.shared.read().unwrap().clone()
}

async fn status(AxState(api): AxState<Api>) -> Response {
    let s = snapshot(&api);
    let Some(st) = s.state else { return err(StatusCode::SERVICE_UNAVAILABLE, "starting") };
    ok(json!({
        "chain": s.chain,
        "height": s.height,
        "block_id": s.block_id,
        "mode": st.mode.as_str(),
        "root": s.root,
        "supply": st.supply.to_string(),
        "pool": st.pool.to_string(),
        "validators": vj(&tvk::state::validators_value(&st.validators)),
        "peer_count": s.peers,
        "mempool": s.mempool,
        "round": s.round,
        "halted": s.halted,
        "last_commit_ms": s.last_commit_ms,
        "bytes_in": s.bytes_in,
        "bytes_out": s.bytes_out,
        "load": {
            "rss_kb": s.load.rss_kb,
            "events_queued": s.load.events_queued,
            "out_queued_bytes": s.load.out_queued_bytes,
            "out_live_bytes": s.load.out_live_bytes,
            "out_budget_bytes": s.load.out_budget_bytes,
            "out_dropped": s.load.out_dropped,
            "in_dup_skipped": s.load.in_dup_skipped,
            "in_flight_kib": s.load.in_flight_kib,
            "future_msgs": s.load.future_msgs,
            "future_bytes": s.load.future_bytes,
            "round_blocks": s.load.round_blocks,
            "mempool_bytes": s.load.mempool_bytes,
            "mempool_budget_bytes": s.load.mempool_budget_bytes
        },
        "display": {"name": "PureQoin", "ticker": "PQN", "supply": tvk::state::fmt_pqn(st.supply)},
        "time": st.time.to_string(),
        "anchored_height": st.anchor.last_height,
        "anchor_pending": st.anchor.pending.as_ref().map(|p| p.0),
        "sunset": st.sunset.iter().map(|x| x.id()).collect::<Vec<_>>(),
        "protocol": "TVK/2",
        "finality": "final = ML-DSA quorum certificate; anchored = SLH-DSA anchor certificate (hash-based)"
    }))
}

async fn account(AxState(api): AxState<Api>, Path(id): Path<String>) -> Response {
    let s = snapshot(&api);
    let Some(st) = s.state else { return err(StatusCode::SERVICE_UNAVAILABLE, "starting") };
    match st.accounts.get(&id) {
        Some(a) => ok(json!({
            "height": s.height,
            "status": "finalized",
            "account": vj(&a.to_value()),
            "liquid": a.liquid.to_string(),
            "bond": a.bond.to_string(),
            "nonce": a.nonce.to_string(),
            "policy_version": a.policy_version.to_string(),
            "exit_height": a.exit_height.to_string(),
            "recovery": a.recovery,
            "suites": a.policy.suites().iter().map(|x| x.display()).collect::<Vec<_>>(),
            "policy_live": a.policy.live(&st.sunset),
            "validator_keys": a.vkeys.is_some(),
            "address": tvk::state::address(&s.chain, &a.id),
            "display_liquid": tvk::state::fmt_pqn(a.liquid),
            "validator": st.validator(&id).is_some(),
        })),
        None => err(StatusCode::NOT_FOUND, "unknown account"),
    }
}

fn ro_db(api: &Api) -> rusqlite::Result<rusqlite::Connection> {
    let c = rusqlite::Connection::open_with_flags(&api.db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    c.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(c)
}

async fn block(AxState(api): AxState<Api>, Path(height): Path<u64>) -> Response {
    let api_c = api.clone();
    let r = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<(String, Vec<u8>, Vec<u8>, i64, String)>> {
        let c = ro_db(&api)?;
        let mut st = c.prepare("SELECT b.id, b.block, b.qc, b.ts_ms, m.root FROM blocks b JOIN meta m ON m.height=b.height WHERE b.height=?1")?;
        let mut rows = st.query([height as i64])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, unpack(&r.get::<_, Vec<u8>>(1)?), unpack(&r.get::<_, Vec<u8>>(2)?), r.get(3)?, r.get(4)?)),
            None => None,
        })
    })
    .await
    .unwrap();
    match r {
        Ok(Some((id, b, q, ts, root))) => {
            let bv = codec::decode(&b).unwrap();
            let qv = codec::decode(&q).unwrap();
            let anchored = snapshot(&api_c).state.map(|st| height <= st.anchor.last_height).unwrap_or(false);
            ok(json!({ "height": height, "block_id": id, "state_root": root, "ts_ms": ts, "status": "finalized", "finality": if anchored { "anchored" } else { "final" }, "block": vj(&bv), "qc": vj(&qv) }))
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "no such block"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Compact recent block list for the explorer (headers only).
async fn blocks(AxState(api): AxState<Api>, Query(q): Query<HashMap<String, String>>) -> Response {
    let limit: i64 = q.get("limit").and_then(|x| x.parse().ok()).unwrap_or(20).min(200);
    let r = tokio::task::spawn_blocking(move || -> rusqlite::Result<Vec<J>> {
        let c = ro_db(&api)?;
        let mut st = c.prepare("SELECT height, id, block, qc, ts_ms FROM blocks ORDER BY height DESC LIMIT ?1")?;
        let rows = st.query_map([limit], |r| {
            let (bz, qz): (Vec<u8>, Vec<u8>) = (r.get(2)?, r.get(3)?);
            let (b, q) = (unpack(&bz), unpack(&qz));
            let bv = codec::decode(&b).unwrap();
            let hdr = bv.as_list().unwrap()[0].as_list().unwrap().to_vec();
            let ntx = bv.as_list().unwrap()[1].as_list().unwrap().len();
            let qv = codec::decode(&q).unwrap();
            let signers: Vec<J> = qv.as_list().unwrap().iter().map(|v| J::String(v.as_list().unwrap()[4].as_str().unwrap().to_string())).collect();
            let round = qv.as_list().unwrap().first().map(|v| v.as_list().unwrap()[1].as_str().unwrap().to_string());
            Ok(json!({
                "height": r.get::<_, i64>(0)?, "block_id": r.get::<_, String>(1)?, "txs": ntx,
                "proposer": hdr[8].as_str().unwrap(), "issuance": hdr[9].as_str().unwrap(), "time": hdr[2].as_str().unwrap(),
                "new_root": hdr[5].as_str().unwrap(), "qc_round": round, "qc_signers": signers,
                "anchor_cert": !bv.as_list().unwrap()[2].as_list().unwrap().is_empty(),
                "block_bytes": b.len(), "qc_bytes": q.len(), "stored_bytes": bz.len() + qz.len(), "ts_ms": r.get::<_, i64>(4)?
            }))
        })?;
        rows.collect()
    })
    .await
    .unwrap();
    match r {
        Ok(v) => ok(J::Array(v)),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

/// Historical summary per height (root, supply, time, anchored). The full
/// state is served only for the current tip: nodes keep periodic snapshots,
/// not every historical state.
async fn state_at(AxState(api): AxState<Api>, Path(height): Path<u64>) -> Response {
    let tip = snapshot(&api);
    let api2 = api.clone();
    let r = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<(String, i64, i64, i64)>> {
        let c = ro_db(&api2)?;
        let mut st = c.prepare("SELECT root, supply, time, anchored FROM meta WHERE height=?1")?;
        let mut rows = st.query([height as i64])?;
        Ok(match rows.next()? {
            Some(r) => Some((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            None => None,
        })
    })
    .await
    .unwrap();
    match r {
        Ok(Some((root, supply, time, anchored))) => {
            let mut j = json!({ "height": height, "root": root, "supply": supply.to_string(), "time": time.to_string(), "anchored_height": anchored });
            if let Some(st) = tip.state.filter(|_| tip.height == height) {
                j["pool"] = J::String(st.pool.to_string());
                j["mode"] = J::String(st.mode.as_str().into());
                j["state"] = vj(&st.to_value());
            }
            ok(j)
        }
        Ok(None) => err(StatusCode::NOT_FOUND, "no state at that height"),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn tx_status(AxState(api): AxState<Api>, Path(id): Path<String>) -> Response {
    let pending = snapshot(&api).pending.contains(&id);
    let id2 = id.clone();
    let api2 = api.clone();
    let r = tokio::task::spawn_blocking(move || -> rusqlite::Result<Option<i64>> {
        let c = ro_db(&api2)?;
        let mut st = c.prepare("SELECT height FROM txs WHERE txid=?1")?;
        let mut rows = st.query([&id2])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get(0)?),
            None => None,
        })
    })
    .await
    .unwrap();
    match r {
        Ok(Some(h)) => {
            let b = block(AxState(api), Path(h as u64)).await;
            let bytes = axum::body::to_bytes(b.into_body(), 1 << 30).await.unwrap();
            let bj: J = serde_json::from_slice(&bytes).unwrap();
            ok(json!({ "txid": id, "status": "finalized", "finality": bj["finality"], "height": h, "block_id": bj["block_id"], "block": bj["block"], "qc": bj["qc"] }))
        }
        Ok(None) if pending => ok(json!({ "txid": id, "status": "pending", "note": "admitted to mempool; NOT finalized" })),
        Ok(None) => ok(json!({ "txid": id, "status": "unknown" })),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    }
}

async fn jobs(AxState(api): AxState<Api>) -> Response {
    let s = snapshot(&api);
    let Some(st) = s.state else { return err(StatusCode::SERVICE_UNAVAILABLE, "starting") };
    ok(json!({ "height": s.height, "jobs": st.jobs.values().map(|j| vj(&j.to_value())).collect::<Vec<_>>() }))
}

async fn channel(AxState(api): AxState<Api>, Path(id): Path<String>) -> Response {
    let s = snapshot(&api);
    let Some(st) = s.state else { return err(StatusCode::SERVICE_UNAVAILABLE, "starting") };
    match st.channels.get(&id) {
        Some(c) => ok(json!({ "height": s.height, "status": "finalized", "channel": vj(&c.to_value()) })),
        None => err(StatusCode::NOT_FOUND, "unknown or settled channel"),
    }
}

async fn submit(AxState(api): AxState<Api>, body: Bytes) -> Response {
    if body.len() > tvk::ledger::MAX_SUNSET_TX_BYTES + 16 {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "transaction too large");
    }
    let b = body.strip_suffix(b"\n").unwrap_or(&body);
    let v = match codec::decode(b) {
        Ok(v) => v,
        Err(e) => return err(StatusCode::BAD_REQUEST, &format!("non-canonical: {e}")),
    };
    let (rtx, rrx) = oneshot::channel();
    if api.tx.try_send(Ev::Api(ApiReq::SubmitTx(v, rtx))).is_err() {
        return err(StatusCode::TOO_MANY_REQUESTS, "node busy");
    }
    match rrx.await {
        Ok((code, m)) => {
            let sc = StatusCode::from_u16(code).unwrap();
            if code == 202 {
                (sc, [(header::CONTENT_TYPE, "application/json")], json!({ "txid": m, "status": "pending", "note": "admitted, not finalized" }).to_string()).into_response()
            } else {
                err(sc, &m)
            }
        }
        Err(_) => err(StatusCode::SERVICE_UNAVAILABLE, "node stopped"),
    }
}

/// The public genesis manifest bytes (trusted out-of-band; for convenience).
async fn genesis(AxState(api): AxState<Api>) -> Response {
    ([(header::CONTENT_TYPE, "application/json")], api.genesis.to_vec()).into_response()
}

async fn openapi() -> Response {
    ok(json!({
        "openapi": "3.0.3",
        "info": {"title": "PureQoin node read API (TVK/2)", "version": "1", "description": "Local, read-only except POST /v1/tx. Canonical TVK/2 objects are embedded as JSON arrays of strings. Not a consensus interface."},
        "paths": {
            "/v1/status": {"get": {"summary": "chain, height, mode, root, supply, validators, peer_count"}},
            "/v1/health": {"get": {"summary": "200 if not halted and a block was committed in the last 120 s, else 503 (for uptime monitors)"}},
            "/v1/account/{id}": {"get": {"summary": "finalized account [id,liquid,bond,nonce,policy_version,policy,exit_height,recovery,vkeys]"}},
            "/v1/block/{height}": {"get": {"summary": "finalized block B and QC"}},
            "/v1/blocks": {"get": {"summary": "recent block summaries (explorer)"}},
            "/v1/state/{height}": {"get": {"summary": "historical finalized state"}},
            "/v1/tx/{id}": {"get": {"summary": "pending | finalized (+B,QC) | unknown"}},
            "/v1/jobs": {"get": {"summary": "open jobs"}},
            "/v1/channels/{id}": {"get": {"summary": "open channel record"}},
            "/v1/genesis": {"get": {"summary": "genesis manifest bytes E(genesis)+newline (public; verify against your out-of-band copy)"}},
            "/v1/tx": {"post": {"summary": "canonical T bytes; 202 admitted (NOT finalized), 400 invalid, 409 duplicate/stale, 429 backpressure"}}
        }
    }))
}

async fn explorer_index(AxState(api): AxState<Api>) -> Response {
    serve_file(&api, "index.html").await
}
async fn explorer_file(AxState(api): AxState<Api>, Path(p): Path<String>) -> Response {
    serve_file(&api, &p).await
}
async fn serve_file(api: &Api, p: &str) -> Response {
    let Some(dir) = &api.explorer else { return err(StatusCode::NOT_FOUND, "explorer not enabled") };
    if p.contains("..") || p.starts_with('/') {
        return err(StatusCode::BAD_REQUEST, "bad path");
    }
    match tokio::fs::read(dir.join(p)).await {
        Ok(b) => {
            let ct = if p.ends_with(".html") {
                "text/html; charset=utf-8"
            } else if p.ends_with(".js") {
                "text/javascript"
            } else if p.ends_with(".css") {
                "text/css"
            } else {
                "application/octet-stream"
            };
            ([(header::CONTENT_TYPE, ct)], b).into_response()
        }
        Err(_) => err(StatusCode::NOT_FOUND, "not found"),
    }
}
