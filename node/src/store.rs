//! Durable storage: SQLite in WAL mode with synchronous=FULL. A finalized block,
//! its QC, the per-height index row and the tx index are written in ONE
//! transaction that is committed (fsync) before the node announces the commit.
//! Consensus safety state (engine snapshot, signed-vote log) is persisted and
//! fsynced BEFORE any signature is produced.
//!
//! Storage economy (implementation choice, not consensus):
//! * block and QC blobs are stored deflate-compressed (hex halves under deflate);
//! * full states are kept only as periodic snapshots (every `SNAPSHOT_EVERY`
//!   heights, newest two retained); a restart loads the newest snapshot and
//!   replays the stored blocks after it, re-verifying everything;
//! * a small `meta` row per height (root, supply, time, anchored height)
//!   serves history queries; validator-set changes go to `sets`;
//! * the signed-vote log keeps only the last few heights (it protects the
//!   current height against double signing after a crash).

use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rusqlite::{params, Connection, OptionalExtension};
use std::io::{Read, Write};
use std::path::Path;
use tvk::codec::{self, Value};

pub const SNAPSHOT_EVERY: u64 = 64;

pub struct Store {
    pub db: Connection,
}

pub fn open_conn(path: &Path) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.pragma_update(None, "journal_mode", "WAL")?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(db)
}

pub fn pack(b: &[u8]) -> Vec<u8> {
    let mut e = DeflateEncoder::new(Vec::with_capacity(b.len() / 2), Compression::fast());
    e.write_all(b).expect("deflate");
    e.finish().expect("deflate")
}

pub fn unpack(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len() * 2);
    DeflateDecoder::new(b).read_to_end(&mut out).expect("corrupt compressed blob");
    out
}

impl Store {
    pub fn open(dir: &Path) -> rusqlite::Result<Store> {
        std::fs::create_dir_all(dir).ok();
        let db = open_conn(&dir.join("chain.sqlite"))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, id TEXT NOT NULL, block BLOB NOT NULL, qc BLOB NOT NULL, ts_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS meta (height INTEGER PRIMARY KEY, id TEXT NOT NULL, root TEXT NOT NULL, supply INTEGER NOT NULL, time INTEGER NOT NULL, anchored INTEGER NOT NULL, txs INTEGER NOT NULL, ts_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS snapshots (height INTEGER PRIMARY KEY, root TEXT NOT NULL, state BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS sets (height INTEGER PRIMARY KEY, vals BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS txs (txid TEXT PRIMARY KEY, height INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS signlog (height INTEGER NOT NULL, round INTEGER NOT NULL, phase TEXT NOT NULL, target TEXT NOT NULL, signbytes BLOB NOT NULL, signed BLOB, PRIMARY KEY (height, round, phase));
             CREATE TABLE IF NOT EXISTS pending_blocks (id TEXT PRIMARY KEY, height INTEGER NOT NULL, block BLOB NOT NULL);",
        )?;
        Ok(Store { db })
    }

    pub fn tip(&self) -> rusqlite::Result<Option<(u64, String)>> {
        self.db
            .query_row("SELECT height, id FROM blocks ORDER BY height DESC LIMIT 1", [], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))
            .optional()
    }

    /// Newest snapshot at or below `h`: (height, state bytes).
    pub fn snapshot_at_or_below(&self, h: u64) -> rusqlite::Result<Option<(u64, Vec<u8>)>> {
        self.db
            .query_row("SELECT height, state FROM snapshots WHERE height<=?1 ORDER BY height DESC LIMIT 1", [h as i64], |r| {
                Ok((r.get::<_, i64>(0)? as u64, unpack(&r.get::<_, Vec<u8>>(1)?)))
            })
            .optional()
    }

    /// Block at height: (id, block bytes, qc bytes), decompressed.
    pub fn block(&self, height: u64) -> rusqlite::Result<Option<(String, Vec<u8>, Vec<u8>)>> {
        self.db
            .query_row("SELECT id, block, qc FROM blocks WHERE height=?1", [height as i64], |r| {
                Ok((r.get(0)?, unpack(&r.get::<_, Vec<u8>>(1)?), unpack(&r.get::<_, Vec<u8>>(2)?)))
            })
            .optional()
    }

    /// Validator-set history: (from state height, set bytes).
    pub fn sets(&self) -> rusqlite::Result<Vec<(u64, Vec<u8>)>> {
        let mut st = self.db.prepare("SELECT height, vals FROM sets ORDER BY height")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))?;
        rows.collect()
    }

    pub fn put_genesis(&mut self, state: &Value, root: &str, supply: u64, time: u64, vals: &Value) -> rusqlite::Result<()> {
        self.db.execute("INSERT OR IGNORE INTO snapshots (height, root, state) VALUES (0, ?1, ?2)", params![root, pack(&codec::encode(state))])?;
        self.db.execute(
            "INSERT OR IGNORE INTO meta (height, id, root, supply, time, anchored, txs, ts_ms) VALUES (0, '', ?1, ?2, ?3, 0, 0, 0)",
            params![root, supply as i64, time as i64],
        )?;
        self.db.execute("INSERT OR IGNORE INTO sets (height, vals) VALUES (0, ?1)", params![codec::encode(vals)])?;
        Ok(())
    }

    /// Atomically persist a finalized block. Returns after fsync.
    #[allow(clippy::too_many_arguments)]
    pub fn commit_block(
        &mut self,
        height: u64,
        id: &str,
        block: &Value,
        qc: &Value,
        meta: (&str, u64, u64, u64),
        snapshot: Option<&Value>,
        set_changed: Option<&Value>,
        txids: &[String],
    ) -> rusqlite::Result<()> {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        let (root, supply, time, anchored) = meta;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO blocks (height, id, block, qc, ts_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![height as i64, id, pack(&codec::encode(block)), pack(&codec::encode(qc)), ts],
        )?;
        tx.execute(
            "INSERT INTO meta (height, id, root, supply, time, anchored, txs, ts_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![height as i64, id, root, supply as i64, time as i64, anchored as i64, txids.len() as i64, ts],
        )?;
        if let Some(s) = snapshot {
            tx.execute("INSERT OR REPLACE INTO snapshots (height, root, state) VALUES (?1, ?2, ?3)", params![height as i64, root, pack(&codec::encode(s))])?;
            // Keep the two newest snapshots plus genesis.
            tx.execute(
                "DELETE FROM snapshots WHERE height > 0 AND height < (SELECT MIN(height) FROM (SELECT height FROM snapshots ORDER BY height DESC LIMIT 2))",
                [],
            )?;
        }
        if let Some(v) = set_changed {
            tx.execute("INSERT OR REPLACE INTO sets (height, vals) VALUES (?1, ?2)", params![height as i64, codec::encode(v)])?;
        }
        for t in txids {
            tx.execute("INSERT OR REPLACE INTO txs (txid, height) VALUES (?1, ?2)", params![t, height as i64])?;
        }
        tx.execute("DELETE FROM pending_blocks WHERE height <= ?1", [height as i64])?;
        tx.execute("DELETE FROM signlog WHERE height < ?1", [height.saturating_sub(4) as i64])?;
        tx.commit()
    }

    pub fn kv_get(&self, k: &str) -> rusqlite::Result<Option<Vec<u8>>> {
        self.db.query_row("SELECT v FROM kv WHERE k=?1", [k], |r| r.get(0)).optional()
    }

    /// Persist consensus snapshot + sign intent atomically (fsync) before signing.
    pub fn persist_intent(&mut self, engine: &[u8], intent: Option<(u64, u64, &str, &str, &[u8])>, blocks: &[(String, u64, Vec<u8>)]) -> rusqlite::Result<()> {
        let tx = self.db.transaction()?;
        tx.execute("INSERT OR REPLACE INTO kv (k, v) VALUES ('engine', ?1)", [engine])?;
        for (id, h, b) in blocks {
            tx.execute("INSERT OR IGNORE INTO pending_blocks (id, height, block) VALUES (?1, ?2, ?3)", params![id, *h as i64, pack(b)])?;
        }
        if let Some((h, r, phase, target, bytes)) = intent {
            let existing: Option<String> = tx
                .query_row("SELECT target FROM signlog WHERE height=?1 AND round=?2 AND phase=?3", params![h as i64, r as i64, phase], |r| r.get(0))
                .optional()?;
            if let Some(t) = existing {
                if t != target {
                    panic!("REFUSING TO DOUBLE-SIGN: h={h} r={r} {phase} already signed {t}, asked {target}");
                }
            } else {
                tx.execute(
                    "INSERT INTO signlog (height, round, phase, target, signbytes) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![h as i64, r as i64, phase, target, bytes],
                )?;
            }
        }
        tx.commit()
    }

    pub fn record_signed(&mut self, h: u64, r: u64, phase: &str, signed: &[u8]) -> rusqlite::Result<()> {
        self.db.execute("UPDATE signlog SET signed=?4 WHERE height=?1 AND round=?2 AND phase=?3", params![h as i64, r as i64, phase, signed])?;
        Ok(())
    }

    /// Signed-vote log entries for a height: (round, phase, target, signbytes, signed?).
    pub fn signlog(&self, h: u64) -> rusqlite::Result<Vec<(u64, String, String, Vec<u8>, Option<Vec<u8>>)>> {
        let mut st = self.db.prepare("SELECT round, phase, target, signbytes, signed FROM signlog WHERE height=?1 ORDER BY round, phase")?;
        let rows = st.query_map([h as i64], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.collect()
    }

    pub fn pending_blocks(&self, h: u64) -> rusqlite::Result<Vec<Vec<u8>>> {
        let mut st = self.db.prepare("SELECT block FROM pending_blocks WHERE height=?1")?;
        let rows = st.query_map([h as i64], |r| Ok(unpack(&r.get::<_, Vec<u8>>(0)?)))?;
        rows.collect()
    }
}
