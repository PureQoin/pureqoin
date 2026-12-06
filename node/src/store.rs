//! Durable storage: SQLite in WAL mode with synchronous=FULL. A finalized block,
//! its QC, the resulting state and the tx index are written in ONE transaction
//! that is committed (fsync) before the node announces the commit.
//! Consensus safety state (engine snapshot, signed-vote log) is persisted and
//! fsynced BEFORE any signature is produced.

use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use tvk::codec::{self, Value};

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

impl Store {
    pub fn open(dir: &Path) -> rusqlite::Result<Store> {
        std::fs::create_dir_all(dir).ok();
        let db = open_conn(&dir.join("chain.sqlite"))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS blocks (height INTEGER PRIMARY KEY, id TEXT NOT NULL, block BLOB NOT NULL, qc BLOB NOT NULL, ts_ms INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS states (height INTEGER PRIMARY KEY, root TEXT NOT NULL, state BLOB NOT NULL);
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

    pub fn state(&self, height: u64) -> rusqlite::Result<Option<Vec<u8>>> {
        self.db.query_row("SELECT state FROM states WHERE height=?1", [height as i64], |r| r.get(0)).optional()
    }

    pub fn block(&self, height: u64) -> rusqlite::Result<Option<(String, Vec<u8>, Vec<u8>)>> {
        self.db
            .query_row("SELECT id, block, qc FROM blocks WHERE height=?1", [height as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()
    }

    pub fn put_genesis_state(&mut self, state: &Value, root: &str) -> rusqlite::Result<()> {
        self.db.execute("INSERT OR IGNORE INTO states (height, root, state) VALUES (0, ?1, ?2)", params![root, codec::encode(state)])?;
        Ok(())
    }

    /// Atomically persist a finalized block. Returns after fsync.
    pub fn commit_block(&mut self, height: u64, id: &str, block: &Value, qc: &Value, state: &Value, root: &str, txids: &[String]) -> rusqlite::Result<()> {
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        let tx = self.db.transaction()?;
        tx.execute(
            "INSERT INTO blocks (height, id, block, qc, ts_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![height as i64, id, codec::encode(block), codec::encode(qc), ts],
        )?;
        tx.execute("INSERT INTO states (height, root, state) VALUES (?1, ?2, ?3)", params![height as i64, root, codec::encode(state)])?;
        for t in txids {
            tx.execute("INSERT OR REPLACE INTO txs (txid, height) VALUES (?1, ?2)", params![t, height as i64])?;
        }
        tx.execute("DELETE FROM pending_blocks WHERE height <= ?1", [height as i64])?;
        tx.execute("DELETE FROM signlog WHERE height < ?1", [height.saturating_sub(2100) as i64])?;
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
            tx.execute("INSERT OR IGNORE INTO pending_blocks (id, height, block) VALUES (?1, ?2, ?3)", params![id, *h as i64, b])?;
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
        let rows = st.query_map([h as i64], |r| r.get(0))?;
        rows.collect()
    }
}
