//! `pqn verify`: full replay of an exported chain using the primary client's
//! transition code (the independent check is verifier/pqn_verify.py).

use std::path::Path;
use tvk::codec::{self, Value};
use tvk::ledger::{apply_block, Block, History, Vote};
use tvk::state::{Genesis, State, Validator};

struct Hist(Vec<Vec<Validator>>);
impl History for Hist {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.get(h as usize - 1).cloned()
    }
}

fn read(p: &Path) -> Option<Value> {
    let b = std::fs::read(p).ok()?;
    codec::decode(b.strip_suffix(b"\n").unwrap_or(&b)).ok()
}

pub fn verify_export(dir: &Path) -> bool {
    let fail = |m: String| {
        println!("{}", serde_json::json!({"ok": false, "error": m}));
        false
    };
    let Some(gv) = read(&dir.join("genesis.json")) else { return fail("genesis missing or non-canonical".into()) };
    let g = match Genesis::parse(&gv) {
        Ok(g) => g,
        Err(e) => return fail(format!("genesis: {e}")),
    };
    let mut st: State = g.state();
    let mut parent = g.genesis_block_id();
    let mut hist = Hist(vec![st.validators.clone()]);
    let mut supplies = serde_json::Map::new();
    let mut sigs = 0u64;
    let mut h = 1u64;
    loop {
        let p = dir.join(format!("blocks/{h:08}.tvk"));
        if !p.exists() {
            break;
        }
        let Some(rec) = read(&p) else { return fail(format!("block {h}: non-canonical file")) };
        let Ok(f) = rec.tuple(2) else { return fail(format!("block {h}: bad record")) };
        let b = match Block::parse(&f[0], &g.chain) {
            Ok(b) => b,
            Err(e) => return fail(format!("block {h}: {e}")),
        };
        // QC
        let total: u128 = st.validators.iter().map(|v| v.weight as u128).sum();
        let mut w: u128 = 0;
        let mut last = String::new();
        let mut round = None;
        for vv in f[1].as_list().unwrap_or(&[]) {
            let Ok(v) = Vote::parse(vv) else { return fail(format!("block {h}: bad QC vote")) };
            let Some(val) = st.validator(&v.validator) else { return fail(format!("block {h}: QC signer not active")) };
            if !v.precommit || v.height != h || v.target.as_deref() != Some(b.id.as_str()) || *round.get_or_insert(v.round) != v.round || v.validator <= last {
                return fail(format!("block {h}: malformed QC"));
            }
            if !v.verify(&g.chain, &val.policy) {
                return fail(format!("block {h}: QC signature invalid"));
            }
            sigs += val.policy.0.len() as u64;
            last = v.validator.clone();
            w += val.weight as u128;
        }
        if 3 * w <= 2 * total {
            return fail(format!("block {h}: QC below quorum"));
        }
        st = match apply_block(&st, &parent, &b, &g.chain, &hist) {
            Ok(s) => s,
            Err(e) => return fail(format!("block {h}: {e}")),
        };
        if !st.supply_ok() {
            return fail(format!("block {h}: supply mismatch"));
        }
        hist.0.push(st.validators.clone());
        if h <= 4 || h % 100 == 0 {
            supplies.insert(h.to_string(), serde_json::json!(st.supply.to_string()));
        }
        parent = b.id;
        h += 1;
    }
    println!(
        "{}",
        serde_json::json!({
            "ok": true, "chain": g.chain, "tip": h - 1, "tip_block_id": parent, "state_root": st.root(),
            "supply": st.supply.to_string(), "pool": st.pool.to_string(), "mode": st.mode.as_str(),
            "supply_at": supplies, "qc_signatures_verified": sigs
        })
    );
    true
}
