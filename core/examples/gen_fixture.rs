//! Generate a synthetic signed conformance chain (NOT produced by distributed
//! voting): fresh genesis, ~130 blocks covering every transaction type, each
//! block carrying a genuine 3-of-4 dual-signature precommit QC. Private keys
//! are discarded at exit. Output in the docs/INTEROP.md export format.
//!
//!   cargo run --release -p tvk --example gen_fixture -- fixtures/chain-sample

use std::path::Path;
use tvk::codec::{self, Value};
use tvk::crypto::{KeySet, SecretKey, Suite};
use tvk::ledger::*;
use tvk::state::*;

struct Hist<'a>(&'a [State]);
impl History for Hist<'_> {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.get(h as usize - 1).map(|s| s.validators.clone())
    }
}

struct Net {
    g: Genesis,
    st: State,
    parent: String,
    keys: Vec<(String, KeySet)>,
    states: Vec<State>,
    out: std::path::PathBuf,
}

fn s(x: &str) -> Value {
    Value::s(x)
}
fn u(x: u64) -> Value {
    Value::u(x)
}
fn clone_ks(k: &KeySet) -> KeySet {
    KeySet(k.0.iter().map(|x| SecretKey::from_raw(x.suite, x.raw()).unwrap()).collect())
}

/// Sign a dual witness with both suites in parallel.
fn par_sign(k: &KeySet, msg: &[u8]) -> Value {
    let sigs: Vec<(Suite, Vec<u8>)> = std::thread::scope(|sc| {
        let hs: Vec<_> = k.0.iter().map(|sk| sc.spawn(move || (sk.suite, sk.sign(msg).unwrap()))).collect();
        hs.into_iter().map(|h| h.join().unwrap()).collect()
    });
    tvk::crypto::Witness(sigs).to_value()
}

impl Net {
    fn chain(&self) -> String {
        self.g.chain.clone()
    }
    fn h(&self) -> u64 {
        self.st.height
    }
    fn vk(&self, id: &str) -> &KeySet {
        &self.keys.iter().find(|k| k.0 == id).unwrap().1
    }
    fn block(&mut self, txs: Vec<Value>) {
        let chain = self.chain();
        let parsed: Vec<Tx> = txs.iter().map(|t| Tx::parse(t, &chain).unwrap()).collect();
        let (b, st) = build_block(&self.st, &self.parent, &parsed, &chain, &Hist(&self.states));
        assert_eq!(b.txs.len(), parsed.len(), "tx rejected at height {}", self.h() + 1);
        // QC: precommits from 3 of the active validators (round 0), signed in parallel.
        let h = b.header.height;
        let voters: Vec<String> = self.st.validators.iter().map(|v| v.id.clone()).collect();
        let mut chosen: Vec<String> = Vec::new();
        let total: u128 = self.st.validators.iter().map(|v| v.weight as u128).sum();
        let mut w: u128 = 0;
        // Skip the voter at index (h mod n) to show QCs need not be unanimous.
        for (i, id) in voters.iter().enumerate() {
            if i == (h as usize) % voters.len() {
                continue;
            }
            chosen.push(id.clone());
            w += self.st.validator(id).unwrap().weight as u128;
            if 3 * w > 2 * total {
                break;
            }
        }
        assert!(3 * w > 2 * total);
        let votes: Vec<Value> = std::thread::scope(|sc| {
            let hs: Vec<_> = chosen
                .iter()
                .map(|id| {
                    let k = self.vk(id);
                    let bid = b.id.clone();
                    let chain = chain.clone();
                    let id = id.clone();
                    sc.spawn(move || {
                        let obj = Vote::sign_obj(h, 0, true, Some(&bid), &id);
                        let wit = par_sign(k, &codec::d("vote", &chain, &obj));
                        let mut f = obj.as_list().unwrap().to_vec();
                        f.push(wit);
                        Value::l(f)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let qc = Value::l(votes);
        let rec = Value::l(vec![b.value.clone(), qc]);
        let mut bytes = codec::encode(&rec);
        bytes.push(b'\n');
        std::fs::write(self.out.join(format!("blocks/{h:08}.tvk")), bytes).unwrap();
        let mut sb = codec::encode(&st.to_value());
        sb.push(b'\n');
        std::fs::write(self.out.join(format!("states/{h:08}.tvk")), sb).unwrap();
        eprintln!("h={h} txs={} supply={} root={}", b.txs.len(), fmt_pqn(st.supply), &st.root()[..16]);
        self.parent = b.id;
        self.st = st;
        self.states.push(self.st.clone());
    }
    fn tx(&self, keys: &KeySet, kind: Kind, sender: &str, args: Vec<Value>) -> Value {
        let a = self.st.accounts.get(sender);
        let u_ = Tx::unsigned(kind, sender, a.map(|a| a.nonce + 1).unwrap_or(0), self.h() + 10, a.map(|a| a.policy_version).unwrap_or(0), args);
        let w = if keys.0.len() == 2 { par_sign(keys, &codec::d("tx", &self.chain(), &u_)) } else { keys.sign("tx", &self.chain(), &u_).unwrap() };
        Value::l(vec![u_, w, Value::empty()])
    }
    fn register(&self, keys: &KeySet) -> (String, Value) {
        let id = tvk::crypto::random_id();
        let u_ = Tx::unsigned(Kind::Register, &id, 0, self.h() + 10, 0, vec![keys.policy().to_value()]);
        (id, sign_tx(keys, &self.chain(), u_, Value::empty()).unwrap())
    }
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or("fixtures/chain-sample".into());
    let out = Path::new(&out).to_path_buf();
    let _ = std::fs::remove_dir_all(out.join("blocks"));
    let _ = std::fs::remove_dir_all(out.join("states"));
    std::fs::create_dir_all(out.join("blocks")).unwrap();
    std::fs::create_dir_all(out.join("states")).unwrap();

    let mut keys: Vec<(String, KeySet)> = (0..4)
        .map(|_| (tvk::crypto::random_id(), KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).unwrap()))
        .collect();
    keys.sort_by(|a, b| a.0.cmp(&b.0));
    let gv = Value::l(vec![
        s("1"),
        s("test-fixture-1"),
        Value::l(keys.iter().map(|(id, k)| Value::l(vec![s(id), k.policy().to_value()])).collect()),
    ]);
    let g = Genesis::parse(&gv).unwrap();
    let mut gb = codec::encode(&gv);
    gb.push(b'\n');
    std::fs::write(out.join("genesis.json"), gb).unwrap();
    let mut sb = codec::encode(&g.state().to_value());
    sb.push(b'\n');
    std::fs::write(out.join("states/00000000.tvk"), sb).unwrap();
    let st = g.state();
    let mut n = Net { parent: g.genesis_block_id(), st: st.clone(), states: vec![st], g, keys, out: out.clone() };
    let chain = n.chain();
    let v: Vec<String> = n.keys.iter().map(|k| k.0.clone()).collect();
    let vks: Vec<KeySet> = n.keys.iter().map(|k| clone_ks(&k.1)).collect();

    // 1-4: empty blocks, supply 2,4,6,8 PQN.
    for _ in 0..4 {
        n.block(vec![]);
    }
    // 5: register worker (suite 1) and recipient (suite 1).
    let wk = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let rk = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let (worker, t1) = n.register(&wk);
    let (recip, t2) = n.register(&rk);
    n.block(vec![t1, t2]);
    // 6: stipends from v0 and v1.
    n.block(vec![n.tx(&vks[0], Kind::Pay, &v[0], vec![s(&worker), u(10_000)]), n.tx(&vks[1], Kind::Pay, &v[1], vec![s(&recip), u(50_000_000)])]);
    // 7: job over real-style measurement rows; reward 0.4 PQN + 0.1 match.
    let rows: Vec<(String, u64)> = (1..=12).map(|m| (format!("2025-{m:02}"), 42_000 + m * 37 % 500)).collect();
    let open = n.tx(&vks[0], Kind::JobOpen, &v[0], vec![s(&worker), u(n.h() + 1 + 100), u(40_000_000), u(10_000_000), Job::rows_value(&rows)]);
    let jid = Tx::parse(&open, &chain).unwrap().txid;
    n.block(vec![open]);
    // 8: claim with correct result.
    n.block(vec![n.tx(&wk, Kind::JobClaim, &worker, vec![s(&jid), sum_v1(&rows)])]);
    // 9: worker pays recipient.
    n.block(vec![n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), u(1_000_000)])]);
    // 10: recipient rotates single -> dual.
    let k2 = KeySet::generate(&[Suite::Shake256s]).unwrap();
    let rdual = KeySet(vec![SecretKey::from_raw(Suite::Sha2_256f, rk.0[0].raw()).unwrap(), SecretKey::from_raw(Suite::Shake256s, k2.0[0].raw()).unwrap()]);
    let a = &n.st.accounts[&recip];
    let rot = sign_rotate(&rk, &rdual, &chain, &recip, a.nonce + 1, n.h() + 10, a.policy_version).unwrap();
    n.block(vec![rot]);
    // 11: recipient (now dual) opens a channel to worker; validators bond 1 PQN.
    let open_c = n.tx(&rdual, Kind::ChannelOpen, &recip, vec![s(&worker), u(10_000_000)]);
    let cid = Tx::parse(&open_c, &chain).unwrap().txid;
    let mut txs = vec![open_c];
    for i in 0..4 {
        txs.push(n.tx(&vks[i], Kind::Bond, &v[i], vec![u(ATOMS_PER_PQN)]));
    }
    n.block(txs);
    // 12: close with stale seq 1; 13: worker challenges with seq 2.
    let joint = |seq: u64, x: u64, y: u64| -> (Value, Value) {
        let c = ChanState::make(&cid, seq, x, y);
        let wa = par_sign(&rdual, &codec::d("channel", &chain, &c));
        let wb = sign_channel(&wk, &chain, &c).unwrap();
        (c.clone(), Value::l(vec![wa, wb]))
    };
    let (c1, w1) = joint(1, 9_000_000, 1_000_000);
    let (c2, w2) = joint(2, 6_000_000, 4_000_000);
    n.block(vec![n.tx(&rdual, Kind::ChannelClose, &recip, vec![s(&cid), c1, w1])]);
    n.block(vec![n.tx(&wk, Kind::ChannelChallenge, &worker, vec![s(&cid), c2, w2])]);
    let close_h = n.st.channels[&cid].close_height;
    // Advance to the stake boundary (h=20) and beyond.
    while n.h() < 21 {
        n.block(vec![]);
    }
    assert_eq!(n.st.mode, Mode::Stake);
    // 22: evidence: v2 double-prevoted at height 21 round 0.
    let mk = |target: &str| {
        let obj = Vote::sign_obj(21, 0, false, Some(target), &v[2]);
        let w = par_sign(&vks[2], &codec::d("vote", &chain, &obj));
        let mut f = obj.as_list().unwrap().to_vec();
        f.push(w);
        Value::l(f)
    };
    let (e1, e2) = (mk(&"a".repeat(256)), mk(&"b".repeat(256)));
    n.block(vec![n.tx(&wk, Kind::Evidence, &worker, vec![e1, e2])]);
    // 23: v3 unbonds (release would need 2000 heights; not included).
    n.block(vec![n.tx(&vks[3], Kind::Unbond, &v[3], vec![])]);
    while n.h() < close_h {
        n.block(vec![]);
    }
    // Settle after the dispute window.
    n.block(vec![n.tx(&wk, Kind::ChannelSettle, &worker, vec![s(&cid)])]);
    // A refunded job (deadline passed) — open now, refund later.
    let open2 = n.tx(&vks[1], Kind::JobOpen, &v[1], vec![s(&worker), u(n.h() + 2), u(5000), u(0), Job::rows_value(&rows[..3])]);
    let jid2 = Tx::parse(&open2, &chain).unwrap().txid;
    n.block(vec![open2]);
    n.block(vec![]);
    n.block(vec![]);
    n.block(vec![n.tx(&vks[1], Kind::JobRefund, &v[1], vec![s(&jid2)])]);
    assert!(n.st.supply_ok());
    let tip = n.h();
    let manifest = format!(
        "{{\"chain\":\"{}\",\"tip\":{},\"tip_block_id\":\"{}\",\"tip_state_root\":\"{}\",\"supply\":{},\"note\":\"synthetic signed fixture: QCs are genuine SLH-DSA precommit signatures but were not produced by distributed voting; private keys discarded\"}}\n",
        chain,
        tip,
        n.parent,
        n.st.root(),
        n.st.supply
    );
    std::fs::write(out.join("MANIFEST.json"), manifest).unwrap();
    eprintln!("wrote {tip} blocks to {}", out.display());
}
