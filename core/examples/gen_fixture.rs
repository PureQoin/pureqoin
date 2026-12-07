//! Generate `fixtures/chain-sample-tvk2-full/`: a TVK/2 chain that exercises
//! every transaction kind, anchors, job time rules, an epoch stake transition
//! and a sunset, with genuine signatures and real QCs (3 of 4 ML-DSA-87
//! precommits; SLH-DSA after the vote-suite sunset is not exercised here).
//! Independent clients replay it and must reach `expected.json`.
//!
//!   cargo run --release -p tvk --example gen_fixture -- fixtures/chain-sample-tvk2-full

use std::path::PathBuf;
use tvk::codec::{self, Value};
use tvk::crypto::{KeySet, Suite};
use tvk::ledger::*;
use tvk::state::*;

const PQN: u64 = ATOMS_PER_PQN;

struct V {
    id: String,
    vote: KeySet,
    anchor: KeySet,
}

struct Hist(Vec<(u64, Vec<Validator>)>);
impl History for Hist {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.iter().rev().find(|(f, _)| *f <= h - 1).map(|(_, s)| s.clone())
    }
}

struct Chain {
    g: Genesis,
    st: State,
    parent: String,
    vals: Vec<V>,
    extra_vote_keys: Vec<(String, KeySet)>,
    hist: Hist,
    out: PathBuf,
    kinds: std::collections::BTreeSet<&'static str>,
}

fn s(x: &str) -> Value {
    Value::s(x)
}
fn u(x: u64) -> Value {
    Value::u(x)
}
fn ks(su: &[Suite]) -> KeySet {
    KeySet::generate(su).unwrap()
}

impl Chain {
    fn chain(&self) -> String {
        self.g.chain.clone()
    }
    fn vote_key(&self, id: &str) -> &KeySet {
        self.vals.iter().find(|v| v.id == id).map(|v| &v.vote).or_else(|| self.extra_vote_keys.iter().find(|x| x.0 == id).map(|x| &x.1)).unwrap()
    }
    fn block(&mut self, txs: Vec<Value>, dt: u64, cert: Option<AnchorCert>) {
        let chain = self.chain();
        let parsed: Vec<Tx> = txs.iter().map(|t| Tx::parse(t, &chain).unwrap()).collect();
        let (b, st) = build_block(&self.st, &self.parent, &parsed, &self.g.params, &self.hist, self.st.time + dt, cert);
        assert_eq!(b.txs.len(), parsed.len(), "a fixture transaction was rejected at h={}", self.st.height + 1);
        for t in &b.txs {
            self.kinds.insert(t.kind.as_str());
        }
        // QC: precommits from validators holding > 2/3 of the weight (sorted).
        let total: u64 = self.st.total_weight();
        let mut signers: Vec<&Validator> = self.st.validators.iter().collect();
        signers.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.id.cmp(&b.id)));
        let mut chosen = vec![];
        let mut w = 0;
        for v in signers {
            if 3 * w > 2 * total {
                break;
            }
            w += v.weight;
            chosen.push(v.id.clone());
        }
        chosen.sort();
        let qc: Vec<Value> = chosen
            .iter()
            .map(|id| {
                let obj = Vote::sign_obj(st.height, 0, true, Some(&b.id), id);
                let mut f = obj.as_list().unwrap().to_vec();
                f.push(self.vote_key(id).sign("vote", &chain, &obj).unwrap());
                Value::l(f)
            })
            .collect();
        let rec = Value::l(vec![b.value.clone(), Value::l(qc)]);
        tvk::keyfile::write_line(&self.out.join(format!("blocks/{:08}.tvk", st.height)), &rec, false).unwrap();
        let again = apply_block(&self.st, &self.parent, &Block::parse(&codec::decode(&codec::encode(&b.value)).unwrap(), &chain).unwrap(), &self.g.params, &self.hist).unwrap();
        assert_eq!(again, st);
        if st.validators != self.st.validators {
            self.hist.0.push((st.height, st.validators.clone()));
        }
        self.parent = b.id;
        self.st = st;
    }
    fn txx(&self, k: &KeySet, kind: Kind, sender: &str, args: Vec<Value>, extra: Value) -> Value {
        let a = self.st.accounts.get(sender);
        let uu = Tx::unsigned(kind, sender, a.map(|a| a.nonce + 1).unwrap_or(0), self.st.height + 20, a.map(|a| a.policy_version).unwrap_or(0), args);
        sign_tx(k, &self.chain(), uu, extra).unwrap()
    }
    fn tx(&self, k: &KeySet, kind: Kind, sender: &str, args: Vec<Value>) -> Value {
        self.txx(k, kind, sender, args, Value::empty())
    }
    fn reg(&self, k: &KeySet, rc: &str) -> (String, Value) {
        let id = tvk::crypto::random_id();
        let uu = Tx::unsigned(Kind::Register, &id, 0, self.st.height + 20, 0, vec![k.policy().to_value(), s(rc)]);
        (id, sign_tx(k, &self.chain(), uu, Value::empty()).unwrap())
    }
    fn cert(&self, tag: &str, obj: &Value) -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = self.vals[..3].iter().map(|x| (x.id.clone(), x.anchor.sign(tag, &self.chain(), obj).unwrap())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
    fn txid(&self, t: &Value) -> String {
        Tx::parse(t, &self.chain()).unwrap().txid
    }
}

fn main() {
    let out = PathBuf::from(std::env::args().nth(1).unwrap_or("fixtures/chain-sample-tvk2-full".into()));
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(out.join("blocks")).unwrap();
    let mut vals: Vec<V> = (0..4).map(|_| V { id: tvk::crypto::random_id(), vote: ks(&[Suite::MlDsa87]), anchor: ks(&[Suite::Sha2_256f, Suite::Shake256s]) }).collect();
    vals.sort_by(|a, b| a.id.cmp(&b.id));
    let t0 = 1_800_000_000_000u64;
    let gv = Value::l(vec![
        s("2"),
        s("test-fixture-full"),
        u(t0),
        Value::l(vec![u(30_000), u(20_000), u(30_000)]),
        Value::l(vals.iter().map(|v| Value::l(vec![s(&v.id), v.vote.policy().to_value(), v.anchor.policy().to_value()])).collect()),
    ]);
    let g = Genesis::parse(&gv).unwrap();
    tvk::keyfile::write_line(&out.join("genesis.json"), &gv, false).unwrap();
    let st = g.state();
    let mut c = Chain { parent: g.genesis_block_id(), hist: Hist(vec![(0, st.validators.clone())]), st, vals, extra_vote_keys: vec![], g, out: out.clone(), kinds: Default::default() };
    // Mint: a few 60 s blocks so validators can fund users.
    for _ in 0..16 {
        c.block(vec![], 60_000, None);
    }
    let v0 = (c.vals[0].id.clone(), KeySet(c.vals[0].anchor.0.iter().map(|k| tvk::crypto::SecretKey::from_raw(k.suite, k.raw()).unwrap()).collect()));
    // Users.
    let rk = ks(&[Suite::Shake256s]);
    let rc = recovery_commitment(&rk.policy());
    let ak = ks(&[Suite::MlDsa44]);
    let (alice, t1) = c.reg(&ak, &rc);
    let bk = ks(&[Suite::MlDsa44]);
    let (bob, t2) = c.reg(&bk, NONE);
    let hk = ks(&[Suite::Shake256s, Suite::MlDsa65]);
    let (hy, t3) = c.reg(&hk, NONE);
    let vk = ks(&[Suite::MlDsa65]);
    let (ver, t4) = c.reg(&vk, NONE);
    c.block(vec![t1, t2, t3, t4], 1000, None);
    let fund: Vec<Value> = [&alice, &bob, &hy, &ver].iter().enumerate().map(|(i, id)| {
        let a = &c.st.accounts[&v0.0];
        let uu = Tx::unsigned(Kind::Pay, &v0.0, a.nonce + 1 + i as u64, c.st.height + 20, 0, vec![s(id), u(20 * PQN)]);
        sign_tx(&v0.1, &c.chain(), uu, Value::empty()).unwrap()
    }).collect();
    for t in fund {
        c.block(vec![t], 1000, None);
    }
    // Rotate, set_recovery, recover.
    let ak2 = ks(&[Suite::Shake256s, Suite::MlDsa44]);
    let a = c.st.accounts[&alice].clone();
    let t = sign_rotate(&ak, &ak2, &c.chain(), &alice, a.nonce + 1, c.st.height + 20, a.policy_version).unwrap();
    c.block(vec![t, c.tx(&bk, Kind::Pay, &bob, vec![s(&alice), u(PQN)])], 1000, None);
    let ak3 = ks(&[Suite::MlDsa44]);
    let a = c.st.accounts[&alice].clone();
    let t = sign_recover(&rk, &ak3, &c.chain(), &alice, a.nonce + 1, c.st.height + 20, a.policy_version).unwrap();
    c.block(vec![t, c.tx(&bk, Kind::SetRecovery, &bob, vec![s(&rc)])], 1000, None);
    // Jobs: sum-v1, sat-v1, infer-v1 (pass, fail, unsampled, verifier timeout, refund).
    let dl = c.st.time + 3_600_000;
    let rows = vec![("x".to_string(), 5u64), ("y".to_string(), 8)];
    let tsum = c.tx(&bk, Kind::JobOpen, &bob, vec![s(&alice), u(dl), u(PQN), u(PQN / 100), Task::Sum(rows.clone()).to_value()]);
    let jsum = c.txid(&tsum);
    c.block(vec![tsum], 1000, None);
    c.block(vec![c.tx(&ak3, Kind::JobClaim, &alice, vec![s(&jsum), sum_v1(&rows)])], 1000, None);
    let (cl, _) = tvk::sat::planted(40, 160, 3, 4);
    let tsat = c.tx(&bk, Kind::JobOpen, &bob, vec![s(&alice), u(dl), u(PQN), u(0), Task::Sat(40, cl.clone()).to_value()]);
    let jsat = c.txid(&tsat);
    c.block(vec![tsat], 1000, None);
    let sol = tvk::sat::solve(40, &cl, 1).unwrap();
    c.block(vec![c.tx(&ak3, Kind::JobClaim, &alice, vec![s(&jsat), s(&sol)])], 1000, None);
    let model = "cd".repeat(128);
    let toks = Value::l(vec![u(11), u(12), u(2)]);
    for (ppm, verdict) in [(1_000_000u64, Some("pass")), (1_000_000, Some("fail")), (0, None), (1_000_000, None)] {
        let task = Task::Infer(Infer { model: model.clone(), prompt: vec![1, 2, 3, 4], max_tokens: 3, verifier: ver.clone(), check_ppm: ppm, collateral: PQN / 10, verify_fee: PQN / 50 });
        let t = c.tx(&bk, Kind::JobOpen, &bob, vec![s(&alice), u(dl), u(PQN / 2), u(0), task.to_value()]);
        let j = c.txid(&t);
        c.block(vec![t], 1000, None);
        c.block(vec![c.tx(&ak3, Kind::JobAccept, &alice, vec![s(&j)])], 1000, None);
        c.block(vec![c.tx(&ak3, Kind::JobClaim, &alice, vec![s(&j), toks.clone()])], 1000, None);
        c.block(vec![], 1000, None); // selection
        match verdict {
            Some(v) => c.block(vec![c.tx(&vk, Kind::JobVerify, &ver, vec![s(&j), s(v)])], 1000, None),
            None if ppm > 0 => c.block(vec![], 31_000, None), // verifier absent: paid after verify_ms
            None => {}
        }
    }
    let task = Task::Infer(Infer { model: model.clone(), prompt: vec![9], max_tokens: 2, verifier: ver.clone(), check_ppm: 0, collateral: PQN / 10, verify_fee: 0 });
    let t = c.tx(&bk, Kind::JobOpen, &bob, vec![s(&alice), u(c.st.time + 5_000), u(PQN / 4), u(0), task.to_value()]);
    let jr = c.txid(&t);
    c.block(vec![t], 1000, None);
    c.block(vec![c.tx(&ak3, Kind::JobAccept, &alice, vec![s(&jr)])], 1000, None);
    c.block(vec![], 10_000, None);
    c.block(vec![c.tx(&bk, Kind::JobRefund, &bob, vec![s(&jr)])], 1000, None);
    // Hash-locked channel: open, close with locks, challenge, reveal, settle.
    let t = c.tx(&ak3, Kind::ChannelOpen, &alice, vec![s(&bob), u(PQN)]);
    let cid = c.txid(&t);
    c.block(vec![t], 1000, None);
    let pre = "5a".repeat(32);
    let lk = vec![Lock { hash: lock_hash(&pre), ab: true, amount: 777, expiry: c.st.time + 300_000 }];
    let joint = |c: &Chain, st: &Value| Value::l(vec![sign_channel(&ak3, &c.chain(), st).unwrap(), sign_channel(&bk, &c.chain(), st).unwrap()]);
    let s1 = ChanState::make(&cid, 1, PQN - 777, 0, &lk);
    let s2 = ChanState::make(&cid, 2, PQN - 1777, 1000, &lk);
    c.block(vec![c.tx(&ak3, Kind::ChannelClose, &alice, vec![s(&cid), s1.clone(), joint(&c, &s1)])], 1000, None);
    c.block(vec![c.tx(&bk, Kind::ChannelChallenge, &bob, vec![s(&cid), s2.clone(), joint(&c, &s2)])], 1000, None);
    c.block(vec![c.tx(&hk, Kind::ChannelReveal, &hy, vec![s(&cid), s(&pre)])], 1000, None);
    c.block(vec![], 21_000, None);
    c.block(vec![c.tx(&bk, Kind::ChannelSettle, &bob, vec![s(&cid)])], 1000, None);
    // Sunset ML-DSA-65 (suite 4) with genesis validators' anchor keys: the
    // verifier's lattice-only account freezes; the hybrid account stays live.
    let c4 = cert_sigs_value(&c.cert("sunset", &Value::l(vec![s("4")])));
    c.block(vec![c.tx(&bk, Kind::Sunset, &bob, vec![s("4"), c4])], 1000, None);
    assert!(!c.st.accounts[&ver].policy.live(&c.st.sunset) && c.st.accounts[&hy].policy.live(&c.st.sunset));
    c.block(vec![c.tx(&hk, Kind::Pay, &hy, vec![s(&bob), u(5)])], 1000, None);
    // Anchor: wait for a pending target, certify it with 3 of 4 SLH-DSA anchor keys.
    while c.st.anchor.pending.is_none() {
        c.block(vec![], 10_000, None);
    }
    let (th, tid) = c.st.anchor.pending.clone().unwrap();
    let cert = AnchorCert { height: th, id: tid.clone(), sigs: c.cert("anchor", &AnchorCert::signed_obj(th, &tid)) };
    c.block(vec![], 1000, Some(cert));
    assert_eq!(c.st.anchor.last_height, th);
    // Evidence: validator 0 double-prevotes at a finalized height.
    let h_old = c.st.height;
    let mkv = |c: &Chain, target: Option<&str>| {
        let obj = Vote::sign_obj(h_old, 0, false, target, &c.vals[0].id);
        let mut f = obj.as_list().unwrap().to_vec();
        f.push(c.vals[0].vote.sign("vote", &c.chain(), &obj).unwrap());
        Value::l(f)
    };
    let ev = c.tx(&bk, Kind::Evidence, &bob, vec![mkv(&c, Some(&"e".repeat(256))), mkv(&c, None)]);
    c.block(vec![], 1000, None);
    c.block(vec![ev], 1000, None);
    // Stake transition: four everyday accounts declare validator keys and bond.
    let mut cands = vec![];
    for _ in 0..4 {
        let k = ks(&[Suite::MlDsa44]);
        let (id, t) = c.reg(&k, NONE);
        c.block(vec![t], 1000, None);
        let a = &c.st.accounts[&v0.0];
        let uu = Tx::unsigned(Kind::Pay, &v0.0, a.nonce + 1, c.st.height + 20, a.policy_version, vec![s(&id), u(3 * PQN)]);
        c.block(vec![sign_tx(&v0.1, &c.chain(), uu, Value::empty()).unwrap()], 60_000, None);
        let vote = ks(&[Suite::MlDsa87]);
        let anchor = ks(&[Suite::Sha2_256f, Suite::Shake256s]);
        let a = c.st.accounts[&id].clone();
        let uu = Tx::unsigned(Kind::ValidatorKeys, &id, a.nonce + 1, c.st.height + 20, a.policy_version, vec![vote.policy().to_value(), anchor.policy().to_value()]);
        let ex = Value::l(vec![vote.sign("consent", &c.chain(), &uu).unwrap(), anchor.sign("consent", &c.chain(), &uu).unwrap()]);
        c.block(vec![sign_tx(&k, &c.chain(), uu, ex).unwrap()], 1000, None);
        c.extra_vote_keys.push((id.clone(), vote));
        cands.push((id, k));
    }
    let bonds: Vec<Value> = cands.iter().map(|(id, k)| c.tx(k, Kind::Bond, id, vec![u(PQN + 7)])).collect();
    c.block(bonds, 1000, None);
    while c.st.height % EPOCH != 0 {
        c.block(vec![], 1000, None);
    }
    assert_eq!(c.st.mode, Mode::Stake);
    c.block(vec![c.tx(&cands[0].1, Kind::Unbond, &cands[0].0, vec![])], 1000, None);
    let expected = serde_json::json!({
        "tip": c.st.height, "state_root": c.st.root(), "supply": c.st.supply.to_string(), "pool": c.st.pool.to_string(),
        "time": c.st.time.to_string(), "anchored_height": c.st.anchor.last_height, "mode": c.st.mode.as_str(),
        "validators": c.st.validators.len(), "tx_kinds_covered": c.kinds.iter().collect::<Vec<_>>(),
        "sunset": c.st.sunset.iter().map(|x| x.id()).collect::<Vec<_>>(),
        "note": "generated by core/examples/gen_fixture.rs; a vote-suite sunset with SLH-DSA QCs is in fixtures/chain-sample-tvk2-sunset (from make sunset)"
    });
    std::fs::write(out.join("expected.json"), serde_json::to_string_pretty(&expected).unwrap()).unwrap();
    println!("{expected}");
}
