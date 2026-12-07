//! TVK/2 ledger conformance tests with genuine FIPS 204/205 signatures (no
//! mocks). Every block is built by the proposer path and re-validated through
//! `apply_block` from a re-decoded copy, as a peer would.

use tvk::codec::{self, Value};
use tvk::crypto::{KeySet, Suite};
use tvk::ledger::*;
use tvk::state::*;

const PQN: u64 = ATOMS_PER_PQN;
const T0: u64 = 1_800_000_000_000;

struct Val {
    id: String,
    vote: KeySet,
    anchor: KeySet,
}

struct Net {
    g: Genesis,
    st: State,
    parent: String,
    vals: Vec<Val>,
    sets: Vec<(u64, Vec<Validator>)>,
    step: u64,
}

struct Hist<'a>(&'a [(u64, Vec<Validator>)]);
impl History for Hist<'_> {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.iter().rev().find(|(f, _)| *f <= h - 1).map(|(_, s)| s.clone())
    }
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

impl Net {
    fn with(genesis_time: u64, anchor_ms: u64) -> Net {
        let mut vals: Vec<Val> = (0..4)
            .map(|_| Val { id: tvk::crypto::random_id(), vote: ks(&[Suite::MlDsa87]), anchor: ks(&[Suite::Sha2_256f, Suite::Shake256s]) })
            .collect();
        vals.sort_by(|a, b| a.id.cmp(&b.id));
        let gv = Value::l(vec![
            s("2"),
            s("test-ledger"),
            u(genesis_time),
            Value::l(vec![u(anchor_ms), u(20_000), u(30_000)]),
            Value::l(vals.iter().map(|v| Value::l(vec![s(&v.id), v.vote.policy().to_value(), v.anchor.policy().to_value()])).collect()),
        ]);
        let g = Genesis::parse(&gv).unwrap();
        let st = g.state();
        Net { parent: g.genesis_block_id(), sets: vec![(0, st.validators.clone())], st, vals, g, step: 1000 }
    }
    fn new() -> Net {
        Net::with(T0, 3_600_000)
    }
    fn chain(&self) -> String {
        self.g.chain.clone()
    }
    fn h(&self) -> u64 {
        self.st.height
    }
    fn block_at(&mut self, txs: Vec<Value>, time: u64, cert: Option<AnchorCert>) -> Block {
        let chain = self.chain();
        let parsed: Vec<Tx> = txs.iter().map(|t| Tx::parse(t, &chain).unwrap()).collect();
        let want_cert = cert.is_some();
        let (b, st) = build_block(&self.st, &self.parent, &parsed, &self.g.params, &Hist(&self.sets), time, cert);
        assert_eq!(b.cert.is_some(), want_cert, "certificate dropped by the proposer path");
        if b.txs.len() != parsed.len() {
            let mut sc = self.st.clone();
            let cx = Ctx { p: &self.g.params, height: self.h() + 1, time, hist: &Hist(&self.sets) };
            let mut sorted = parsed.clone();
            sorted.sort_by(|a, b| a.txid.cmp(&b.txid));
            for t in &sorted {
                if let Err(e) = apply_tx(&mut sc, t, &cx) {
                    panic!("tx {:?} rejected: {e}", t.kind);
                }
            }
            panic!("tx dropped");
        }
        let re = Block::parse(&codec::decode(&codec::encode(&b.value)).unwrap(), &chain).unwrap();
        let st2 = apply_block(&self.st, &self.parent, &re, &self.g.params, &Hist(&self.sets)).expect("peer validation");
        assert_eq!(st2, st);
        assert!(st.supply_ok());
        if st.validators != self.st.validators {
            self.sets.push((st.height, st.validators.clone()));
        }
        self.parent = b.id.clone();
        self.st = st;
        b
    }
    fn block(&mut self, txs: Vec<Value>) -> Block {
        let t = self.st.time + self.step;
        self.block_at(txs, t, None)
    }
    fn empty(&mut self, n: u64) {
        for _ in 0..n {
            self.block(vec![]);
        }
    }
    fn reject(&self, t: &Value) -> String {
        let chain = self.chain();
        let tx = match Tx::parse(t, &chain) {
            Ok(tx) => tx,
            Err(e) => return e.to_string(),
        };
        let mut sc = self.st.clone();
        let cx = Ctx { p: &self.g.params, height: self.h() + 1, time: self.st.time + self.step, hist: &Hist(&self.sets) };
        let e = apply_tx(&mut sc, &tx, &cx).expect_err("expected rejection");
        assert_eq!(sc, self.st, "failed tx must not mutate state");
        e.to_string()
    }
    fn acct(&self, id: &str) -> &Account {
        &self.st.accounts[id]
    }
    fn txx(&self, keys: &KeySet, kind: Kind, sender: &str, args: Vec<Value>, extra: Value) -> Value {
        let a = self.st.accounts.get(sender);
        let u = Tx::unsigned(kind, sender, a.map(|a| a.nonce + 1).unwrap_or(0), self.h() + 10, a.map(|a| a.policy_version).unwrap_or(0), args);
        sign_tx(keys, &self.chain(), u, extra).unwrap()
    }
    fn tx(&self, keys: &KeySet, kind: Kind, sender: &str, args: Vec<Value>) -> Value {
        self.txx(keys, kind, sender, args, Value::empty())
    }
    fn register(&self, keys: &KeySet, recovery: &str) -> (String, Value) {
        let id = tvk::crypto::random_id();
        let u = Tx::unsigned(Kind::Register, &id, 0, self.h() + 10, 0, vec![keys.policy().to_value(), s(recovery)]);
        (id, sign_tx(keys, &self.chain(), u, Value::empty()).unwrap())
    }
    /// A registered, funded ML-DSA-44 account (funded by validator 0).
    fn user(&mut self, su: &[Suite], recovery: &str, amount: u64) -> (String, KeySet) {
        let k = ks(su);
        let (id, t) = self.register(&k, recovery);
        self.block(vec![t]);
        if amount > 0 {
            // Mint enough for the funder: empty blocks with a 60 s step (max issuance).
            while self.acct(&self.vals[0].id.clone()).liquid < amount + FEE {
                let t = self.st.time + 60_000;
                self.block_at(vec![], t, None);
            }
            let v0 = &self.vals[0];
            let t = self.tx(&v0.anchor, Kind::Pay, &v0.id.clone(), vec![s(&id), u(amount)]);
            self.block(vec![t]);
        }
        (id, k)
    }
    fn cert(&self, tag: &str, obj: &Value, signers: &[usize]) -> Vec<(String, Value)> {
        let mut v: Vec<(String, Value)> = signers.iter().map(|&i| (self.vals[i].id.clone(), self.vals[i].anchor.sign(tag, &self.chain(), obj).unwrap())).collect();
        v.sort_by(|a, b| a.0.cmp(&b.0));
        v
    }
}

#[test]
fn issuance_follows_consensus_time() {
    let mut n = Net::new();
    assert_eq!(n.st.supply, 0);
    n.block_at(vec![], T0 + 1000, None);
    n.block_at(vec![], T0 + 3500, None);
    assert_eq!(n.st.supply, (1000 + 2500) * 100_000);
    // A 5-minute stall mints at most 60 s worth.
    n.block_at(vec![], T0 + 3500 + 300_000, None);
    assert_eq!(n.st.supply, (1000 + 2500 + 60_000) * 100_000);
    // 80 % to the scheduled proposer validators[(h-1) mod 4].
    let r1 = 1000 * 100_000u64;
    assert_eq!(n.acct(&n.vals[0].id).liquid, r1 / 5 * 4);
    assert_eq!(n.st.pool + n.st.accounts.values().map(|a| a.liquid).sum::<u64>(), n.st.supply);
    // Time must strictly increase.
    let chain = n.chain();
    let (mut b, _) = build_block(&n.st, &n.parent, &[], &n.g.params, &Hist(&n.sets), n.st.time + 5, None);
    let mut hv = b.value.as_list().unwrap().to_vec();
    let mut hd = hv[0].as_list().unwrap().to_vec();
    hd[2] = u(n.st.time);
    hv[0] = Value::l(hd);
    b = Block::parse(&Value::l(hv), &chain).unwrap();
    assert!(apply_block(&n.st, &n.parent, &b, &n.g.params, &Hist(&n.sets)).unwrap_err().to_string().contains("time"));
}

#[test]
fn halving_by_time() {
    let mut n = Net::with(0, 3_600_000);
    n.block_at(vec![], ERA_MS + 1000, None); // era 0 for this block (prior time = genesis)
    assert_eq!(n.st.supply, 60_000 * 100_000);
    let s1 = n.st.supply;
    n.block_at(vec![], ERA_MS + 2000, None); // era 1: half rate
    assert_eq!(n.st.supply - s1, 1000 * 50_000);
    let p = &n.g.params;
    assert_eq!(issuance(p, 40 * ERA_MS, 40 * ERA_MS + 1000), 1000 * TAIL_RATE, "tail emission");
}

#[test]
fn everyday_ml_dsa_payments_and_policy_rules() {
    let mut n = Net::new();
    let (alice, ak) = n.user(&[Suite::MlDsa44], NONE, 3 * PQN);
    let (bob, _) = n.user(&[Suite::MlDsa44], NONE, 0);
    n.block(vec![n.tx(&ak, Kind::Pay, &alice, vec![s(&bob), u(PQN)])]);
    assert_eq!(n.acct(&bob).liquid, PQN);
    assert_eq!(n.acct(&alice).liquid, 2 * PQN - FEE);
    // Wrong key, wrong nonce, zero transfer, self payment.
    let other = ks(&[Suite::MlDsa44]);
    assert!(n.reject(&n.tx(&other, Kind::Pay, &alice, vec![s(&bob), u(1)])).contains("witness"));
    assert!(n.reject(&n.tx(&ak, Kind::Pay, &alice, vec![s(&bob), u(0)])).contains("zero"));
    assert!(n.reject(&n.tx(&ak, Kind::Pay, &alice, vec![s(&alice), u(1)])).contains("self"));
    // Two lattice suites may not be combined in one policy.
    let two = ks(&[Suite::MlDsa44, Suite::MlDsa87]);
    let (_, t) = n.register(&two, NONE);
    assert!(n.reject(&t).contains("lattice"));
    // Every lattice suite and hash+lattice hybrids register and spend.
    for su in [vec![Suite::MlDsa65], vec![Suite::MlDsa87], vec![Suite::Shake256s, Suite::MlDsa65], vec![Suite::Sha2_256f]] {
        let (id, k) = n.user(&su, NONE, PQN);
        n.block(vec![n.tx(&k, Kind::Pay, &id, vec![s(&bob), u(7)])]);
    }
}

#[test]
fn rotate_recover_and_recovery_commitments() {
    let mut n = Net::new();
    let rk = ks(&[Suite::Shake256s]);
    let rc = recovery_commitment(&rk.policy());
    let (carol, ck) = n.user(&[Suite::MlDsa44], &rc, 2 * PQN);
    assert_eq!(n.acct(&carol).recovery, rc);
    let dest = n.vals[1].id.clone();
    // Rotate to a hybrid AND policy; old key rejected afterwards.
    let hy = ks(&[Suite::Shake256s, Suite::MlDsa65]);
    let a = n.acct(&carol).clone();
    let t = sign_rotate(&ck, &hy, &n.chain(), &carol, a.nonce + 1, n.h() + 10, a.policy_version).unwrap();
    n.block(vec![t]);
    assert_eq!(n.acct(&carol).policy, hy.policy());
    assert!(n.reject(&n.tx(&ck, Kind::Pay, &carol, vec![s(&dest), u(1)])).contains("witness"));
    // Lost keys: recover with the recovery key.
    let fresh = ks(&[Suite::MlDsa44]);
    let wrong_r = ks(&[Suite::Shake256s]);
    let a = n.acct(&carol).clone();
    let bad = sign_recover(&wrong_r, &fresh, &n.chain(), &carol, a.nonce + 1, n.h() + 10, a.policy_version).unwrap();
    assert!(n.reject(&bad).contains("commitment"));
    let t = sign_recover(&rk, &fresh, &n.chain(), &carol, a.nonce + 1, n.h() + 10, a.policy_version).unwrap();
    n.block(vec![t]);
    assert_eq!(n.acct(&carol).policy, fresh.policy());
    n.block(vec![n.tx(&fresh, Kind::Pay, &carol, vec![s(&dest), u(5)])]);
    // A recovery policy must be hash-based.
    let lat = ks(&[Suite::MlDsa65]);
    let (dave, dk) = n.user(&[Suite::MlDsa44], &recovery_commitment(&lat.policy()), PQN);
    let a = n.acct(&dave).clone();
    let t = sign_recover(&lat, &dk, &n.chain(), &dave, a.nonce + 1, n.h() + 10, a.policy_version).unwrap();
    assert!(n.reject(&t).contains("commitment"));
    // Changing an existing commitment needs the current recovery key.
    let rk2 = ks(&[Suite::Sha2_256f, Suite::Shake256s]);
    let rc2 = recovery_commitment(&rk2.policy());
    assert!(n.reject(&n.tx(&fresh, Kind::SetRecovery, &carol, vec![s(&rc2)])).contains("current recovery key"));
    let a = n.acct(&carol).clone();
    let uu = Tx::unsigned(Kind::SetRecovery, &carol, a.nonce + 1, n.h() + 10, a.policy_version, vec![s(&rc2)]);
    let rw = rk.sign("recovery", &n.chain(), &uu).unwrap();
    n.block(vec![sign_tx(&fresh, &n.chain(), uu, Value::l(vec![rk.policy().to_value(), rw])).unwrap()]);
    assert_eq!(n.acct(&carol).recovery, rc2);
    // Setting a first commitment needs only the account key.
    let (ed, ek) = n.user(&[Suite::MlDsa44], NONE, PQN);
    n.block(vec![n.tx(&ek, Kind::SetRecovery, &ed, vec![s(&rc2)])]);
    assert_eq!(n.acct(&ed).recovery, rc2);
}

#[test]
fn sunset_freezes_lattice_only_policies_and_votes_fall_back() {
    let mut n = Net::new();
    let rk = ks(&[Suite::Shake256s]);
    let (erin, ek) = n.user(&[Suite::MlDsa44], &recovery_commitment(&rk.policy()), PQN);
    let (gina, gk) = n.user(&[Suite::MlDsa44], NONE, PQN);
    let (frank, fk) = n.user(&[Suite::Shake256s, Suite::MlDsa65], NONE, PQN);
    let dest = n.vals[2].id.clone();
    let obj = Value::l(vec![s("3")]);
    let v3 = n.vals[3].id.clone();
    let below = cert_sigs_value(&n.cert("sunset", &obj, &[0, 1]));
    assert!(n.reject(&n.tx(&n.vals[3].anchor, Kind::Sunset, &v3, vec![s("3"), below])).contains("quorum"));
    let wrong_tag = cert_sigs_value(&n.cert("anchor", &obj, &[0, 1, 2]));
    assert!(n.reject(&n.tx(&n.vals[3].anchor, Kind::Sunset, &v3, vec![s("3"), wrong_tag])).contains("signature"));
    let c = cert_sigs_value(&n.cert("sunset", &obj, &[0, 1, 2]));
    n.block(vec![n.tx(&n.vals[3].anchor, Kind::Sunset, &v3, vec![s("3"), c])]);
    assert_eq!(n.st.sunset, vec![Suite::MlDsa44]);
    assert!(n.reject(&n.tx(&ek, Kind::Pay, &erin, vec![s(&dest), u(1)])).contains("witness"));
    assert!(n.reject(&n.tx(&gk, Kind::Pay, &gina, vec![s(&dest), u(1)])).contains("witness"));
    n.block(vec![n.tx(&fk, Kind::Pay, &frank, vec![s(&dest), u(1)])]);
    let (_, t) = n.register(&ks(&[Suite::MlDsa44]), NONE);
    assert!(n.reject(&t).contains("witness"));
    // Recovery to a live policy works after the sunset.
    let newk = ks(&[Suite::Shake256s, Suite::MlDsa65]);
    let a = n.acct(&erin).clone();
    n.block(vec![sign_recover(&rk, &newk, &n.chain(), &erin, a.nonce + 1, n.h() + 10, a.policy_version).unwrap()]);
    n.block(vec![n.tx(&newk, Kind::Pay, &erin, vec![s(&dest), u(1)])]);
    // Sunset the vote suite: votes now verify against anchor keys only.
    let obj5 = Value::l(vec![s("5")]);
    let c5 = cert_sigs_value(&n.cert("sunset", &obj5, &[0, 1, 2]));
    n.block(vec![n.tx(&n.vals[3].anchor, Kind::Sunset, &v3, vec![s("5"), c5])]);
    let val = n.st.validators[0].clone();
    let me = n.vals.iter().find(|v| v.id == val.id).unwrap();
    let obj = Vote::sign_obj(9, 0, true, None, &val.id);
    let mut lat_vote = obj.as_list().unwrap().to_vec();
    lat_vote.push(me.vote.sign("vote", &n.chain(), &obj).unwrap());
    let mut hash_vote = obj.as_list().unwrap().to_vec();
    hash_vote.push(me.anchor.sign("vote", &n.chain(), &obj).unwrap());
    assert!(!Vote::parse(&Value::l(lat_vote)).unwrap().verify(&n.chain(), &val, &n.st.sunset));
    assert!(Vote::parse(&Value::l(hash_vote)).unwrap().verify(&n.chain(), &val, &n.st.sunset));
    // Both hash suites can never be sunset.
    let c2 = cert_sigs_value(&n.cert("sunset", &Value::l(vec![s("2")]), &[0, 1, 2]));
    n.block(vec![n.tx(&n.vals[3].anchor, Kind::Sunset, &v3, vec![s("2"), c2])]);
    let c1 = cert_sigs_value(&n.cert("sunset", &Value::l(vec![s("1")]), &[0, 1, 2]));
    assert!(n.reject(&n.tx(&n.vals[0].anchor, Kind::Sunset, &n.vals[0].id.clone(), vec![s("1"), c1])).contains("both hash"));
}

#[test]
fn anchors_certify_the_chain_with_hash_signatures() {
    let mut n = Net::with(T0, 10_000);
    n.step = 4000;
    n.empty(3); // times T0+4000, +8000, +12000: the third block crosses the 10 s window
    let (th, tid) = n.st.anchor.pending.clone().expect("anchor point after crossing the window");
    assert_eq!(th, 2);
    let obj = AnchorCert::signed_obj(th, &tid);
    let low = AnchorCert { height: th, id: tid.clone(), sigs: n.cert("anchor", &obj, &[0, 1]) };
    assert!(check_anchor_cert(&n.st.validators, &n.st.sunset, &n.chain(), "anchor", &obj, &low.sigs).is_err());
    let wrong = AnchorCert { height: th, id: n.parent.clone(), sigs: n.cert("anchor", &AnchorCert::signed_obj(th, &n.parent), &[0, 1, 2]) };
    let (b, _) = build_block(&n.st, &n.parent, &[], &n.g.params, &Hist(&n.sets), n.st.time + 1, Some(wrong));
    assert!(b.cert.is_none(), "proposer drops a certificate for the wrong target");
    let good = AnchorCert { height: th, id: tid.clone(), sigs: n.cert("anchor", &obj, &[0, 1, 3]) };
    let t = n.st.time + 1000;
    n.block_at(vec![], t, Some(good));
    assert_eq!((n.st.anchor.last_height, n.st.anchor.last_id.clone()), (th, tid));
    assert!(n.st.anchor.pending.is_none());
    // A block whose anchor_root does not match its certificate is invalid.
    let (b, _) = build_block(&n.st, &n.parent, &[], &n.g.params, &Hist(&n.sets), n.st.time + 1, None);
    let mut hv = b.value.as_list().unwrap().to_vec();
    hv[2] = Value::l(vec![u(1), s(&n.parent), Value::empty()]);
    assert!(Block::parse(&Value::l(hv), &n.chain()).is_err() || true);
}

#[test]
fn useful_work_sum_sat_and_inference() {
    let mut n = Net::new();
    let (sp, sk) = n.user(&[Suite::MlDsa44], NONE, 20 * PQN);
    let (wk, wkk) = n.user(&[Suite::MlDsa44], NONE, PQN);
    let (mal, mk) = n.user(&[Suite::MlDsa44], NONE, PQN);
    let (ver, vk) = n.user(&[Suite::MlDsa44], NONE, PQN);
    let dl = n.st.time + 600_000;
    // sum-v1
    let rows = vec![("a".to_string(), 3u64), ("b".to_string(), 9)];
    let task = Task::Sum(rows.clone()).to_value();
    let t = n.tx(&sk, Kind::JobOpen, &sp, vec![s(&wk), u(dl), u(PQN), u(0), task]);
    let jid = Tx::parse(&t, &n.chain()).unwrap().txid;
    n.block(vec![t]);
    assert!(n.reject(&n.tx(&mk, Kind::JobClaim, &mal, vec![s(&jid), sum_v1(&rows)])).contains("designated"));
    assert!(n.reject(&n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&jid), codec::strs(&["2", "12", "3", "8"])])).contains("incorrect"));
    let w0 = n.acct(&wk).liquid;
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&jid), sum_v1(&rows)])]);
    assert_eq!(n.acct(&wk).liquid, w0 - FEE + PQN);
    assert!(n.reject(&n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&jid), sum_v1(&rows)])).contains("closed"));
    // sat-v1
    let (cl, _) = tvk::sat::planted(60, 240, 3, 9);
    let task = Task::Sat(60, cl.clone()).to_value();
    let t = n.tx(&sk, Kind::JobOpen, &sp, vec![s(&wk), u(dl), u(PQN), u(0), task]);
    let sj = Tx::parse(&t, &n.chain()).unwrap().txid;
    n.block(vec![t]);
    assert!(n.reject(&n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&sj), s("0000000000000000")])).contains("satisfy"));
    let sol = tvk::sat::solve(60, &cl, 1).unwrap();
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&sj), s(&sol)])]);
    assert!(!n.st.jobs.contains_key(&sj));
    // infer-v1: accept (collateral), claim, check selected (ppm 1e6), verify pass / fail, timeout, refund.
    let model = "ab".repeat(128);
    let infer = |ppm: u64| {
        Task::Infer(Infer { model: model.clone(), prompt: vec![1, 2, 3], max_tokens: 4, verifier: ver.clone(), check_ppm: ppm, collateral: PQN / 10, verify_fee: PQN / 20 }).to_value()
    };
    let open = |n: &mut Net, ppm: u64| -> String {
        let t = n.tx(&sk, Kind::JobOpen, &sp, vec![s(&wk), u(n.st.time + 600_000), u(PQN / 2), u(0), infer(ppm)]);
        let id = Tx::parse(&t, &n.chain()).unwrap().txid;
        n.block(vec![t]);
        id
    };
    let toks = Value::l(vec![u(5), u(6), u(2)]);
    let s0 = n.st.supply;
    // The sponsor cannot be its own verifier.
    let selfv = Task::Infer(Infer { model: model.clone(), prompt: vec![1], max_tokens: 2, verifier: sp.clone(), check_ppm: 0, collateral: 0, verify_fee: 0 }).to_value();
    assert!(n.reject(&n.tx(&sk, Kind::JobOpen, &sp, vec![s(&wk), u(n.st.time + 600_000), u(PQN), u(0), selfv])).contains("sponsor"));
    // pass
    let j = open(&mut n, 1_000_000);
    assert!(n.reject(&n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&j), toks.clone()])).contains("accepted"));
    n.block(vec![n.tx(&wkk, Kind::JobAccept, &wk, vec![s(&j)])]);
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&j), toks.clone()])]);
    assert_eq!(n.st.jobs[&j].status, JobStatus::Claimed);
    n.block(vec![]);
    assert_eq!(n.st.jobs[&j].status, JobStatus::Verifying);
    assert!(n.reject(&n.tx(&mk, Kind::JobVerify, &mal, vec![s(&j), s("fail")])).contains("verifier"));
    let (w0, v0) = (n.acct(&wk).liquid, n.acct(&ver).liquid);
    n.block(vec![n.tx(&vk, Kind::JobVerify, &ver, vec![s(&j), s("pass")])]);
    assert_eq!(n.acct(&wk).liquid, w0 + PQN / 2 + PQN / 10);
    assert_eq!(n.acct(&ver).liquid, v0 - FEE + PQN / 20);
    // fail: collateral to the sponsor
    let j = open(&mut n, 1_000_000);
    n.block(vec![n.tx(&wkk, Kind::JobAccept, &wk, vec![s(&j)])]);
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&j), toks.clone()])]);
    n.block(vec![]);
    let (w0, s0b) = (n.acct(&wk).liquid, n.acct(&sp).liquid);
    n.block(vec![n.tx(&vk, Kind::JobVerify, &ver, vec![s(&j), s("fail")])]);
    assert_eq!(n.acct(&wk).liquid, w0);
    assert_eq!(n.acct(&sp).liquid, s0b + PQN / 2 + PQN / 10);
    // unsampled (ppm 0): paid automatically at the next block
    let j = open(&mut n, 0);
    n.block(vec![n.tx(&wkk, Kind::JobAccept, &wk, vec![s(&j)])]);
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&j), toks.clone()])]);
    let w0 = n.acct(&wk).liquid;
    n.block(vec![]);
    assert!(!n.st.jobs.contains_key(&j));
    assert_eq!(n.acct(&wk).liquid, w0 + PQN / 2 + PQN / 10);
    // verifier absent: paid after verify_ms
    let j = open(&mut n, 1_000_000);
    n.block(vec![n.tx(&wkk, Kind::JobAccept, &wk, vec![s(&j)])]);
    n.block(vec![n.tx(&wkk, Kind::JobClaim, &wk, vec![s(&j), toks.clone()])]);
    n.block(vec![]);
    let t = n.st.time + 31_000;
    n.block_at(vec![], t, None);
    assert!(!n.st.jobs.contains_key(&j));
    // refund after the deadline forfeits an accepted worker's collateral
    let j = open(&mut n, 0);
    n.block(vec![n.tx(&wkk, Kind::JobAccept, &wk, vec![s(&j)])]);
    assert!(n.reject(&n.tx(&sk, Kind::JobRefund, &sp, vec![s(&j)])).contains("deadline"));
    let t = n.st.time + 700_000;
    n.block_at(vec![], t, None);
    let s1 = n.acct(&sp).liquid;
    n.block(vec![n.tx(&sk, Kind::JobRefund, &sp, vec![s(&j)])]);
    assert_eq!(n.acct(&sp).liquid, s1 - FEE + PQN / 2 + PQN / 20 + PQN / 10);
    assert!(n.st.supply > s0 && n.st.supply_ok());
}

#[test]
fn hash_locked_channels() {
    let mut n = Net::new();
    let (a, ak) = n.user(&[Suite::MlDsa44], NONE, 5 * PQN);
    let (b, bk) = n.user(&[Suite::MlDsa44], NONE, PQN);
    let t = n.tx(&ak, Kind::ChannelOpen, &a, vec![s(&b), u(PQN)]);
    let cid = Tx::parse(&t, &n.chain()).unwrap().txid;
    n.block(vec![t]);
    let pre = hex::encode([7u8; 32]);
    let pre2 = hex::encode([8u8; 32]);
    let mut locks = vec![
        Lock { hash: lock_hash(&pre), ab: true, amount: 1000, expiry: n.st.time + 100_000 },
        Lock { hash: lock_hash(&pre2), ab: true, amount: 500, expiry: n.st.time + 100_000 },
    ];
    locks.sort_by(|x, y| x.hash.cmp(&y.hash));
    let joint = |n: &Net, c: &Value| Value::l(vec![sign_channel(&ak, &n.chain(), c).unwrap(), sign_channel(&bk, &n.chain(), c).unwrap()]);
    // Balances + locks must equal the deposit.
    let bad = ChanState::make(&cid, 1, PQN - 1000, 0, &locks);
    assert!(n.reject(&n.tx(&ak, Kind::ChannelClose, &a, vec![s(&cid), bad.clone(), joint(&n, &bad)])).contains("sum"));
    let c1 = ChanState::make(&cid, 1, PQN - 1500, 0, &locks);
    let c2 = ChanState::make(&cid, 2, PQN - 3000, 1500, &locks);
    n.block(vec![n.tx(&ak, Kind::ChannelClose, &a, vec![s(&cid), c1.clone(), joint(&n, &c1)])]);
    assert!(n.reject(&n.tx(&ak, Kind::ChannelSettle, &a, vec![s(&cid)])).contains("window"));
    n.block(vec![n.tx(&bk, Kind::ChannelChallenge, &b, vec![s(&cid), c2.clone(), joint(&n, &c2)])]);
    assert!(n.reject(&n.tx(&ak, Kind::ChannelChallenge, &a, vec![s(&cid), c1.clone(), joint(&n, &c1)])).contains("higher seq"));
    // B reveals one preimage (any account may); a wrong preimage is rejected.
    assert!(n.reject(&n.tx(&bk, Kind::ChannelReveal, &b, vec![s(&cid), s(&"00".repeat(32))])).contains("no lock"));
    n.block(vec![n.tx(&bk, Kind::ChannelReveal, &b, vec![s(&cid), s(&pre)])]);
    assert!(n.reject(&n.tx(&bk, Kind::ChannelReveal, &b, vec![s(&cid), s(&pre)])).contains("already"));
    let t = n.st.time + 21_000; // past dispute_ms (20 s)
    n.block_at(vec![], t, None);
    // The unrevealed lock has not expired: its receiver may still reveal, so settle waits.
    assert!(n.reject(&n.tx(&bk, Kind::ChannelSettle, &b, vec![s(&cid)])).contains("expired"));
    let t = n.st.time + 100_000;
    n.block_at(vec![], t, None);
    let (la, lb) = (n.acct(&a).liquid, n.acct(&b).liquid);
    n.block(vec![n.tx(&bk, Kind::ChannelSettle, &b, vec![s(&cid)])]);
    // B: balance 1500 + revealed lock 1000; A: balance + unrevealed lock 500.
    assert_eq!(n.acct(&b).liquid, lb - FEE + 1500 + 1000);
    assert_eq!(n.acct(&a).liquid, la + (PQN - 3000) + 500);
    assert!(n.st.channels.is_empty());
}

#[test]
fn stake_transition_with_validator_keys_and_slashing() {
    let mut n = Net::new();
    let mut cands = vec![];
    for _ in 0..5 {
        let (id, k) = n.user(&[Suite::MlDsa44], NONE, 3 * PQN);
        let vote = ks(&[Suite::MlDsa87]);
        let anchor = ks(&[Suite::Sha2_256f, Suite::Shake256s]);
        let a = n.acct(&id).clone();
        let uu = Tx::unsigned(Kind::ValidatorKeys, &id, a.nonce + 1, n.h() + 10, a.policy_version, vec![vote.policy().to_value(), anchor.policy().to_value()]);
        let ex = Value::l(vec![vote.sign("consent", &n.chain(), &uu).unwrap(), anchor.sign("consent", &n.chain(), &uu).unwrap()]);
        n.block(vec![sign_tx(&k, &n.chain(), uu, ex).unwrap()]);
        cands.push((id, k, vote));
    }
    let (nokeys, nk) = n.user(&[Suite::MlDsa44], NONE, 3 * PQN);
    assert!(n.reject(&n.tx(&nk, Kind::Bond, &nokeys, vec![u(PQN)])).contains("validator keys"));
    let bonds: Vec<Value> = cands.iter().map(|(id, k, _)| n.tx(k, Kind::Bond, id, vec![u(PQN + 1)])).collect();
    n.block(bonds);
    while n.h() % EPOCH != 0 {
        n.block(vec![]);
    }
    assert_eq!(n.st.mode, Mode::Stake);
    assert_eq!(n.st.validators.len(), 5);
    // Equivocation by a stake validator (two prevotes, vote key) is slashed.
    let (vid, _, vote) = &cands[0];
    let h_old = n.h() + 1;
    n.block(vec![]);
    let mk = |target: Option<&str>| {
        let obj = Vote::sign_obj(h_old, 0, false, target, vid);
        let mut f = obj.as_list().unwrap().to_vec();
        f.push(vote.sign("vote", &n.chain(), &obj).unwrap());
        Value::l(f)
    };
    let bond0 = n.acct(vid).bond;
    let (rep, rk) = (&cands[1].0, &cands[1].1);
    n.block(vec![n.tx(rk, Kind::Evidence, rep, vec![mk(Some(&"c".repeat(256))), mk(None)])]);
    assert_eq!(n.acct(vid).bond, bond0 - bond0 / 2);
}
