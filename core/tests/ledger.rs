//! Ledger conformance tests with genuine FIPS 205 signatures (no mocks).
//! Covers the section 11 transition checklist: zero-supply issuance, useful
//! work with wrong/duplicate claim rejection, rotation with obsolete-policy
//! rejection, channels with stale challenge and deadlines, bonding/epoch
//! transition, delayed unbonding, equivocation slashing, and malformed input.

use tvk::codec::{self, Value};
use tvk::crypto::{KeySet, Suite};
use tvk::ledger::*;
use tvk::state::*;

const PQN: u64 = ATOMS_PER_PQN;

struct Net {
    g: Genesis,
    st: State,
    parent: String,
    vkeys: Vec<KeySet>,
    states: Vec<State>,
}

struct Hist<'a>(&'a [State]);
impl History for Hist<'_> {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.get(h as usize - 1).map(|s| s.validators.clone())
    }
}

impl Net {
    fn new() -> Net {
        let mut keys: Vec<(String, KeySet)> = (0..4)
            .map(|_| (tvk::crypto::random_id(), KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).unwrap()))
            .collect();
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        let gv = Value::l(vec![
            Value::s("1"),
            Value::s("test-ledger"),
            Value::l(keys.iter().map(|(id, k)| Value::l(vec![Value::s(id), k.policy().to_value()])).collect()),
        ]);
        let g = Genesis::parse(&gv).unwrap();
        let st = g.state();
        let parent = g.genesis_block_id();
        Net { st: st.clone(), parent, vkeys: keys.into_iter().map(|k| k.1).collect(), states: vec![st], g }
    }
    fn chain(&self) -> String {
        self.g.chain.clone()
    }
    fn vid(&self, i: usize) -> String {
        self.g.validators[i].0.clone()
    }
    fn h(&self) -> u64 {
        self.st.height
    }
    /// Build a block that must include every tx, then re-validate it with
    /// apply_block (as a peer would).
    fn block(&mut self, txs: Vec<Value>) -> Block {
        let chain = self.chain();
        let parsed: Vec<Tx> = txs.iter().map(|t| Tx::parse(t, &chain).unwrap()).collect();
        let (b, st) = build_block(&self.st, &self.parent, &parsed, &chain, &Hist(&self.states));
        if b.txs.len() != parsed.len() {
            // Diagnose the first rejected tx.
            let mut s = self.st.clone();
            let cx = Ctx { chain: &chain, height: self.h() + 1, hist: &Hist(&self.states) };
            let mut sorted = parsed.clone();
            sorted.sort_by(|a, b| a.txid.cmp(&b.txid));
            for t in &sorted {
                if let Err(e) = apply_tx(&mut s, t, &cx) {
                    panic!("tx {:?} rejected: {e}", t.kind);
                }
            }
            panic!("tx dropped");
        }
        let re = Block::parse(&codec::decode(&codec::encode(&b.value)).unwrap(), &chain).unwrap();
        let st2 = apply_block(&self.st, &self.parent, &re, &chain, &Hist(&self.states)).expect("peer validation");
        assert_eq!(st2, st);
        assert!(st.supply_ok());
        self.parent = b.id.clone();
        self.st = st;
        self.states.push(self.st.clone());
        b
    }
    fn empty(&mut self, n: u64) {
        for _ in 0..n {
            self.block(vec![]);
        }
    }
    /// Expect a tx to be rejected at the next height (state unchanged).
    fn reject(&self, t: &Value) -> String {
        let chain = self.chain();
        let tx = match Tx::parse(t, &chain) {
            Ok(tx) => tx,
            Err(e) => return e.to_string(),
        };
        let mut s = self.st.clone();
        let cx = Ctx { chain: &chain, height: self.h() + 1, hist: &Hist(&self.states) };
        let e = apply_tx(&mut s, &tx, &cx).expect_err("expected rejection");
        assert_eq!(s, self.st, "failed tx must not mutate state");
        e.to_string()
    }
    fn acct(&self, id: &str) -> &Account {
        &self.st.accounts[id]
    }
    fn tx(&self, keys: &KeySet, kind: Kind, sender: &str, args: Vec<Value>) -> Value {
        let a = self.st.accounts.get(sender);
        let nonce = a.map(|a| a.nonce + 1).unwrap_or(0);
        let pv = a.map(|a| a.policy_version).unwrap_or(0);
        let u = Tx::unsigned(kind, sender, nonce, self.h() + 10, pv, args);
        sign_tx(keys, &self.chain(), u, Value::empty()).unwrap()
    }
    fn register(&self, keys: &KeySet) -> (String, Value) {
        let id = tvk::crypto::random_id();
        let u = Tx::unsigned(Kind::Register, &id, 0, self.h() + 10, 0, vec![keys.policy().to_value()]);
        (id.clone(), sign_tx(keys, &self.chain(), u, Value::empty()).unwrap())
    }
}

fn s(x: &str) -> Value {
    Value::s(x)
}
fn u(x: u64) -> Value {
    Value::u(x)
}

#[test]
fn zero_supply_issuance() {
    let mut n = Net::new();
    assert_eq!(n.st.supply, 0);
    assert_eq!(n.st.root(), n.g.state().root());
    let mut supplies = vec![];
    for _ in 0..4 {
        n.block(vec![]);
        supplies.push(n.st.supply);
    }
    assert_eq!(supplies, vec![2 * PQN, 4 * PQN, 6 * PQN, 8 * PQN]);
    // Round-robin reward recipient validators[(h-1) mod 4], 80% each.
    for i in 0..4 {
        assert_eq!(n.acct(&n.vid(i)).liquid, 160_000_000);
    }
    assert_eq!(n.st.pool, 160_000_000);
    assert_eq!(reward(1), 200_000_000);
    assert_eq!(reward(31_536_000), 200_000_000);
    assert_eq!(reward(31_536_001), 100_000_000);
    assert_eq!(reward(31_536_000 * 5 + 1), 10_000_000);
    assert_eq!(reward(u64::MAX), 10_000_000);
}

#[test]
fn useful_work_and_payments() {
    let mut n = Net::new();
    n.empty(1); // validator 0 earns 1.6 PQN
    let chain = n.chain();
    let sponsor = n.vid(0);
    let sk = &n.vkeys[0] as *const KeySet;
    let sk = unsafe { &*sk };
    let wk = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let rk = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let (worker, t1) = n.register(&wk);
    let (recip, t2) = n.register(&rk);
    n.block(vec![t1, t2]);
    assert_eq!(n.acct(&worker).liquid, 0);
    // Duplicate registration rejected.
    let dup = sign_tx(&wk, &chain, Tx::unsigned(Kind::Register, &worker, 0, n.h() + 5, 0, vec![wk.policy().to_value()]), Value::empty()).unwrap();
    assert!(n.reject(&dup).contains("exists"));

    // Fee stipend to the worker.
    let pay = n.tx(sk, Kind::Pay, &sponsor, vec![s(&worker), u(5000)]);
    n.block(vec![pay]);
    assert_eq!(n.acct(&worker).liquid, 5000);
    n.block(vec![n.tx(sk, Kind::Pay, &sponsor, vec![s(&recip), u(5000)])]);

    // Open a job: sum-v1 over rows, reward 0.5 PQN, match 0.1 PQN from pool.
    let rows: Vec<(String, u64)> = vec![("a".into(), 3), ("b".into(), 7), ("c".into(), 2)];
    assert_eq!(sum_v1(&rows), codec::strs(&["3", "12", "2", "7"]));
    let deadline = n.h() + 1 + 50;
    let pool_before = n.st.pool;
    let open = n.tx(sk, Kind::JobOpen, &sponsor, vec![s(&worker), u(deadline), u(50_000_000), u(10_000_000), Job::rows_value(&rows)]);
    let jid = Tx::parse(&open, &chain).unwrap().txid;
    n.block(vec![open]);
    assert_eq!(n.st.jobs[&jid].escrow(), 60_000_000);
    // pool: -match +20% of block reward
    assert_eq!(n.st.pool, pool_before - 10_000_000 + 40_000_000);

    // Match above bootstrap cap rejected; substituted worker rejected.
    let over = n.tx(sk, Kind::JobOpen, &sponsor, vec![s(&worker), u(n.h() + 5), u(50_000_000), u(10_000_001), Job::rows_value(&rows)]);
    assert!(n.reject(&over).contains("cap"));
    let rk_claim = n.tx(&rk, Kind::JobClaim, &recip, vec![s(&jid), codec::strs(&["3", "12", "2", "7"])]);
    assert!(n.reject(&rk_claim).contains("designated"));
    // Wrong result rejected.
    let wrong = n.tx(&wk, Kind::JobClaim, &worker, vec![s(&jid), codec::strs(&["3", "12", "2", "8"])]);
    assert!(n.reject(&wrong).contains("incorrect"));
    // Correct result pays reward + match.
    let claim = n.tx(&wk, Kind::JobClaim, &worker, vec![s(&jid), codec::strs(&["3", "12", "2", "7"])]);
    n.block(vec![claim]);
    assert_eq!(n.acct(&worker).liquid, 5000 - FEE + 60_000_000);
    assert!(n.st.jobs.is_empty());
    // Duplicate claim rejected.
    let again = n.tx(&wk, Kind::JobClaim, &worker, vec![s(&jid), codec::strs(&["3", "12", "2", "7"])]);
    assert!(n.reject(&again).contains("unknown or closed"));

    // Worker pays recipient; zero/self/overflow transfers rejected.
    let p = n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), u(1_000_000)]);
    n.block(vec![p]);
    assert_eq!(n.acct(&recip).liquid, 1_005_000);
    assert!(n.reject(&n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), u(0)])).contains("zero"));
    assert!(n.reject(&n.tx(&wk, Kind::Pay, &worker, vec![s(&worker), u(1)])).contains("self"));
    assert!(n.reject(&n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), u(u64::MAX)])).contains("insufficient"));
    assert!(n.reject(&n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), s("18446744073709551616")])).contains("overflow"));

    // Replay of an already executed tx (nonce) rejected; cross-chain replay rejected.
    let replay = n.tx(&wk, Kind::Pay, &worker, vec![s(&recip), u(1)]);
    let mut uu = Tx::parse(&replay, &chain).unwrap().u.as_list().unwrap().to_vec();
    uu[3] = u(1);
    let stale = sign_tx(&wk, &chain, Value::l(uu), Value::empty()).unwrap();
    assert!(n.reject(&stale).contains("nonce"));
    let other_chain = sign_tx(&wk, "test-other", Tx::parse(&replay, &chain).unwrap().u, Value::empty()).unwrap();
    assert!(n.reject(&other_chain).contains("witness"));

    // Job refund after deadline.
    let deadline = n.h() + 3;
    let open2 = n.tx(sk, Kind::JobOpen, &sponsor, vec![s(&worker), u(deadline), u(1000), u(0), Job::rows_value(&rows)]);
    let jid2 = Tx::parse(&open2, &chain).unwrap().txid;
    n.block(vec![open2]);
    let early = n.tx(sk, Kind::JobRefund, &sponsor, vec![s(&jid2)]);
    assert!(n.reject(&early).contains("deadline"));
    while n.h() < deadline {
        n.empty(1);
    }
    let late_claim = n.tx(&wk, Kind::JobClaim, &worker, vec![s(&jid2), codec::strs(&["3", "12", "2", "7"])]);
    assert!(n.reject(&late_claim).contains("deadline"));
    let refund = n.tx(sk, Kind::JobRefund, &sponsor, vec![s(&jid2)]);
    n.block(vec![refund]);
    assert!(n.st.jobs.is_empty());
    assert!(n.st.supply_ok());
}

#[test]
fn rotate_single_to_dual() {
    let mut n = Net::new();
    n.empty(1);
    let chain = n.chain();
    let k1 = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let (id, reg) = n.register(&k1);
    n.block(vec![reg]);
    let v0 = n.vid(0);
    let pay = n.tx(&n.vkeys[0], Kind::Pay, &v0, vec![s(&id), u(100_000)]);
    n.block(vec![pay]);
    // New dual policy keeps the existing suite-1 key and adds SHAKE-256s.
    let k2 = KeySet::generate(&[Suite::Shake256s]).unwrap();
    let dual = KeySet(vec![tvk::crypto::SecretKey::from_raw(Suite::Sha2_256f, k1.0[0].raw()).unwrap(), tvk::crypto::SecretKey::from_raw(Suite::Shake256s, k2.0[0].raw()).unwrap()]);
    // Missing consent rejected.
    let u0 = Tx::unsigned(Kind::Rotate, &id, 1, n.h() + 5, 0, vec![dual.policy().to_value()]);
    let no_consent = sign_tx(&k1, &chain, u0.clone(), k1.sign("consent", &chain, &u0).unwrap()).unwrap();
    assert!(n.reject(&no_consent).contains("consent"));
    let rot = sign_rotate(&k1, &dual, &chain, &id, 1, n.h() + 5, 0).unwrap();
    n.block(vec![rot]);
    assert_eq!(n.acct(&id).policy_version, 1);
    assert!(n.acct(&id).policy.is_dual());
    // Obsolete single-key policy rejected (both by version and by witness shape).
    let u1 = Tx::unsigned(Kind::Pay, &id, 2, n.h() + 5, 0, vec![s(&v0), u(1)]);
    assert!(n.reject(&sign_tx(&k1, &chain, u1, Value::empty()).unwrap()).contains("stale policy"));
    let u2 = Tx::unsigned(Kind::Pay, &id, 2, n.h() + 5, 1, vec![s(&v0), u(1)]);
    assert!(n.reject(&sign_tx(&k1, &chain, u2.clone(), Value::empty()).unwrap()).contains("witness"));
    // New dual policy works.
    n.block(vec![sign_tx(&dual, &chain, u2, Value::empty()).unwrap()]);
    // Dual -> single forbidden.
    let back = sign_rotate(&dual, &k1, &chain, &id, 3, n.h() + 5, 1).unwrap();
    assert!(n.reject(&back).contains("not permitted"));
    // Validators may not rotate.
    let vk2 = KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).unwrap();
    let vr = sign_rotate(&n.vkeys[0], &vk2, &chain, &v0, n.acct(&v0).nonce + 1, n.h() + 5, 0).unwrap();
    assert!(n.reject(&vr).contains("prohibited"));
}

#[test]
fn channels_dispute() {
    let mut n = Net::new();
    n.empty(1);
    let chain = n.chain();
    let ka = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let kb = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let (a, ra) = n.register(&ka);
    let (b, rb) = n.register(&kb);
    n.block(vec![ra, rb]);
    let v0 = n.vid(0);
    n.block(vec![n.tx(&n.vkeys[0], Kind::Pay, &v0, vec![s(&a), u(10_000)])]);
    n.block(vec![n.tx(&n.vkeys[0], Kind::Pay, &v0, vec![s(&b), u(10_000)])]);
    let open = n.tx(&ka, Kind::ChannelOpen, &a, vec![s(&b), u(1000)]);
    let cid = Tx::parse(&open, &chain).unwrap().txid;
    n.block(vec![open]);
    assert_eq!(n.st.channels[&cid].bal_a, 1000);
    let joint = |seq: u64, x: u64, y: u64| -> (Value, Value) {
        let c = ChanState::make(&cid, seq, x, y);
        let w = Value::l(vec![sign_channel(&ka, &chain, &c).unwrap(), sign_channel(&kb, &chain, &c).unwrap()]);
        (c, w)
    };
    let (c1, w1) = joint(1, 700, 300);
    let (c2, w2) = joint(2, 400, 600);
    let (cbad, wbad) = joint(3, 701, 300);
    // 701/300 invalid.
    assert!(n.reject(&n.tx(&ka, Kind::ChannelClose, &a, vec![s(&cid), cbad, wbad])).contains("sum"));
    // Rotation prohibited while channel open.
    let k2 = KeySet::generate(&[Suite::Shake256s]).unwrap();
    assert!(n.reject(&sign_rotate(&ka, &k2, &chain, &a, n.acct(&a).nonce + 1, n.h() + 5, 0).unwrap()).contains("channels"));
    // B cannot use the initial refund close.
    let refund = Value::l(vec![s(&cid), u(0), u(1000), u(0)]);
    assert!(n.reject(&n.tx(&kb, Kind::ChannelClose, &b, vec![s(&cid), refund, Value::empty()])).contains("refund"));
    // A closes with stale seq 1.
    n.block(vec![n.tx(&ka, Kind::ChannelClose, &a, vec![s(&cid), c1.clone(), w1.clone()])]);
    let close_h = n.st.channels[&cid].close_height;
    assert_eq!(close_h, n.h() + 100);
    // Settle before deadline fails.
    assert!(n.reject(&n.tx(&kb, Kind::ChannelSettle, &b, vec![s(&cid)])).contains("dispute"));
    // B challenges with seq 2 (before deadline).
    n.block(vec![n.tx(&kb, Kind::ChannelChallenge, &b, vec![s(&cid), c2.clone(), w2.clone()])]);
    assert_eq!(n.st.channels[&cid].seq, 2);
    assert_eq!(n.st.channels[&cid].close_height, close_h, "challenge must not extend deadline");
    // seq 1 cannot replace seq 2.
    assert!(n.reject(&n.tx(&ka, Kind::ChannelChallenge, &a, vec![s(&cid), c1, w1])).contains("higher seq"));
    // Challenge at the deadline height is still allowed; after it, rejected.
    while n.h() + 1 < close_h {
        n.empty(1);
    }
    let (c3, w3) = joint(3, 300, 700);
    n.block(vec![n.tx(&kb, Kind::ChannelChallenge, &b, vec![s(&cid), c3, w3])]);
    assert_eq!(n.h(), close_h);
    let (c4, w4) = joint(4, 200, 800);
    assert!(n.reject(&n.tx(&kb, Kind::ChannelChallenge, &b, vec![s(&cid), c4, w4])).contains("after deadline"));
    let (la, lb) = (n.acct(&a).liquid, n.acct(&b).liquid);
    n.block(vec![n.tx(&ka, Kind::ChannelSettle, &a, vec![s(&cid)])]);
    assert_eq!(n.acct(&a).liquid, la - FEE + 300);
    assert_eq!(n.acct(&b).liquid, lb + 700);
    assert!(n.st.channels.is_empty());
}

#[test]
fn stake_transition_join_unbond_and_slash() {
    let mut n = Net::new();
    n.empty(4); // each validator: 1.6 PQN
    let chain = n.chain();
    // All four bond 1 PQN (bootstrap allowed).
    let txs: Vec<Value> = (0..4).map(|i| n.tx(&n.vkeys[i], Kind::Bond, &n.vid(i), vec![u(PQN)])).collect();
    n.block(txs);
    assert_eq!(n.st.mode, Mode::Bootstrap);
    // A fifth, independently generated dual account registers and gets funded.
    let k5 = KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).unwrap();
    let (v5, r5) = n.register(&k5);
    n.block(vec![r5]);
    while n.h() < 19 {
        n.empty(1);
    }
    let v0 = n.vid(0);
    n.block(vec![n.tx(&n.vkeys[0], Kind::Pay, &v0, vec![s(&v5), u(PQN + 10_000)])]); // h = 20 boundary
    assert_eq!(n.h(), 20);
    assert_eq!(n.st.mode, Mode::Stake);
    assert_eq!(n.st.validators.len(), 4);
    assert!(n.st.validators.iter().all(|v| v.weight == PQN));
    // Bootstrap match no longer allowed in stake mode.
    let wk = KeySet::generate(&[Suite::Sha2_256f]).unwrap();
    let (w, rw) = n.register(&wk);
    n.block(vec![rw, n.tx(&k5, Kind::Bond, &v5, vec![u(PQN)])]);
    let jm = n.tx(&n.vkeys[1], Kind::JobOpen, &n.vid(1), vec![s(&w), u(n.h() + 5), u(1000), u(1), Job::rows_value(&[("a".into(), 1)])]);
    assert!(n.reject(&jm).contains("stake mode"));
    while n.h() < 40 {
        n.empty(1);
    }
    assert_eq!(n.st.validators.len(), 5, "fifth validator joins at next epoch");
    assert!(n.st.validator(&v5).is_some());

    // Unbond validator 3: exit pending, release only after 2000 heights at an epoch boundary.
    let v3 = n.vid(3);
    n.block(vec![n.tx(&n.vkeys[3], Kind::Unbond, &v3, vec![])]);
    let exit = n.acct(&v3).exit_height;
    assert_eq!(exit, n.h() + 2000);
    assert!(n.reject(&n.tx(&n.vkeys[3], Kind::Bond, &v3, vec![u(1)])).contains("exit"));
    let next_epoch = (n.h() / 20 + 1) * 20;
    while n.h() < next_epoch {
        n.empty(1);
    }
    assert!(n.st.validator(&v3).is_none(), "exiting account leaves set at next boundary");
    assert_eq!(n.acct(&v3).bond, PQN, "bond stays locked");
    // Equivocation: validator 2 signs two different prevotes at height 39.
    let v2 = n.vid(2);
    let k2c = KeySet(n.vkeys[2].0.iter().map(|k| tvk::crypto::SecretKey::from_raw(k.suite, k.raw()).unwrap()).collect());
    let mk = |target: &str| {
        let obj = Vote::sign_obj(39, 0, false, Some(target), &v2);
        let w = k2c.sign("vote", &chain, &obj).unwrap();
        let mut f = obj.as_list().unwrap().to_vec();
        f.push(w);
        Value::l(f)
    };
    let ta = "a".repeat(256);
    let tb = "b".repeat(256);
    let (e1, e2) = (mk(&ta), mk(&tb));
    let bond_before = n.acct(&v2).bond;
    let pool_before = n.st.pool;
    let ev = n.tx(&wk, Kind::Evidence, &w, vec![e1.clone(), e2.clone()]);
    // Worker needs fee funds first.
    n.block(vec![n.tx(&n.vkeys[0], Kind::Pay, &v0, vec![s(&w), u(10_000)])]);
    let ev = {
        let _ = ev;
        n.tx(&wk, Kind::Evidence, &w, vec![e1.clone(), e2.clone()])
    };
    n.block(vec![ev]);
    assert_eq!(n.acct(&v2).bond, bond_before - bond_before / 2);
    assert_eq!(n.st.evidence.len(), 1);
    assert!(n.st.pool >= pool_before + bond_before / 2);
    // Same offence again (reversed order) rejected.
    assert!(n.reject(&n.tx(&wk, Kind::Evidence, &w, vec![e2, e1.clone()])).contains("already"));
    // Non-conflicting pair rejected.
    assert!(n.reject(&n.tx(&wk, Kind::Evidence, &w, vec![e1.clone(), e1])).contains("conflict"));

    while n.h() < exit - 1 {
        n.empty(1);
    }
    assert_eq!(n.acct(&v3).bond, PQN);
    let release = exit.div_ceil(20) * 20;
    while n.h() < release {
        n.empty(1);
    }
    assert_eq!(n.acct(&v3).bond, 0);
    assert_eq!(n.acct(&v3).exit_height, 0);
    // Evidence outside the 2000-height window is rejected.
    assert!(n.reject(&n.tx(&wk, Kind::Evidence, &w, vec![mk(&ta), mk(&"c".repeat(256))])).contains("window"));
}

#[test]
fn malformed_blocks_rejected() {
    let mut n = Net::new();
    let chain = n.chain();
    let (b, _) = build_block(&n.st, &n.parent, &[], &chain, &Hist(&n.states));
    let hist = Hist(&n.states);
    // Mutate each header field and expect rejection.
    let hv = b.value.as_list().unwrap()[0].as_list().unwrap().to_vec();
    for (i, val) in [(1, u(2)), (2, s(&"0".repeat(256))), (3, s(&"0".repeat(256))), (4, s(&"0".repeat(256))), (5, s(&"0".repeat(256))), (6, s(&"0".repeat(256))), (7, s(&n.vid(1))), (8, u(1))] {
        let mut h2 = hv.clone();
        h2[i] = val;
        let bv = Value::l(vec![Value::l(h2), Value::empty()]);
        let bb = Block::parse(&bv, &chain).unwrap();
        assert!(apply_block(&n.st, &n.parent, &bb, &chain, &hist).is_err(), "field {i} not checked");
    }
    // Wrong parent.
    assert!(apply_block(&n.st, &"1".repeat(256), &b, &chain, &hist).is_err());
    // Original applies.
    apply_block(&n.st, &n.parent, &b, &chain, &hist).unwrap();
    n.block(vec![]);

    // Too many registrations (17) rejected even though each is valid.
    let regs: Vec<Value> = (0..17).map(|_| n.register(&KeySet::generate(&[Suite::Sha2_256f]).unwrap()).1).collect();
    let parsed: Vec<Tx> = regs.iter().map(|t| Tx::parse(t, &chain).unwrap()).collect();
    let (b16, _) = build_block(&n.st, &n.parent, &parsed, &chain, &Hist(&n.states));
    assert_eq!(b16.txs.len(), 16, "builder caps registrations");
    let mut sorted = parsed.clone();
    sorted.sort_by(|a, b| a.txid.cmp(&b.txid));
    // Forge a 17-registration block with otherwise-correct header roots.
    let txs_v = Value::l(sorted.iter().map(|t| t.value.clone()).collect());
    let mut h2 = b16.value.as_list().unwrap()[0].as_list().unwrap().to_vec();
    h2[5] = s(&tx_root(&txs_v));
    let bv = Value::l(vec![Value::l(h2), txs_v]);
    let e = apply_block(&n.st, &n.parent, &Block::parse(&bv, &chain).unwrap(), &chain, &Hist(&n.states)).unwrap_err();
    assert!(e.to_string().contains("registrations"));
    // Unsorted txs rejected.
    let mut rev = sorted[..2].to_vec();
    rev.reverse();
    let txs_v = Value::l(rev.iter().map(|t| t.value.clone()).collect());
    let mut h3 = b16.value.as_list().unwrap()[0].as_list().unwrap().to_vec();
    h3[5] = s(&tx_root(&txs_v));
    let bv = Value::l(vec![Value::l(h3), txs_v]);
    assert!(apply_block(&n.st, &n.parent, &Block::parse(&bv, &chain).unwrap(), &chain, &Hist(&n.states)).unwrap_err().to_string().contains("sorted"));

    // Schema-level rejections.
    let good = &regs[0];
    let mut f = good.as_list().unwrap().to_vec();
    f[2] = codec::strs(&["x"]);
    assert!(Tx::parse(&Value::l(f), &chain).is_err(), "extra must be []");
    let unk = Value::l(vec![Value::l(vec![s("3"), s(&"00".repeat(64))])]);
    assert!(tvk::crypto::Policy::parse(&unk).is_err(), "unknown suite");
    assert!(Tx::parse(&codec::strs(&["1"]), &chain).is_err());
    // Genesis rules: four validators, dual policies, test- label.
    assert!(Genesis::parse(&Value::l(vec![s("1"), s("main"), Value::empty()])).is_err());
}
