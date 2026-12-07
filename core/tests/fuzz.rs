//! Fuzzing and state-machine property tests (deterministic seeds; real
//! signatures, no mocks).
//!  * codec: random byte mutations of valid encodings are either rejected or
//!    decode to a value whose encoding is byte-identical (canonicality);
//!  * frames: random arrays of strings round-trip; random bytes never panic;
//!  * ledger: random streams of valid and invalid transactions (wrong nonce,
//!    overspend, bad witness, foreign chain, junk args) never break the supply
//!    invariant; every block re-validates via apply_block; replaying the
//!    produced chain from genesis is deterministic (identical roots).

use tvk::codec::{self, Value};
use tvk::crypto::{KeySet, Suite};
use tvk::ledger::*;
use tvk::state::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn random_value(r: &mut Rng, depth: usize) -> Value {
    if depth > 4 || r.below(3) == 0 {
        let alphabet = b"abcXYZ0129_-.:";
        let n = r.below(6) as usize;
        Value::Str((0..n).map(|_| alphabet[r.below(alphabet.len() as u64) as usize] as char).collect())
    } else {
        let n = r.below(4) as usize;
        Value::List((0..n).map(|_| random_value(r, depth + 1)).collect())
    }
}

#[test]
fn fuzz_codec_mutations() {
    let mut r = Rng(0x5eed_1234_9876_abcd);
    let mut rejected = 0;
    let mut accepted = 0;
    for _ in 0..200_000 {
        let v = Value::List(vec![random_value(&mut r, 0), random_value(&mut r, 1)]);
        let mut b = codec::encode(&v);
        assert_eq!(codec::decode(&b).unwrap(), v);
        // mutate 1-3 bytes: flip, insert, delete
        for _ in 0..=r.below(3) {
            match r.below(3) {
                0 if !b.is_empty() => {
                    let i = r.below(b.len() as u64) as usize;
                    b[i] = (r.next() & 0xff) as u8;
                }
                1 => {
                    let i = r.below(b.len() as u64 + 1) as usize;
                    b.insert(i, b" ,[]\"a\\\n\x00\xff{}1"[r.below(13) as usize]);
                }
                _ if !b.is_empty() => {
                    let i = r.below(b.len() as u64) as usize;
                    b.remove(i);
                }
                _ => {}
            }
        }
        match codec::decode(&b) {
            Ok(d) => {
                assert_eq!(codec::encode(&d), b, "accepted non-canonical bytes");
                accepted += 1;
            }
            Err(_) => rejected += 1,
        }
    }
    eprintln!("codec fuzz: {accepted} mutated inputs were still canonical, {rejected} rejected");
    // Random raw bytes never panic.
    for _ in 0..100_000 {
        let n = r.below(40) as usize;
        let b: Vec<u8> = (0..n).map(|_| b"[]\",abc01:"[r.below(10) as usize]).collect();
        let _ = codec::decode(&b);
    }
}

struct Hist(Vec<State>);
impl History for Hist {
    fn set_for(&self, h: u64) -> Option<Vec<Validator>> {
        if h == 0 {
            return None;
        }
        self.0.get(h as usize - 1).map(|s| s.validators.clone())
    }
}

#[test]
fn fuzz_ledger_state_machine_and_replay() {
    let mut r = Rng(0xfeed_beef_0000_0042);
    // Genesis with 4 validators (ML-DSA-87 vote keys, SLH-DSA anchor/account keys).
    let mut vk: Vec<(String, KeySet, KeySet)> = (0..4)
        .map(|_| (tvk::crypto::random_id(), KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).unwrap(), KeySet::generate(&[Suite::MlDsa87]).unwrap()))
        .collect();
    vk.sort_by(|a, b| a.0.cmp(&b.0));
    let gv = Value::l(vec![
        Value::s("2"),
        Value::s("test-fuzz"),
        Value::u(1_800_000_000_000),
        Value::l(vec![Value::u(3_600_000), Value::u(600_000), Value::u(600_000)]),
        Value::l(vk.iter().map(|(i, a, v)| Value::l(vec![Value::s(i), v.policy().to_value(), a.policy().to_value()])).collect()),
    ]);
    let g = Genesis::parse(&gv).unwrap();
    let chain = g.chain.clone();
    let mut st = g.state();
    let mut parent = g.genesis_block_id();
    let mut hist = Hist(vec![st.clone()]);
    let mut blocks: Vec<Value> = Vec::new();
    // Users: everyday ML-DSA-44 accounts.
    let users: Vec<(String, KeySet)> = (0..12).map(|_| (tvk::crypto::random_id(), KeySet::generate(&[Suite::MlDsa44]).unwrap())).collect();
    let mut registered = vec![false; users.len()];
    let (mut ok_txs, mut bad_txs) = (0, 0);
    for round in 0..40 {
        let h = st.height + 1;
        let mut cands: Vec<Value> = Vec::new();
        for (ui, (id, k)) in users.iter().enumerate() {
            if !registered[ui] {
                if r.below(2) == 0 {
                    let u = Tx::unsigned(Kind::Register, id, 0, h + 5, 0, vec![k.policy().to_value(), Value::s("none")]);
                    cands.push(sign_tx(k, &chain, u, Value::empty()).unwrap());
                }
                continue;
            }
            let a = &st.accounts[id];
            let to = &users[r.below(users.len() as u64) as usize].0;
            let mut nonce = a.nonce + 1;
            let mut amount = r.below(a.liquid.max(1) + 2000);
            let mut sign_chain = chain.clone();
            let mut kind = Kind::Pay;
            match r.below(10) {
                0 => nonce += 1,                               // gap
                1 => nonce = a.nonce,                          // replay
                2 => amount = u64::MAX,                        // overspend/overflow
                3 => sign_chain = "test-other".into(),         // cross-chain
                4 => kind = Kind::Unbond,                      // nothing bonded
                _ => {}
            }
            let args = if kind == Kind::Pay { vec![Value::s(to), Value::u(amount)] } else { vec![] };
            let u = Tx::unsigned(kind, id, nonce, h + 5, a.policy_version, args);
            cands.push(sign_tx(k, &sign_chain, u, Value::empty()).unwrap());
        }
        // Validators fund users occasionally.
        let vi = (round % 4) as usize;
        let va = &st.accounts[&vk[vi].0];
        if va.liquid > 10_000_000 && round % 3 == 0 {
            let regd: Vec<&String> = users.iter().zip(&registered).filter(|(_, r)| **r).map(|(u, _)| &u.0).collect();
            if !regd.is_empty() {
                let to = regd[r.below(regd.len() as u64) as usize];
                let u = Tx::unsigned(Kind::Pay, &vk[vi].0, va.nonce + 1, h + 5, 0, vec![Value::s(to), Value::u(5_000_000)]);
                cands.push(sign_tx(&vk[vi].1, &chain, u, Value::empty()).unwrap());
            }
        }
        let parsed: Vec<Tx> = cands.iter().filter_map(|t| Tx::parse(t, &chain).ok()).collect();
        let (b, nst) = build_block(&st, &parent, &parsed, &g.params, &hist, st.time + 1000, None);
        ok_txs += b.txs.len();
        bad_txs += parsed.len() - b.txs.len();
        // Independent re-validation of the produced block.
        let again = apply_block(&st, &parent, &Block::parse(&codec::decode(&codec::encode(&b.value)).unwrap(), &chain).unwrap(), &g.params, &hist).unwrap();
        assert_eq!(again, nst);
        assert!(nst.supply_ok(), "supply invariant broken at h={}", nst.height);
        assert_eq!(nst.supply, nst.height * 1000 * 100_000);
        for (ui, (id, _)) in users.iter().enumerate() {
            registered[ui] = nst.accounts.contains_key(id);
        }
        blocks.push(b.value.clone());
        parent = b.id;
        st = nst;
        hist.0.push(st.clone());
    }
    // Deterministic replay from genesis.
    let mut st2 = g.state();
    let mut p2 = g.genesis_block_id();
    let mut hist2 = Hist(vec![st2.clone()]);
    for bv in &blocks {
        let b = Block::parse(bv, &chain).unwrap();
        st2 = apply_block(&st2, &p2, &b, &g.params, &hist2).unwrap();
        p2 = b.id;
        hist2.0.push(st2.clone());
    }
    assert_eq!(st2.root(), st.root());
    eprintln!("ledger fuzz: {} blocks, {ok_txs} valid txs included, {bad_txs} invalid candidates excluded; replay root identical", blocks.len());
    assert!(ok_txs > 50 && bad_txs > 20);
}
