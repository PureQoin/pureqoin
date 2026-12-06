//! Bounded model testing of the consensus engine (simulation; signatures are
//! abstracted because authentication is checked by the node before messages
//! reach the engine — real signatures are exercised in node integration tests).
//!
//! Scope (reported in RESULTS.md): one height, 4 or 7 validators, rounds
//! bounded by MAX_ROUNDS, randomized adversarial scheduling over many seeds:
//! arbitrary message reordering/duplication/delay, early timeouts, crash +
//! restart from persisted state, 2/2 partitions, one Byzantine validator that
//! equivocates votes and proposals, and invalid proposals. Properties:
//!   Agreement: no two honest validators decide different blocks.
//!   Validity: decided blocks are valid.
//!   Liveness (fault-free after GST): all honest validators decide.
//!   Quorum arithmetic: 3 of 4 equal weights pass, 2 fail, duplicates fail.
//! This is bounded testing, not a proof.

use std::collections::{BTreeMap, BTreeSet};
use tvk::consensus::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn chance(&mut self, pct: u64) -> bool {
        self.next() % 100 < pct
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Msg {
    Prop(String, u64, Option<u64>, String, Vec<(String, u64)>), // leader, round, vr, block, pol (validator,round)
    Vote(EVote),
    Commit(u64, String, Vec<EVote>),
}

struct Valid;
impl Oracle for Valid {
    fn validity(&mut self, id: &BlockId) -> Option<bool> {
        Some(!id.starts_with("INV-"))
    }
}

const MAX_ROUNDS: u64 = 10_000;

struct Sim {
    n: usize,
    ids: Vec<String>,
    engines: Vec<Engine>,
    persisted: Vec<Option<Persisted>>,
    delivered: Vec<BTreeSet<usize>>,
    pending: Vec<Vec<usize>>,
    msgs: Vec<Msg>,
    timers: Vec<Vec<(TimeoutKind, u64)>>,
    decided: Vec<Option<String>>,
    byz: Option<usize>,
    partition: Option<Vec<usize>>, // side of each node
    counter: u64,
}

impl Sim {
    fn new(n: usize, byz: Option<usize>, weights: Option<Vec<u64>>) -> Sim {
        let ids: Vec<String> = (0..n).map(|i| format!("v{i}")).collect();
        let w = weights.unwrap_or(vec![1; n]);
        let vals: Vec<(String, u64)> = ids.iter().cloned().zip(w).collect();
        let engines = ids.iter().map(|id| Engine::new(Some(id.clone()), 1, vals.clone())).collect();
        Sim {
            n,
            ids,
            engines,
            persisted: vec![None; n],
            delivered: vec![BTreeSet::new(); n],
            pending: vec![vec![]; n],
            msgs: vec![],
            timers: vec![vec![]; n],
            decided: vec![None; n],
            byz,
            partition: None,
            counter: 0,
        }
    }

    fn handle(&mut self, i: usize, rng: &mut Rng) {
        let acts = self.engines[i].take_actions();
        for a in acts {
            match a {
                Action::Propose { round, reuse } => {
                    let (block, vr, pol) = match reuse {
                        Some((b, vr, pol)) => (b, Some(vr), pol.iter().map(|v| (v.validator.clone(), v.round)).collect()),
                        None => {
                            self.counter += 1;
                            // Honest proposers sometimes propose an invalid block (models bad mempool).
                            let pre = if rng.chance(10) { "INV-" } else { "" };
                            let b = format!("{pre}B{}-r{round}-{}", self.counter, self.ids[i]);
                            (b, None, vec![])
                        }
                    };
                    let p = EProposal {
                        round,
                        valid_round: vr,
                        block: block.clone(),
                        pol: pol.iter().map(|(v, r)| EVote { round: *r, precommit: false, target: Some(block.clone()), validator: v.clone() }).collect(),
                    };
                    self.persisted[i] = Some(self.engines[i].persisted());
                    let mut o = Valid;
                    self.engines[i].own_proposal(p, &mut o);
                    self.push(Msg::Prop(self.ids[i].clone(), round, vr, block, pol));
                }
                Action::Vote { round, precommit, target } => {
                    // Persist BEFORE the vote leaves the node.
                    self.persisted[i] = Some(self.engines[i].persisted());
                    self.push(Msg::Vote(EVote { round, precommit, target, validator: self.ids[i].clone() }));
                }
                Action::Timeout { kind, round, .. } => {
                    if round <= MAX_ROUNDS {
                        self.timers[i].push((kind, round));
                    }
                }
                Action::Decide { block, qc, .. } => {
                    fn round_of(qc: &[EVote]) -> u64 {
                        qc[0].round
                    }
                    assert!(!block.starts_with("INV-"), "VALIDITY violated");
                    let w: u64 = qc.iter().map(|v| self.engines[i].weight(&v.validator).unwrap()).sum();
                    assert!(3 * w as u128 > 2 * self.engines[i].total, "QC below quorum");
                    self.decided[i] = Some(block.clone());
                    self.push(Msg::Commit(round_of(&qc), block, qc));
                }
                Action::Halt(m) => panic!("honest node halted: {m}"),
                Action::NeedBlock(_) | Action::Equivocation(..) => {}
            }
        }
    }

    fn push(&mut self, m: Msg) {
        let k = self.msgs.len();
        self.msgs.push(m);
        for p in self.pending.iter_mut() {
            p.push(k);
        }
    }

    /// Pick a random deliverable (node, msg) among `nodes`, removing it.
    fn pick(&mut self, nodes: &[usize], rng: &mut Rng) -> Option<(usize, usize)> {
        for _ in 0..64 {
            let cands: Vec<usize> = nodes.iter().copied().filter(|i| !self.pending[*i].is_empty()).collect();
            if cands.is_empty() {
                return None;
            }
            let i = cands[rng.below(cands.len())];
            let j = rng.below(self.pending[i].len());
            let m = self.pending[i][j];
            if self.can_deliver(i, m) {
                self.pending[i].swap_remove(j);
                return Some((i, m));
            }
        }
        // Slow path under partition.
        for &i in nodes {
            if let Some(j) = self.pending[i].iter().position(|m| self.can_deliver(i, *m)) {
                let m = self.pending[i].swap_remove(j);
                return Some((i, m));
            }
        }
        None
    }

    fn honest(&self) -> Vec<usize> {
        (0..self.n).filter(|i| Some(*i) != self.byz).collect()
    }

    fn can_deliver(&self, to: usize, m: usize) -> bool {
        let from = match &self.msgs[m] {
            Msg::Prop(l, ..) => l,
            Msg::Vote(v) => &v.validator,
            Msg::Commit(..) => return true, // relayed by anyone; QC is self-authenticating
        };
        let fi = self.ids.iter().position(|x| x == from).unwrap();
        match &self.partition {
            Some(side) => side[fi] == side[to],
            None => true,
        }
    }

    fn deliver(&mut self, to: usize, m: usize) {
        self.delivered[to].insert(m);
        let mut o = Valid;
        match self.msgs[m].clone() {
            Msg::Prop(leader, round, vr, block, pol) => {
                let p = EProposal {
                    round,
                    valid_round: vr,
                    block: block.clone(),
                    pol: pol.iter().map(|(v, r)| EVote { round: *r, precommit: false, target: Some(block.clone()), validator: v.clone() }).collect(),
                };
                self.engines[to].on_proposal(&leader, p, &mut o);
            }
            Msg::Vote(v) => self.engines[to].on_vote(v, &mut o),
            Msg::Commit(r, b, qc) => {
                self.engines[to].on_commit(r, &b, &qc, &mut o);
            }
        }
    }

    fn byz_act(&mut self, rng: &mut Rng) {
        let Some(b) = self.byz else { return };
        let me = self.ids[b].clone();
        let cur = self.honest().iter().map(|i| self.engines[*i].round).max().unwrap_or(0);
        let round = cur.saturating_sub(1) + rng.below(4) as u64;
        // Equivocate: vote for a random known block and for nil/another.
        let known: Vec<String> = self
            .msgs
            .iter()
            .filter_map(|m| match m {
                Msg::Prop(_, _, _, b, _) => Some(b.clone()),
                _ => None,
            })
            .collect();
        let pick = |rng: &mut Rng| -> Option<String> {
            if known.is_empty() || rng.chance(30) {
                None
            } else {
                Some(known[rng.below(known.len())].clone())
            }
        };
        for pc in [false, true] {
            let t = pick(rng);
            self.push(Msg::Vote(EVote { round, precommit: pc, target: t, validator: me.clone() }));
        }
        // Equivocating proposals when leader of that round.
        if self.engines[b].proposer(round) == me {
            for _ in 0..2 {
                self.counter += 1;
                let pre = if rng.chance(50) { "INV-" } else { "" };
                self.push(Msg::Prop(me.clone(), round, None, format!("{pre}X{}", self.counter), vec![]));
            }
        }
    }

    fn crash_restart(&mut self, i: usize) {
        let vals = self.engines[i].vals.clone();
        let mut e = Engine::new(Some(self.ids[i].clone()), 1, vals);
        match self.persisted[i].clone() {
            Some(p) => {
                e.restore(p);
                e.resume_timers();
            }
            None => {}
        }
        self.engines[i] = e;
        self.delivered[i].clear(); // in-memory messages lost; gossip re-delivers
        self.pending[i] = (0..self.msgs.len()).collect();
        self.timers[i].clear();
        if self.persisted[i].is_none() {
            let mut o = Valid;
            self.engines[i].start(&mut o);
        }
    }

    fn check_agreement(&self) {
        let ds: BTreeSet<&String> = self.honest().iter().filter_map(|i| self.decided[*i].as_ref()).collect();
        assert!(ds.len() <= 1, "AGREEMENT violated: {ds:?}");
    }
}

#[derive(Clone, Copy)]
struct Faults {
    byz: bool,
    crash: bool,
    partition: bool,
    early_timeouts: bool,
}

fn run(seed: u64, n: usize, f: Faults, steps: usize) -> (bool, u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let byz = if f.byz { Some(rng.below(n)) } else { None };
    let mut sim = Sim::new(n, byz, None);
    for i in 0..n {
        let mut o = Valid;
        sim.engines[i].start(&mut o);
        sim.handle(i, &mut rng);
    }
    if f.partition {
        sim.partition = Some((0..n).map(|i| i % 2).collect());
    }
    let heal_at = steps * 2 / 3;
    let gst = steps;
    for step in 0..steps + 200_000 {
        if step == heal_at {
            sim.partition = None;
        }
        let honest = sim.honest();
        if honest.iter().all(|i| sim.decided[*i].is_some()) {
            break;
        }
        let after_gst = step >= gst;
        let roll = rng.below(100);
        if f.byz && (roll < 8 && !after_gst || roll < 1) {
            sim.byz_act(&mut rng);
            continue;
        }
        if f.crash && !after_gst && roll < 10 {
            let i = honest[rng.below(honest.len())];
            sim.crash_restart(i);
            sim.handle(i, &mut rng);
            continue;
        }
        // Pending deliveries.
        let has_pending = honest.iter().any(|i| !sim.pending[*i].is_empty());
        let fire_timer = if after_gst { !has_pending } else { f.early_timeouts && rng.chance(25) || !has_pending };
        let picked = if fire_timer { None } else { sim.pick(&honest, &mut rng) };
        if let Some((i, m)) = picked {
            sim.deliver(i, m);
            sim.handle(i, &mut rng);
            sim.check_agreement();
            continue;
        }
        let with_timers: Vec<usize> = honest.iter().copied().filter(|i| !sim.timers[*i].is_empty()).collect();
        if with_timers.is_empty() {
            if let Some((i, m)) = sim.pick(&honest, &mut rng) {
                sim.deliver(i, m);
                sim.handle(i, &mut rng);
                sim.check_agreement();
                continue;
            }
            if sim.partition.is_some() {
                sim.partition = None; // nothing can happen until the partition heals
                continue;
            }
            break;
        }
        let i = with_timers[rng.below(with_timers.len())];
        // After GST fire timers in order (synchrony); before, any order.
        let k = if after_gst { 0 } else { rng.below(sim.timers[i].len()) };
        let (kind, r) = sim.timers[i].remove(k);
        let mut o = Valid;
        sim.engines[i].on_timeout(kind, r, &mut o);
        sim.handle(i, &mut rng);
        sim.check_agreement();
    }
    sim.check_agreement();
    if std::env::var("MODEL_DEBUG").is_ok() {
        for i in sim.honest() {
            let e = &sim.engines[i];
            eprintln!("node {i}: round {} step {:?} locked {:?} valid {:?} decided {:?} timers {:?} pending {}", e.round, e.step, e.locked, e.valid.as_ref().map(|v| (&v.0, v.1)), sim.decided[i], sim.timers[i], sim.pending[i].len());
        }
        eprintln!("byz {:?} msgs {}", sim.byz, sim.msgs.len());
    }
    let all = sim.honest().iter().all(|i| sim.decided[*i].is_some());
    let max_round = sim.honest().iter().map(|i| sim.engines[*i].round).max().unwrap();
    (all, max_round)
}

#[test]
#[ignore]
fn debug_one() {
    let n: usize = std::env::var("N").unwrap_or("4".into()).parse().unwrap();
    let f = Faults { byz: true, crash: false, partition: false, early_timeouts: true };
    let mut shown = 0;
    for seed in 0..200u64 {
        let (all, r) = run(seed, n, f, 3000);
        if !all {
            eprintln!("FAIL seed={seed} r={r}");
            std::env::set_var("MODEL_DEBUG", "1");
            run(seed, n, f, 3000);
            std::env::remove_var("MODEL_DEBUG");
            shown += 1;
            if shown == 2 { break; }
        }
    }
}

#[test]
fn quorum_arithmetic() {
    let vals: Vec<(String, u64)> = (0..4).map(|i| (format!("v{i}"), 1)).collect();
    let e = Engine::new(None, 1, vals);
    let b = "B".to_string();
    let pv = |v: &str| EVote { round: 0, precommit: false, target: Some(b.clone()), validator: v.into() };
    assert!(e.pol_ok(0, &b, &[pv("v0"), pv("v1"), pv("v2")]), "3 of 4 passes");
    assert!(!e.pol_ok(0, &b, &[pv("v0"), pv("v1")]), "2 of 4 fails");
    assert!(!e.pol_ok(0, &b, &[pv("v0"), pv("v1"), pv("v1")]), "duplicates fail");
    assert!(!e.pol_ok(0, &b, &[pv("v0"), pv("v1"), pv("x9")]), "non-members fail");
    // Weighted: 3*w > 2*W with no rounding.
    let e = Engine::new(None, 1, vec![("a".into(), 5), ("b".into(), 5), ("c".into(), 5), ("d".into(), 6)]);
    let pv = |v: &str| EVote { round: 0, precommit: false, target: Some(b.clone()), validator: v.into() };
    assert!(e.pol_ok(0, &b, &[pv("a"), pv("b"), pv("c")]), "W=21: 3*15=45 > 42 passes");
    assert!(!e.pol_ok(0, &b, &[pv("a"), pv("d")]), "W=21: 3*11=33 <= 42 fails");
}

#[test]
fn model_fault_free_liveness() {
    let mut rounds = BTreeMap::new();
    for seed in 0..2000 {
        let (all, r) = run(seed, 4, Faults { byz: false, crash: false, partition: false, early_timeouts: false }, 0);
        assert!(all, "seed {seed}: not all honest decided");
        *rounds.entry(r).or_insert(0) += 1;
    }
    eprintln!("fault-free decision rounds histogram: {rounds:?}");
}

#[test]
fn model_adversarial_safety_and_eventual_liveness() {
    let combos = [
        Faults { byz: true, crash: false, partition: false, early_timeouts: true },
        Faults { byz: false, crash: true, partition: false, early_timeouts: true },
        Faults { byz: false, crash: false, partition: true, early_timeouts: true },
        Faults { byz: true, crash: true, partition: true, early_timeouts: true },
    ];
    let mut live = 0;
    let mut total = 0;
    for (ci, f) in combos.iter().enumerate() {
        let (mut cl, mut ct, mut maxr) = (0, 0, 0);
        for seed in 0..1000u64 {
            for n in [4usize, 7] {
                let (all, r) = run(seed * 31 + ci as u64 * 1_000_003 + n as u64, n, *f, 3000);
                total += 1;
                ct += 1;
                maxr = maxr.max(r);
                if all {
                    live += 1;
                    cl += 1;
                }
            }
        }
        eprintln!("combo {ci}: decided {cl}/{ct}, max round {maxr}");
    }
    eprintln!("adversarial runs: {total}, all-honest-decided within bound: {live}");
    // Safety asserted inside every step; liveness is best-effort within the bound.
    assert_eq!(live, total, "post-GST liveness failed in some runs");
}

#[test]
fn partition_2_2_no_finality_until_heal() {
    // With a permanent 2/2 split nobody can decide.
    for seed in 0..300 {
        let mut rng = Rng(seed * 7 + 1);
        let mut sim = Sim::new(4, None, None);
        for i in 0..4 {
            let mut o = Valid;
            sim.engines[i].start(&mut o);
            sim.handle(i, &mut rng);
        }
        sim.partition = Some(vec![0, 0, 1, 1]);
        for _ in 0..3000 {
            let picked = if rng.chance(70) { sim.pick(&[0, 1, 2, 3], &mut rng) } else { None };
            if let Some((i, m)) = picked {
                sim.deliver(i, m);
                sim.handle(i, &mut rng);
            } else {
                let w: Vec<usize> = (0..4).filter(|i| !sim.timers[*i].is_empty()).collect();
                if w.is_empty() {
                    break;
                }
                let i = w[rng.below(w.len())];
                let (k, r) = sim.timers[i].remove(0);
                let mut o = Valid;
                sim.engines[i].on_timeout(k, r, &mut o);
                sim.handle(i, &mut rng);
            }
            assert!(sim.decided.iter().all(|d| d.is_none()), "decided under 2/2 partition");
        }
    }
}

#[test]
fn two_of_four_crashed_no_quorum() {
    for seed in 0..300 {
        let mut rng = Rng(seed * 13 + 5);
        let mut sim = Sim::new(4, None, None);
        for i in 0..2 {
            let mut o = Valid;
            sim.engines[i].start(&mut o);
            sim.handle(i, &mut rng);
        }
        for _ in 0..2000 {
            if let Some((i, m)) = sim.pick(&[0, 1], &mut rng) {
                sim.deliver(i, m);
                sim.handle(i, &mut rng);
            } else {
                let w: Vec<usize> = (0..2).filter(|i| !sim.timers[*i].is_empty()).collect();
                if w.is_empty() {
                    break;
                }
                let i = w[rng.below(w.len())];
                let (k, r) = sim.timers[i].remove(0);
                let mut o = Valid;
                sim.engines[i].on_timeout(k, r, &mut o);
                sim.handle(i, &mut rng);
            }
            assert!(sim.decided.iter().all(|d| d.is_none()));
        }
    }
}
