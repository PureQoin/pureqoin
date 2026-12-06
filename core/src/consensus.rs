//! TVK/1 section 6: Tendermint consensus (Buchman, Kwon, Milosevic,
//! arXiv:1807.04938, Algorithm 1) as a sans-IO, deterministic state machine
//! for one height.
//!
//! The engine never touches the network, clock or keys. The node feeds it
//! *authenticated* messages (signatures already verified against the active
//! set) and executes the returned actions: persist-then-sign-then-broadcast
//! for votes/proposals, timers, and commit. The same engine is exercised by the
//! bounded model checker in `tests/consensus_model.rs`.
//!
//! Line references (Lxx) are to Algorithm 1 in the paper. TVK/1 adaptations:
//! * weighted quorum Q: 3*w > 2*W; f+1 skip: 3*w > W (distinct signers);
//! * proposals carry an explicit prevote proof (`pol`) for valid_round;
//! * Q precommits for nil advance the round immediately;
//! * commits may be accepted from any round with a valid QC and full block.

use std::collections::{BTreeMap, BTreeSet};

pub type BlockId = String;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EVote {
    pub round: u64,
    pub precommit: bool,
    pub target: Option<BlockId>,
    pub validator: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EProposal {
    pub round: u64,
    pub valid_round: Option<u64>,
    pub block: BlockId,
    /// Prevotes for `block` at `valid_round` (empty if none).
    pub pol: Vec<EVote>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutKind {
    Propose,
    Prevote,
    Precommit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// We are the round leader. `reuse` = Some((validValue, validRound, pol)),
    /// else the node must build a fresh valid block and call `own_proposal`.
    Propose { round: u64, reuse: Option<(BlockId, u64, Vec<EVote>)> },
    /// Persist engine state, then sign and broadcast this vote. The engine has
    /// already recorded it as sent (never two different votes per round/phase).
    Vote { round: u64, precommit: bool, target: Option<BlockId> },
    Timeout { kind: TimeoutKind, round: u64, ms: u64 },
    /// Height decided. `qc` = precommits for `block` in `round` meeting Q.
    Decide { round: u64, block: BlockId, qc: Vec<EVote> },
    /// A quorum references a block we do not have: fetch it.
    NeedBlock(BlockId),
    /// Conflicting votes from one validator (for an `evidence` transaction).
    Equivocation(EVote, EVote),
    /// A quorum of precommits for an invalid block: >1/3 Byzantine. Halt.
    Halt(String),
}

/// Block availability/validity oracle supplied by the node.
pub trait Oracle {
    /// Some(true) valid & executable on the current parent, Some(false)
    /// invalid, None = block bytes not available.
    fn validity(&mut self, id: &BlockId) -> Option<bool>;
}

pub fn timeout_ms(kind: TimeoutKind, round: u64) -> u64 {
    let base = match kind {
        TimeoutKind::Propose => 1000u64,
        TimeoutKind::Prevote | TimeoutKind::Precommit => 500,
    };
    base.saturating_add(500u64.saturating_mul(round)).min(60_000)
}

pub const MAX_FUTURE_ROUNDS: u64 = 64;

/// Durable part of the engine (persist before signing; restore on restart).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Persisted {
    pub height: u64,
    pub round: u64,
    pub step: Step,
    pub locked: Option<(BlockId, u64)>,
    pub valid: Option<(BlockId, u64, Vec<EVote>)>,
    /// (round, precommit) -> target we signed.
    pub sent: BTreeMap<(u64, bool), Option<BlockId>>,
    pub proposed: BTreeMap<u64, BlockId>,
}

pub struct Engine {
    pub me: Option<String>,
    pub height: u64,
    /// Active set for this height: (id, weight) sorted by id.
    pub vals: Vec<(String, u64)>,
    pub total: u128,
    pub round: u64,
    pub step: Step,
    pub locked: Option<(BlockId, u64)>,
    pub valid: Option<(BlockId, u64, Vec<EVote>)>,
    pub decided: Option<BlockId>,
    pub halted: Option<String>,
    proposals: BTreeMap<u64, EProposal>,
    votes: BTreeMap<(u64, bool), BTreeMap<String, EVote>>,
    sent: BTreeMap<(u64, bool), Option<BlockId>>,
    proposed: BTreeMap<u64, BlockId>,
    prevote_timer: BTreeSet<u64>,
    precommit_timer: BTreeSet<u64>,
    l36_done: BTreeSet<(u64, BlockId)>,
    started: bool,
    out: Vec<Action>,
}

impl Engine {
    pub fn new(me: Option<String>, height: u64, vals: Vec<(String, u64)>) -> Engine {
        let total = vals.iter().map(|v| v.1 as u128).sum();
        Engine {
            me,
            height,
            vals,
            total,
            round: 0,
            step: Step::Propose,
            locked: None,
            valid: None,
            decided: None,
            halted: None,
            proposals: BTreeMap::new(),
            votes: BTreeMap::new(),
            sent: BTreeMap::new(),
            proposed: BTreeMap::new(),
            prevote_timer: BTreeSet::new(),
            precommit_timer: BTreeSet::new(),
            l36_done: BTreeSet::new(),
            started: false,
            out: Vec::new(),
        }
    }

    pub fn persisted(&self) -> Persisted {
        Persisted {
            height: self.height,
            round: self.round,
            step: self.step,
            locked: self.locked.clone(),
            valid: self.valid.clone(),
            sent: self.sent.clone(),
            proposed: self.proposed.clone(),
        }
    }

    /// Restore after restart. Re-inserts our own signed votes so we never
    /// sign a different value for the same (round, phase).
    pub fn restore(&mut self, p: Persisted) {
        assert_eq!(p.height, self.height);
        self.round = p.round;
        self.step = p.step;
        self.locked = p.locked;
        self.valid = p.valid;
        self.proposed = p.proposed;
        if let Some(me) = self.me.clone() {
            for ((r, pc), t) in &p.sent {
                self.votes
                    .entry((*r, *pc))
                    .or_default()
                    .insert(me.clone(), EVote { round: *r, precommit: *pc, target: t.clone(), validator: me.clone() });
            }
        }
        self.sent = p.sent;
        self.started = true;
    }

    pub fn weight(&self, id: &str) -> Option<u64> {
        self.vals.binary_search_by(|v| v.0.as_str().cmp(id)).ok().map(|i| self.vals[i].1)
    }

    pub fn proposer(&self, round: u64) -> &str {
        let n = self.vals.len() as u64;
        &self.vals[((self.height - 1 + round) % n) as usize].0
    }

    fn is_q(&self, w: u128) -> bool {
        3 * w > 2 * self.total
    }
    fn is_f1(&self, w: u128) -> bool {
        3 * w > self.total
    }

    /// Distinct-signer weight of votes in (round, phase) matching `pred`.
    fn weight_of(&self, round: u64, precommit: bool, pred: impl Fn(&EVote) -> bool) -> u128 {
        self.votes
            .get(&(round, precommit))
            .map(|m| m.values().filter(|v| pred(v)).map(|v| self.weight(&v.validator).unwrap_or(0) as u128).sum())
            .unwrap_or(0)
    }

    /// Check a proof-of-lock: unique prevotes at `vr` for `id` meeting Q.
    pub fn pol_ok(&self, vr: u64, id: &BlockId, pol: &[EVote]) -> bool {
        let mut seen = BTreeSet::new();
        let mut w: u128 = 0;
        for v in pol {
            if v.precommit || v.round != vr || v.target.as_ref() != Some(id) {
                return false;
            }
            if !seen.insert(v.validator.clone()) {
                return false;
            }
            match self.weight(&v.validator) {
                Some(x) => w += x as u128,
                None => return false,
            }
        }
        self.is_q(w)
    }

    pub fn take_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.out)
    }

    // ---------------------------------------------------------- inputs --

    pub fn start(&mut self, o: &mut dyn Oracle) {
        if !self.started {
            self.started = true;
            self.start_round(0);
        }
        self.run(o);
    }

    /// Re-emit the timer for the current step after a restart.
    pub fn resume_timers(&mut self) {
        let kind = match self.step {
            Step::Propose => TimeoutKind::Propose,
            Step::Prevote => TimeoutKind::Prevote,
            Step::Precommit => TimeoutKind::Precommit,
        };
        self.out.push(Action::Timeout { kind, round: self.round, ms: timeout_ms(kind, self.round) });
    }

    /// An authenticated proposal from `leader` (signature already checked).
    pub fn on_proposal(&mut self, leader: &str, p: EProposal, o: &mut dyn Oracle) {
        if self.decided.is_some() || self.halted.is_some() {
            return;
        }
        if p.round > self.round + MAX_FUTURE_ROUNDS || leader != self.proposer(p.round) {
            return;
        }
        if let Some(vr) = p.valid_round {
            if vr >= p.round || !self.pol_ok(vr, &p.block, &p.pol) {
                return; // lacks required proof: treated as absent (timeout -> nil)
            }
            for v in &p.pol {
                self.insert_vote(v.clone());
            }
        } else if !p.pol.is_empty() {
            return;
        }
        // First proposal per round wins; a second differing one is ignored.
        self.proposals.entry(p.round).or_insert(p);
        self.run(o);
    }

    /// An authenticated vote (signature already checked against the active set).
    pub fn on_vote(&mut self, v: EVote, o: &mut dyn Oracle) {
        if self.weight(&v.validator).is_none() || v.round > self.round + MAX_FUTURE_ROUNDS {
            return;
        }
        self.insert_vote(v);
        self.run(o);
    }

    pub fn on_timeout(&mut self, kind: TimeoutKind, round: u64, o: &mut dyn Oracle) {
        if self.decided.is_some() || self.halted.is_some() || round != self.round {
            return;
        }
        match kind {
            // L57
            TimeoutKind::Propose if self.step == Step::Propose => self.vote(false, None),
            // L61
            TimeoutKind::Prevote if self.step == Step::Prevote => self.vote(true, None),
            // L65
            TimeoutKind::Precommit => self.start_round(round + 1),
            _ => {}
        }
        self.run(o);
    }

    /// A commit [B, QC] from any peer (QC signatures already verified by the
    /// node). Accepted from any round if the QC meets Q for a non-nil target
    /// and the block is available and valid. No trust in the sender.
    pub fn on_commit(&mut self, round: u64, block: &BlockId, qc: &[EVote], o: &mut dyn Oracle) -> bool {
        if self.decided.is_some() || self.halted.is_some() {
            return false;
        }
        let mut seen = BTreeSet::new();
        let mut w: u128 = 0;
        for v in qc {
            if !v.precommit || v.round != round || v.target.as_ref() != Some(block) || !seen.insert(v.validator.clone()) {
                return false;
            }
            match self.weight(&v.validator) {
                Some(x) => w += x as u128,
                None => return false,
            }
        }
        if !self.is_q(w) {
            return false;
        }
        match o.validity(block) {
            Some(true) => {
                self.decided = Some(block.clone());
                self.out.push(Action::Decide { round, block: block.clone(), qc: qc.to_vec() });
                true
            }
            Some(false) => {
                let m = format!("valid QC for invalid block {}", &block[..block.len().min(16)]);
                self.halted = Some(m.clone());
                self.out.push(Action::Halt(m));
                false
            }
            None => {
                self.out.push(Action::NeedBlock(block.clone()));
                false
            }
        }
    }

    /// Our own freshly built proposal for (height, round).
    pub fn own_proposal(&mut self, p: EProposal, o: &mut dyn Oracle) {
        self.proposed.insert(p.round, p.block.clone());
        let me = self.me.clone().unwrap();
        self.on_proposal(&me, p, o);
    }

    /// Re-evaluate after the oracle learned new blocks.
    pub fn poke(&mut self, o: &mut dyn Oracle) {
        self.run(o);
    }

    pub fn votes_for(&self, round: u64, precommit: bool) -> Vec<EVote> {
        self.votes.get(&(round, precommit)).map(|m| m.values().cloned().collect()).unwrap_or_default()
    }

    pub fn proposal(&self, round: u64) -> Option<&EProposal> {
        self.proposals.get(&round)
    }

    // -------------------------------------------------------- internals --

    fn insert_vote(&mut self, v: EVote) {
        let m = self.votes.entry((v.round, v.precommit)).or_default();
        match m.get(&v.validator) {
            None => {
                m.insert(v.validator.clone(), v);
            }
            Some(prev) if prev.target != v.target => {
                self.out.push(Action::Equivocation(prev.clone(), v));
            }
            _ => {}
        }
    }

    fn start_round(&mut self, r: u64) {
        // L11-21
        self.round = r;
        self.step = Step::Propose;
        if self.me.as_deref() == Some(self.proposer(r)) && !self.proposed.contains_key(&r) {
            let reuse = self.valid.clone();
            self.out.push(Action::Propose { round: r, reuse });
        }
        self.out.push(Action::Timeout { kind: TimeoutKind::Propose, round: r, ms: timeout_ms(TimeoutKind::Propose, r) });
    }

    fn vote(&mut self, precommit: bool, target: Option<BlockId>) {
        self.step = if precommit { Step::Precommit } else { Step::Prevote };
        let key = (self.round, precommit);
        if self.sent.contains_key(&key) {
            return;
        }
        if let Some(me) = self.me.clone() {
            if self.weight(&me).is_some() {
                self.sent.insert(key, target.clone());
                self.insert_vote(EVote { round: self.round, precommit, target: target.clone(), validator: me });
                self.out.push(Action::Vote { round: self.round, precommit, target });
            }
        }
    }

    fn run(&mut self, o: &mut dyn Oracle) {
        if self.halted.is_some() || !self.started {
            return;
        }
        // Rules are monotone; iterate to a fixpoint.
        for _ in 0..1000 {
            if self.decided.is_some() || !self.rules_once(o) {
                return;
            }
        }
    }

    /// Apply the first enabled rule. Returns true if anything changed.
    fn rules_once(&mut self, o: &mut dyn Oracle) -> bool {
        let r = self.round;

        // L49 (+ TVK commit from any round): Q precommits for v, v available & valid.
        let rounds: Vec<u64> = self.votes.keys().filter(|k| k.1).map(|k| k.0).collect();
        for rr in rounds {
            let mut tally: BTreeMap<BlockId, u128> = BTreeMap::new();
            for v in self.votes[&(rr, true)].values() {
                if let Some(t) = &v.target {
                    *tally.entry(t.clone()).or_default() += self.weight(&v.validator).unwrap_or(0) as u128;
                }
            }
            for (id, w) in tally {
                if self.is_q(w) {
                    match o.validity(&id) {
                        Some(true) => {
                            let qc: Vec<EVote> = self.votes[&(rr, true)].values().filter(|v| v.target.as_ref() == Some(&id)).cloned().collect();
                            self.decided = Some(id.clone());
                            self.out.push(Action::Decide { round: rr, block: id, qc });
                            return true;
                        }
                        Some(false) => {
                            let m = format!("quorum precommitted invalid block {}", &id[..16]);
                            self.halted = Some(m.clone());
                            self.out.push(Action::Halt(m));
                            return true;
                        }
                        None => {
                            if !self.out.contains(&Action::NeedBlock(id.clone())) {
                                self.out.push(Action::NeedBlock(id));
                            }
                        }
                    }
                }
            }
        }

        // L55 + TVK: >1/3 distinct weight at a higher round -> skip to it.
        let mut best: Option<u64> = None;
        let higher: BTreeSet<u64> = self.votes.keys().filter(|k| k.0 > r).map(|k| k.0).collect();
        for rr in higher {
            let mut signers = BTreeSet::new();
            for pc in [false, true] {
                if let Some(m) = self.votes.get(&(rr, pc)) {
                    signers.extend(m.keys().cloned());
                }
            }
            let w: u128 = signers.iter().map(|s| self.weight(s).unwrap_or(0) as u128).sum();
            if self.is_f1(w) {
                best = Some(rr);
            }
        }
        if let Some(rr) = best {
            self.start_round(rr);
            return true;
        }

        if self.step == Step::Propose {
            if let Some(p) = self.proposals.get(&r).cloned() {
                match p.valid_round {
                    // L22
                    None => {
                        if let Some(valid) = o.validity(&p.block) {
                            let ok = valid && (self.locked.is_none() || self.locked.as_ref().map(|l| &l.0) == Some(&p.block));
                            self.vote(false, if ok { Some(p.block.clone()) } else { None });
                            return true;
                        }
                    }
                    // L28 (pol already verified to meet Q at vr < r)
                    Some(vr) => {
                        if let Some(valid) = o.validity(&p.block) {
                            let lr = self.locked.as_ref().map(|l| l.1 as i64).unwrap_or(-1);
                            let ok = valid && (lr <= vr as i64 || self.locked.as_ref().map(|l| &l.0) == Some(&p.block));
                            self.vote(false, if ok { Some(p.block.clone()) } else { None });
                            return true;
                        }
                    }
                }
            }
        }

        // L34: Q prevotes of any kind, step = prevote, first time.
        if self.step == Step::Prevote && !self.prevote_timer.contains(&r) && self.is_q(self.weight_of(r, false, |_| true)) {
            self.prevote_timer.insert(r);
            self.out.push(Action::Timeout { kind: TimeoutKind::Prevote, round: r, ms: timeout_ms(TimeoutKind::Prevote, r) });
            return true;
        }

        // L36: Q prevotes for an available valid v in round r, step >= prevote, first time.
        if self.step >= Step::Prevote {
            let mut tally: BTreeMap<BlockId, u128> = BTreeMap::new();
            if let Some(m) = self.votes.get(&(r, false)) {
                for v in m.values() {
                    if let Some(t) = &v.target {
                        *tally.entry(t.clone()).or_default() += self.weight(&v.validator).unwrap_or(0) as u128;
                    }
                }
            }
            for (id, w) in tally {
                if self.is_q(w) && !self.l36_done.contains(&(r, id.clone())) {
                    match o.validity(&id) {
                        Some(true) => {
                            self.l36_done.insert((r, id.clone()));
                            let pol: Vec<EVote> = self.votes[&(r, false)].values().filter(|v| v.target.as_ref() == Some(&id)).cloned().collect();
                            if self.step == Step::Prevote {
                                self.locked = Some((id.clone(), r));
                                self.vote(true, Some(id.clone()));
                            }
                            // TVK: update validValue only when round >= validRound.
                            if self.valid.as_ref().map(|v| r >= v.1).unwrap_or(true) {
                                self.valid = Some((id, r, pol));
                            }
                            return true;
                        }
                        Some(false) => {}
                        None => {
                            if !self.out.contains(&Action::NeedBlock(id.clone())) {
                                self.out.push(Action::NeedBlock(id));
                            }
                        }
                    }
                }
            }
        }

        // L44: Q prevotes nil, step = prevote -> precommit nil (lock unchanged).
        if self.step == Step::Prevote && self.is_q(self.weight_of(r, false, |v| v.target.is_none())) {
            self.vote(true, None);
            return true;
        }

        // L47: Q precommits of any kind, first time -> precommit timer.
        if !self.precommit_timer.contains(&r) && self.is_q(self.weight_of(r, true, |_| true)) {
            self.precommit_timer.insert(r);
            self.out.push(Action::Timeout { kind: TimeoutKind::Precommit, round: r, ms: timeout_ms(TimeoutKind::Precommit, r) });
            return true;
        }

        // TVK: Q precommits nil -> advance round immediately.
        if self.is_q(self.weight_of(r, true, |v| v.target.is_none())) {
            self.start_round(r + 1);
            return true;
        }
        false
    }
}
