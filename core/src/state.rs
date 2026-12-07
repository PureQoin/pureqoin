//! TVK/2 section T3 (genesis and state), with the job (T8) and channel (T9)
//! records.

use crate::codec::{self, h, schema, Value};
use crate::crypto::{Policy, Suite};
use std::collections::{BTreeMap, BTreeSet};

pub const ATOMS_PER_PQN: u64 = 100_000_000;
pub const MAX_ACCOUNTS: usize = 1_000_000;
pub const MAX_OPEN_JOBS: usize = 100_000;
pub const MAX_OPEN_CHANNELS: usize = 100_000;
pub const MAX_EVIDENCE: usize = 1_000_000;
pub const NONE: &str = "none";

fn u(x: u64) -> Value {
    Value::u(x)
}

/// `none` or a 256-hex dual hash.
pub fn parse_h_or_none(v: &Value) -> codec::Result<String> {
    let s = v.as_str()?;
    if s == NONE {
        return Ok(NONE.into());
    }
    codec::check_h(s)?;
    Ok(s.to_string())
}

/// Recovery commitment H(["recovery", rpolicy]).
pub fn recovery_commitment(rpolicy: &Policy) -> String {
    h(&Value::l(vec![Value::s("recovery"), rpolicy.to_value()]))
}

/// Hash-lock image H(["preimage", p]).
pub fn lock_hash(preimage: &str) -> String {
    h(&Value::l(vec![Value::s("preimage"), Value::s(preimage)]))
}

// ---------------------------------------------------------------- account

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub liquid: u64,
    pub bond: u64,
    pub nonce: u64,
    pub policy_version: u64,
    pub policy: Policy,
    pub exit_height: u64,
    /// `none` or H(["recovery", rpolicy]).
    pub recovery: String,
    /// (vote_policy, anchor_policy) once declared.
    pub vkeys: Option<(Policy, Policy)>,
}

pub fn parse_vkeys_pair(vote: &Value, anchor: &Value) -> codec::Result<(Policy, Policy)> {
    let vp = Policy::parse(vote)?;
    let ap = Policy::parse(anchor)?;
    if !vp.is_vote_shape() {
        return schema("vote policy must be [[\"5\",pk]] (ML-DSA-87)");
    }
    if !ap.is_anchor_shape() {
        return schema("anchor policy must be [[\"1\",pk],[\"2\",pk]] (SLH-DSA)");
    }
    Ok((vp, ap))
}

impl Account {
    pub fn new(id: &str, policy: Policy, recovery: String, vkeys: Option<(Policy, Policy)>) -> Account {
        Account { id: id.to_string(), liquid: 0, bond: 0, nonce: 0, policy_version: 0, policy, exit_height: 0, recovery, vkeys }
    }
    pub fn to_value(&self) -> Value {
        let vk = match &self.vkeys {
            None => Value::empty(),
            Some((v, a)) => Value::l(vec![v.to_value(), a.to_value()]),
        };
        Value::l(vec![
            Value::s(&self.id),
            u(self.liquid),
            u(self.bond),
            u(self.nonce),
            u(self.policy_version),
            self.policy.to_value(),
            u(self.exit_height),
            Value::s(&self.recovery),
            vk,
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(9)?;
        let vl = f[8].as_list()?;
        let vkeys = match vl.len() {
            0 => None,
            2 => Some(parse_vkeys_pair(&vl[0], &vl[1])?),
            _ => return schema("vkeys must be [] or [vote,anchor]"),
        };
        Ok(Account {
            id: f[0].as_id()?.to_string(),
            liquid: f[1].as_u64()?,
            bond: f[2].as_u64()?,
            nonce: f[3].as_u64()?,
            policy_version: f[4].as_u64()?,
            policy: Policy::parse(&f[5])?,
            exit_height: f[6].as_u64()?,
            recovery: parse_h_or_none(&f[7])?,
            vkeys,
        })
    }
}

// -------------------------------------------------------------------- jobs

pub const MAX_ROWS: usize = 4096;
pub const MAX_ROW_VALUE: u64 = 1_000_000_000;
pub const SAT_MAX_VARS: u64 = 100_000;
pub const SAT_MAX_CLAUSES: usize = 200_000;
pub const SAT_MAX_CLAUSE_LEN: usize = 32;
pub const SAT_MAX_LITERALS: usize = 262_144;
pub const INFER_MAX_PROMPT: usize = 4096;
pub const INFER_MAX_TOKENS: u64 = 1024;
pub const TOKEN_LIMIT: u64 = 4_294_967_296;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Infer {
    pub model: String,
    pub prompt: Vec<u32>,
    pub max_tokens: u64,
    pub verifier: String,
    pub check_ppm: u64,
    pub collateral: u64,
    pub verify_fee: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Task {
    Sum(Vec<(String, u64)>),
    /// nvars, clauses of signed literals (k > 0 true literal, -k negated).
    Sat(u64, Vec<Vec<i64>>),
    Infer(Infer),
}

fn tokens_value(t: &[u32]) -> Value {
    Value::l(t.iter().map(|x| u(*x as u64)).collect())
}

pub fn parse_tokens(v: &Value, min: usize, max: usize) -> codec::Result<Vec<u32>> {
    let items = v.as_list()?;
    if items.len() < min || items.len() > max {
        return schema(format!("token list must have {min}..{max} entries"));
    }
    items
        .iter()
        .map(|x| {
            let n = x.as_u64()?;
            if n >= TOKEN_LIMIT {
                return schema("token id out of range");
            }
            Ok(n as u32)
        })
        .collect()
}

fn literal_str(l: i64) -> String {
    if l < 0 {
        format!("-{}", -l)
    } else {
        l.to_string()
    }
}

impl Task {
    pub fn name(&self) -> &'static str {
        match self {
            Task::Sum(_) => "sum-v1",
            Task::Sat(..) => "sat-v1",
            Task::Infer(_) => "infer-v1",
        }
    }
    pub fn to_value(&self) -> Value {
        match self {
            Task::Sum(rows) => Value::l(vec![Value::s("sum-v1"), rows_value(rows)]),
            Task::Sat(n, clauses) => Value::l(vec![
                Value::s("sat-v1"),
                u(*n),
                Value::l(clauses.iter().map(|c| Value::l(c.iter().map(|l| Value::s(literal_str(*l))).collect())).collect()),
            ]),
            Task::Infer(i) => Value::l(vec![
                Value::s("infer-v1"),
                Value::s(&i.model),
                tokens_value(&i.prompt),
                u(i.max_tokens),
                Value::s(&i.verifier),
                u(i.check_ppm),
                u(i.collateral),
                u(i.verify_fee),
            ]),
        }
    }
    pub fn parse(v: &Value) -> codec::Result<Task> {
        let f = v.as_list()?;
        let Some(first) = f.first() else { return schema("empty task") };
        match first.as_str()? {
            "sum-v1" => {
                let f = v.tuple(2)?;
                Ok(Task::Sum(parse_rows(&f[1])?))
            }
            "sat-v1" => {
                let f = v.tuple(3)?;
                let n = f[1].as_u64()?;
                if n == 0 || n > SAT_MAX_VARS {
                    return schema("nvars out of range");
                }
                let cl = f[2].as_list()?;
                if cl.is_empty() || cl.len() > SAT_MAX_CLAUSES {
                    return schema("clause count out of range");
                }
                let mut total = 0usize;
                let mut clauses = Vec::with_capacity(cl.len());
                for c in cl {
                    let lits = c.as_list()?;
                    if lits.is_empty() || lits.len() > SAT_MAX_CLAUSE_LEN {
                        return schema("clause length out of range");
                    }
                    total += lits.len();
                    if total > SAT_MAX_LITERALS {
                        return schema("too many literals");
                    }
                    let mut out = Vec::with_capacity(lits.len());
                    for l in lits {
                        let s = l.as_str()?;
                        let (neg, digits) = match s.strip_prefix('-') {
                            Some(d) => (true, d),
                            None => (false, s),
                        };
                        let k = codec::parse_u64(digits)?;
                        if k == 0 || k > n {
                            return schema("literal variable out of range");
                        }
                        out.push(if neg { -(k as i64) } else { k as i64 });
                    }
                    clauses.push(out);
                }
                Ok(Task::Sat(n, clauses))
            }
            "infer-v1" => {
                let f = v.tuple(8)?;
                let model = f[1].as_hex(128)?.to_string();
                let prompt = parse_tokens(&f[2], 1, INFER_MAX_PROMPT)?;
                let max_tokens = f[3].as_u64()?;
                if max_tokens == 0 || max_tokens > INFER_MAX_TOKENS {
                    return schema("max_tokens out of range");
                }
                let check_ppm = f[5].as_u64()?;
                if check_ppm > 1_000_000 {
                    return schema("check_ppm out of range");
                }
                Ok(Task::Infer(Infer {
                    model,
                    prompt,
                    max_tokens,
                    verifier: f[4].as_id()?.to_string(),
                    check_ppm,
                    collateral: f[6].as_u64()?,
                    verify_fee: f[7].as_u64()?,
                }))
            }
            _ => schema("unknown task"),
        }
    }
    pub fn infer(&self) -> Option<&Infer> {
        match self {
            Task::Infer(i) => Some(i),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStatus {
    Open,
    Accepted,
    Claimed,
    Verifying,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            JobStatus::Open => "open",
            JobStatus::Accepted => "accepted",
            JobStatus::Claimed => "claimed",
            JobStatus::Verifying => "verifying",
        }
    }
    fn parse(s: &str) -> codec::Result<JobStatus> {
        Ok(match s {
            "open" => JobStatus::Open,
            "accepted" => JobStatus::Accepted,
            "claimed" => JobStatus::Claimed,
            "verifying" => JobStatus::Verifying,
            _ => return schema("bad job status"),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub sponsor: String,
    pub worker: String,
    /// Deadline time (ms).
    pub deadline: u64,
    pub reward: u64,
    pub matching: u64,
    pub task: Task,
    pub status: JobStatus,
    /// infer-v1 after a claim: (result tokens, claim_height, verify_deadline or 0).
    pub claim: Option<(Vec<u32>, u64, u64)>,
}

impl Job {
    pub fn to_value(&self) -> Value {
        let data = match (&self.claim, self.status) {
            (Some((r, ch, _)), JobStatus::Claimed) => Value::l(vec![tokens_value(r), u(*ch)]),
            (Some((r, ch, dl)), JobStatus::Verifying) => Value::l(vec![tokens_value(r), u(*ch), u(*dl)]),
            _ => Value::empty(),
        };
        Value::l(vec![
            Value::s(&self.id),
            Value::s(&self.sponsor),
            Value::s(&self.worker),
            u(self.deadline),
            u(self.reward),
            u(self.matching),
            self.task.to_value(),
            Value::s(self.status.as_str()),
            data,
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(9)?;
        let task = Task::parse(&f[6])?;
        let status = JobStatus::parse(f[7].as_str()?)?;
        let max = task.infer().map(|i| i.max_tokens as usize).unwrap_or(0);
        let claim = match status {
            JobStatus::Open | JobStatus::Accepted => {
                f[8].tuple(0)?;
                None
            }
            JobStatus::Claimed => {
                let d = f[8].tuple(2)?;
                Some((parse_tokens(&d[0], 1, max)?, d[1].as_u64()?, 0))
            }
            JobStatus::Verifying => {
                let d = f[8].tuple(3)?;
                Some((parse_tokens(&d[0], 1, max)?, d[1].as_u64()?, d[2].as_u64()?))
            }
        };
        if task.infer().is_none() && status != JobStatus::Open {
            return schema("only infer-v1 jobs leave status open");
        }
        Ok(Job {
            id: f[0].as_hex(128)?.to_string(),
            sponsor: f[1].as_id()?.to_string(),
            worker: f[2].as_id()?.to_string(),
            deadline: f[3].as_u64()?,
            reward: f[4].as_u64()?,
            matching: f[5].as_u64()?,
            task,
            status,
            claim,
        })
    }
    pub fn verify_fee(&self) -> u64 {
        self.task.infer().map(|i| i.verify_fee).unwrap_or(0)
    }
    pub fn collateral_held(&self) -> u64 {
        match (self.task.infer(), self.status) {
            (Some(i), s) if s != JobStatus::Open => i.collateral,
            _ => 0,
        }
    }
    /// Escrow = reward + match + verify_fee + collateral (once accepted).
    pub fn escrow(&self) -> u128 {
        self.reward as u128 + self.matching as u128 + self.verify_fee() as u128 + self.collateral_held() as u128
    }
}

pub fn rows_value(rows: &[(String, u64)]) -> Value {
    Value::l(rows.iter().map(|(l, x)| Value::l(vec![Value::s(l), u(*x)])).collect())
}

/// rows: 1..4096 [label,value]; label 1..64 permitted chars, unique, sorted
/// ASCII; value integer 0..1000000000.
pub fn parse_rows(v: &Value) -> codec::Result<Vec<(String, u64)>> {
    let items = v.as_list()?;
    if items.is_empty() || items.len() > MAX_ROWS {
        return schema("rows must have 1..4096 entries");
    }
    let mut out: Vec<(String, u64)> = Vec::with_capacity(items.len());
    for it in items {
        let f = it.tuple(2)?;
        let label = f[0].as_str()?;
        if label.is_empty() || label.len() > 64 {
            return schema("row label must be 1..64 chars");
        }
        let val = f[1].as_u64()?;
        if val > MAX_ROW_VALUE {
            return schema("row value out of range");
        }
        if let Some((prev, _)) = out.last() {
            if prev.as_bytes() >= label.as_bytes() {
                return schema("row labels must be unique and sorted");
            }
        }
        out.push((label.to_string(), val));
    }
    Ok(out)
}

/// Task `sum-v1`: [count,sum,min,max] as decimal strings.
pub fn sum_v1(rows: &[(String, u64)]) -> Value {
    let count = rows.len() as u64;
    let sum: u64 = rows.iter().map(|r| r.1).sum(); // <= 4096 * 1e9, no overflow
    let min = rows.iter().map(|r| r.1).min().unwrap_or(0);
    let max = rows.iter().map(|r| r.1).max().unwrap_or(0);
    Value::l(vec![u(count), u(sum), u(min), u(max)])
}

/// Task `sat-v1`: check an assignment (hex of ceil(nvars/8) bytes, unused high
/// bits zero) against every clause.
pub fn sat_check(nvars: u64, clauses: &[Vec<i64>], assignment_hex: &str) -> bool {
    let nbytes = nvars.div_ceil(8) as usize;
    if codec::check_hex(assignment_hex, Some(nbytes)).is_err() {
        return false;
    }
    let Ok(bytes) = hex::decode(assignment_hex) else { return false };
    let used_in_last = (nvars - 8 * (nbytes as u64 - 1)) as u32;
    if used_in_last < 8 && (bytes[nbytes - 1] >> used_in_last) != 0 {
        return false;
    }
    let val = |k: u64| (bytes[((k - 1) / 8) as usize] >> ((k - 1) % 8)) & 1 == 1;
    clauses.iter().all(|c| c.iter().any(|&l| if l > 0 { val(l as u64) } else { !val((-l) as u64) }))
}

// ---------------------------------------------------------------- channels

pub const MAX_LOCKS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    pub hash: String,
    /// true: A pays B on reveal (`ab`); false: B pays A (`ba`).
    pub ab: bool,
    pub amount: u64,
    pub expiry: u64,
}

impl Lock {
    pub fn to_value(&self) -> Value {
        Value::l(vec![Value::s(&self.hash), Value::s(if self.ab { "ab" } else { "ba" }), u(self.amount), u(self.expiry)])
    }
}

pub fn locks_value(l: &[Lock]) -> Value {
    Value::l(l.iter().map(|x| x.to_value()).collect())
}

pub fn parse_locks(v: &Value) -> codec::Result<Vec<Lock>> {
    let items = v.as_list()?;
    if items.len() > MAX_LOCKS {
        return schema("too many locks");
    }
    let mut out: Vec<Lock> = Vec::with_capacity(items.len());
    for it in items {
        let f = it.tuple(4)?;
        let hash = f[0].as_hex(128)?.to_string();
        let ab = match f[1].as_str()? {
            "ab" => true,
            "ba" => false,
            _ => return schema("lock dir must be ab or ba"),
        };
        let amount = f[2].as_u64()?;
        if amount == 0 {
            return schema("lock amount must be > 0");
        }
        if let Some(p) = out.last() {
            if p.hash.as_bytes() >= hash.as_bytes() {
                return schema("locks must be sorted by hash and unique");
            }
        }
        out.push(Lock { hash, ab, amount, expiry: f[3].as_u64()? });
    }
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Channel {
    pub id: String,
    pub a: String,
    pub b: String,
    pub deposit: u64,
    pub policy_a: Policy,
    pub policy_b: Policy,
    pub seq: u64,
    pub bal_a: u64,
    pub bal_b: u64,
    /// 0 = open; otherwise the dispute deadline time (ms).
    pub close_deadline: u64,
    pub locks: Vec<Lock>,
    pub revealed: BTreeSet<String>,
}

impl Channel {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            Value::s(&self.id),
            Value::s(&self.a),
            Value::s(&self.b),
            u(self.deposit),
            self.policy_a.to_value(),
            self.policy_b.to_value(),
            u(self.seq),
            u(self.bal_a),
            u(self.bal_b),
            u(self.close_deadline),
            locks_value(&self.locks),
            Value::l(self.revealed.iter().map(Value::s).collect()),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(12)?;
        let mut revealed = BTreeSet::new();
        let mut prev: Option<&str> = None;
        for e in f[11].as_list()? {
            let s = e.as_hex(128)?;
            if prev.is_some_and(|p| p.as_bytes() >= s.as_bytes()) {
                return schema("revealed not strictly sorted");
            }
            prev = Some(s);
            revealed.insert(s.to_string());
        }
        Ok(Channel {
            id: f[0].as_hex(128)?.to_string(),
            a: f[1].as_id()?.to_string(),
            b: f[2].as_id()?.to_string(),
            deposit: f[3].as_u64()?,
            policy_a: Policy::parse(&f[4])?,
            policy_b: Policy::parse(&f[5])?,
            seq: f[6].as_u64()?,
            bal_a: f[7].as_u64()?,
            bal_b: f[8].as_u64()?,
            close_deadline: f[9].as_u64()?,
            locks: parse_locks(&f[10])?,
            revealed,
        })
    }
}

// -------------------------------------------------------------- validators

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validator {
    pub id: String,
    pub weight: u64,
    pub vote: Policy,
    pub anchor: Policy,
}

impl Validator {
    pub fn to_value(&self) -> Value {
        Value::l(vec![Value::s(&self.id), u(self.weight), self.vote.to_value(), self.anchor.to_value()])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(4)?;
        let (vote, anchor) = parse_vkeys_pair(&f[2], &f[3])?;
        Ok(Validator { id: f[0].as_id()?.to_string(), weight: f[1].as_u64()?, vote, anchor })
    }
    /// Signing policy for proposals and votes (T6): vote keys while live,
    /// otherwise the hash-based anchor keys.
    pub fn signing(&self, sunset: &[Suite]) -> &Policy {
        if self.vote.live(sunset) {
            &self.vote
        } else {
            &self.anchor
        }
    }
}

pub fn validators_value(vs: &[Validator]) -> Value {
    Value::l(vs.iter().map(|v| v.to_value()).collect())
}

/// set_root = H(["validators", validators]).
pub fn set_root(vs: &[Validator]) -> String {
    h(&Value::l(vec![Value::s("validators"), validators_value(vs)]))
}

// ------------------------------------------------------------------- state

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Bootstrap,
    Stake,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Bootstrap => "bootstrap",
            Mode::Stake => "stake",
        }
    }
}

/// [last_height,last_id,pending_height,pending_id].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub last_height: u64,
    pub last_id: String,
    /// (height, block id) of the pending target.
    pub pending: Option<(u64, String)>,
}

impl Anchor {
    pub fn to_value(&self) -> Value {
        let (ph, pid) = match &self.pending {
            Some((h, id)) => (u(*h), Value::s(id)),
            None => (u(0), Value::s(NONE)),
        };
        Value::l(vec![u(self.last_height), Value::s(&self.last_id), ph, pid])
    }
    pub fn parse(v: &Value) -> codec::Result<Anchor> {
        let f = v.tuple(4)?;
        let last_height = f[0].as_u64()?;
        let last_id = f[1].as_hex(128)?.to_string();
        let ph = f[2].as_u64()?;
        let pid = parse_h_or_none(&f[3])?;
        let pending = match (ph, pid.as_str()) {
            (0, NONE) => None,
            (h, id) if h > 0 && id != NONE => Some((h, id.to_string())),
            _ => return schema("bad pending anchor"),
        };
        Ok(Anchor { last_height, last_id, pending })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub height: u64,
    pub time: u64,
    pub supply: u64,
    pub pool: u64,
    pub accounts: BTreeMap<String, Account>,
    pub jobs: BTreeMap<String, Job>,
    pub channels: BTreeMap<String, Channel>,
    /// Sorted by account ID (ASCII byte order).
    pub validators: Vec<Validator>,
    pub mode: Mode,
    pub evidence: BTreeSet<String>,
    /// Sorted, unique.
    pub sunset: Vec<Suite>,
    pub anchor: Anchor,
}

impl State {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            u(self.height),
            u(self.time),
            u(self.supply),
            u(self.pool),
            Value::l(self.accounts.values().map(|a| a.to_value()).collect()),
            Value::l(self.jobs.values().map(|j| j.to_value()).collect()),
            Value::l(self.channels.values().map(|c| c.to_value()).collect()),
            validators_value(&self.validators),
            Value::s(self.mode.as_str()),
            Value::l(self.evidence.iter().map(Value::s).collect()),
            Value::l(self.sunset.iter().map(|s| Value::s(s.id())).collect()),
            self.anchor.to_value(),
        ])
    }

    /// State root H(["state", state]).
    pub fn root(&self) -> String {
        h(&Value::l(vec![Value::s("state"), self.to_value()]))
    }

    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(12)?;
        fn sorted<T>(items: &[Value], parse: fn(&Value) -> codec::Result<T>, key: fn(&T) -> &str) -> codec::Result<Vec<T>> {
            let mut out: Vec<T> = Vec::with_capacity(items.len());
            for it in items {
                let x = parse(it)?;
                if let Some(p) = out.last() {
                    if key(p).as_bytes() >= key(&x).as_bytes() {
                        return schema("state list not strictly sorted");
                    }
                }
                out.push(x);
            }
            Ok(out)
        }
        let accounts = sorted(f[4].as_list()?, Account::parse, |a| &a.id)?;
        let jobs = sorted(f[5].as_list()?, Job::parse, |a| &a.id)?;
        let channels = sorted(f[6].as_list()?, Channel::parse, |a| &a.id)?;
        let validators = sorted(f[7].as_list()?, Validator::parse, |a| &a.id)?;
        let mode = match f[8].as_str()? {
            "bootstrap" => Mode::Bootstrap,
            "stake" => Mode::Stake,
            _ => return schema("bad mode"),
        };
        let mut evidence = BTreeSet::new();
        let mut prev: Option<&str> = None;
        for e in f[9].as_list()? {
            let s = e.as_hex(128)?;
            if prev.is_some_and(|p| p.as_bytes() >= s.as_bytes()) {
                return schema("evidence not strictly sorted");
            }
            prev = Some(s);
            evidence.insert(s.to_string());
        }
        let mut sunset: Vec<Suite> = Vec::new();
        for s in f[10].as_list()? {
            let x = Suite::from_str(s.as_str()?)?;
            if sunset.last().is_some_and(|p| *p >= x) {
                return schema("sunset not strictly sorted");
            }
            sunset.push(x);
        }
        Ok(State {
            height: f[0].as_u64()?,
            time: f[1].as_u64()?,
            supply: f[2].as_u64()?,
            pool: f[3].as_u64()?,
            accounts: accounts.into_iter().map(|a| (a.id.clone(), a)).collect(),
            jobs: jobs.into_iter().map(|a| (a.id.clone(), a)).collect(),
            channels: channels.into_iter().map(|a| (a.id.clone(), a)).collect(),
            validators,
            mode,
            evidence,
            sunset,
            anchor: Anchor::parse(&f[11])?,
        })
    }

    /// Supply = sum(liquid+bond) + pool + sum(job escrow) + sum(channel deposits).
    pub fn computed_supply(&self) -> u128 {
        let mut s: u128 = self.pool as u128;
        for a in self.accounts.values() {
            s += a.liquid as u128 + a.bond as u128;
        }
        for j in self.jobs.values() {
            s += j.escrow();
        }
        for c in self.channels.values() {
            s += c.deposit as u128;
        }
        s
    }

    pub fn supply_ok(&self) -> bool {
        self.computed_supply() == self.supply as u128
    }

    pub fn total_weight(&self) -> u64 {
        self.validators.iter().map(|v| v.weight).sum()
    }

    pub fn validator(&self, id: &str) -> Option<&Validator> {
        self.validators.binary_search_by(|v| v.id.as_str().cmp(id)).ok().map(|i| &self.validators[i])
    }

    pub fn has_open_channel(&self, id: &str) -> bool {
        self.channels.values().any(|c| c.a == id || c.b == id)
    }

    /// Quorum Q: 3 * signed weight > 2 * total active weight.
    pub fn quorum(&self, signed_weight: u64) -> bool {
        3 * signed_weight as u128 > 2 * self.total_weight() as u128
    }
}

// ---------------------------------------------------------------- genesis

pub const ANCHOR_MS_RANGE: (u64, u64) = (10_000, 3_600_000);
pub const WINDOW_MS_RANGE: (u64, u64) = (10_000, 86_400_000);

/// Chain-wide constants fixed by genesis, needed during execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    pub chain: String,
    pub genesis_time: u64,
    pub anchor_ms: u64,
    pub dispute_ms: u64,
    pub verify_ms: u64,
}

#[derive(Clone, Debug)]
pub struct Genesis {
    pub value: Value,
    pub label: String,
    /// (account id, vote policy, anchor policy)
    pub validators: Vec<(String, Policy, Policy)>,
    pub chain: String,
    pub params: ChainParams,
}

impl Genesis {
    /// Genesis = ["2", label, genesis_time, [anchor_ms,dispute_ms,verify_ms], validators].
    pub fn parse(v: &Value) -> codec::Result<Genesis> {
        let f = v.tuple(5)?;
        f[0].as_lit("2")?;
        let label = f[1].as_str()?;
        if label.is_empty() || label.len() > 32 {
            return schema("network label must be 1..32 chars");
        }
        if !label.starts_with("test-") {
            return schema("TVK/2 only permits test networks (label must begin with test-)");
        }
        let genesis_time = f[2].as_u64()?;
        let p = f[3].tuple(3)?;
        let (anchor_ms, dispute_ms, verify_ms) = (p[0].as_u64()?, p[1].as_u64()?, p[2].as_u64()?);
        if !(ANCHOR_MS_RANGE.0..=ANCHOR_MS_RANGE.1).contains(&anchor_ms) {
            return schema("anchor_ms out of range");
        }
        for w in [dispute_ms, verify_ms] {
            if !(WINDOW_MS_RANGE.0..=WINDOW_MS_RANGE.1).contains(&w) {
                return schema("dispute_ms/verify_ms out of range");
            }
        }
        let vals = f[4].as_list()?;
        if vals.len() != 4 {
            return schema("genesis requires exactly four validators");
        }
        let mut out: Vec<(String, Policy, Policy)> = Vec::new();
        let mut keys = std::collections::HashSet::new();
        for it in vals {
            let e = it.tuple(3)?;
            let id = e[0].as_id()?.to_string();
            let (vp, ap) = parse_vkeys_pair(&e[1], &e[2])?;
            for k in vp.keys().chain(ap.keys()) {
                if !keys.insert(k.clone()) {
                    return schema("genesis keys must be unique");
                }
            }
            if let Some((p, _, _)) = out.last() {
                if p.as_bytes() >= id.as_bytes() {
                    return schema("genesis validators must be sorted and distinct");
                }
            }
            out.push((id, vp, ap));
        }
        let chain = h(&Value::l(vec![Value::s("genesis"), v.clone()]));
        let params = ChainParams { chain: chain.clone(), genesis_time, anchor_ms, dispute_ms, verify_ms };
        Ok(Genesis { value: v.clone(), label: label.to_string(), validators: out, chain, params })
    }

    pub fn from_bytes(b: &[u8]) -> codec::Result<Genesis> {
        let trimmed = b.strip_suffix(b"\n").unwrap_or(b);
        Self::parse(&codec::decode(trimmed)?)
    }

    pub fn state(&self) -> State {
        let mut accounts = BTreeMap::new();
        let mut validators = Vec::new();
        for (id, vp, ap) in &self.validators {
            accounts.insert(id.clone(), Account::new(id, ap.clone(), NONE.into(), Some((vp.clone(), ap.clone()))));
            validators.push(Validator { id: id.clone(), weight: 1, vote: vp.clone(), anchor: ap.clone() });
        }
        State {
            height: 0,
            time: self.params.genesis_time,
            supply: 0,
            pool: 0,
            accounts,
            jobs: BTreeMap::new(),
            channels: BTreeMap::new(),
            validators,
            mode: Mode::Bootstrap,
            evidence: BTreeSet::new(),
            sunset: Vec::new(),
            anchor: Anchor { last_height: 0, last_id: self.genesis_block_id(), pending: None },
        }
    }

    /// Previous block ID for height 1: H(["genesis-block", chain]).
    pub fn genesis_block_id(&self) -> String {
        h(&Value::l(vec![Value::s("genesis-block"), Value::s(&self.chain)]))
    }
}

/// UI address: tvkt:<chain>:<id>:<first 8 hex of H(["address",chain,id])>.
pub fn address(chain: &str, id: &str) -> String {
    let c = h(&Value::l(vec![Value::s("address"), Value::s(chain), Value::s(id)]));
    format!("tvkt:{chain}:{id}:{}", &c[..8])
}

/// Parse and verify a UI address against the expected chain.
pub fn parse_address(addr: &str, chain: &str) -> Result<String, String> {
    let parts: Vec<&str> = addr.split(':').collect();
    if parts.len() != 4 || parts[0] != "tvkt" {
        return Err("not a tvkt: address".into());
    }
    if parts[1] != chain {
        return Err("address is for a different chain".into());
    }
    codec::check_hex(parts[2], Some(32)).map_err(|e| e.to_string())?;
    if address(chain, parts[2]) != addr {
        return Err("address checksum mismatch".into());
    }
    Ok(parts[2].to_string())
}

pub fn fmt_pqn(atoms: u64) -> String {
    format!("{}.{:08} PQN", atoms / ATOMS_PER_PQN, atoms % ATOMS_PER_PQN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sat_assignment_checks() {
        // (x1 or -x2) and (x2 or x3) and (-x1 or -x3)
        let c = vec![vec![1, -2], vec![2, 3], vec![-1, -3]];
        // x1=1, x2=1, x3=0 -> bits 0b011
        assert!(sat_check(3, &c, "03"));
        // x1=1,x2=0,x3=1 -> clause 3 fails
        assert!(!sat_check(3, &c, "05"));
        // unused high bit set -> invalid encoding
        assert!(!sat_check(3, &c, "0b"));
        // wrong length
        assert!(!sat_check(3, &c, "0300"));
        // 9 variables need 2 bytes
        assert!(sat_check(9, &[vec![9]], "0001"));
        assert!(!sat_check(9, &[vec![9]], "0000"));
        assert!(!sat_check(9, &[vec![9]], "0003"));
    }

    #[test]
    fn task_round_trip() {
        let t = Task::Sat(5, vec![vec![1, -5], vec![3]]);
        assert_eq!(Task::parse(&t.to_value()).unwrap(), t);
        assert!(Task::parse(&Value::l(vec![Value::s("sat-v1"), Value::s("5"), Value::l(vec![Value::l(vec![Value::s("-0")])])])).is_err());
        assert!(Task::parse(&Value::l(vec![Value::s("sat-v1"), Value::s("5"), Value::l(vec![Value::l(vec![Value::s("6")])])])).is_err());
        assert!(Task::parse(&Value::l(vec![Value::s("sat-v1"), Value::s("5"), Value::l(vec![Value::l(vec![Value::s("--1")])])])).is_err());
    }
}
