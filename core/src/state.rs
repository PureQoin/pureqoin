//! TVK/1 section 3: genesis and state.

use crate::codec::{self, h, schema, Value};
use crate::crypto::Policy;
use std::collections::{BTreeMap, BTreeSet};

pub const ATOMS_PER_PQN: u64 = 100_000_000;
pub const MAX_ACCOUNTS: usize = 1_000_000;
pub const MAX_OPEN_JOBS: usize = 100_000;
pub const MAX_OPEN_CHANNELS: usize = 100_000;
pub const MAX_EVIDENCE: usize = 1_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub liquid: u64,
    pub bond: u64,
    pub nonce: u64,
    pub policy_version: u64,
    pub policy: Policy,
    pub exit_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub sponsor: String,
    pub worker: String,
    pub deadline: u64,
    pub reward: u64,
    pub matching: u64,
    pub rows: Vec<(String, u64)>,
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
    pub close_height: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validator {
    pub id: String,
    pub weight: u64,
    pub policy: Policy,
}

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub height: u64,
    pub supply: u64,
    pub pool: u64,
    pub accounts: BTreeMap<String, Account>,
    pub jobs: BTreeMap<String, Job>,
    pub channels: BTreeMap<String, Channel>,
    /// Sorted by account ID (ASCII byte order).
    pub validators: Vec<Validator>,
    pub mode: Mode,
    pub evidence: BTreeSet<String>,
}

fn u(x: u64) -> Value {
    Value::u(x)
}

impl Account {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            Value::s(&self.id),
            u(self.liquid),
            u(self.bond),
            u(self.nonce),
            u(self.policy_version),
            self.policy.to_value(),
            u(self.exit_height),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(7)?;
        Ok(Account {
            id: f[0].as_id()?.to_string(),
            liquid: f[1].as_u64()?,
            bond: f[2].as_u64()?,
            nonce: f[3].as_u64()?,
            policy_version: f[4].as_u64()?,
            policy: Policy::parse(&f[5])?,
            exit_height: f[6].as_u64()?,
        })
    }
}

impl Job {
    pub fn rows_value(rows: &[(String, u64)]) -> Value {
        Value::l(rows.iter().map(|(l, x)| Value::l(vec![Value::s(l), u(*x)])).collect())
    }
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            Value::s(&self.id),
            Value::s(&self.sponsor),
            Value::s(&self.worker),
            u(self.deadline),
            u(self.reward),
            u(self.matching),
            Self::rows_value(&self.rows),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(7)?;
        Ok(Job {
            id: f[0].as_hex(128)?.to_string(),
            sponsor: f[1].as_id()?.to_string(),
            worker: f[2].as_id()?.to_string(),
            deadline: f[3].as_u64()?,
            reward: f[4].as_u64()?,
            matching: f[5].as_u64()?,
            rows: parse_rows(&f[6])?,
        })
    }
    pub fn escrow(&self) -> u64 {
        self.reward + self.matching
    }
}

pub const MAX_ROWS: usize = 4096;
pub const MAX_ROW_VALUE: u64 = 1_000_000_000;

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
            u(self.close_height),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(10)?;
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
            close_height: f[9].as_u64()?,
        })
    }
}

impl Validator {
    pub fn to_value(&self) -> Value {
        Value::l(vec![Value::s(&self.id), u(self.weight), self.policy.to_value()])
    }
    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(3)?;
        Ok(Validator { id: f[0].as_id()?.to_string(), weight: f[1].as_u64()?, policy: Policy::parse(&f[2])? })
    }
}

pub fn validators_value(vs: &[Validator]) -> Value {
    Value::l(vs.iter().map(|v| v.to_value()).collect())
}

/// set_root = H(["validators", validators]).
pub fn set_root(vs: &[Validator]) -> String {
    h(&Value::l(vec![Value::s("validators"), validators_value(vs)]))
}

impl State {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            u(self.height),
            u(self.supply),
            u(self.pool),
            Value::l(self.accounts.values().map(|a| a.to_value()).collect()),
            Value::l(self.jobs.values().map(|j| j.to_value()).collect()),
            Value::l(self.channels.values().map(|c| c.to_value()).collect()),
            validators_value(&self.validators),
            Value::s(self.mode.as_str()),
            Value::l(self.evidence.iter().map(Value::s).collect()),
        ])
    }

    /// State root H(["state", state]).
    pub fn root(&self) -> String {
        h(&Value::l(vec![Value::s("state"), self.to_value()]))
    }

    pub fn parse(v: &Value) -> codec::Result<Self> {
        let f = v.tuple(9)?;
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
        let accounts = sorted(f[3].as_list()?, Account::parse, |a| &a.id)?;
        let jobs = sorted(f[4].as_list()?, Job::parse, |a| &a.id)?;
        let channels = sorted(f[5].as_list()?, Channel::parse, |a| &a.id)?;
        let validators = sorted(f[6].as_list()?, Validator::parse, |a| &a.id)?;
        let mode = match f[7].as_str()? {
            "bootstrap" => Mode::Bootstrap,
            "stake" => Mode::Stake,
            _ => return schema("bad mode"),
        };
        let mut evidence = BTreeSet::new();
        let mut prev: Option<&str> = None;
        for e in f[8].as_list()? {
            let s = e.as_hex(128)?;
            if prev.is_some_and(|p| p.as_bytes() >= s.as_bytes()) {
                return schema("evidence not strictly sorted");
            }
            prev = Some(s);
            evidence.insert(s.to_string());
        }
        let st = State {
            height: f[0].as_u64()?,
            supply: f[1].as_u64()?,
            pool: f[2].as_u64()?,
            accounts: accounts.into_iter().map(|a| (a.id.clone(), a)).collect(),
            jobs: jobs.into_iter().map(|a| (a.id.clone(), a)).collect(),
            channels: channels.into_iter().map(|a| (a.id.clone(), a)).collect(),
            validators,
            mode,
            evidence,
        };
        Ok(st)
    }

    /// Supply = sum(liquid+bond) + pool + sum(job escrow) + sum(channel deposits).
    /// Computed with u128 so overflow is detectable rather than wrapping.
    pub fn computed_supply(&self) -> u128 {
        let mut s: u128 = self.pool as u128;
        for a in self.accounts.values() {
            s += a.liquid as u128 + a.bond as u128;
        }
        for j in self.jobs.values() {
            s += j.reward as u128 + j.matching as u128;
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
}

// ---------------------------------------------------------------- genesis

#[derive(Clone, Debug)]
pub struct Genesis {
    pub value: Value,
    pub label: String,
    pub validators: Vec<(String, Policy)>,
    pub chain: String,
}

impl Genesis {
    /// Genesis = ["1", network_label, validators]; exactly four sorted dual-policy
    /// entries with distinct IDs and keys unique across all identities.
    pub fn parse(v: &Value) -> codec::Result<Genesis> {
        let f = v.tuple(3)?;
        f[0].as_lit("1")?;
        let label = f[1].as_str()?;
        if label.is_empty() || label.len() > 32 {
            return schema("network label must be 1..32 chars");
        }
        if !label.starts_with("test-") {
            return schema("TVK/1 only permits test networks (label must begin with test-)");
        }
        let vals = f[2].as_list()?;
        if vals.len() != 4 {
            return schema("genesis requires exactly four validators");
        }
        let mut out: Vec<(String, Policy)> = Vec::new();
        let mut keys = std::collections::HashSet::new();
        for it in vals {
            let e = it.tuple(2)?;
            let id = e[0].as_id()?.to_string();
            let pol = Policy::parse(&e[1])?;
            if !pol.is_dual() {
                return schema("genesis validators must have dual policy");
            }
            for k in pol.keys() {
                if !keys.insert(*k) {
                    return schema("genesis keys must be unique");
                }
            }
            if let Some((p, _)) = out.last() {
                if p.as_bytes() >= id.as_bytes() {
                    return schema("genesis validators must be sorted and distinct");
                }
            }
            out.push((id, pol));
        }
        let chain = h(&Value::l(vec![Value::s("genesis"), v.clone()]));
        Ok(Genesis { value: v.clone(), label: label.to_string(), validators: out, chain })
    }

    pub fn from_bytes(b: &[u8]) -> codec::Result<Genesis> {
        let trimmed = b.strip_suffix(b"\n").unwrap_or(b);
        Self::parse(&codec::decode(trimmed)?)
    }

    pub fn state(&self) -> State {
        let mut accounts = BTreeMap::new();
        let mut validators = Vec::new();
        for (id, pol) in &self.validators {
            accounts.insert(
                id.clone(),
                Account { id: id.clone(), liquid: 0, bond: 0, nonce: 0, policy_version: 0, policy: pol.clone(), exit_height: 0 },
            );
            validators.push(Validator { id: id.clone(), weight: 1, policy: pol.clone() });
        }
        State {
            height: 0,
            supply: 0,
            pool: 0,
            accounts,
            jobs: BTreeMap::new(),
            channels: BTreeMap::new(),
            validators,
            mode: Mode::Bootstrap,
            evidence: BTreeSet::new(),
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
