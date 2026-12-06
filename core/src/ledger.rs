//! TVK/1 sections 4, 5, 7, 8, 9: transactions, blocks, emission, membership,
//! useful-work jobs and bilateral channels.
//!
//! Every handler validates completely before mutating, so a failed handler
//! leaves the state untouched (proposers can skip a tx; validators reject the
//! whole block, per section 4 "block with ANY invalid tx invalid").

use crate::codec::{self, h, schema, Value};
use crate::crypto::{Policy, Witness};
use crate::state::*;
use std::collections::HashSet;

pub const FEE: u64 = 1000;
pub const MAX_TXS: usize = 256;
pub const MAX_TX_BYTES: usize = 524_288;
pub const MAX_BLOCK_BYTES: usize = 33_554_432;
pub const MAX_REGISTRATIONS: usize = 16;
pub const EXPIRY_WINDOW: u64 = 1000;
pub const EPOCH: u64 = 20;
pub const UNBOND_DELAY: u64 = 2000;
pub const EVIDENCE_WINDOW: u64 = 2000;
pub const CHANNEL_DISPUTE: u64 = 100;
pub const JOB_WINDOW: u64 = 1000;
pub const MIN_BOND: u64 = 100_000_000;
pub const MAX_VALIDATORS: usize = 32;
pub const BOOTSTRAP_MATCH_CAP: u64 = 10_000_000;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum TxError {
    #[error("schema: {0}")]
    Schema(String),
    #[error("invalid: {0}")]
    Invalid(String),
}

impl From<codec::CodecError> for TxError {
    fn from(e: codec::CodecError) -> Self {
        TxError::Schema(e.to_string())
    }
}

fn bad<T>(m: impl Into<String>) -> Result<T, TxError> {
    Err(TxError::Invalid(m.into()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Register,
    Pay,
    Rotate,
    Bond,
    Unbond,
    Evidence,
    JobOpen,
    JobClaim,
    JobRefund,
    ChannelOpen,
    ChannelClose,
    ChannelChallenge,
    ChannelSettle,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "register" => Kind::Register,
            "pay" => Kind::Pay,
            "rotate" => Kind::Rotate,
            "bond" => Kind::Bond,
            "unbond" => Kind::Unbond,
            "evidence" => Kind::Evidence,
            "job_open" => Kind::JobOpen,
            "job_claim" => Kind::JobClaim,
            "job_refund" => Kind::JobRefund,
            "channel_open" => Kind::ChannelOpen,
            "channel_close" => Kind::ChannelClose,
            "channel_challenge" => Kind::ChannelChallenge,
            "channel_settle" => Kind::ChannelSettle,
            _ => return None,
        })
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Register => "register",
            Kind::Pay => "pay",
            Kind::Rotate => "rotate",
            Kind::Bond => "bond",
            Kind::Unbond => "unbond",
            Kind::Evidence => "evidence",
            Kind::JobOpen => "job_open",
            Kind::JobClaim => "job_claim",
            Kind::JobRefund => "job_refund",
            Kind::ChannelOpen => "channel_open",
            Kind::ChannelClose => "channel_close",
            Kind::ChannelChallenge => "channel_challenge",
            Kind::ChannelSettle => "channel_settle",
        }
    }
}

/// A parsed vote V=[h,r,phase,target,validator_id,witness].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vote {
    pub value: Value,
    pub height: u64,
    pub round: u64,
    pub precommit: bool,
    /// None = nil
    pub target: Option<String>,
    pub validator: String,
    pub witness: Value,
}

impl Vote {
    pub fn parse(v: &Value) -> codec::Result<Vote> {
        let f = v.tuple(6)?;
        let precommit = match f[2].as_str()? {
            "prevote" => false,
            "precommit" => true,
            _ => return schema("vote phase"),
        };
        let target = match f[3].as_str()? {
            "nil" => None,
            t => {
                codec::check_h(t)?;
                Some(t.to_string())
            }
        };
        Witness::parse(&f[5])?;
        Ok(Vote {
            value: v.clone(),
            height: f[0].as_u64()?,
            round: f[1].as_u64()?,
            precommit,
            target,
            validator: f[4].as_id()?.to_string(),
            witness: f[5].clone(),
        })
    }
    pub fn phase(&self) -> &'static str {
        if self.precommit {
            "precommit"
        } else {
            "prevote"
        }
    }
    /// Signed object: first five fields.
    pub fn sign_obj(height: u64, round: u64, precommit: bool, target: Option<&str>, validator: &str) -> Value {
        Value::l(vec![
            Value::u(height),
            Value::u(round),
            Value::s(if precommit { "precommit" } else { "prevote" }),
            Value::s(target.unwrap_or("nil")),
            Value::s(validator),
        ])
    }
    pub fn signed_obj(&self) -> Value {
        Value::l(self.value.as_list().unwrap()[..5].to_vec())
    }
    pub fn verify(&self, chain: &str, policy: &Policy) -> bool {
        policy.verify("vote", chain, &self.signed_obj(), &self.witness)
    }
}

/// Parsed and schema-checked signed transaction T=[U,witness,extra].
#[derive(Clone, Debug)]
pub struct Tx {
    pub value: Value,
    pub u: Value,
    pub txid: String,
    pub kind: Kind,
    pub sender: String,
    pub nonce: u64,
    pub expiry: u64,
    pub policy_version: u64,
    pub fee: u64,
    pub args: Args,
    pub witness: Value,
    pub extra: Value,
    pub size: usize,
}

#[derive(Clone, Debug)]
pub enum Args {
    Register(Policy),
    Pay { recipient: String, amount: u64 },
    Rotate(Policy),
    Bond(u64),
    Unbond,
    Evidence(Box<Vote>, Box<Vote>),
    JobOpen { worker: String, deadline: u64, reward: u64, matching: u64, rows: Vec<(String, u64)> },
    JobClaim { job: String, result: Value },
    JobRefund { job: String },
    ChannelOpen { peer: String, deposit: u64 },
    ChannelClose { id: String, c: ChanState, w: Option<(Value, Value)> },
    ChannelChallenge { id: String, c: ChanState, w: (Value, Value) },
    ChannelSettle { id: String },
}

/// Channel state C=[id,seq,balanceA,balanceB].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanState {
    pub value: Value,
    pub id: String,
    pub seq: u64,
    pub bal_a: u64,
    pub bal_b: u64,
}

impl ChanState {
    pub fn parse(v: &Value) -> codec::Result<ChanState> {
        let f = v.tuple(4)?;
        Ok(ChanState {
            value: v.clone(),
            id: f[0].as_hex(128)?.to_string(),
            seq: f[1].as_u64()?,
            bal_a: f[2].as_u64()?,
            bal_b: f[3].as_u64()?,
        })
    }
    pub fn make(id: &str, seq: u64, a: u64, b: u64) -> Value {
        Value::l(vec![Value::s(id), Value::u(seq), Value::u(a), Value::u(b)])
    }
}

fn parse_joint_witness(v: &Value) -> codec::Result<(Value, Value)> {
    let f = v.tuple(2)?;
    Witness::parse(&f[0])?;
    Witness::parse(&f[1])?;
    Ok((f[0].clone(), f[1].clone()))
}

pub fn txid(chain: &str, u: &Value) -> String {
    h(&Value::l(vec![Value::s("tx"), Value::s(chain), u.clone()]))
}

impl Tx {
    /// Stateless parse: exact schema, arity, sizes. Signatures are checked
    /// during execution against the then-current policy.
    pub fn parse(t: &Value, chain: &str) -> Result<Tx, TxError> {
        let size = codec::encoded_len(t);
        if size > MAX_TX_BYTES {
            return Err(TxError::Schema("transaction too large".into()));
        }
        let tf = t.tuple(3)?;
        let u = &tf[0];
        let uf = u.tuple(8)?;
        uf[0].as_lit("1")?;
        let kind = Kind::parse(uf[1].as_str()?).ok_or_else(|| TxError::Schema("unknown tx type".into()))?;
        let sender = uf[2].as_id()?.to_string();
        let nonce = uf[3].as_u64()?;
        let expiry = uf[4].as_u64()?;
        let policy_version = uf[5].as_u64()?;
        let fee = uf[6].as_u64()?;
        let a = uf[7].as_list()?;
        let witness = tf[1].clone();
        Witness::parse(&witness)?;
        let extra = tf[2].clone();
        let argn = |n: usize| -> Result<(), TxError> {
            if a.len() != n {
                return Err(TxError::Schema(format!("{} expects {n} args", kind.as_str())));
            }
            Ok(())
        };
        let args = match kind {
            Kind::Register => {
                argn(1)?;
                Args::Register(Policy::parse(&a[0])?)
            }
            Kind::Pay => {
                argn(2)?;
                Args::Pay { recipient: a[0].as_id()?.to_string(), amount: a[1].as_u64()? }
            }
            Kind::Rotate => {
                argn(1)?;
                Args::Rotate(Policy::parse(&a[0])?)
            }
            Kind::Bond => {
                argn(1)?;
                Args::Bond(a[0].as_u64()?)
            }
            Kind::Unbond => {
                argn(0)?;
                Args::Unbond
            }
            Kind::Evidence => {
                argn(2)?;
                Args::Evidence(Box::new(Vote::parse(&a[0])?), Box::new(Vote::parse(&a[1])?))
            }
            Kind::JobOpen => {
                argn(5)?;
                Args::JobOpen {
                    worker: a[0].as_id()?.to_string(),
                    deadline: a[1].as_u64()?,
                    reward: a[2].as_u64()?,
                    matching: a[3].as_u64()?,
                    rows: parse_rows(&a[4])?,
                }
            }
            Kind::JobClaim => {
                argn(2)?;
                let r = a[1].tuple(4)?;
                for x in r {
                    x.as_u64()?;
                }
                Args::JobClaim { job: a[0].as_hex(128)?.to_string(), result: a[1].clone() }
            }
            Kind::JobRefund => {
                argn(1)?;
                Args::JobRefund { job: a[0].as_hex(128)?.to_string() }
            }
            Kind::ChannelOpen => {
                argn(2)?;
                Args::ChannelOpen { peer: a[0].as_id()?.to_string(), deposit: a[1].as_u64()? }
            }
            Kind::ChannelClose => {
                argn(3)?;
                let id = a[0].as_hex(128)?.to_string();
                let c = ChanState::parse(&a[1])?;
                let w = if a[2].as_list()?.is_empty() { None } else { Some(parse_joint_witness(&a[2])?) };
                Args::ChannelClose { id, c, w }
            }
            Kind::ChannelChallenge => {
                argn(3)?;
                let id = a[0].as_hex(128)?.to_string();
                let c = ChanState::parse(&a[1])?;
                let w = parse_joint_witness(&a[2])?;
                Args::ChannelChallenge { id, c, w }
            }
            Kind::ChannelSettle => {
                argn(1)?;
                Args::ChannelSettle { id: a[0].as_hex(128)?.to_string() }
            }
        };
        // extra=[] except rotate, where extra is the new-policy witness (tag consent).
        match kind {
            Kind::Rotate => {
                Witness::parse(&extra)?;
            }
            _ => {
                if !extra.as_list()?.is_empty() {
                    return Err(TxError::Schema("extra must be []".into()));
                }
            }
        }
        Ok(Tx {
            value: t.clone(),
            u: u.clone(),
            txid: txid(chain, u),
            kind,
            sender,
            nonce,
            expiry,
            policy_version,
            fee,
            args,
            witness,
            extra,
            size,
        })
    }

    /// Build the unsigned U array.
    #[allow(clippy::too_many_arguments)]
    pub fn unsigned(kind: Kind, sender: &str, nonce: u64, expiry: u64, policy_version: u64, args: Vec<Value>) -> Value {
        let fee = if kind == Kind::Register { 0 } else { FEE };
        Value::l(vec![
            Value::s("1"),
            Value::s(kind.as_str()),
            Value::s(sender),
            Value::u(nonce),
            Value::u(expiry),
            Value::u(policy_version),
            Value::u(fee),
            Value::l(args),
        ])
    }
}

/// Access to historical active validator sets (for evidence). `set_for(h)`
/// returns the set that voted at height h, i.e. the validators of state h-1.
pub trait History {
    fn set_for(&self, height: u64) -> Option<Vec<Validator>>;
}

pub struct NoHistory;
impl History for NoHistory {
    fn set_for(&self, _: u64) -> Option<Vec<Validator>> {
        None
    }
}

pub struct Ctx<'a> {
    pub chain: &'a str,
    /// Height of the block being executed.
    pub height: u64,
    pub hist: &'a dyn History,
}

fn add(a: u64, b: u64) -> Result<u64, TxError> {
    a.checked_add(b).ok_or_else(|| TxError::Invalid("overflow".into()))
}
fn sub(a: u64, b: u64, what: &str) -> Result<u64, TxError> {
    a.checked_sub(b).ok_or_else(|| TxError::Invalid(format!("insufficient {what}")))
}

/// Execute one transaction. On error the state is unchanged.
/// Returns the fee to be credited to the proposer at block end.
pub fn apply_tx(st: &mut State, tx: &Tx, cx: &Ctx) -> Result<u64, TxError> {
    let h = cx.height;
    if tx.expiry < h || tx.expiry > h + EXPIRY_WINDOW {
        return bad("expired or expiry too far");
    }
    if tx.kind == Kind::Register {
        let Args::Register(pol) = &tx.args else { unreachable!() };
        if st.accounts.contains_key(&tx.sender) {
            return bad("account exists");
        }
        if tx.nonce != 0 || tx.policy_version != 0 || tx.fee != 0 {
            return bad("register requires nonce=0, policy_version=0, fee=0");
        }
        if st.accounts.len() >= MAX_ACCOUNTS {
            return bad("account limit");
        }
        if !pol.verify("tx", cx.chain, &tx.u, &tx.witness) {
            return bad("bad registration witness");
        }
        st.accounts.insert(
            tx.sender.clone(),
            Account { id: tx.sender.clone(), liquid: 0, bond: 0, nonce: 0, policy_version: 0, policy: pol.clone(), exit_height: 0 },
        );
        return Ok(0);
    }

    let acct = st.accounts.get(&tx.sender).ok_or_else(|| TxError::Invalid("unknown sender".into()))?;
    if tx.nonce != acct.nonce.checked_add(1).ok_or_else(|| TxError::Invalid("nonce overflow".into()))? {
        return bad("bad nonce");
    }
    if tx.policy_version != acct.policy_version {
        return bad("stale policy version");
    }
    if tx.fee != FEE {
        return bad("fee must be 1000");
    }
    let liquid_after_fee = sub(acct.liquid, FEE, "liquid for fee")?;
    if !acct.policy.verify("tx", cx.chain, &tx.u, &tx.witness) {
        return bad("bad witness");
    }
    let sender = tx.sender.clone();
    // Each arm: validate everything, then mutate.
    match &tx.args {
        Args::Register(_) => unreachable!(),
        Args::Pay { recipient, amount } => {
            if *amount == 0 {
                return bad("zero transfer");
            }
            if *recipient == sender {
                return bad("self payment");
            }
            let r = st.accounts.get(recipient).ok_or_else(|| TxError::Invalid("unknown recipient".into()))?;
            let new_sender = sub(liquid_after_fee, *amount, "liquid")?;
            let new_r = add(r.liquid, *amount)?;
            st.accounts.get_mut(recipient).unwrap().liquid = new_r;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = new_sender;
        }
        Args::Rotate(newp) => {
            let old = &acct.policy;
            if st.validator(&sender).is_some() || acct.bond > 0 || acct.exit_height != 0 {
                return bad("rotate prohibited while active, bonded or exit pending");
            }
            if st.has_open_channel(&sender) {
                return bad("rotate prohibited with open channels");
            }
            let allowed = match (old.0.len(), newp.0.len()) {
                // single -> dual: add a second suite, keeping the existing key.
                (1, 2) => newp.0.contains(&old.0[0]),
                // single -> single: replace one suite with the other.
                (1, 1) => newp.0[0].0 != old.0[0].0,
                // dual -> single forbidden; dual -> dual unspecified (erratum E-04): reject.
                _ => false,
            };
            if !allowed {
                return bad("policy transition not permitted in TVK/1");
            }
            if !newp.verify("consent", cx.chain, &tx.u, &tx.extra) {
                return bad("bad consent witness");
            }
            let pv = add(acct.policy_version, 1)?;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.policy = newp.clone();
            a.policy_version = pv;
        }
        Args::Bond(amount) => {
            if !acct.policy.is_dual() {
                return bad("bond requires dual policy");
            }
            if acct.exit_height != 0 {
                return bad("exit pending");
            }
            if *amount == 0 {
                return bad("zero bond");
            }
            let nl = sub(liquid_after_fee, *amount, "liquid")?;
            let nb = add(acct.bond, *amount)?;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = nl;
            a.bond = nb;
        }
        Args::Unbond => {
            if acct.bond == 0 {
                return bad("nothing bonded");
            }
            if acct.exit_height != 0 {
                return bad("exit already pending");
            }
            let eh = add(h, UNBOND_DELAY)?;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.exit_height = eh;
        }
        Args::Evidence(v1, v2) => {
            if v1.validator != v2.validator || v1.height != v2.height || v1.round != v2.round || v1.precommit != v2.precommit {
                return bad("votes are not from the same validator/height/round/phase");
            }
            if v1.target == v2.target {
                return bad("votes do not conflict");
            }
            let h_old = v1.height;
            if !(h_old < h && h <= h_old + EVIDENCE_WINDOW) {
                return bad("evidence outside window");
            }
            let set = cx.hist.set_for(h_old).ok_or_else(|| TxError::Invalid("historical set unavailable".into()))?;
            let val = set.iter().find(|v| v.id == v1.validator).ok_or_else(|| TxError::Invalid("not an active validator at that height".into()))?;
            if !v1.verify(cx.chain, &val.policy) || !v2.verify(cx.chain, &val.policy) {
                return bad("evidence vote signature invalid");
            }
            // Erratum E-02: offence ID binds the offender's account ID.
            let oid = codec::h(&Value::l(vec![
                Value::s("offence"),
                Value::s(&v1.validator),
                Value::u(h_old),
                Value::u(v1.round),
                Value::s(v1.phase()),
            ]));
            if st.evidence.contains(&oid) {
                return bad("offence already recorded");
            }
            if st.evidence.len() >= MAX_EVIDENCE {
                return bad("evidence limit");
            }
            let off = st.accounts.get(&v1.validator).ok_or_else(|| TxError::Invalid("offender account missing".into()))?;
            let slash = off.bond / 2;
            let new_pool = add(st.pool, slash)?;
            st.evidence.insert(oid);
            st.accounts.get_mut(&v1.validator).unwrap().bond -= slash;
            st.pool = new_pool;
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::JobOpen { worker, deadline, reward, matching, rows } => {
            if *worker == sender || !st.accounts.contains_key(worker) {
                return bad("worker must be an existing distinct account");
            }
            if !(h < *deadline && *deadline <= h + JOB_WINDOW) {
                return bad("bad deadline");
            }
            if *reward == 0 || matching > reward || *matching > st.pool {
                return bad("bad reward/match");
            }
            match st.mode {
                Mode::Stake if *matching != 0 => return bad("match must be 0 in stake mode"),
                Mode::Bootstrap if *matching > BOOTSTRAP_MATCH_CAP => return bad("match exceeds bootstrap cap"),
                _ => {}
            }
            if st.jobs.len() >= MAX_OPEN_JOBS {
                return bad("open job limit");
            }
            let nl = sub(liquid_after_fee, *reward, "liquid")?;
            st.pool -= matching;
            st.jobs.insert(
                tx.txid.clone(),
                Job { id: tx.txid.clone(), sponsor: sender.clone(), worker: worker.clone(), deadline: *deadline, reward: *reward, matching: *matching, rows: rows.clone() },
            );
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::JobClaim { job, result } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?;
            if j.worker != sender {
                return bad("not the designated worker");
            }
            if h > j.deadline {
                return bad("job deadline passed");
            }
            if *result != sum_v1(&j.rows) {
                return bad("incorrect result");
            }
            let nl = add(liquid_after_fee, j.reward + j.matching)?;
            st.jobs.remove(job);
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::JobRefund { job } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?;
            if j.sponsor != sender {
                return bad("not the sponsor");
            }
            if h <= j.deadline {
                return bad("deadline not passed");
            }
            let nl = add(liquid_after_fee, j.reward)?;
            let np = add(st.pool, j.matching)?;
            st.jobs.remove(job);
            st.pool = np;
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::ChannelOpen { peer, deposit } => {
            if *peer == sender {
                return bad("peer must differ");
            }
            let p = st.accounts.get(peer).ok_or_else(|| TxError::Invalid("unknown peer".into()))?;
            if *deposit == 0 {
                return bad("zero deposit");
            }
            if st.channels.len() >= MAX_OPEN_CHANNELS {
                return bad("open channel limit");
            }
            let nl = sub(liquid_after_fee, *deposit, "liquid")?;
            let ch = Channel {
                id: tx.txid.clone(),
                a: sender.clone(),
                b: peer.clone(),
                deposit: *deposit,
                policy_a: acct.policy.clone(),
                policy_b: p.policy.clone(),
                seq: 0,
                bal_a: *deposit,
                bal_b: 0,
                close_height: 0,
            };
            st.channels.insert(tx.txid.clone(), ch);
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::ChannelClose { id, c, w } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_height != 0 {
                return bad("already closing");
            }
            if c.id != *id {
                return bad("state for another channel");
            }
            match w {
                None => {
                    // Initial refund close: C=[id,"0",deposit,"0"], W=[], only A.
                    if sender != ch.a || c.seq != 0 || c.bal_a != ch.deposit || c.bal_b != 0 {
                        return bad("invalid initial refund close");
                    }
                }
                Some((wa, wb)) => {
                    check_joint(ch, c, wa, wb, cx.chain)?;
                }
            }
            let close = add(h, CHANNEL_DISPUTE)?;
            let ch = st.channels.get_mut(id).unwrap();
            ch.seq = c.seq;
            ch.bal_a = c.bal_a;
            ch.bal_b = c.bal_b;
            ch.close_height = close;
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::ChannelChallenge { id, c, w } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_height == 0 {
                return bad("channel not closing");
            }
            if h > ch.close_height {
                return bad("challenge after deadline");
            }
            if c.id != *id {
                return bad("state for another channel");
            }
            if c.seq <= ch.seq {
                return bad("challenge must have higher seq");
            }
            check_joint(ch, c, &w.0, &w.1, cx.chain)?;
            let ch = st.channels.get_mut(id).unwrap();
            ch.seq = c.seq;
            ch.bal_a = c.bal_a;
            ch.bal_b = c.bal_b;
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::ChannelSettle { id } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_height == 0 || h <= ch.close_height {
                return bad("dispute window still open");
            }
            let (a, b, ba, bb) = (ch.a.clone(), ch.b.clone(), ch.bal_a, ch.bal_b);
            // Sender liquid after fee, then credit balances (sender is a or b).
            let mut la = st.accounts[&a].liquid;
            let mut lb = st.accounts[&b].liquid;
            if sender == a {
                la = liquid_after_fee;
            } else {
                lb = liquid_after_fee;
            }
            let la = add(la, ba)?;
            let lb = add(lb, bb)?;
            st.channels.remove(id);
            st.accounts.get_mut(&a).unwrap().liquid = la;
            st.accounts.get_mut(&b).unwrap().liquid = lb;
        }
    }
    st.accounts.get_mut(&sender).unwrap().nonce = tx.nonce;
    Ok(FEE)
}

fn check_joint(ch: &Channel, c: &ChanState, wa: &Value, wb: &Value, chain: &str) -> Result<(), TxError> {
    if c.seq < 1 {
        return bad("joint state requires seq >= 1");
    }
    if (c.bal_a as u128 + c.bal_b as u128) != ch.deposit as u128 {
        return bad("balances must sum to deposit");
    }
    let msg = codec::d("channel", chain, &c.value);
    if !ch.policy_a.verify_bytes(&msg, wa) || !ch.policy_b.verify_bytes(&msg, wb) {
        return bad("bad channel witness");
    }
    Ok(())
}

// ------------------------------------------------------------ issuance ---

/// R(h) = max(10000000, floor(200000000 / 2^floor((h-1)/31536000))), h >= 1.
pub fn reward(height: u64) -> u64 {
    assert!(height >= 1);
    let e = (height - 1) / 31_536_000;
    let base: u64 = 200_000_000;
    let r = if e >= 63 { 0 } else { base >> e };
    r.max(10_000_000)
}

// --------------------------------------------------------------- blocks ---

#[derive(Clone, Debug)]
pub struct Header {
    pub height: u64,
    pub parent: String,
    pub old_root: String,
    pub new_root: String,
    pub tx_root: String,
    pub set_root: String,
    pub proposer: String,
    pub issuance: u64,
}

impl Header {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            Value::s("1"),
            Value::u(self.height),
            Value::s(&self.parent),
            Value::s(&self.old_root),
            Value::s(&self.new_root),
            Value::s(&self.tx_root),
            Value::s(&self.set_root),
            Value::s(&self.proposer),
            Value::u(self.issuance),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Header> {
        let f = v.tuple(9)?;
        f[0].as_lit("1")?;
        Ok(Header {
            height: f[1].as_u64()?,
            parent: f[2].as_hex(128)?.to_string(),
            old_root: f[3].as_hex(128)?.to_string(),
            new_root: f[4].as_hex(128)?.to_string(),
            tx_root: f[5].as_hex(128)?.to_string(),
            set_root: f[6].as_hex(128)?.to_string(),
            proposer: f[7].as_id()?.to_string(),
            issuance: f[8].as_u64()?,
        })
    }
}

#[derive(Clone, Debug)]
pub struct Block {
    pub value: Value,
    pub header: Header,
    pub txs: Vec<Tx>,
    pub id: String,
    pub size: usize,
}

pub fn block_id(b: &Value) -> String {
    h(&Value::l(vec![Value::s("block"), b.clone()]))
}

pub fn tx_root(txs: &Value) -> String {
    h(&Value::l(vec![Value::s("txs"), txs.clone()]))
}

impl Block {
    pub fn parse(v: &Value, chain: &str) -> Result<Block, TxError> {
        let size = codec::encoded_len(v);
        if size > MAX_BLOCK_BYTES {
            return Err(TxError::Schema("block too large".into()));
        }
        let f = v.tuple(2)?;
        let header = Header::parse(&f[0])?;
        let tl = f[1].as_list()?;
        if tl.len() > MAX_TXS {
            return Err(TxError::Schema("too many transactions".into()));
        }
        let txs = tl.iter().map(|t| Tx::parse(t, chain)).collect::<Result<Vec<_>, _>>()?;
        Ok(Block { id: block_id(v), value: v.clone(), header, txs, size })
    }
}

/// Deterministic header proposer / reward recipient: validators[(h-1) mod N].
pub fn scheduled_proposer(prior: &State, height: u64) -> &str {
    let n = prior.validators.len() as u64;
    &prior.validators[((height - 1) % n) as usize].id
}

/// Section 7 membership update at an epoch boundary (after txs).
fn epoch_update(st: &mut State) {
    let mut cands: Vec<(&String, u64)> = st
        .accounts
        .values()
        .filter(|a| a.bond >= MIN_BOND && a.policy.is_dual() && a.exit_height == 0)
        .map(|a| (&a.id, a.bond))
        .collect();
    cands.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.as_bytes().cmp(y.0.as_bytes())));
    cands.truncate(MAX_VALIDATORS);
    let total: u128 = cands.iter().map(|c| c.1 as u128).sum();
    let max: u128 = cands.iter().map(|c| c.1 as u128).max().unwrap_or(0);
    if cands.len() >= 4 && 3 * max < total {
        let mut vs: Vec<Validator> = cands
            .iter()
            .map(|(id, w)| Validator { id: (*id).clone(), weight: *w, policy: st.accounts[*id].policy.clone() })
            .collect();
        vs.sort_by(|a, b| a.id.as_bytes().cmp(b.id.as_bytes()));
        st.validators = vs;
        st.mode = Mode::Stake;
    }
}

/// Release mature exits at an epoch boundary (after membership update).
fn release_exits(st: &mut State, h: u64) {
    let active: HashSet<String> = st.validators.iter().map(|v| v.id.clone()).collect();
    for a in st.accounts.values_mut() {
        if a.exit_height != 0 && h >= a.exit_height && !active.contains(&a.id) {
            a.liquid += a.bond; // bounded: supply is u64
            a.bond = 0;
            a.exit_height = 0;
        }
    }
}

/// End-of-block steps after txs: fees, epoch, exits, mint. Returns issuance.
fn finish_block(st: &mut State, h: u64, proposer: &str, fees: u64) -> Result<u64, TxError> {
    let p = st.accounts.get_mut(proposer).ok_or_else(|| TxError::Invalid("proposer account missing".into()))?;
    p.liquid = add(p.liquid, fees)?;
    if h % EPOCH == 0 {
        epoch_update(st);
        release_exits(st, h);
    }
    let r = reward(h);
    let to_proposer = r * 4 / 5;
    let p = st.accounts.get_mut(proposer).unwrap();
    p.liquid = add(p.liquid, to_proposer)?;
    st.pool = add(st.pool, r - to_proposer)?;
    st.supply = add(st.supply, r)?;
    st.height = h;
    if !st.supply_ok() {
        return Err(TxError::Invalid("CRITICAL: supply invariant violated".into()));
    }
    Ok(r)
}

/// Optional speculative signature check pass used to warm a cache; not
/// needed for correctness.
pub type Prewarm<'a> = Option<&'a (dyn Fn(&State, &[Tx]) + Sync)>;

/// Validate and execute a complete block on top of `prior`. Returns new state.
pub fn apply_block(prior: &State, parent_id: &str, b: &Block, chain: &str, hist: &dyn History) -> Result<State, TxError> {
    let hd = &b.header;
    let hgt = prior.height + 1;
    if hd.height != hgt {
        return bad("wrong height");
    }
    if hd.parent != parent_id {
        return bad("wrong parent");
    }
    if hd.old_root != prior.root() {
        return bad("wrong old_root");
    }
    let txs_v = &b.value.as_list().unwrap()[1];
    if hd.tx_root != tx_root(txs_v) {
        return bad("wrong tx_root");
    }
    if hd.set_root != set_root(&prior.validators) {
        return bad("wrong set_root");
    }
    if hd.proposer != scheduled_proposer(prior, hgt) {
        return bad("wrong proposer (reward recipient)");
    }
    if hd.issuance != reward(hgt) {
        return bad("wrong issuance");
    }
    // Sorted by txid, unique; one tx per sender; registration cap.
    let mut senders = HashSet::new();
    let mut regs = 0;
    for (i, t) in b.txs.iter().enumerate() {
        if i > 0 && b.txs[i - 1].txid.as_bytes() >= t.txid.as_bytes() {
            return bad("transactions not strictly sorted by txid");
        }
        if !senders.insert(t.sender.as_str()) {
            return bad("more than one transaction per sender");
        }
        if t.kind == Kind::Register {
            regs += 1;
        }
    }
    if regs > MAX_REGISTRATIONS {
        return bad("too many registrations");
    }
    let mut st = prior.clone();
    let cx = Ctx { chain, height: hgt, hist };
    let mut fees = 0u64;
    for t in &b.txs {
        fees = add(fees, apply_tx(&mut st, t, &cx).map_err(|e| TxError::Invalid(format!("tx {}: {e}", &t.txid[..16])))?)?;
    }
    finish_block(&mut st, hgt, &hd.proposer, fees)?;
    if st.root() != hd.new_root {
        return bad("wrong new_root");
    }
    Ok(st)
}

/// Build a valid block from candidate transactions (proposer side). Invalid
/// or conflicting candidates are skipped; the result always validates.
pub fn build_block(prior: &State, parent_id: &str, candidates: &[Tx], chain: &str, hist: &dyn History) -> (Block, State) {
    let hgt = prior.height + 1;
    let mut cands: Vec<&Tx> = candidates.iter().collect();
    cands.sort_by(|a, b| a.txid.cmp(&b.txid));
    cands.dedup_by(|a, b| a.txid == b.txid);
    let mut st = prior.clone();
    let cx = Ctx { chain, height: hgt, hist };
    let mut chosen: Vec<&Tx> = Vec::new();
    let mut senders = HashSet::new();
    let mut regs = 0;
    let mut fees = 0u64;
    let mut bytes = 4096usize; // header + framing allowance
    for t in cands {
        if chosen.len() >= MAX_TXS {
            break;
        }
        if senders.contains(&t.sender) {
            continue;
        }
        if t.kind == Kind::Register && regs >= MAX_REGISTRATIONS {
            continue;
        }
        if bytes + t.size + 1 > MAX_BLOCK_BYTES {
            continue;
        }
        if let Ok(fee) = apply_tx(&mut st, t, &cx) {
            fees += fee;
            senders.insert(t.sender.clone());
            if t.kind == Kind::Register {
                regs += 1;
            }
            bytes += t.size + 1;
            chosen.push(t);
        }
    }
    let proposer = scheduled_proposer(prior, hgt).to_string();
    finish_block(&mut st, hgt, &proposer, fees).expect("block finish cannot fail for a valid prefix");
    let txs_v = Value::l(chosen.iter().map(|t| t.value.clone()).collect());
    let header = Header {
        height: hgt,
        parent: parent_id.to_string(),
        old_root: prior.root(),
        new_root: st.root(),
        tx_root: tx_root(&txs_v),
        set_root: set_root(&prior.validators),
        proposer,
        issuance: reward(hgt),
    };
    let bv = Value::l(vec![header.to_value(), txs_v]);
    let size = codec::encoded_len(&bv);
    let block = Block { id: block_id(&bv), value: bv, header, txs: chosen.into_iter().cloned().collect(), size };
    (block, st)
}

// ------------------------------------------------------------- builders ---

/// Sign an unsigned U with `keys` (tag "tx"), producing T=[U,witness,extra].
pub fn sign_tx(keys: &crate::crypto::KeySet, chain: &str, u: Value, extra: Value) -> Result<Value, crate::crypto::CryptoError> {
    let w = keys.sign("tx", chain, &u)?;
    Ok(Value::l(vec![u, w, extra]))
}

/// Build and sign a rotate transaction: old keys sign `tx`, new keys sign `consent`.
pub fn sign_rotate(
    old: &crate::crypto::KeySet,
    new: &crate::crypto::KeySet,
    chain: &str,
    sender: &str,
    nonce: u64,
    expiry: u64,
    policy_version: u64,
) -> Result<Value, crate::crypto::CryptoError> {
    let u = Tx::unsigned(Kind::Rotate, sender, nonce, expiry, policy_version, vec![new.policy().to_value()]);
    let consent = new.sign("consent", chain, &u)?;
    sign_tx(old, chain, u, consent)
}

/// Joint channel witness half: one party signs D("channel", chain, C).
pub fn sign_channel(keys: &crate::crypto::KeySet, chain: &str, c: &Value) -> Result<Value, crate::crypto::CryptoError> {
    keys.sign("channel", chain, c)
}

/// Speculatively verify all tx witnesses of a candidate block in parallel
/// against `prior` policies, warming the verification cache. Purely a
/// performance aid: execution re-checks everything sequentially.
pub fn prewarm(prior: &State, txs: &[Tx], chain: &str, threads: usize) {
    if txs.len() < 4 {
        return;
    }
    let chunk = txs.len().div_ceil(threads.max(1));
    std::thread::scope(|sc| {
        for part in txs.chunks(chunk) {
            sc.spawn(move || {
                for t in part {
                    let pol = match &t.args {
                        Args::Register(p) => Some(p),
                        _ => prior.accounts.get(&t.sender).map(|a| &a.policy),
                    };
                    if let Some(p) = pol {
                        let _ = p.verify("tx", chain, &t.u, &t.witness);
                    }
                }
            });
        }
    });
}
