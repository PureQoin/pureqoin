//! TVK/2 sections T4, T5, T7, T8, T9: transactions, blocks, time-based
//! emission, anchors, membership, useful-work jobs and hash-locked channels.
//!
//! Every handler validates completely before mutating, so a failed handler
//! leaves the state untouched (proposers can skip a tx; validators reject the
//! whole block, per TVK/1 section 4 "block with ANY invalid tx invalid").

use crate::codec::{self, h, schema, Value};
use crate::crypto::{Policy, Suite, Witness};
use crate::state::*;
use std::collections::HashSet;

pub const FEE: u64 = 1000;
pub const MAX_TXS: usize = 4096;
pub const MAX_TX_BYTES: usize = 524_288;
/// `sunset` carries a certificate of dual SLH-DSA signatures (up to 32 signers).
pub const MAX_SUNSET_TX_BYTES: usize = 8_388_608;
pub const MAX_BLOCK_BYTES: usize = 33_554_432;
pub const MAX_REGISTRATIONS: usize = 64;
pub const EXPIRY_WINDOW: u64 = 1000;
pub const EPOCH: u64 = 20;
pub const UNBOND_DELAY: u64 = 2000;
pub const EVIDENCE_WINDOW: u64 = 2000;
pub const JOB_WINDOW_MS: u64 = 86_400_000;
pub const MIN_BOND: u64 = 100_000_000;
pub const MAX_VALIDATORS: usize = 32;
pub const BOOTSTRAP_MATCH_CAP: u64 = 10_000_000;
/// Issuance: at most 60 s worth per block; 1 PQN/s halving yearly; tail 0.05 PQN/s.
pub const MAX_ISSUE_MS: u64 = 60_000;
pub const BASE_RATE: u64 = 100_000;
pub const TAIL_RATE: u64 = 5_000;
pub const ERA_MS: u64 = 31_536_000_000;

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

macro_rules! kinds {
    ($($v:ident => $s:literal),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Kind { $($v),* }
        impl Kind {
            pub fn parse(s: &str) -> Option<Kind> {
                match s { $($s => Some(Kind::$v),)* _ => None }
            }
            pub fn as_str(self) -> &'static str {
                match self { $(Kind::$v => $s),* }
            }
        }
    };
}

kinds! {
    Register => "register",
    Pay => "pay",
    Rotate => "rotate",
    SetRecovery => "set_recovery",
    Recover => "recover",
    ValidatorKeys => "validator_keys",
    Bond => "bond",
    Unbond => "unbond",
    Evidence => "evidence",
    Sunset => "sunset",
    JobOpen => "job_open",
    JobAccept => "job_accept",
    JobClaim => "job_claim",
    JobVerify => "job_verify",
    JobRefund => "job_refund",
    ChannelOpen => "channel_open",
    ChannelClose => "channel_close",
    ChannelChallenge => "channel_challenge",
    ChannelReveal => "channel_reveal",
    ChannelSettle => "channel_settle",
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
    /// Verify under the validator's signing policy (T6) with the sunset rule.
    pub fn verify(&self, chain: &str, val: &Validator, sunset: &[Suite]) -> bool {
        val.signing(sunset).verify_live(sunset, "vote", chain, &self.signed_obj(), &self.witness)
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
    Register(Policy, String),
    Pay { recipient: String, amount: u64 },
    Rotate(Policy),
    /// New commitment; optional reveal of the current recovery policy + witness.
    SetRecovery(String, Option<(Policy, Value)>),
    Recover { rpolicy: Policy, newp: Policy },
    ValidatorKeys(Policy, Policy),
    Bond(u64),
    Unbond,
    Evidence(Box<Vote>, Box<Vote>),
    Sunset(Suite, Vec<(String, Value)>),
    JobOpen { worker: String, deadline: u64, reward: u64, matching: u64, task: Task },
    JobAccept { job: String },
    JobClaim { job: String, result: Value },
    JobVerify { job: String, pass: bool },
    JobRefund { job: String },
    ChannelOpen { peer: String, deposit: u64 },
    ChannelClose { id: String, c: ChanState, w: Option<(Value, Value)> },
    ChannelChallenge { id: String, c: ChanState, w: (Value, Value) },
    ChannelReveal { id: String, preimage: String },
    ChannelSettle { id: String },
}

/// Channel state C=[id,seq,balanceA,balanceB,locks].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChanState {
    pub value: Value,
    pub id: String,
    pub seq: u64,
    pub bal_a: u64,
    pub bal_b: u64,
    pub locks: Vec<Lock>,
}

impl ChanState {
    pub fn parse(v: &Value) -> codec::Result<ChanState> {
        let f = v.tuple(5)?;
        Ok(ChanState {
            value: v.clone(),
            id: f[0].as_hex(128)?.to_string(),
            seq: f[1].as_u64()?,
            bal_a: f[2].as_u64()?,
            bal_b: f[3].as_u64()?,
            locks: parse_locks(&f[4])?,
        })
    }
    pub fn make(id: &str, seq: u64, a: u64, b: u64, locks: &[Lock]) -> Value {
        Value::l(vec![Value::s(id), Value::u(seq), Value::u(a), Value::u(b), locks_value(locks)])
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
        if size > MAX_SUNSET_TX_BYTES {
            return Err(TxError::Schema("transaction too large".into()));
        }
        let tf = t.tuple(3)?;
        let u = &tf[0];
        let uf = u.tuple(8)?;
        uf[0].as_lit("2")?;
        let kind = Kind::parse(uf[1].as_str()?).ok_or_else(|| TxError::Schema("unknown tx type".into()))?;
        if kind != Kind::Sunset && size > MAX_TX_BYTES {
            return Err(TxError::Schema("transaction too large".into()));
        }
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
        let hex128 = |v: &Value| -> Result<String, TxError> { Ok(v.as_hex(128)?.to_string()) };
        let args = match kind {
            Kind::Register => {
                argn(2)?;
                Args::Register(Policy::parse(&a[0])?, parse_h_or_none(&a[1])?)
            }
            Kind::Pay => {
                argn(2)?;
                Args::Pay { recipient: a[0].as_id()?.to_string(), amount: a[1].as_u64()? }
            }
            Kind::Rotate => {
                argn(1)?;
                Args::Rotate(Policy::parse(&a[0])?)
            }
            Kind::SetRecovery => {
                argn(1)?;
                let rc = parse_h_or_none(&a[0])?;
                let ex = extra.as_list()?;
                let reveal = match ex.len() {
                    0 => None,
                    2 => {
                        Witness::parse(&ex[1])?;
                        Some((Policy::parse(&ex[0])?, ex[1].clone()))
                    }
                    _ => return Err(TxError::Schema("set_recovery extra must be [] or [rpolicy,rwitness]".into())),
                };
                Args::SetRecovery(rc, reveal)
            }
            Kind::Recover => {
                argn(2)?;
                Args::Recover { rpolicy: Policy::parse(&a[0])?, newp: Policy::parse(&a[1])? }
            }
            Kind::ValidatorKeys => {
                argn(2)?;
                let (v, an) = parse_vkeys_pair(&a[0], &a[1])?;
                Args::ValidatorKeys(v, an)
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
            Kind::Sunset => {
                argn(2)?;
                let suite = Suite::from_str(a[0].as_str()?)?;
                Args::Sunset(suite, parse_cert_sigs(&a[1])?)
            }
            Kind::JobOpen => {
                argn(5)?;
                Args::JobOpen {
                    worker: a[0].as_id()?.to_string(),
                    deadline: a[1].as_u64()?,
                    reward: a[2].as_u64()?,
                    matching: a[3].as_u64()?,
                    task: Task::parse(&a[4])?,
                }
            }
            Kind::JobAccept => {
                argn(1)?;
                Args::JobAccept { job: hex128(&a[0])? }
            }
            Kind::JobClaim => {
                argn(2)?;
                // Result shape depends on the task; validated at execution.
                if codec::encoded_len(&a[1]) > 65_536 {
                    return Err(TxError::Schema("job result too large".into()));
                }
                Args::JobClaim { job: hex128(&a[0])?, result: a[1].clone() }
            }
            Kind::JobVerify => {
                argn(2)?;
                let pass = match a[1].as_str()? {
                    "pass" => true,
                    "fail" => false,
                    _ => return Err(TxError::Schema("verdict must be pass or fail".into())),
                };
                Args::JobVerify { job: hex128(&a[0])?, pass }
            }
            Kind::JobRefund => {
                argn(1)?;
                Args::JobRefund { job: hex128(&a[0])? }
            }
            Kind::ChannelOpen => {
                argn(2)?;
                Args::ChannelOpen { peer: a[0].as_id()?.to_string(), deposit: a[1].as_u64()? }
            }
            Kind::ChannelClose => {
                argn(3)?;
                let id = hex128(&a[0])?;
                let c = ChanState::parse(&a[1])?;
                let w = if a[2].as_list()?.is_empty() { None } else { Some(parse_joint_witness(&a[2])?) };
                Args::ChannelClose { id, c, w }
            }
            Kind::ChannelChallenge => {
                argn(3)?;
                let id = hex128(&a[0])?;
                let c = ChanState::parse(&a[1])?;
                let w = parse_joint_witness(&a[2])?;
                Args::ChannelChallenge { id, c, w }
            }
            Kind::ChannelReveal => {
                argn(2)?;
                Args::ChannelReveal { id: hex128(&a[0])?, preimage: a[1].as_hex(32)?.to_string() }
            }
            Kind::ChannelSettle => {
                argn(1)?;
                Args::ChannelSettle { id: hex128(&a[0])? }
            }
        };
        match kind {
            Kind::Rotate | Kind::Recover => {
                Witness::parse(&extra)?;
            }
            Kind::ValidatorKeys => {
                let f = extra.tuple(2)?;
                // vote consent: a witness, or [] once the vote suite is sunset (checked at execution).
                if !f[0].as_list()?.is_empty() {
                    Witness::parse(&f[0])?;
                }
                Witness::parse(&f[1])?;
            }
            Kind::SetRecovery => {} // checked above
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
    pub fn unsigned(kind: Kind, sender: &str, nonce: u64, expiry: u64, policy_version: u64, args: Vec<Value>) -> Value {
        let fee = if kind == Kind::Register { 0 } else { FEE };
        Value::l(vec![
            Value::s("2"),
            Value::s(kind.as_str()),
            Value::s(sender),
            Value::u(nonce),
            Value::u(expiry),
            Value::u(policy_version),
            Value::u(fee),
            Value::l(args),
        ])
    }

    /// Policy whose witness authorizes this transaction, given the prior state.
    pub fn authorizing_policy<'a>(&'a self, st: &'a State) -> Option<&'a Policy> {
        match &self.args {
            Args::Register(p, _) => Some(p),
            Args::Recover { rpolicy, .. } => Some(rpolicy),
            _ => st.accounts.get(&self.sender).map(|a| &a.policy),
        }
    }
}

/// Certificate signatures: list sorted by validator ID, unique, of [id, witness].
pub fn parse_cert_sigs(v: &Value) -> codec::Result<Vec<(String, Value)>> {
    let items = v.as_list()?;
    if items.is_empty() || items.len() > MAX_VALIDATORS {
        return schema("certificate must have 1..32 signatures");
    }
    let mut out: Vec<(String, Value)> = Vec::with_capacity(items.len());
    for it in items {
        let f = it.tuple(2)?;
        let id = f[0].as_id()?.to_string();
        Witness::parse(&f[1])?;
        if out.last().is_some_and(|(p, _)| p.as_bytes() >= id.as_bytes()) {
            return schema("certificate signers must be sorted and unique");
        }
        out.push((id, f[1].clone()));
    }
    Ok(out)
}

pub fn cert_sigs_value(sigs: &[(String, Value)]) -> Value {
    Value::l(sigs.iter().map(|(id, w)| Value::l(vec![Value::s(id), w.clone()])).collect())
}

/// Check a quorum certificate of anchor-key signatures over D(tag, chain, obj)
/// against `vals`.
pub fn check_anchor_cert(vals: &[Validator], sunset: &[Suite], chain: &str, tag: &str, obj: &Value, sigs: &[(String, Value)]) -> Result<(), TxError> {
    let msg = codec::d(tag, chain, obj);
    let mut weight: u128 = 0;
    for (id, w) in sigs {
        let Ok(i) = vals.binary_search_by(|v| v.id.as_str().cmp(id)) else {
            return bad("certificate signer is not an active validator");
        };
        let v = &vals[i];
        if !v.anchor.live(sunset) || !v.anchor.verify_bytes(&msg, w) {
            return bad("certificate signature invalid");
        }
        weight += v.weight as u128;
    }
    let total: u128 = vals.iter().map(|v| v.weight as u128).sum();
    if 3 * weight <= 2 * total {
        return bad("certificate lacks quorum weight");
    }
    Ok(())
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
    pub p: &'a ChainParams,
    /// Height and header time of the block being executed.
    pub height: u64,
    pub time: u64,
    pub hist: &'a dyn History,
}

fn add(a: u64, b: u64) -> Result<u64, TxError> {
    a.checked_add(b).ok_or_else(|| TxError::Invalid("overflow".into()))
}
fn sub(a: u64, b: u64, what: &str) -> Result<u64, TxError> {
    a.checked_sub(b).ok_or_else(|| TxError::Invalid(format!("insufficient {what}")))
}

/// Credit `amount` to `id`. Only called with amounts released from escrow
/// already counted in supply (<= u64), so overflow means a broken invariant.
fn credit(st: &mut State, id: &str, amount: u64) {
    let a = st.accounts.get_mut(id).expect("credit target exists");
    a.liquid = a.liquid.checked_add(amount).expect("CRITICAL: supply invariant");
}

/// Execute one transaction. On error the state is unchanged.
/// Returns the fee to be credited to the proposer at block end.
pub fn apply_tx(st: &mut State, tx: &Tx, cx: &Ctx) -> Result<u64, TxError> {
    let h = cx.height;
    let now = cx.time;
    let chain = cx.p.chain.as_str();
    if tx.expiry < h || tx.expiry > h + EXPIRY_WINDOW {
        return bad("expired or expiry too far");
    }
    if let Args::Register(pol, recovery) = &tx.args {
        if st.accounts.contains_key(&tx.sender) {
            return bad("account exists");
        }
        if tx.nonce != 0 || tx.policy_version != 0 || tx.fee != 0 {
            return bad("register requires nonce=0, policy_version=0, fee=0");
        }
        if st.accounts.len() >= MAX_ACCOUNTS {
            return bad("account limit");
        }
        if !pol.verify_live(&st.sunset, "tx", chain, &tx.u, &tx.witness) {
            return bad("bad registration witness");
        }
        st.accounts.insert(tx.sender.clone(), Account::new(&tx.sender, pol.clone(), recovery.clone(), None));
        return Ok(0);
    }

    let acct = st.accounts.get(&tx.sender).ok_or_else(|| TxError::Invalid("unknown sender".into()))?.clone();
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
    // Authorization: the recovery policy for `recover`, otherwise the account policy.
    if let Args::Recover { rpolicy, .. } = &tx.args {
        if !rpolicy.is_hash_only() || acct.recovery == NONE || recovery_commitment(rpolicy) != acct.recovery {
            return bad("recovery policy does not match the account's commitment");
        }
        if !rpolicy.verify_live(&st.sunset, "tx", chain, &tx.u, &tx.witness) {
            return bad("bad recovery witness");
        }
    } else if !acct.policy.verify_live(&st.sunset, "tx", chain, &tx.u, &tx.witness) {
        return bad("bad witness (or policy sunset: use recover)");
    }
    let sender = tx.sender.clone();
    let sunset = st.sunset.clone();
    match &tx.args {
        Args::Register(..) => unreachable!(),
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
            st.accounts.get_mut(&sender).unwrap().liquid = new_sender;
        }
        Args::Rotate(newp) => {
            if st.has_open_channel(&sender) {
                return bad("rotate prohibited with open channels");
            }
            if !newp.verify_live(&sunset, "consent", chain, &tx.u, &tx.extra) {
                return bad("bad consent witness (new policy must be live)");
            }
            let pv = add(acct.policy_version, 1)?;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.policy = newp.clone();
            a.policy_version = pv;
        }
        Args::SetRecovery(rc, reveal) => {
            match (acct.recovery.as_str(), reveal) {
                (NONE, None) => {}
                (NONE, Some(_)) => return bad("no current recovery commitment to reveal"),
                (_, None) => return bad("changing a recovery commitment requires the current recovery key"),
                (cur, Some((rp, rw))) => {
                    if !rp.is_hash_only() || recovery_commitment(rp) != cur {
                        return bad("revealed recovery policy does not match");
                    }
                    if !rp.verify_live(&sunset, "recovery", chain, &tx.u, rw) {
                        return bad("bad recovery witness");
                    }
                }
            }
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.recovery = rc.clone();
        }
        Args::Recover { newp, .. } => {
            if !newp.verify_live(&sunset, "consent", chain, &tx.u, &tx.extra) {
                return bad("bad consent witness (new policy must be live)");
            }
            let pv = add(acct.policy_version, 1)?;
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.policy = newp.clone();
            a.policy_version = pv;
        }
        Args::ValidatorKeys(vp, ap) => {
            if st.validator(&sender).is_some() || acct.bond > 0 || acct.exit_height != 0 {
                return bad("validator_keys prohibited while active, bonded or exit pending");
            }
            let ex = tx.extra.as_list()?;
            let vote_ok = if vp.live(&sunset) { vp.verify_live(&sunset, "consent", chain, &tx.u, &ex[0]) } else { ex[0].as_list()?.is_empty() };
            if !vote_ok || !ap.verify_live(&sunset, "consent", chain, &tx.u, &ex[1]) {
                return bad("bad validator key consent");
            }
            let a = st.accounts.get_mut(&sender).unwrap();
            a.liquid = liquid_after_fee;
            a.vkeys = Some((vp.clone(), ap.clone()));
        }
        Args::Bond(amount) => {
            if acct.vkeys.is_none() {
                return bad("bond requires validator keys (validator_keys)");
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
            if !v1.verify(chain, val, &sunset) || !v2.verify(chain, val, &sunset) {
                return bad("evidence vote signature invalid");
            }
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
        Args::Sunset(suite, sigs) => {
            if sunset.contains(suite) {
                return bad("suite already sunset");
            }
            let mut next = sunset.clone();
            next.push(*suite);
            next.sort();
            if next.contains(&Suite::Sha2_256f) && next.contains(&Suite::Shake256s) {
                return bad("cannot sunset both hash-based suites");
            }
            let obj = Value::l(vec![Value::s(suite.id())]);
            check_anchor_cert(&st.validators, &sunset, chain, "sunset", &obj, sigs)?;
            st.sunset = next;
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::JobOpen { worker, deadline, reward, matching, task } => {
            if *worker == sender || !st.accounts.contains_key(worker) {
                return bad("worker must be an existing distinct account");
            }
            if !(now < *deadline && *deadline <= now + JOB_WINDOW_MS) {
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
            let fee_escrow = match task {
                Task::Infer(i) => {
                    if i.verifier == *worker || i.verifier == sender || !st.accounts.contains_key(&i.verifier) {
                        return bad("verifier must be an existing account distinct from the worker and the sponsor");
                    }
                    i.verify_fee
                }
                _ => 0,
            };
            if st.jobs.len() >= MAX_OPEN_JOBS {
                return bad("open job limit");
            }
            let nl = sub(sub(liquid_after_fee, *reward, "liquid")?, fee_escrow, "liquid")?;
            st.pool -= matching;
            st.jobs.insert(
                tx.txid.clone(),
                Job {
                    id: tx.txid.clone(),
                    sponsor: sender.clone(),
                    worker: worker.clone(),
                    deadline: *deadline,
                    reward: *reward,
                    matching: *matching,
                    task: task.clone(),
                    status: JobStatus::Open,
                    claim: None,
                },
            );
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::JobAccept { job } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?;
            let Some(i) = j.task.infer() else { return bad("only infer-v1 jobs are accepted") };
            if j.worker != sender {
                return bad("not the designated worker");
            }
            if j.status != JobStatus::Open || now > j.deadline {
                return bad("job not open or deadline passed");
            }
            let nl = sub(liquid_after_fee, i.collateral, "liquid for collateral")?;
            st.jobs.get_mut(job).unwrap().status = JobStatus::Accepted;
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::JobClaim { job, result } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?.clone();
            if j.worker != sender {
                return bad("not the designated worker");
            }
            if now > j.deadline {
                return bad("job deadline passed");
            }
            match &j.task {
                Task::Sum(rows) => {
                    if *result != sum_v1(rows) {
                        return bad("incorrect result");
                    }
                }
                Task::Sat(n, clauses) => {
                    let Ok(s) = result.as_str() else { return bad("sat-v1 result must be a hex assignment") };
                    if !sat_check(*n, clauses, s) {
                        return bad("assignment does not satisfy the formula");
                    }
                }
                Task::Infer(i) => {
                    if j.status != JobStatus::Accepted {
                        return bad("infer-v1 job must be accepted before claiming");
                    }
                    let toks = parse_tokens(result, 1, i.max_tokens as usize)?;
                    let jm = st.jobs.get_mut(job).unwrap();
                    jm.status = JobStatus::Claimed;
                    jm.claim = Some((toks, h, 0));
                    let a = st.accounts.get_mut(&sender).unwrap();
                    a.liquid = liquid_after_fee;
                    a.nonce = tx.nonce;
                    return Ok(FEE);
                }
            }
            let nl = add(liquid_after_fee, j.reward + j.matching)?;
            st.jobs.remove(job);
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::JobVerify { job, pass } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?.clone();
            let Some(i) = j.task.infer() else { return bad("not an infer-v1 job") };
            if i.verifier != sender {
                return bad("not the designated verifier");
            }
            let Some((_, _, dl)) = &j.claim else { return bad("job not verifying") };
            if j.status != JobStatus::Verifying || now > *dl {
                return bad("job not verifying or verify deadline passed");
            }
            st.jobs.remove(job);
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
            if *pass {
                credit(st, &j.worker, j.reward + j.matching + i.collateral);
            } else {
                credit(st, &j.sponsor, j.reward + i.collateral);
                st.pool = st.pool.checked_add(j.matching).expect("CRITICAL: supply invariant");
            }
            credit(st, &sender, i.verify_fee);
        }
        Args::JobRefund { job } => {
            let j = st.jobs.get(job).ok_or_else(|| TxError::Invalid("unknown or closed job".into()))?.clone();
            if j.sponsor != sender {
                return bad("not the sponsor");
            }
            if !matches!(j.status, JobStatus::Open | JobStatus::Accepted) || now <= j.deadline {
                return bad("job not refundable (claimed, or deadline not passed)");
            }
            st.jobs.remove(job);
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
            credit(st, &sender, j.reward + j.verify_fee() + j.collateral_held());
            st.pool = st.pool.checked_add(j.matching).expect("CRITICAL: supply invariant");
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
                close_deadline: 0,
                locks: vec![],
                revealed: Default::default(),
            };
            st.channels.insert(tx.txid.clone(), ch);
            st.accounts.get_mut(&sender).unwrap().liquid = nl;
        }
        Args::ChannelClose { id, c, w } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_deadline != 0 {
                return bad("already closing");
            }
            if c.id != *id {
                return bad("state for another channel");
            }
            match w {
                None => {
                    if sender != ch.a || c.seq != 0 || c.bal_a != ch.deposit || c.bal_b != 0 || !c.locks.is_empty() {
                        return bad("invalid initial refund close");
                    }
                }
                Some((wa, wb)) => check_joint(ch, c, wa, wb, chain, &sunset)?,
            }
            let dl = add(now, cx.p.dispute_ms)?;
            let ch = st.channels.get_mut(id).unwrap();
            ch.seq = c.seq;
            ch.bal_a = c.bal_a;
            ch.bal_b = c.bal_b;
            ch.locks = c.locks.clone();
            ch.close_deadline = dl;
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::ChannelChallenge { id, c, w } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_deadline == 0 {
                return bad("channel not closing");
            }
            if now > ch.close_deadline {
                return bad("challenge after deadline");
            }
            if c.id != *id {
                return bad("state for another channel");
            }
            if c.seq <= ch.seq {
                return bad("challenge must have higher seq");
            }
            check_joint(ch, c, &w.0, &w.1, chain, &sunset)?;
            let ch = st.channels.get_mut(id).unwrap();
            ch.seq = c.seq;
            ch.bal_a = c.bal_a;
            ch.bal_b = c.bal_b;
            ch.locks = c.locks.clone();
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::ChannelReveal { id, preimage } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?;
            if ch.close_deadline == 0 {
                return bad("channel not closing");
            }
            let hh = lock_hash(preimage);
            let lk = ch.locks.iter().find(|l| l.hash == hh).ok_or_else(|| TxError::Invalid("no lock with this hash".into()))?;
            if ch.revealed.contains(&hh) {
                return bad("already revealed");
            }
            if now > lk.expiry {
                return bad("lock expired");
            }
            st.channels.get_mut(id).unwrap().revealed.insert(hh);
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
        }
        Args::ChannelSettle { id } => {
            let ch = st.channels.get(id).ok_or_else(|| TxError::Invalid("unknown channel".into()))?.clone();
            if sender != ch.a && sender != ch.b {
                return bad("not a channel party");
            }
            if ch.close_deadline == 0 || now <= ch.close_deadline {
                return bad("dispute window still open");
            }
            if ch.locks.iter().any(|l| !ch.revealed.contains(&l.hash) && now <= l.expiry) {
                return bad("an unrevealed lock has not expired yet (its receiver may still reveal)");
            }
            let (mut pa, mut pb) = (ch.bal_a, ch.bal_b);
            for l in &ch.locks {
                let to_receiver = ch.revealed.contains(&l.hash);
                // ab: A pays B on reveal; otherwise it returns to A.
                if l.ab == to_receiver {
                    pb += l.amount;
                } else {
                    pa += l.amount;
                }
            }
            st.channels.remove(id);
            st.accounts.get_mut(&sender).unwrap().liquid = liquid_after_fee;
            credit(st, &ch.a, pa);
            credit(st, &ch.b, pb);
        }
    }
    st.accounts.get_mut(&sender).unwrap().nonce = tx.nonce;
    Ok(FEE)
}

fn check_joint(ch: &Channel, c: &ChanState, wa: &Value, wb: &Value, chain: &str, sunset: &[Suite]) -> Result<(), TxError> {
    if c.seq < 1 {
        return bad("joint state requires seq >= 1");
    }
    let locked: u128 = c.locks.iter().map(|l| l.amount as u128).sum();
    if c.bal_a as u128 + c.bal_b as u128 + locked != ch.deposit as u128 {
        return bad("balances plus locks must sum to deposit");
    }
    let msg = codec::d("channel", chain, &c.value);
    if !ch.policy_a.live(sunset) || !ch.policy_b.live(sunset) || !ch.policy_a.verify_bytes(&msg, wa) || !ch.policy_b.verify_bytes(&msg, wb) {
        return bad("bad channel witness");
    }
    Ok(())
}

// ------------------------------------------------------------ issuance ---

/// R = min(dt, 60000) ms x rate; rate = max(5000, 100000 >> era) atoms/ms.
pub fn issuance(p: &ChainParams, prior_time: u64, time: u64) -> u64 {
    let dt = time.saturating_sub(prior_time).min(MAX_ISSUE_MS);
    let era = prior_time.saturating_sub(p.genesis_time) / ERA_MS;
    let rate = if era >= 63 { 0 } else { BASE_RATE >> era }.max(TAIL_RATE);
    dt * rate
}

// --------------------------------------------------------------- blocks ---

#[derive(Clone, Debug)]
pub struct Header {
    pub height: u64,
    pub time: u64,
    pub parent: String,
    pub old_root: String,
    pub new_root: String,
    pub tx_root: String,
    pub set_root: String,
    pub proposer: String,
    pub issuance: u64,
    pub anchor_root: String,
}

impl Header {
    pub fn to_value(&self) -> Value {
        Value::l(vec![
            Value::s("2"),
            Value::u(self.height),
            Value::u(self.time),
            Value::s(&self.parent),
            Value::s(&self.old_root),
            Value::s(&self.new_root),
            Value::s(&self.tx_root),
            Value::s(&self.set_root),
            Value::s(&self.proposer),
            Value::u(self.issuance),
            Value::s(&self.anchor_root),
        ])
    }
    pub fn parse(v: &Value) -> codec::Result<Header> {
        let f = v.tuple(11)?;
        f[0].as_lit("2")?;
        Ok(Header {
            height: f[1].as_u64()?,
            time: f[2].as_u64()?,
            parent: f[3].as_hex(128)?.to_string(),
            old_root: f[4].as_hex(128)?.to_string(),
            new_root: f[5].as_hex(128)?.to_string(),
            tx_root: f[6].as_hex(128)?.to_string(),
            set_root: f[7].as_hex(128)?.to_string(),
            proposer: f[8].as_id()?.to_string(),
            issuance: f[9].as_u64()?,
            anchor_root: f[10].as_hex(128)?.to_string(),
        })
    }
}

/// anchor_cert = [target_height, target_id, sigs].
#[derive(Clone, Debug)]
pub struct AnchorCert {
    pub height: u64,
    pub id: String,
    pub sigs: Vec<(String, Value)>,
}

impl AnchorCert {
    pub fn parse(v: &Value) -> codec::Result<Option<AnchorCert>> {
        let l = v.as_list()?;
        if l.is_empty() {
            return Ok(None);
        }
        let f = v.tuple(3)?;
        Ok(Some(AnchorCert { height: f[0].as_u64()?, id: f[1].as_hex(128)?.to_string(), sigs: parse_cert_sigs(&f[2])? }))
    }
    pub fn to_value(c: Option<&AnchorCert>) -> Value {
        match c {
            None => Value::empty(),
            Some(c) => Value::l(vec![Value::u(c.height), Value::s(&c.id), cert_sigs_value(&c.sigs)]),
        }
    }
    /// The object anchor keys sign: [target_height, target_id].
    pub fn signed_obj(height: u64, id: &str) -> Value {
        Value::l(vec![Value::u(height), Value::s(id)])
    }
}

pub fn anchor_root(cert: &Value) -> String {
    h(&Value::l(vec![Value::s("anchor"), cert.clone()]))
}

#[derive(Clone, Debug)]
pub struct Block {
    pub value: Value,
    pub header: Header,
    pub txs: Vec<Tx>,
    pub cert: Option<AnchorCert>,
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
        let f = v.tuple(3)?;
        let header = Header::parse(&f[0])?;
        let tl = f[1].as_list()?;
        if tl.len() > MAX_TXS {
            return Err(TxError::Schema("too many transactions".into()));
        }
        let txs = tl.iter().map(|t| Tx::parse(t, chain)).collect::<Result<Vec<_>, _>>()?;
        let cert = AnchorCert::parse(&f[2])?;
        Ok(Block { id: block_id(v), value: v.clone(), header, txs, cert, size })
    }
    pub fn cert_value(&self) -> &Value {
        &self.value.as_list().unwrap()[2]
    }
}

/// Deterministic header proposer / reward recipient: validators[(h-1) mod N].
pub fn scheduled_proposer(prior: &State, height: u64) -> &str {
    let n = prior.validators.len() as u64;
    &prior.validators[((height - 1) % n) as usize].id
}

/// T7 membership update at an epoch boundary (after txs).
fn epoch_update(st: &mut State) {
    let sunset = st.sunset.clone();
    let mut cands: Vec<(&String, u64)> = st
        .accounts
        .values()
        .filter(|a| {
            a.bond >= MIN_BOND
                && a.exit_height == 0
                && a.policy.live(&sunset)
                && a.vkeys.as_ref().is_some_and(|(_, an)| an.live(&sunset))
        })
        .map(|a| (&a.id, a.bond))
        .collect();
    cands.sort_by(|x, y| y.1.cmp(&x.1).then(x.0.as_bytes().cmp(y.0.as_bytes())));
    cands.truncate(MAX_VALIDATORS);
    let total: u128 = cands.iter().map(|c| c.1 as u128).sum();
    let max: u128 = cands.iter().map(|c| c.1 as u128).max().unwrap_or(0);
    if cands.len() >= 4 && 3 * max < total {
        let mut vs: Vec<Validator> = cands
            .iter()
            .map(|(id, w)| {
                let (v, a) = st.accounts[*id].vkeys.clone().unwrap();
                Validator { id: (*id).clone(), weight: *w, vote: v, anchor: a }
            })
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

/// T8 job time rules for block h (after transactions), in job ID order.
fn job_time_rules(st: &mut State, h: u64, time: u64, parent: &str, p: &ChainParams) {
    let ids: Vec<String> = st.jobs.keys().cloned().collect();
    for id in ids {
        let j = st.jobs[&id].clone();
        let Some(i) = j.task.infer() else { continue };
        let pay_worker = match (j.status, &j.claim) {
            (JobStatus::Claimed, Some((res, ch, _))) if *ch + 1 == h => {
                let c = h_check(parent, &id);
                if c >= i.check_ppm {
                    true
                } else {
                    let jm = st.jobs.get_mut(&id).unwrap();
                    jm.status = JobStatus::Verifying;
                    jm.claim = Some((res.clone(), *ch, time + p.verify_ms));
                    false
                }
            }
            (JobStatus::Verifying, Some((_, _, dl))) => time > *dl,
            _ => false,
        };
        if pay_worker {
            st.jobs.remove(&id);
            credit(st, &j.worker, j.reward + j.matching + i.collateral);
            credit(st, &j.sponsor, i.verify_fee);
        }
    }
}

/// check = first 16 hex chars of H(["check", seed, jobid]) as an integer, mod 1000000.
pub fn h_check(seed: &str, job: &str) -> u64 {
    let x = h(&Value::l(vec![Value::s("check"), Value::s(seed), Value::s(job)]));
    u64::from_str_radix(&x[..16], 16).unwrap() % 1_000_000
}

/// End-of-block steps after txs. Returns issuance.
#[allow(clippy::too_many_arguments)]
fn finish_block(st: &mut State, prior: &State, hd_time: u64, h: u64, parent: &str, proposer: &str, fees: u64, cert: Option<&AnchorCert>, p: &ChainParams) -> Result<u64, TxError> {
    let pa = st.accounts.get_mut(proposer).ok_or_else(|| TxError::Invalid("proposer account missing".into()))?;
    pa.liquid = add(pa.liquid, fees)?;
    if h % EPOCH == 0 {
        epoch_update(st);
        release_exits(st, h);
    }
    job_time_rules(st, h, hd_time, parent, p);
    if let Some(c) = cert {
        st.anchor.last_height = c.height;
        st.anchor.last_id = c.id.clone();
        st.anchor.pending = None;
    }
    if h >= 2 && hd_time / p.anchor_ms > prior.time / p.anchor_ms {
        st.anchor.pending = Some((h - 1, parent.to_string()));
    }
    let r = issuance(p, prior.time, hd_time);
    let to_proposer = r / 5 * 4 + (r % 5) * 4 / 5;
    let pa = st.accounts.get_mut(proposer).unwrap();
    pa.liquid = add(pa.liquid, to_proposer)?;
    st.pool = add(st.pool, r - to_proposer)?;
    st.supply = add(st.supply, r)?;
    st.height = h;
    st.time = hd_time;
    if !st.supply_ok() {
        return Err(TxError::Invalid("CRITICAL: supply invariant violated".into()));
    }
    Ok(r)
}

fn check_cert(prior: &State, cert: Option<&AnchorCert>, chain: &str) -> Result<(), TxError> {
    let Some(c) = cert else { return Ok(()) };
    match &prior.anchor.pending {
        Some((th, tid)) if *th == c.height && *tid == c.id => {}
        _ => return bad("anchor certificate is not for the pending target"),
    }
    check_anchor_cert(&prior.validators, &prior.sunset, chain, "anchor", &AnchorCert::signed_obj(c.height, &c.id), &c.sigs)
}

/// Optional speculative signature check pass used to warm a cache; not
/// needed for correctness.
pub type Prewarm<'a> = Option<&'a (dyn Fn(&State, &[Tx]) + Sync)>;

/// Validate and execute a complete block on top of `prior`. Returns new state.
pub fn apply_block(prior: &State, parent_id: &str, b: &Block, p: &ChainParams, hist: &dyn History) -> Result<State, TxError> {
    let hd = &b.header;
    let hgt = prior.height + 1;
    let chain = p.chain.as_str();
    if hd.height != hgt {
        return bad("wrong height");
    }
    if hd.parent != parent_id {
        return bad("wrong parent");
    }
    if hd.time <= prior.time {
        return bad("block time must exceed the prior block time");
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
    if hd.anchor_root != anchor_root(b.cert_value()) {
        return bad("wrong anchor_root");
    }
    check_cert(prior, b.cert.as_ref(), chain)?;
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
    let cx = Ctx { p, height: hgt, time: hd.time, hist };
    let mut fees = 0u64;
    for t in &b.txs {
        fees = add(fees, apply_tx(&mut st, t, &cx).map_err(|e| TxError::Invalid(format!("tx {}: {e}", &t.txid[..16])))?)?;
    }
    let r = finish_block(&mut st, prior, hd.time, hgt, &hd.parent, &hd.proposer, fees, b.cert.as_ref(), p)?;
    if hd.issuance != r {
        return bad("wrong issuance");
    }
    if st.root() != hd.new_root {
        return bad("wrong new_root");
    }
    Ok(st)
}

/// Build a valid block from candidate transactions (proposer side). Invalid
/// or conflicting candidates are skipped; an invalid certificate is dropped;
/// the result always validates.
#[allow(clippy::too_many_arguments)]
pub fn build_block(prior: &State, parent_id: &str, candidates: &[Tx], p: &ChainParams, hist: &dyn History, time: u64, cert: Option<AnchorCert>) -> (Block, State) {
    let hgt = prior.height + 1;
    let time = time.max(prior.time + 1);
    let cert = cert.filter(|c| check_cert(prior, Some(c), &p.chain).is_ok());
    let mut cands: Vec<&Tx> = candidates.iter().collect();
    cands.sort_by(|a, b| a.txid.cmp(&b.txid));
    cands.dedup_by(|a, b| a.txid == b.txid);
    let mut st = prior.clone();
    let cx = Ctx { p, height: hgt, time, hist };
    let mut chosen: Vec<&Tx> = Vec::new();
    let mut senders = HashSet::new();
    let mut regs = 0;
    let mut fees = 0u64;
    let cert_v = AnchorCert::to_value(cert.as_ref());
    let mut bytes = 4096 + codec::encoded_len(&cert_v);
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
    let r = finish_block(&mut st, prior, time, hgt, parent_id, &proposer, fees, cert.as_ref(), p).expect("block finish cannot fail for a valid prefix");
    let txs_v = Value::l(chosen.iter().map(|t| t.value.clone()).collect());
    let header = Header {
        height: hgt,
        time,
        parent: parent_id.to_string(),
        old_root: prior.root(),
        new_root: st.root(),
        tx_root: tx_root(&txs_v),
        set_root: set_root(&prior.validators),
        proposer,
        issuance: r,
        anchor_root: anchor_root(&cert_v),
    };
    let bv = Value::l(vec![header.to_value(), txs_v, cert_v]);
    let size = codec::encoded_len(&bv);
    let block = Block { id: block_id(&bv), value: bv, header, txs: chosen.into_iter().cloned().collect(), cert, size };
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

/// Build and sign a recover transaction: the recovery keys sign `tx`, the new
/// keys sign `consent`.
pub fn sign_recover(
    recovery: &crate::crypto::KeySet,
    new: &crate::crypto::KeySet,
    chain: &str,
    sender: &str,
    nonce: u64,
    expiry: u64,
    policy_version: u64,
) -> Result<Value, crate::crypto::CryptoError> {
    let u = Tx::unsigned(Kind::Recover, sender, nonce, expiry, policy_version, vec![recovery.policy().to_value(), new.policy().to_value()]);
    let consent = new.sign("consent", chain, &u)?;
    sign_tx(recovery, chain, u, consent)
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
                    if let Some(p) = t.authorizing_policy(prior) {
                        let _ = p.verify("tx", chain, &t.u, &t.witness);
                    }
                }
            });
        }
    });
}
