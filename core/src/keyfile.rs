//! Local key files (implementation-defined, never part of consensus).
//!
//! `identity.pub` = E([account_id, policy, vkeys]) + "\n" (public, shareable);
//!                  vkeys = [] or [vote_policy, anchor_policy].
//! `secret.key`   = E(["pqn-secret-v2", account_id, account_keys, vote_keys, anchor_keys]) + "\n"
//!                  where each key list is [[suite, secret_hex], ...] (vote/anchor may be []),
//!                  written with mode 0600. Secrets never leave the local machine.
//! A recovery key file has the same layout with only account_keys (the
//! hash-based recovery keys) and is meant to be kept offline.

use crate::codec::{self, Value};
use crate::crypto::{KeySet, Policy, SecretKey, Suite};
use std::path::Path;

pub struct Identity {
    pub id: String,
    /// Keys of the account policy (transaction signing).
    pub keys: KeySet,
    /// Validator consensus keys (ML-DSA-87), if any.
    pub vote: Option<KeySet>,
    /// Validator anchor keys (SLH-DSA dual), if any.
    pub anchor: Option<KeySet>,
}

fn keys_value(k: &KeySet) -> Value {
    Value::l(k.0.iter().map(|k| Value::l(vec![Value::s(k.suite.id()), Value::s(hex::encode(k.raw()))])).collect())
}

fn keys_from_value(v: &Value) -> Result<Option<KeySet>, String> {
    let l = v.as_list().map_err(|e| e.to_string())?;
    if l.is_empty() {
        return Ok(None);
    }
    let mut keys = Vec::new();
    for k in l {
        let kf = k.tuple(2).map_err(|e| e.to_string())?;
        let suite = Suite::from_str(kf[0].as_str().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let raw = hex::decode(kf[1].as_hex(suite.secret_len()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        keys.push(SecretKey::from_raw(suite, &raw).map_err(|e| e.to_string())?);
    }
    keys.sort_by_key(|k| k.suite);
    Ok(Some(KeySet(keys)))
}

impl Identity {
    /// A plain account with the given suites (e.g. [3] for everyday use).
    pub fn generate(suites: &[Suite]) -> Result<Identity, String> {
        Ok(Identity { id: crate::crypto::random_id(), keys: KeySet::generate(suites).map_err(|e| e.to_string())?, vote: None, anchor: None })
    }
    /// A validator identity: vote key ML-DSA-87, anchor keys SLH-DSA 1+2. The
    /// account policy reuses the anchor keys (genesis convention, T3).
    pub fn generate_validator() -> Result<Identity, String> {
        let e = |x: crate::crypto::CryptoError| x.to_string();
        let anchor = KeySet::generate(&[Suite::Sha2_256f, Suite::Shake256s]).map_err(e)?;
        let account = KeySet(anchor.0.iter().map(|k| SecretKey::from_raw(k.suite, k.raw()).unwrap()).collect());
        let vote = KeySet::generate(&[Suite::MlDsa87]).map_err(e)?;
        Ok(Identity { id: crate::crypto::random_id(), keys: account, vote: Some(vote), anchor: Some(anchor) })
    }
    pub fn policy(&self) -> Policy {
        self.keys.policy()
    }
    pub fn vkeys_value(&self) -> Value {
        match (&self.vote, &self.anchor) {
            (Some(v), Some(a)) => Value::l(vec![v.policy().to_value(), a.policy().to_value()]),
            _ => Value::empty(),
        }
    }
    pub fn public_value(&self) -> Value {
        Value::l(vec![Value::s(&self.id), self.policy().to_value(), self.vkeys_value()])
    }
    pub fn secret_value(&self) -> Value {
        let opt = |k: &Option<KeySet>| k.as_ref().map(keys_value).unwrap_or_else(Value::empty);
        Value::l(vec![Value::s("pqn-secret-v2"), Value::s(&self.id), keys_value(&self.keys), opt(&self.vote), opt(&self.anchor)])
    }
    pub fn from_secret_value(v: &Value) -> Result<Identity, String> {
        let f = v.tuple(5).map_err(|e| e.to_string())?;
        f[0].as_lit("pqn-secret-v2").map_err(|e| e.to_string())?;
        let id = f[1].as_id().map_err(|e| e.to_string())?.to_string();
        let keys = keys_from_value(&f[2])?.ok_or("account keys missing")?;
        Ok(Identity { id, keys, vote: keys_from_value(&f[3])?, anchor: keys_from_value(&f[4])? })
    }
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        write_line(&dir.join("identity.pub"), &self.public_value(), false)?;
        write_line(&dir.join("secret.key"), &self.secret_value(), true)
    }
    pub fn load(dir: &Path) -> Result<Identity, String> {
        let b = std::fs::read(dir.join("secret.key")).map_err(|e| format!("{}: {e}", dir.join("secret.key").display()))?;
        Self::from_secret_value(&codec::decode(b.strip_suffix(b"\n").unwrap_or(&b)).map_err(|e| e.to_string())?)
    }
}

/// identity.pub: (id, policy, vkeys).
pub fn read_public(path: &Path) -> Result<(String, Policy, Option<(Policy, Policy)>), String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v = codec::decode(b.strip_suffix(b"\n").unwrap_or(&b)).map_err(|e| e.to_string())?;
    let f = v.tuple(3).map_err(|e| e.to_string())?;
    let vk = f[2].as_list().map_err(|e| e.to_string())?;
    let vkeys = match vk.len() {
        0 => None,
        2 => Some(crate::state::parse_vkeys_pair(&vk[0], &vk[1]).map_err(|e| e.to_string())?),
        _ => return Err("bad vkeys".into()),
    };
    Ok((f[0].as_id().map_err(|e| e.to_string())?.to_string(), Policy::parse(&f[1]).map_err(|e| e.to_string())?, vkeys))
}

pub fn write_line(path: &Path, v: &Value, secret: bool) -> Result<(), String> {
    let mut b = codec::encode(v);
    b.push(b'\n');
    #[cfg(unix)]
    if secret {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
        f.write_all(&b).map_err(|e| e.to_string())?;
        return f.sync_all().map_err(|e| e.to_string());
    }
    let _ = secret;
    std::fs::write(path, b).map_err(|e| e.to_string())
}
