//! Local key files (implementation-defined, never part of consensus).
//!
//! `identity.pub` = E([account_id, policy]) + "\n" (public, shareable).
//! `secret.key`   = E(["pqn-secret-v1", account_id, [[suite, sk_hex], ...]]) + "\n",
//!                  written with mode 0600. Secrets never leave the local machine.

use crate::codec::{self, Value};
use crate::crypto::{KeySet, Policy, SecretKey, Suite};
use std::path::Path;

pub struct Identity {
    pub id: String,
    pub keys: KeySet,
}

impl Identity {
    pub fn generate(suites: &[Suite]) -> Result<Identity, String> {
        Ok(Identity { id: crate::crypto::random_id(), keys: KeySet::generate(suites).map_err(|e| e.to_string())? })
    }
    pub fn policy(&self) -> Policy {
        self.keys.policy()
    }
    pub fn public_value(&self) -> Value {
        Value::l(vec![Value::s(&self.id), self.policy().to_value()])
    }
    pub fn secret_value(&self) -> Value {
        Value::l(vec![
            Value::s("pqn-secret-v1"),
            Value::s(&self.id),
            Value::l(self.keys.0.iter().map(|k| Value::l(vec![Value::s(k.suite.id()), Value::s(hex::encode(k.raw()))])).collect()),
        ])
    }
    pub fn from_secret_value(v: &Value) -> Result<Identity, String> {
        let f = v.tuple(3).map_err(|e| e.to_string())?;
        f[0].as_lit("pqn-secret-v1").map_err(|e| e.to_string())?;
        let id = f[1].as_id().map_err(|e| e.to_string())?.to_string();
        let mut keys = Vec::new();
        for k in f[2].as_list().map_err(|e| e.to_string())? {
            let kf = k.tuple(2).map_err(|e| e.to_string())?;
            let suite = Suite::from_str(kf[0].as_str().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            let raw = hex::decode(kf[1].as_hex(128).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
            keys.push(SecretKey::from_raw(suite, &raw).map_err(|e| e.to_string())?);
        }
        keys.sort_by_key(|k| k.suite);
        Ok(Identity { id, keys: KeySet(keys) })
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

pub fn read_public(path: &Path) -> Result<(String, Policy), String> {
    let b = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v = codec::decode(b.strip_suffix(b"\n").unwrap_or(&b)).map_err(|e| e.to_string())?;
    let f = v.tuple(2).map_err(|e| e.to_string())?;
    Ok((f[0].as_id().map_err(|e| e.to_string())?.to_string(), Policy::parse(&f[1]).map_err(|e| e.to_string())?))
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
