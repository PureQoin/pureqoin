//! TVK/2 section T2: cryptographic registry.
//!
//! Hash family: suite "1" = FIPS 205 pure SLH-DSA-SHA2-256f, "2" = pure
//! SLH-DSA-SHAKE-256s (raw 64-byte public keys). Lattice family: "3"/"4"/"5" =
//! FIPS 204 pure ML-DSA-44/65/87. Empty context everywhere. The primitives are
//! provided by the system OpenSSL (>= 3.5) default provider through a minimal
//! hand-written FFI binding; nothing here implements any part of SLH-DSA or
//! ML-DSA. Only the five algorithm names below are ever passed to OpenSSL (see
//! `alg_name`), so no other algorithm in libcrypto is reachable from consensus.

use crate::codec::{self, schema, Value};
use std::ffi::{c_char, c_int, c_uint, c_void, CStr};
use std::ptr;

/// SLH-DSA raw public key length (both hash-family suites).
pub const SLH_PK_LEN: usize = 64;
/// SLH-DSA raw secret key length (SK.seed || SK.prf || PK.seed || PK.root).
pub const SLH_SK_LEN: usize = 128;
/// ML-DSA key-generation seed length (FIPS 204 xi).
pub const MLDSA_SEED_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Suite {
    Sha2_256f = 1,
    Shake256s = 2,
    MlDsa44 = 3,
    MlDsa65 = 4,
    MlDsa87 = 5,
}

pub const ALL_SUITES: [Suite; 5] = [Suite::Sha2_256f, Suite::Shake256s, Suite::MlDsa44, Suite::MlDsa65, Suite::MlDsa87];

impl Suite {
    pub fn from_str(s: &str) -> codec::Result<Suite> {
        match s {
            "1" => Ok(Suite::Sha2_256f),
            "2" => Ok(Suite::Shake256s),
            "3" => Ok(Suite::MlDsa44),
            "4" => Ok(Suite::MlDsa65),
            "5" => Ok(Suite::MlDsa87),
            _ => schema(format!("unknown or unavailable suite {s:?}")),
        }
    }
    pub fn id(self) -> &'static str {
        match self {
            Suite::Sha2_256f => "1",
            Suite::Shake256s => "2",
            Suite::MlDsa44 => "3",
            Suite::MlDsa65 => "4",
            Suite::MlDsa87 => "5",
        }
    }
    /// Hash-based (SLH-DSA) family; otherwise lattice (ML-DSA).
    pub fn is_hash(self) -> bool {
        matches!(self, Suite::Sha2_256f | Suite::Shake256s)
    }
    pub fn pk_len(self) -> usize {
        match self {
            Suite::Sha2_256f | Suite::Shake256s => SLH_PK_LEN,
            Suite::MlDsa44 => 1312,
            Suite::MlDsa65 => 1952,
            Suite::MlDsa87 => 2592,
        }
    }
    pub fn sig_len(self) -> usize {
        match self {
            Suite::Sha2_256f => 49856,
            Suite::Shake256s => 29792,
            Suite::MlDsa44 => 2420,
            Suite::MlDsa65 => 3309,
            Suite::MlDsa87 => 4627,
        }
    }
    /// Length of the secret material kept in key files: the raw SLH-DSA secret
    /// key, or the 32-byte ML-DSA key-generation seed.
    pub fn secret_len(self) -> usize {
        if self.is_hash() {
            SLH_SK_LEN
        } else {
            MLDSA_SEED_LEN
        }
    }
    fn alg_name(self) -> &'static CStr {
        match self {
            Suite::Sha2_256f => c"SLH-DSA-SHA2-256f",
            Suite::Shake256s => c"SLH-DSA-SHAKE-256s",
            Suite::MlDsa44 => c"ML-DSA-44",
            Suite::MlDsa65 => c"ML-DSA-65",
            Suite::MlDsa87 => c"ML-DSA-87",
        }
    }
    pub fn display(self) -> &'static str {
        self.alg_name().to_str().unwrap()
    }
}

// ---------------------------------------------------------------- FFI ----

#[repr(C)]
#[derive(Clone, Copy)]
struct OsslParam {
    key: *const c_char,
    data_type: c_uint,
    data: *mut c_void,
    data_size: usize,
    return_size: usize,
}

#[allow(non_camel_case_types)]
type EVP_PKEY = c_void;
#[allow(non_camel_case_types)]
type EVP_PKEY_CTX = c_void;
#[allow(non_camel_case_types)]
type EVP_SIGNATURE = c_void;

extern "C" {
    fn OpenSSL_version_num() -> std::ffi::c_ulong;
    fn OpenSSL_version(t: c_int) -> *const c_char;
    fn EVP_PKEY_CTX_new_from_name(libctx: *mut c_void, name: *const c_char, propq: *const c_char) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_new_from_pkey(libctx: *mut c_void, pkey: *mut EVP_PKEY, propq: *const c_char) -> *mut EVP_PKEY_CTX;
    fn EVP_PKEY_CTX_free(ctx: *mut EVP_PKEY_CTX);
    fn EVP_PKEY_CTX_set_params(ctx: *mut EVP_PKEY_CTX, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_keygen_init(ctx: *mut EVP_PKEY_CTX) -> c_int;
    fn EVP_PKEY_generate(ctx: *mut EVP_PKEY_CTX, ppkey: *mut *mut EVP_PKEY) -> c_int;
    fn EVP_PKEY_free(pkey: *mut EVP_PKEY);
    fn EVP_PKEY_new_raw_public_key_ex(libctx: *mut c_void, keytype: *const c_char, propq: *const c_char, key: *const u8, keylen: usize) -> *mut EVP_PKEY;
    fn EVP_PKEY_new_raw_private_key_ex(libctx: *mut c_void, keytype: *const c_char, propq: *const c_char, key: *const u8, keylen: usize) -> *mut EVP_PKEY;
    fn EVP_PKEY_get_raw_public_key(pkey: *const EVP_PKEY, out: *mut u8, len: *mut usize) -> c_int;
    fn EVP_PKEY_get_raw_private_key(pkey: *const EVP_PKEY, out: *mut u8, len: *mut usize) -> c_int;
    fn EVP_SIGNATURE_fetch(libctx: *mut c_void, algorithm: *const c_char, properties: *const c_char) -> *mut EVP_SIGNATURE;
    fn EVP_SIGNATURE_free(s: *mut EVP_SIGNATURE);
    fn EVP_PKEY_sign_message_init(ctx: *mut EVP_PKEY_CTX, algo: *mut EVP_SIGNATURE, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_sign(ctx: *mut EVP_PKEY_CTX, sig: *mut u8, siglen: *mut usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn EVP_PKEY_verify_message_init(ctx: *mut EVP_PKEY_CTX, algo: *mut EVP_SIGNATURE, params: *const OsslParam) -> c_int;
    fn EVP_PKEY_verify(ctx: *mut EVP_PKEY_CTX, sig: *const u8, siglen: usize, tbs: *const u8, tbslen: usize) -> c_int;
    fn OSSL_PARAM_construct_int(key: *const c_char, buf: *mut c_int) -> OsslParam;
    fn OSSL_PARAM_construct_octet_string(key: *const c_char, buf: *mut c_void, bsize: usize) -> OsslParam;
    fn OSSL_PARAM_construct_end() -> OsslParam;
    fn ERR_clear_error();
}

/// Human-readable OpenSSL version string, for evidence and diagnostics.
pub fn openssl_version() -> String {
    unsafe { CStr::from_ptr(OpenSSL_version(0)).to_string_lossy().into_owned() }
}

/// Refuse to operate on OpenSSL older than 3.5 (no SLH-DSA).
pub fn check_openssl() -> Result<(), String> {
    let v = unsafe { OpenSSL_version_num() } as u64;
    if v < 0x3050_0000 {
        return Err(format!("OpenSSL >= 3.5 required, found {}", openssl_version()));
    }
    Ok(())
}

struct Pkey(*mut EVP_PKEY);
unsafe impl Send for Pkey {}
unsafe impl Sync for Pkey {}
impl Drop for Pkey {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) }
    }
}
struct Ctx(*mut EVP_PKEY_CTX);
impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_CTX_free(self.0) }
    }
}
struct SigAlg(*mut EVP_SIGNATURE);
impl Drop for SigAlg {
    fn drop(&mut self) {
        unsafe { EVP_SIGNATURE_free(self.0) }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("crypto: {0}")]
pub struct CryptoError(pub String);

fn err<T>(m: &str) -> Result<T, CryptoError> {
    unsafe { ERR_clear_error() };
    Err(CryptoError(m.to_string()))
}

/// A secret key. `secret` is what key files store: the raw FIPS 205 secret key
/// (SK.seed || SK.prf || PK.seed || PK.root) for SLH-DSA, or the 32-byte
/// FIPS 204 key-generation seed for ML-DSA. The loaded OpenSSL key is cached.
pub struct SecretKey {
    pub suite: Suite,
    secret: Vec<u8>,
    pk: Vec<u8>,
    pkey: Pkey,
}

// The cached EVP_PKEY is only read after construction (each signing operation
// creates its own EVP_PKEY_CTX), which OpenSSL permits across threads.
unsafe impl Send for SecretKey {}
unsafe impl Sync for SecretKey {}

impl Drop for SecretKey {
    fn drop(&mut self) {
        for b in self.secret.iter_mut() {
            unsafe { ptr::write_volatile(b, 0) };
        }
    }
}

impl SecretKey {
    /// Load from key-file secret material (see `secret`).
    pub fn from_raw(suite: Suite, raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != suite.secret_len() {
            return err("secret key material has the wrong length for its suite");
        }
        if suite.is_hash() {
            let p = unsafe { EVP_PKEY_new_raw_private_key_ex(ptr::null_mut(), suite.alg_name().as_ptr(), ptr::null(), raw.as_ptr(), raw.len()) };
            if p.is_null() {
                return err("cannot load secret key");
            }
            let pkey = Pkey(p);
            let pk = raw[64..128].to_vec();
            Ok(SecretKey { suite, secret: raw.to_vec(), pk, pkey })
        } else {
            Self::generate_inner(suite, Some(raw))
        }
    }
    /// KAT support: load an ML-DSA key from its FIPS 204 expanded secret-key
    /// encoding (as given in ACVP sigGen vectors). Key files store seeds.
    pub fn from_expanded(suite: Suite, sk: &[u8]) -> Result<Self, CryptoError> {
        if suite.is_hash() {
            return Self::from_raw(suite, sk);
        }
        unsafe {
            let p = EVP_PKEY_new_raw_private_key_ex(ptr::null_mut(), suite.alg_name().as_ptr(), ptr::null(), sk.as_ptr(), sk.len());
            if p.is_null() {
                return err("cannot load expanded ML-DSA secret key");
            }
            let pkey = Pkey(p);
            let mut pub_ = vec![0u8; suite.pk_len()];
            let mut plen = pub_.len();
            if EVP_PKEY_get_raw_public_key(pkey.0, pub_.as_mut_ptr(), &mut plen) != 1 || plen != suite.pk_len() {
                return err("derive public key failed");
            }
            Ok(SecretKey { suite, secret: Vec::new(), pk: pub_, pkey })
        }
    }

    /// KAT support: the FIPS 204 expanded secret-key encoding of an ML-DSA key.
    pub fn expanded(&self) -> Result<Vec<u8>, CryptoError> {
        let mut out = vec![0u8; 8192];
        let mut len = out.len();
        if unsafe { EVP_PKEY_get_raw_private_key(self.pkey.0, out.as_mut_ptr(), &mut len) } != 1 {
            return err("export expanded secret key failed");
        }
        out.truncate(len);
        Ok(out)
    }

    /// Key-file secret material.
    pub fn raw(&self) -> &[u8] {
        &self.secret
    }
    /// Raw public key (RFC 9909 PK.seed||PK.root for SLH-DSA; FIPS 204 pk for ML-DSA).
    pub fn public(&self) -> Vec<u8> {
        self.pk.clone()
    }

    /// Generate with OpenSSL's DRBG / the OS CSPRNG.
    pub fn generate(suite: Suite) -> Result<Self, CryptoError> {
        if suite.is_hash() {
            Self::generate_inner(suite, None)
        } else {
            // ML-DSA: draw the seed ourselves so the key file can store it.
            let seed = random_bytes::<MLDSA_SEED_LEN>();
            Self::generate_inner(suite, Some(&seed))
        }
    }

    /// Deterministic keygen: 96-byte SK.seed||SK.prf||PK.seed for SLH-DSA, or
    /// the 32-byte seed for ML-DSA (KATs and key files).
    pub fn from_seed(suite: Suite, seed: &[u8]) -> Result<Self, CryptoError> {
        let want = if suite.is_hash() { 96 } else { MLDSA_SEED_LEN };
        if seed.len() != want {
            return err("seed has the wrong length for its suite");
        }
        Self::generate_inner(suite, Some(seed))
    }

    fn generate_inner(suite: Suite, seed: Option<&[u8]>) -> Result<Self, CryptoError> {
        unsafe {
            let ctx = Ctx(EVP_PKEY_CTX_new_from_name(ptr::null_mut(), suite.alg_name().as_ptr(), ptr::null()));
            if ctx.0.is_null() || EVP_PKEY_keygen_init(ctx.0) != 1 {
                return err("keygen init failed");
            }
            if let Some(seed) = seed {
                let mut buf = seed.to_vec();
                let params = [
                    OSSL_PARAM_construct_octet_string(c"seed".as_ptr(), buf.as_mut_ptr() as *mut c_void, buf.len()),
                    OSSL_PARAM_construct_end(),
                ];
                if EVP_PKEY_CTX_set_params(ctx.0, params.as_ptr()) != 1 {
                    return err("set seed failed");
                }
            }
            let mut pk: *mut EVP_PKEY = ptr::null_mut();
            if EVP_PKEY_generate(ctx.0, &mut pk) != 1 || pk.is_null() {
                return err("keygen failed");
            }
            let pkey = Pkey(pk);
            let mut pub_ = vec![0u8; suite.pk_len()];
            let mut plen = pub_.len();
            if EVP_PKEY_get_raw_public_key(pkey.0, pub_.as_mut_ptr(), &mut plen) != 1 || plen != suite.pk_len() {
                return err("export public key failed");
            }
            let secret = if suite.is_hash() {
                let mut raw = vec![0u8; SLH_SK_LEN];
                let mut len = SLH_SK_LEN;
                if EVP_PKEY_get_raw_private_key(pkey.0, raw.as_mut_ptr(), &mut len) != 1 || len != SLH_SK_LEN {
                    return err("export secret key failed");
                }
                if pub_[..] != raw[64..] {
                    return err("raw key layout mismatch (expected RFC 9909 PK.seed||PK.root)");
                }
                raw
            } else {
                seed.expect("ML-DSA keys are always generated from a seed").to_vec()
            };
            Ok(SecretKey { suite, secret, pk: pub_, pkey })
        }
    }

    /// Pure sign, empty context. Hedged (randomized) by default.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.sign_with(msg, SignOpts::default())
    }

    pub fn sign_with(&self, msg: &[u8], opts: SignOpts<'_>) -> Result<Vec<u8>, CryptoError> {
        unsafe {
            let ctx = Ctx(EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), self.pkey.0, ptr::null()));
            let alg = SigAlg(EVP_SIGNATURE_fetch(ptr::null_mut(), self.suite.alg_name().as_ptr(), ptr::null()));
            if ctx.0.is_null() || alg.0.is_null() {
                return err("sign setup failed");
            }
            let mut det: c_int = opts.deterministic as c_int;
            let mut enc: c_int = if opts.raw_message { 0 } else { 1 };
            let mut ctxs = opts.context.to_vec();
            let mut ent = opts.entropy.map(|e| e.to_vec());
            let mut params = vec![
                OSSL_PARAM_construct_int(c"deterministic".as_ptr(), &mut det),
                OSSL_PARAM_construct_int(c"message-encoding".as_ptr(), &mut enc),
                OSSL_PARAM_construct_octet_string(c"context-string".as_ptr(), ctxs.as_mut_ptr() as *mut c_void, ctxs.len()),
            ];
            if let Some(e) = ent.as_mut() {
                params.push(OSSL_PARAM_construct_octet_string(c"test-entropy".as_ptr(), e.as_mut_ptr() as *mut c_void, e.len()));
            }
            params.push(OSSL_PARAM_construct_end());
            if EVP_PKEY_sign_message_init(ctx.0, alg.0, params.as_ptr()) != 1 {
                return err("sign init failed");
            }
            let mut sig = vec![0u8; self.suite.sig_len()];
            let mut len = sig.len();
            if EVP_PKEY_sign(ctx.0, sig.as_mut_ptr(), &mut len, msg.as_ptr(), msg.len()) != 1 {
                return err("sign failed");
            }
            if len != self.suite.sig_len() {
                return err("unexpected signature length");
            }
            Ok(sig)
        }
    }
}

#[derive(Default, Clone, Copy)]
pub struct SignOpts<'a> {
    pub deterministic: bool,
    pub context: &'a [u8],
    pub entropy: Option<&'a [u8]>,
    /// FIPS 204/205 internal interface (no 0x00||len||ctx prefix). KAT use only.
    pub raw_message: bool,
}

/// Verify one pure signature with empty context.
pub fn verify_raw(suite: Suite, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    verify_with(suite, pk, msg, sig, &[], false)
}

pub fn verify_with(suite: Suite, pk: &[u8], msg: &[u8], sig: &[u8], context: &[u8], raw_message: bool) -> bool {
    if pk.len() != suite.pk_len() || sig.len() != suite.sig_len() {
        return false;
    }
    unsafe {
        let key = EVP_PKEY_new_raw_public_key_ex(ptr::null_mut(), suite.alg_name().as_ptr(), ptr::null(), pk.as_ptr(), pk.len());
        if key.is_null() {
            ERR_clear_error();
            return false;
        }
        let key = Pkey(key);
        let ctx = Ctx(EVP_PKEY_CTX_new_from_pkey(ptr::null_mut(), key.0, ptr::null()));
        let alg = SigAlg(EVP_SIGNATURE_fetch(ptr::null_mut(), suite.alg_name().as_ptr(), ptr::null()));
        if ctx.0.is_null() || alg.0.is_null() {
            ERR_clear_error();
            return false;
        }
        let mut enc: c_int = if raw_message { 0 } else { 1 };
        let mut ctxs = context.to_vec();
        let params = [
            OSSL_PARAM_construct_int(c"message-encoding".as_ptr(), &mut enc),
            OSSL_PARAM_construct_octet_string(c"context-string".as_ptr(), ctxs.as_mut_ptr() as *mut c_void, ctxs.len()),
            OSSL_PARAM_construct_end(),
        ];
        if EVP_PKEY_verify_message_init(ctx.0, alg.0, params.as_ptr()) != 1 {
            ERR_clear_error();
            return false;
        }
        let ok = EVP_PKEY_verify(ctx.0, sig.as_ptr(), sig.len(), msg.as_ptr(), msg.len()) == 1;
        ERR_clear_error();
        ok
    }
}

// ------------------------------------------------------------ policy ----

/// A policy is [[suite,pk],...]: 1..2 entries, sorted by suite, unique, never
/// two lattice suites (T2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Policy(pub Vec<(Suite, Vec<u8>)>);

impl Policy {
    pub fn parse(v: &Value) -> codec::Result<Policy> {
        let items = v.as_list()?;
        if items.is_empty() || items.len() > 2 {
            return schema("policy must have 1..2 entries");
        }
        let mut out = Vec::with_capacity(2);
        for it in items {
            let e = it.tuple(2)?;
            let suite = Suite::from_str(e[0].as_str()?)?;
            let pkh = e[1].as_hex(suite.pk_len())?;
            let pk = hex::decode(pkh).map_err(|_| codec::CodecError::Schema("pk hex".into()))?;
            out.push((suite, pk));
        }
        if out.len() == 2 {
            if out[0].0 >= out[1].0 {
                return schema("policy suites must be sorted and unique");
            }
            if !out[0].0.is_hash() && !out[1].0.is_hash() {
                return schema("policy must not combine two lattice suites");
            }
        }
        Ok(Policy(out))
    }
    pub fn to_value(&self) -> Value {
        Value::l(self.0.iter().map(|(s, pk)| Value::l(vec![Value::s(s.id()), Value::s(hex::encode(pk))])).collect())
    }
    pub fn is_dual(&self) -> bool {
        self.0.len() == 2
    }
    pub fn suites(&self) -> Vec<Suite> {
        self.0.iter().map(|x| x.0).collect()
    }
    pub fn keys(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.0.iter().map(|x| &x.1)
    }
    /// Hash-family only (valid recovery / anchor material).
    pub fn is_hash_only(&self) -> bool {
        self.0.iter().all(|x| x.0.is_hash())
    }
    /// Exactly [["1",pk],["2",pk]].
    pub fn is_anchor_shape(&self) -> bool {
        self.suites() == [Suite::Sha2_256f, Suite::Shake256s]
    }
    /// Exactly [["5",pk]].
    pub fn is_vote_shape(&self) -> bool {
        self.suites() == [Suite::MlDsa87]
    }
    /// Live iff at least one suite is not sunset (T2).
    pub fn live(&self, sunset: &[Suite]) -> bool {
        self.0.iter().any(|x| !sunset.contains(&x.0))
    }

    /// Verify(policy, tag, obj, witness) over D(tag, chain, obj).
    /// Witness must match the policy exactly: same suites, same order, all valid.
    /// Callers enforce liveness (sunset) separately via `live`/`verify_live`.
    pub fn verify(&self, tag: &str, chain: &str, obj: &Value, witness: &Value) -> bool {
        let msg = codec::d(tag, chain, obj);
        self.verify_bytes(&msg, witness)
    }

    /// Verify with the sunset rule: fails if the policy is not live.
    pub fn verify_live(&self, sunset: &[Suite], tag: &str, chain: &str, obj: &Value, witness: &Value) -> bool {
        self.live(sunset) && self.verify(tag, chain, obj, witness)
    }

    pub fn verify_bytes(&self, msg: &[u8], witness: &Value) -> bool {
        let Ok(w) = Witness::parse(witness) else { return false };
        if w.0.len() != self.0.len() {
            return false;
        }
        for ((ps, pk), (ws, sig)) in self.0.iter().zip(w.0.iter()) {
            if ps != ws || !verify_cached(*ps, pk, msg, sig) {
                return false;
            }
        }
        true
    }
}

/// A witness is [[suite,sig],...] with exact signature lengths.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness(pub Vec<(Suite, Vec<u8>)>);

impl Witness {
    pub fn parse(v: &Value) -> codec::Result<Witness> {
        let items = v.as_list()?;
        if items.is_empty() || items.len() > 2 {
            return schema("witness must have 1..2 entries");
        }
        let mut out = Vec::with_capacity(2);
        for it in items {
            let e = it.tuple(2)?;
            let suite = Suite::from_str(e[0].as_str()?)?;
            let sh = e[1].as_hex(suite.sig_len())?;
            let sig = hex::decode(sh).map_err(|_| codec::CodecError::Schema("sig hex".into()))?;
            out.push((suite, sig));
        }
        if out.len() == 2 && out[0].0 >= out[1].0 {
            return schema("witness suites must be sorted and unique");
        }
        Ok(Witness(out))
    }
    pub fn to_value(&self) -> Value {
        Value::l(self.0.iter().map(|(s, sig)| Value::l(vec![Value::s(s.id()), Value::s(hex::encode(sig))])).collect())
    }
}

// ------------------------------------------------- verification cache ----
//
// Content-addressed cache of *successful* verifications, keyed by
// SHA-256(suite || pk || len(msg) || msg || sig). Sound because the key binds
// every input of the verification; it only avoids repeating identical work
// (mempool admission, proposal validation, block execution).

use std::collections::HashSet;
use std::sync::Mutex;

static CACHE: Mutex<Option<HashSet<[u8; 32]>>> = Mutex::new(None);
const CACHE_MAX: usize = 400_000;

fn cache_key(suite: Suite, pk: &[u8], msg: &[u8], sig: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([suite as u8]);
    h.update(pk);
    h.update((msg.len() as u64).to_be_bytes());
    h.update(msg);
    h.update(sig);
    h.finalize().into()
}

pub fn verify_cached(suite: Suite, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    // Large messages (proposals) are verified once; hashing them for a cache
    // key would cost more than it saves.
    if msg.len() > 65_536 {
        return verify_raw(suite, pk, msg, sig);
    }
    let k = cache_key(suite, pk, msg, sig);
    if CACHE.lock().unwrap().as_ref().is_some_and(|c| c.contains(&k)) {
        return true;
    }
    let ok = verify_raw(suite, pk, msg, sig);
    if ok {
        let mut g = CACHE.lock().unwrap();
        let c = g.get_or_insert_with(HashSet::new);
        if c.len() >= CACHE_MAX {
            c.clear();
        }
        c.insert(k);
    }
    ok
}

/// A key set matching a policy: the signer side.
pub struct KeySet(pub Vec<SecretKey>);

impl KeySet {
    pub fn generate(suites: &[Suite]) -> Result<KeySet, CryptoError> {
        let mut v: Vec<Suite> = suites.to_vec();
        v.sort();
        v.dedup();
        Ok(KeySet(v.into_iter().map(SecretKey::generate).collect::<Result<_, _>>()?))
    }
    pub fn policy(&self) -> Policy {
        Policy(self.0.iter().map(|k| (k.suite, k.public())).collect())
    }
    /// Sign with every key; the suites are signed in parallel threads.
    pub fn sign_bytes(&self, msg: &[u8]) -> Result<Witness, CryptoError> {
        if self.0.len() == 1 {
            return Ok(Witness(vec![(self.0[0].suite, self.0[0].sign(msg)?)]));
        }
        let sigs: Vec<Result<(Suite, Vec<u8>), CryptoError>> = std::thread::scope(|sc| {
            let hs: Vec<_> = self.0.iter().map(|k| sc.spawn(move || Ok((k.suite, k.sign(msg)?)))).collect();
            hs.into_iter().map(|h| h.join().expect("signer thread")).collect()
        });
        Ok(Witness(sigs.into_iter().collect::<Result<_, _>>()?))
    }
    pub fn sign(&self, tag: &str, chain: &str, obj: &Value) -> Result<Value, CryptoError> {
        Ok(self.sign_bytes(&codec::d(tag, chain, obj))?.to_value())
    }
}

/// OS CSPRNG random bytes (account IDs, node IDs, nonces).
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS CSPRNG unavailable");
    b
}

pub fn random_id() -> String {
    hex::encode(random_bytes::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssl_ok() {
        check_openssl().unwrap();
    }

    #[test]
    fn sign_verify_both_suites() {
        for suite in ALL_SUITES {
            let sk = SecretKey::generate(suite).unwrap();
            let pk = sk.public();
            let sig = sk.sign(b"hello").unwrap();
            assert_eq!(sig.len(), suite.sig_len());
            assert!(verify_raw(suite, &pk, b"hello", &sig));
            assert!(!verify_raw(suite, &pk, b"hellO", &sig));
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(!verify_raw(suite, &pk, b"hello", &bad));
            // Cross-suite misuse is rejected.
            for other in ALL_SUITES.into_iter().filter(|o| *o != suite) {
                assert!(!verify_raw(other, &pk, b"hello", &sig));
            }
            // Round-trip of raw secret key.
            let sk2 = SecretKey::from_raw(suite, sk.raw()).unwrap();
            assert_eq!(sk2.public(), pk);
        }
    }

    #[test]
    fn policy_and_witness() {
        let ks = KeySet::generate(&[Suite::Shake256s, Suite::Sha2_256f]).unwrap();
        let pol = ks.policy();
        assert!(pol.is_dual());
        assert_eq!(Policy::parse(&pol.to_value()).unwrap(), pol);
        let obj = codec::strs(&["x"]);
        let w = ks.sign("tx", "chain", &obj).unwrap();
        assert!(pol.verify("tx", "chain", &obj, &w));
        assert!(!pol.verify("tx", "chain2", &obj, &w)); // cross-chain replay
        assert!(!pol.verify("vote", "chain", &obj, &w)); // cross-tag
        // Partial witness rejected.
        let half = Value::l(vec![w.as_list().unwrap()[0].clone()]);
        assert!(!pol.verify("tx", "chain", &obj, &half));
        // Duplicate signature entries rejected.
        let dup = Value::l(vec![w.as_list().unwrap()[0].clone(), w.as_list().unwrap()[0].clone()]);
        assert!(!pol.verify("tx", "chain", &obj, &dup));
        // Unknown suite rejected at parse.
        let unk = Value::l(vec![Value::l(vec![Value::s("6"), Value::s(hex::encode([0u8; 64]))])]);
        assert!(Policy::parse(&unk).is_err());
        // Two lattice suites may not be combined; lattice + hash may.
        let a = KeySet::generate(&[Suite::MlDsa44, Suite::MlDsa87]).unwrap().policy();
        assert!(Policy::parse(&a.to_value()).is_err());
        let b = KeySet::generate(&[Suite::Shake256s, Suite::MlDsa65]).unwrap().policy();
        assert_eq!(Policy::parse(&b.to_value()).unwrap(), b);
        // Sunset: a policy is live while one suite survives.
        let single = KeySet::generate(&[Suite::MlDsa44]).unwrap();
        let sp = single.policy();
        let w = single.sign("tx", "chain", &obj).unwrap();
        assert!(sp.verify_live(&[], "tx", "chain", &obj, &w));
        assert!(!sp.verify_live(&[Suite::MlDsa44], "tx", "chain", &obj, &w));
        assert!(b.live(&[Suite::MlDsa65]) && !b.live(&[Suite::MlDsa65, Suite::Shake256s]));
    }
}
