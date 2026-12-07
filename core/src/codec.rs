//! TVK/1 section 1: canonical encoding.
//!
//! Every consensus object is a nested JSON array of ASCII strings drawn from
//! `[A-Za-z0-9_.:-]`. The encoder emits exactly the bytes of
//! `json.dumps(x, separators=(',',':'), ensure_ascii=True)`; because the allowed
//! alphabet never needs escaping, the grammar below is the complete language.
//! The decoder is a strict recogniser of that grammar and additionally checks
//! decode+re-encode equality, so non-canonical input can never be accepted.

use sha2::{Digest, Sha512};
use sha3::Sha3_512;

pub const MAX_DEPTH: usize = 16;
pub const MAX_STRING: usize = 8_388_608;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Value {
    Str(String),
    List(Vec<Value>),
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CodecError {
    #[error("unexpected end of input")]
    Eof,
    #[error("unexpected byte 0x{0:02x} at offset {1}")]
    Unexpected(u8, usize),
    #[error("trailing bytes after object")]
    Trailing,
    #[error("nesting deeper than {MAX_DEPTH}")]
    TooDeep,
    #[error("string longer than {MAX_STRING}")]
    StringTooLong,
    #[error("input larger than limit")]
    TooLarge,
    #[error("non-canonical encoding")]
    NonCanonical,
    #[error("schema: {0}")]
    Schema(String),
}

pub type Result<T> = std::result::Result<T, CodecError>;

pub fn schema<T>(msg: impl Into<String>) -> Result<T> {
    Err(CodecError::Schema(msg.into()))
}

#[inline]
pub fn allowed_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b':'
}

impl Value {
    pub fn s(x: impl Into<String>) -> Value {
        let s = x.into();
        debug_assert!(s.bytes().all(allowed_char), "disallowed char in {s:?}");
        Value::Str(s)
    }
    pub fn u(x: u64) -> Value {
        Value::Str(x.to_string())
    }
    pub fn l(items: Vec<Value>) -> Value {
        Value::List(items)
    }
    pub fn empty() -> Value {
        Value::List(vec![])
    }
    pub fn as_str(&self) -> Result<&str> {
        match self {
            Value::Str(s) => Ok(s),
            _ => schema("expected string"),
        }
    }
    pub fn as_list(&self) -> Result<&[Value]> {
        match self {
            Value::List(v) => Ok(v),
            _ => schema("expected array"),
        }
    }
    /// Array with exact arity.
    pub fn tuple(&self, n: usize) -> Result<&[Value]> {
        let v = self.as_list()?;
        if v.len() != n {
            return schema(format!("expected arity {n}, got {}", v.len()));
        }
        Ok(v)
    }
    pub fn as_u64(&self) -> Result<u64> {
        parse_u64(self.as_str()?)
    }
    /// Fixed-length lowercase hex; returns the string.
    pub fn as_hex(&self, bytes: usize) -> Result<&str> {
        let s = self.as_str()?;
        check_hex(s, Some(bytes))?;
        Ok(s)
    }
    /// 32-byte random identifier (64 hex chars).
    pub fn as_id(&self) -> Result<&str> {
        self.as_hex(32)
    }
    pub fn as_lit(&self, lit: &str) -> Result<()> {
        if self.as_str()? != lit {
            return schema(format!("expected literal {lit}"));
        }
        Ok(())
    }
}

/// Unsigned base-10 integer string, canonical, <= 2^64-1.
pub fn parse_u64(s: &str) -> Result<u64> {
    let b = s.as_bytes();
    if b.is_empty() {
        return schema("empty integer");
    }
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return schema("integer contains non-digit");
    }
    if b.len() > 1 && b[0] == b'0' {
        return schema("integer has leading zero");
    }
    if b.len() > 20 {
        return schema("integer overflow");
    }
    s.parse::<u64>().or_else(|_| schema("integer overflow"))
}

pub fn check_hex(s: &str, bytes: Option<usize>) -> Result<()> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return schema("odd-length hex");
    }
    if let Some(n) = bytes {
        if b.len() != n * 2 {
            return schema(format!("hex must be {n} bytes"));
        }
    }
    if !b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return schema("hex must be lowercase [0-9a-f]");
    }
    Ok(())
}

pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    encode_into(v, &mut out);
    out
}

pub fn encode_into(v: &Value, out: &mut Vec<u8>) {
    match v {
        Value::Str(s) => {
            out.push(b'"');
            out.extend_from_slice(s.as_bytes());
            out.push(b'"');
        }
        Value::List(items) => {
            out.push(b'[');
            for (i, it) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_into(it, out);
            }
            out.push(b']');
        }
    }
}

/// Exact encoded length without allocating.
pub fn encoded_len(v: &Value) -> usize {
    match v {
        Value::Str(s) => s.len() + 2,
        Value::List(items) => {
            2 + items.iter().map(encoded_len).sum::<usize>() + items.len().saturating_sub(1)
        }
    }
}

pub fn decode(bytes: &[u8]) -> Result<Value> {
    decode_limited(bytes, usize::MAX)
}

/// Strict decode. `limit` bounds total input size before any parsing.
pub fn decode_limited(bytes: &[u8], limit: usize) -> Result<Value> {
    if bytes.len() > limit {
        return Err(CodecError::TooLarge);
    }
    let mut p = Parser { b: bytes, i: 0 };
    let v = p.value(0)?;
    if p.i != bytes.len() {
        return Err(CodecError::Trailing);
    }
    // Belt and braces: the grammar admits only canonical bytes, but the
    // protocol mandates the round-trip check explicitly.
    if encode(&v) != bytes {
        return Err(CodecError::NonCanonical);
    }
    Ok(v)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Result<u8> {
        self.b.get(self.i).copied().ok_or(CodecError::Eof)
    }
    fn value(&mut self, depth: usize) -> Result<Value> {
        match self.peek()? {
            b'"' => self.string(),
            b'[' => {
                if depth >= MAX_DEPTH {
                    return Err(CodecError::TooDeep);
                }
                self.i += 1;
                let mut items = Vec::new();
                if self.peek()? == b']' {
                    self.i += 1;
                    return Ok(Value::List(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Ok(Value::List(items));
                        }
                        c => return Err(CodecError::Unexpected(c, self.i)),
                    }
                }
            }
            c => Err(CodecError::Unexpected(c, self.i)),
        }
    }
    fn string(&mut self) -> Result<Value> {
        self.i += 1; // opening quote
        let start = self.i;
        loop {
            let c = self.peek()?;
            if c == b'"' {
                break;
            }
            if !allowed_char(c) {
                return Err(CodecError::Unexpected(c, self.i));
            }
            self.i += 1;
            if self.i - start > MAX_STRING {
                return Err(CodecError::StringTooLong);
            }
        }
        let s = std::str::from_utf8(&self.b[start..self.i]).expect("ascii");
        self.i += 1;
        Ok(Value::Str(s.to_string()))
    }
}

/// H(x) = hex(SHA-512(E(x))) || hex(SHA3-512(E(x))), 256 hex chars.
pub fn h(v: &Value) -> String {
    h_bytes(&encode(v))
}

pub fn h_bytes(e: &[u8]) -> String {
    let a = Sha512::digest(e);
    let b = Sha3_512::digest(e);
    let mut s = hex::encode(a);
    s.push_str(&hex::encode(b));
    s
}

/// Check a 256-hex-char dual hash string (both halves present, lowercase).
pub fn check_h(s: &str) -> Result<()> {
    check_hex(s, Some(128))
}

/// D(tag, chain, obj) = E(["TVK2", tag, chain, obj]).
pub fn d(tag: &str, chain: &str, obj: &Value) -> Vec<u8> {
    encode(&Value::l(vec![
        Value::s("TVK2"),
        Value::s(tag),
        Value::s(chain),
        obj.clone(),
    ]))
}

/// Convenience macro-like builder: list of string literals.
pub fn strs(items: &[&str]) -> Value {
    Value::List(items.iter().map(|s| Value::s(*s)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_vector_canonical_bytes() {
        let v = Value::l(vec![
            Value::s("TVK2"),
            Value::s("test"),
            Value::s("test-chain"),
            strs(&["0", "abc"]),
        ]);
        assert_eq!(encode(&v), br#"["TVK2","test","test-chain",["0","abc"]]"#);
        assert_eq!(decode(br#"["TVK2","test","test-chain",["0","abc"]]"#).unwrap(), v);
    }

    #[test]
    fn spec_vector_txs_hash() {
        let v = Value::l(vec![Value::s("txs"), Value::empty()]);
        assert_eq!(h(&v), "10129acb535a6c149bc84b42b7af0ab08c0cee11cf35859e1c0aece425fdf719664a1c4ceed0c1e432c45583673097141393c9a0e1806c8c29c3b5041c81f75266623b27f65902a1ff8c2754dae832263afad663a1d661ae5f23ffd558ab9eed26a21554dfbb0ea856ab3e8b9cf8b3bfa35b3c0f374a097dc7307d5a1adbcfec");
    }

    #[test]
    fn spec_vector_empty_state_hash() {
        let st = Value::l(vec![
            Value::s("0"),
            Value::s("0"),
            Value::s("0"),
            Value::empty(),
            Value::empty(),
            Value::empty(),
            Value::empty(),
            Value::s("bootstrap"),
            Value::empty(),
        ]);
        let v = Value::l(vec![Value::s("state"), st]);
        assert_eq!(h(&v), "97e6d594c531290e89919d0999b388dd38350d2773c8ff165a02e15b9b2236d2c1fc6d40115cd911f19e5e5254a9e5b2c8d00b800c6eb751ae715647caf753c7907f0ad35058c339d0fe5b01188823996cda67362ecbbc886d6aa7e3c4a5929afdcd117f0a464793c4a11cd0ab3182b46b9dc7c199863c1e54ac792a4a4114c5");
    }

    #[test]
    fn rejects_noncanonical() {
        for bad in [
            &br#"[ "a"]"#[..],
            br#"["a" ]"#,
            br#"["a",]"#,
            br#"[,"a"]"#,
            br#"["a"]x"#,
            br#"["a"] "#,
            br#"{"a":"b"}"#,
            br#"[1]"#,
            br#"[true]"#,
            br#"[null]"#,
            br#"["a\"b"]"#,
            b"[\"a\\u0041\"]",
            br#"["a b"]"#,
            br#"["a/b"]"#,
            "[\"\u{e9}\"]".as_bytes(),
            br#"["a""#,
            br#"["#,
            b"",
        ]
        {
            assert!(decode(bad).is_err(), "accepted {:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn depth_limit() {
        let ok = "[".repeat(16) + &"]".repeat(16);
        assert!(decode(ok.as_bytes()).is_ok());
        let bad = "[".repeat(17) + &"]".repeat(17);
        assert_eq!(decode(bad.as_bytes()), Err(CodecError::TooDeep));
    }

    #[test]
    fn integers() {
        assert_eq!(parse_u64("0").unwrap(), 0);
        assert_eq!(parse_u64("18446744073709551615").unwrap(), u64::MAX);
        for bad in ["", "00", "01", "-1", "+1", "18446744073709551616", "1e3", "1.0", "99999999999999999999999"] {
            assert!(parse_u64(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn hex_rules() {
        assert!(check_hex("00ff", Some(2)).is_ok());
        assert!(check_hex("00FF", Some(2)).is_err());
        assert!(check_hex("0x00", None).is_err());
        assert!(check_hex("abc", None).is_err());
        assert!(check_hex("00ff", Some(3)).is_err());
    }

    #[test]
    fn encoded_len_matches() {
        let v = decode(br#"["TVK2",["a","bc",[]],"",[[],["x"]]]"#).unwrap();
        assert_eq!(encoded_len(&v), encode(&v).len());
    }
}
