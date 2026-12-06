//! Encrypted wallet backup (outside consensus, TVK/1 §2):
//! Argon2id v19, m=64 MiB, t=3, p=1, random 16-byte salt; AES-256-GCM with a
//! random 12-byte nonce and 16-byte tag; the version header is authenticated
//! as associated data. The recovery secret is a high-entropy random string
//! (256 bits) shown once, or supplied via PQN_RECOVERY_SECRET.
//!
//! File format (text, one line):
//!   pqn-backup-v1:<salt_hex>:<nonce_hex>:<ciphertext+tag hex>
//! AAD = "pqn-backup-v1:argon2id-v19:m65536:t3:p1:aes256gcm"

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use std::path::Path;

const HDR: &str = "pqn-backup-v1";
const AAD: &[u8] = b"pqn-backup-v1:argon2id-v19:m65536:t3:p1:aes256gcm";

fn die<T>(m: impl std::fmt::Display) -> T {
    eprintln!("error: {m}");
    std::process::exit(1)
}

fn kdf(secret: &str, salt: &[u8]) -> [u8; 32] {
    let params = Params::new(65536, 3, 1, Some(32)).unwrap();
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut k = [0u8; 32];
    a.hash_password_into(secret.as_bytes(), salt, &mut k).unwrap_or_else(|e| die(e));
    k
}

pub fn backup(wallet: &Path, out: &Path) {
    let plain = std::fs::read(wallet.join("secret.key")).unwrap_or_else(|e| die(e));
    let secret = match std::env::var("PQN_RECOVERY_SECRET") {
        Ok(s) if s.len() >= 32 => s,
        Ok(_) => die("PQN_RECOVERY_SECRET must be at least 32 characters"),
        Err(_) => {
            let s = hex::encode(tvk::crypto::random_bytes::<32>());
            eprintln!("RECOVERY SECRET (write it down, shown once): {s}");
            s
        }
    };
    let salt = tvk::crypto::random_bytes::<16>();
    let nonce = tvk::crypto::random_bytes::<12>();
    let key = kdf(&secret, &salt);
    let ct = Aes256Gcm::new_from_slice(&key).unwrap().encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: AAD }).unwrap();
    let line = format!("{HDR}:{}:{}:{}\n", hex::encode(salt), hex::encode(nonce), hex::encode(ct));
    std::fs::write(out, line).unwrap_or_else(|e| die(e));
    println!("{}", serde_json::json!({"backup": out, "kdf": "argon2id v19 m=64MiB t=3 p=1", "aead": "AES-256-GCM"}));
}

pub fn restore(input: &Path, out: &Path) {
    let s = std::fs::read_to_string(input).unwrap_or_else(|e| die(e));
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 4 || parts[0] != HDR {
        die::<()>("not a pqn-backup-v1 file");
    }
    let salt = hex::decode(parts[1]).unwrap_or_else(|e| die(e));
    let nonce = hex::decode(parts[2]).unwrap_or_else(|e| die(e));
    let ct = hex::decode(parts[3]).unwrap_or_else(|e| die(e));
    if salt.len() != 16 || nonce.len() != 12 {
        die::<()>("malformed backup");
    }
    let secret = std::env::var("PQN_RECOVERY_SECRET").unwrap_or_else(|_| die("set PQN_RECOVERY_SECRET"));
    let key = kdf(&secret, &salt);
    let plain = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: AAD })
        .unwrap_or_else(|_| die("decryption failed: wrong recovery secret or tampered backup"));
    let v = tvk::codec::decode(plain.strip_suffix(b"\n").unwrap_or(&plain)).unwrap_or_else(|e| die(e));
    let id = tvk::keyfile::Identity::from_secret_value(&v).unwrap_or_else(|e| die(e));
    id.save(out).unwrap_or_else(|e| die(e));
    println!("{}", serde_json::json!({"restored": out, "id": id.id}));
}
