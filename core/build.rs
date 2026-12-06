// Link the system OpenSSL 3.5+ libcrypto (SLH-DSA provider). No vendored crypto.
fn main() {
    println!("cargo:rerun-if-env-changed=OPENSSL_DIR");
    let dir = std::env::var("OPENSSL_DIR").ok().or_else(|| {
        for c in ["/opt/homebrew/opt/openssl@3", "/usr/local/opt/openssl@3"] {
            if std::path::Path::new(c).exists() { return Some(c.to_string()); }
        }
        None
    });
    if let Some(d) = dir {
        println!("cargo:rustc-link-search=native={}/lib", d);
    }
    println!("cargo:rustc-link-lib=dylib=crypto");
}
