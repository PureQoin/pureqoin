//! Independent known-answer tests: NIST ACVP SLH-DSA vectors (keyGen, sigGen,
//! sigVer) for the two hash-based parameter sets and ML-DSA vectors for
//! ML-DSA-44/65/87 (pure; external and internal interfaces), run through the
//! same OpenSSL adapter used by consensus. Also checks RFC 9909 raw key layout:
//! public key = PK.seed || PK.root (64 bytes), secret = SK.seed||SK.prf||PK.
use serde_json::Value as J;
use tvk::crypto::{verify_with, SecretKey, SignOpts, Suite};

fn suite(ps: &str) -> Suite {
    match ps {
        "SLH-DSA-SHA2-256f" => Suite::Sha2_256f,
        "SLH-DSA-SHAKE-256s" => Suite::Shake256s,
        _ => panic!("unexpected parameter set {ps}"),
    }
}
fn hx(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().to_lowercase()).unwrap()
}

#[test]
fn acvp_slh_dsa() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/kat/slh-dsa-acvp.json");
    let j: J = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let (mut kg, mut sg, mut sv_ok, mut sv_bad) = (0, 0, 0, 0);
    for g in j["groups"].as_array().unwrap() {
        let s = suite(g["parameterSet"].as_str().unwrap());
        let kind = g["kind"].as_str().unwrap();
        let internal = g["signatureInterface"].as_str() == Some("internal");
        for t in g["tests"].as_array().unwrap() {
            match kind {
                "keyGen" => {
                    let mut seed = hx(&t["skSeed"]);
                    seed.extend(hx(&t["skPrf"]));
                    seed.extend(hx(&t["pkSeed"]));
                    let sk = SecretKey::from_seed(s, &seed).unwrap();
                    assert_eq!(sk.raw(), &hx(&t["sk"])[..], "keyGen sk tc {}", t["tcId"]);
                    assert_eq!(&sk.public()[..], &hx(&t["pk"])[..], "keyGen pk tc {}", t["tcId"]);
                    assert_eq!(sk.public().len(), 64);
                    kg += 1;
                }
                "sigGen" => {
                    let sk = SecretKey::from_raw(s, &hx(&t["sk"])).unwrap();
                    let ctx = if internal { vec![] } else { hx(&t["context"]) };
                    let ent = t.get("additionalRandomness").map(hx);
                    let opts = SignOpts {
                        deterministic: g["deterministic"].as_bool().unwrap(),
                        context: &ctx,
                        entropy: ent.as_deref(),
                        raw_message: internal,
                    };
                    let sig = sk.sign_with(&hx(&t["message"]), opts).unwrap();
                    assert_eq!(sig, hx(&t["signature"]), "sigGen tc {}", t["tcId"]);
                    sg += 1;
                }
                "sigVer" => {
                    let ctx = if internal { vec![] } else { hx(&t["context"]) };
                    let ok = verify_with(s, &hx(&t["pk"]), &hx(&t["message"]), &hx(&t["signature"]), &ctx, internal);
                    let want = t["testPassed"].as_bool().unwrap();
                    assert_eq!(ok, want, "sigVer tc {} ({})", t["tcId"], t["reason"]);
                    if want {
                        sv_ok += 1
                    } else {
                        sv_bad += 1
                    }
                }
                _ => unreachable!(),
            }
        }
    }
    eprintln!("ACVP: keyGen {kg}, sigGen {sg}, sigVer pass {sv_ok} / reject {sv_bad}");
    assert!(kg >= 20 && sg >= 16 && sv_ok >= 8 && sv_bad >= 8);
}

#[test]
fn timing_report() {
    use std::time::Instant;
    for s in tvk::crypto::ALL_SUITES {
        let sk = SecretKey::generate(s).unwrap();
        let msg = vec![7u8; 600];
        let t = Instant::now();
        let n = if s.is_hash() { 5 } else { 500 };
        let mut sig = vec![];
        for _ in 0..n {
            sig = sk.sign(&msg).unwrap();
        }
        let sign_ms = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
        let t = Instant::now();
        for _ in 0..n {
            assert!(tvk::crypto::verify_raw(s, &sk.public(), &msg, &sig));
        }
        let ver_ms = t.elapsed().as_secs_f64() * 1000.0 / n as f64;
        eprintln!("{}: sign {sign_ms:.3} ms, verify {ver_ms:.3} ms (incl. key load; sig {} B, pk {} B)", s.display(), s.sig_len(), s.pk_len());
    }
}

fn ml_suite(ps: &str) -> Suite {
    match ps {
        "ML-DSA-44" => Suite::MlDsa44,
        "ML-DSA-65" => Suite::MlDsa65,
        "ML-DSA-87" => Suite::MlDsa87,
        _ => panic!("unexpected parameter set {ps}"),
    }
}

#[test]
fn acvp_ml_dsa() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/kat/ml-dsa-acvp.json");
    let j: J = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let (mut kg, mut sg, mut sv_ok, mut sv_bad) = (0, 0, 0, 0);
    for g in j["groups"].as_array().unwrap() {
        let s = ml_suite(g["parameterSet"].as_str().unwrap());
        let internal = g["signatureInterface"].as_str() == Some("internal");
        for t in g["tests"].as_array().unwrap() {
            match g["kind"].as_str().unwrap() {
                "keyGen" => {
                    let sk = SecretKey::from_seed(s, &hx(&t["seed"])).unwrap();
                    assert_eq!(&sk.public()[..], &hx(&t["pk"])[..], "keyGen pk tc {}", t["tcId"]);
                    assert_eq!(sk.expanded().unwrap(), hx(&t["sk"]), "keyGen sk tc {}", t["tcId"]);
                    assert_eq!(sk.public().len(), s.pk_len());
                    kg += 1;
                }
                "sigGen" => {
                    let sk = SecretKey::from_expanded(s, &hx(&t["sk"])).unwrap();
                    let ctx = if internal { vec![] } else { hx(&t["context"]) };
                    let ent = t.get("rnd").map(hx);
                    let det = g["deterministic"].as_bool().unwrap();
                    let opts = SignOpts { deterministic: det, context: &ctx, entropy: if det { None } else { ent.as_deref() }, raw_message: internal };
                    let sig = sk.sign_with(&hx(&t["message"]), opts).unwrap();
                    assert_eq!(sig, hx(&t["signature"]), "sigGen tc {}", t["tcId"]);
                    sg += 1;
                }
                "sigVer" => {
                    let ctx = if internal { vec![] } else { hx(&t["context"]) };
                    let ok = verify_with(s, &hx(&t["pk"]), &hx(&t["message"]), &hx(&t["signature"]), &ctx, internal);
                    let want = t["testPassed"].as_bool().unwrap();
                    assert_eq!(ok, want, "sigVer tc {} ({})", t["tcId"], t["reason"]);
                    if want {
                        sv_ok += 1
                    } else {
                        sv_bad += 1
                    }
                }
                k => panic!("kind {k}"),
            }
        }
    }
    eprintln!("ML-DSA ACVP: keyGen {kg}, sigGen {sg}, sigVer pass {sv_ok} / reject {sv_bad}");
    assert!(kg >= 12 && sg >= 18 && sv_ok >= 12 && sv_bad >= 18);
}
