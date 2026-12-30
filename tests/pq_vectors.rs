//! The post-quantum verifiers against NIST's ACVP sigVer vectors (ML-DSA,
//! FIPS 204; SLH-DSA, FIPS 205; pure, external interface, with a context).
//! Feature-gated and skip-if-absent: the vectors live under `test-vectors/pq/`.
#![cfg(feature = "pq")]

use octet_attest_verify::pq::verify;
use octet_attest_verify::sigalg::{AlgPolicy, SigAlg};
use octet_attest_verify::AttestError;
use serde_json::Value;

fn vectors() -> Option<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/test-vectors/pq/acvp-sigver.json"
    );
    match std::fs::read_to_string(path) {
        Ok(s) => Some(serde_json::from_str(&s).unwrap()),
        Err(_) => {
            eprintln!("skipping: no {path}");
            None
        }
    }
}

fn hex(v: &Value) -> Vec<u8> {
    ::hex::decode(v.as_str().unwrap()).unwrap()
}

/// Accepts every post-quantum algorithm by name.
fn opt_in() -> AlgPolicy {
    let names: Vec<&str> = SigAlg::OPT_IN.iter().map(|a| a.name()).collect();
    AlgPolicy::from_names(Some(&names), &[] as &[&str]).unwrap()
}

#[test]
fn acvp_sigver_vectors() {
    let Some(doc) = vectors() else { return };
    let policy = opt_in();
    let mut seen = std::collections::BTreeMap::<String, (usize, usize)>::new();
    for c in doc["cases"].as_array().unwrap() {
        let alg: SigAlg = c["alg"].as_str().unwrap().parse().unwrap();
        let got = verify(
            &policy,
            alg,
            &hex(&c["pk"]),
            &hex(&c["message"]),
            &hex(&c["context"]),
            &hex(&c["signature"]),
        );
        let want = c["valid"].as_bool().unwrap();
        match (want, &got) {
            (true, Ok(())) | (false, Err(AttestError::SignatureInvalid(_))) => {}
            _ => panic!("{}: want valid={want}, got {got:?}", c["source"]),
        }
        let e = seen.entry(alg.name().into()).or_default();
        if want {
            e.0 += 1
        } else {
            e.1 += 1
        }
    }
    // Every parameter set is covered, with both outcomes.
    assert_eq!(seen.len(), SigAlg::OPT_IN.len(), "{seen:?}");
    assert!(
        seen.values().all(|(ok, bad)| *ok > 0 && *bad > 0),
        "{seen:?}"
    );
}

/// A valid signature is still refused unless the policy names its algorithm;
/// the classic algorithms are not verified here.
#[test]
fn the_policy_comes_first() {
    let Some(doc) = vectors() else { return };
    let c = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["valid"] == true && c["alg"] == "ml-dsa-44")
        .unwrap();
    let args = (
        hex(&c["pk"]),
        hex(&c["message"]),
        hex(&c["context"]),
        hex(&c["signature"]),
    );
    let run = |p: &AlgPolicy, alg| verify(p, alg, &args.0, &args.1, &args.2, &args.3);
    assert_eq!(run(&opt_in(), SigAlg::MlDsa44), Ok(()));
    assert_eq!(
        run(&AlgPolicy::default(), SigAlg::MlDsa44),
        Err(AttestError::AlgorithmRefused(SigAlg::MlDsa44))
    );
    let deny = AlgPolicy::from_names(Some(&["ml-dsa-44"]), &["ml-dsa-44"]).unwrap();
    assert_eq!(
        run(&deny, SigAlg::MlDsa44),
        Err(AttestError::AlgorithmRefused(SigAlg::MlDsa44))
    );
    assert_eq!(
        run(&opt_in(), SigAlg::EcdsaP256Sha256),
        Err(AttestError::UnsupportedAlgorithm(SigAlg::EcdsaP256Sha256))
    );
    // Another ML-DSA parameter set: the encoding doesn't fit, so it doesn't verify.
    assert_eq!(
        run(&opt_in(), SigAlg::MlDsa65),
        Err(AttestError::SignatureInvalid(SigAlg::MlDsa65))
    );
    // A context over 255 bytes is refused.
    let long = vec![0u8; 256];
    assert_eq!(
        verify(&opt_in(), SigAlg::MlDsa44, &args.0, &args.1, &long, &args.3),
        Err(AttestError::SignatureInvalid(SigAlg::MlDsa44))
    );
}
