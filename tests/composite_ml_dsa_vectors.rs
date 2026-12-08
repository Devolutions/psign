//! RFC 10073 Appendix E test vectors (`tests/fixtures/composite-ml-dsa/rfc10073-test-vectors.json`).

use base64::Engine as _;
use psign_core::composite_ml_dsa::{self, CompositeMlDsaAlgorithm};
use psign_signing::composite_ml_dsa_key::CompositeMlDsaPrivateKey;
use x509_cert::der::Decode as _;

struct Vectors {
    message: Vec<u8>,
    ctx: Vec<u8>,
    tests: Vec<serde_json::Value>,
}

fn b64(value: &serde_json::Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(value.as_str().expect("base64 string"))
        .expect("valid base64")
}

fn vectors() -> Vectors {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/composite-ml-dsa/rfc10073-test-vectors.json");
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("read test vectors")).unwrap();
    Vectors {
        message: b64(&json["m"]),
        ctx: b64(&json["ctx"]),
        tests: json["tests"].as_array().unwrap().clone(),
    }
}

fn algorithm(test: &serde_json::Value) -> CompositeMlDsaAlgorithm {
    let id = test["tcId"].as_str().unwrap();
    CompositeMlDsaAlgorithm::from_name(id).unwrap_or_else(|| panic!("unknown tcId {id}"))
}

#[test]
fn every_rfc10073_algorithm_has_a_vector() {
    let v = vectors();
    let mut seen: Vec<_> = v.tests.iter().map(algorithm).collect();
    seen.sort_by_key(|alg| alg.oid().to_string());
    seen.dedup();
    assert_eq!(seen.len(), CompositeMlDsaAlgorithm::ALL.len());
}

#[test]
fn supported_vectors_verify_with_and_without_context() {
    let v = vectors();
    for test in &v.tests {
        let alg = algorithm(test);
        let pk = b64(&test["pk"]);
        if !alg.is_supported() {
            let err =
                composite_ml_dsa::verify(alg, &pk, &v.message, &b64(&test["s"]), &[]).unwrap_err();
            assert!(err.to_string().contains("not supported"), "{alg}: {err:#}");
            continue;
        }
        let s = b64(&test["s"]);
        let s_ctx = b64(&test["sWithContext"]);
        composite_ml_dsa::verify(alg, &pk, &v.message, &s, &[])
            .unwrap_or_else(|e| panic!("{alg} s: {e:#}"));
        composite_ml_dsa::verify(alg, &pk, &v.message, &s_ctx, &v.ctx)
            .unwrap_or_else(|e| panic!("{alg} sWithContext: {e:#}"));
        // Context binding and message binding.
        assert!(composite_ml_dsa::verify(alg, &pk, &v.message, &s_ctx, &[]).is_err());
        assert!(composite_ml_dsa::verify(alg, &pk, &v.message, &s, &v.ctx).is_err());
        assert!(composite_ml_dsa::verify(alg, &pk, b"tampered", &s, &[]).is_err());
    }
}

#[test]
fn supported_vector_keys_import_and_sign() {
    let v = vectors();
    for test in &v.tests {
        let alg = algorithm(test);
        if !alg.is_supported() {
            continue;
        }
        let pk = b64(&test["pk"]);
        let sk = b64(&test["sk"]);
        let key = CompositeMlDsaPrivateKey::from_pkcs8_der(&b64(&test["sk_pkcs8"]))
            .unwrap_or_else(|e| panic!("{alg} sk_pkcs8: {e:#}"));
        assert_eq!(key.algorithm(), alg);
        assert_eq!(key.public_key(), pk.as_slice(), "{alg} derived public key");
        assert_eq!(
            key.private_key_bytes().unwrap().as_slice(),
            sk.as_slice(),
            "{alg} re-encoded private key"
        );
        assert_eq!(
            key.to_pkcs8_der().unwrap().as_slice(),
            b64(&test["sk_pkcs8"]).as_slice(),
            "{alg} re-encoded PKCS#8"
        );
        let raw = CompositeMlDsaPrivateKey::from_private_key_bytes(alg, &sk).unwrap();
        assert_eq!(raw.public_key(), pk.as_slice());

        let sig = key.sign_with_context(&v.message, &v.ctx).unwrap();
        composite_ml_dsa::verify(alg, &pk, &v.message, &sig, &v.ctx)
            .unwrap_or_else(|e| panic!("{alg} psign signature: {e:#}"));
    }
}

#[test]
fn supported_vector_certificates_verify_their_self_signature() {
    let v = vectors();
    for test in &v.tests {
        let alg = algorithm(test);
        let cert_der = b64(&test["x5c"]);
        let cert = x509_cert::Certificate::from_der(&cert_der).expect("x5c certificate");
        assert_eq!(composite_ml_dsa::certificate_algorithm(&cert), Some(alg));
        if !alg.is_supported() {
            continue;
        }
        assert_eq!(
            cert.tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes(),
            b64(&test["pk"]).as_slice()
        );
        let parts = psign_core::ml_dsa::split_signed_structure(&cert_der).unwrap();
        composite_ml_dsa::verify_with_spki(
            &cert.tbs_certificate.subject_public_key_info,
            &parts.signature_algorithm,
            parts.tbs,
            parts.signature,
        )
        .unwrap_or_else(|e| panic!("{alg} x5c: {e:#}"));

        // The picky-based chain code dispatches composite signatures to psign.
        let picky_cert = picky::x509::Cert::from_der(&cert_der).expect("picky parses x5c");
        assert!(psign_core::chain::cert_is_ml_dsa_signed(&picky_cert));
        psign_core::chain::verify_cert_signature(&picky_cert, &picky_cert)
            .unwrap_or_else(|e| panic!("{alg} picky x5c: {e:#}"));
    }
}
