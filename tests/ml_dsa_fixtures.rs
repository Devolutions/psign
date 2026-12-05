//! Committed pure ML-DSA Authenticode fixtures (`tests/fixtures/ml-dsa-authenticode`): the test-only
//! ML-DSA-44/65/87 code-signing PKI, psign-signed vectors for every CMS-based format, and native
//! Windows SDK `signtool.exe` ML-DSA signatures. Regenerate with
//! `scripts/ci/build-ml-dsa-authenticode-fixtures.ps1`.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use psign_core::ml_dsa::MlDsaParameterSet;
use psign_core::pkcs7::CmsSignerKeyKind;
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;
use x509_cert::der::Decode as _;

const SETS: [(&str, MlDsaParameterSet); 3] = [
    ("ml-dsa-44", MlDsaParameterSet::MlDsa44),
    ("ml-dsa-65", MlDsaParameterSet::MlDsa65),
    ("ml-dsa-87", MlDsaParameterSet::MlDsa87),
];

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixture_dir() -> PathBuf {
    repo().join("tests/fixtures/ml-dsa-authenticode")
}

fn manifest() -> Value {
    let text = std::fs::read_to_string(fixture_dir().join("ml-dsa-fixtures.json"))
        .expect("read ml-dsa-fixtures.json");
    serde_json::from_str(&text).expect("parse ml-dsa-fixtures.json")
}

fn entries() -> Vec<Value> {
    manifest()["entries"]
        .as_array()
        .expect("entries array")
        .clone()
}

fn password() -> String {
    manifest()["pfx_password"]
        .as_str()
        .expect("pfx_password")
        .to_owned()
}

fn pki(set: &str, file: &str) -> PathBuf {
    fixture_dir().join("pki").join(format!("{set}-{file}"))
}

fn psign_tool() -> Command {
    Command::cargo_bin("psign-tool").expect("psign-tool binary")
}

fn parse_cert(path: &Path) -> Certificate {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Certificate::from_der(&bytes).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// Verify a committed signed fixture against `trusted_ca` with the command that fits its format.
fn verify(format: &str, path: &Path, trusted_ca: &Path) -> assert_cmd::assert::Assert {
    let mut cmd = psign_tool();
    match format {
        "msix" => cmd.args(["portable", "trust-verify-msix"]).arg(path),
        "catalog" => cmd.args(["portable", "trust-verify-catalog"]).arg(path),
        _ => cmd
            .args(["--mode", "portable", "verify"])
            .arg(path)
            .arg("--trusted-ca")
            .arg(trusted_ca),
    };
    if matches!(format, "msix" | "catalog") {
        cmd.arg("--trusted-ca").arg(trusted_ca);
    }
    cmd.assert()
}

#[test]
fn manifest_entries_match_committed_bytes() {
    let entries = entries();
    assert_eq!(entries.len(), 84, "ML-DSA fixture inventory changed");
    for entry in &entries {
        let rel = entry["path"].as_str().expect("path");
        let bytes = std::fs::read(repo().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert_eq!(
            bytes.len() as u64,
            entry["size_bytes"].as_u64().expect("size_bytes"),
            "size mismatch for {rel}"
        );
        let hash: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(hash, entry["sha256"].as_str().expect("sha256"), "{rel}");
    }
    for (set, _) in SETS {
        for format in [
            "pe",
            "cab",
            "msi",
            "powershell",
            "vbscript",
            "jscript",
            "wsf",
            "wim",
            "esd",
            "zip",
            "nuget",
            "msix",
            "catalog",
        ] {
            assert!(
                entries.iter().any(|e| e["kind"] == "signed"
                    && e["signer"] == "psign"
                    && e["parameter_set"] == set
                    && e["format"] == format),
                "missing psign-signed {format} fixture for {set}"
            );
        }
    }
}

#[test]
fn committed_pki_is_a_valid_ml_dsa_code_signing_chain() {
    let now = picky::x509::date::UtcDate::now();
    for (set, parameter_set) in SETS {
        let root = parse_cert(&pki(set, "root-ca.crt"));
        let leaf = parse_cert(&pki(set, "code-signing.crt"));
        assert_eq!(
            psign_core::ml_dsa::certificate_parameter_set(&root),
            Some(parameter_set)
        );
        assert_eq!(
            psign_core::ml_dsa::certificate_parameter_set(&leaf),
            Some(parameter_set)
        );
        for cert in [&root, &leaf] {
            assert_eq!(
                MlDsaParameterSet::from_oid(&cert.signature_algorithm.oid),
                Some(parameter_set),
                "{set} certificates must be signed with id-ml-dsa-*"
            );
            assert!(
                cert.signature_algorithm.parameters.is_none(),
                "RFC 9881 requires absent ML-DSA AlgorithmIdentifier parameters"
            );
        }
        let eku = leaf
            .tbs_certificate
            .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
            .expect("decode EKU")
            .expect("leaf EKU present")
            .1;
        assert!(
            eku.0
                .iter()
                .any(|oid| oid.to_string() == "1.3.6.1.5.5.7.3.3"),
            "{set} leaf must carry the Code Signing EKU"
        );

        let root_picky =
            picky::x509::Cert::from_der(&std::fs::read(pki(set, "root-ca.crt")).unwrap())
                .expect("picky root");
        let leaf_picky =
            picky::x509::Cert::from_der(&std::fs::read(pki(set, "code-signing.crt")).unwrap())
                .expect("picky leaf");
        psign_core::chain::verify_cert_chain_at(&leaf_picky, &[&root_picky], &now)
            .unwrap_or_else(|e| panic!("{set} leaf -> root chain: {e:#}"));

        // PFX: signer certificate, matching ML-DSA private key, and the bundled root.
        let pfx = std::fs::read(pki(set, "code-signing.pfx")).expect("read leaf PFX");
        let identity =
            psign_signing::pkcs12::parse_pfx_identity(&pfx, &password()).expect("parse leaf PFX");
        assert_eq!(
            identity.signer_cert_der,
            std::fs::read(pki(set, "code-signing.crt")).unwrap()
        );
        assert_eq!(
            identity.chain_certs_der,
            vec![std::fs::read(pki(set, "root-ca.crt")).unwrap()]
        );
        let pfx_key = psign_signing::ml_dsa_key::MlDsaPrivateKey::from_pem_or_der(
            identity.private_key_pem.as_bytes(),
        )
        .expect("parse PFX key")
        .expect("PFX key is ML-DSA");
        assert_eq!(pfx_key.parameter_set(), parameter_set);
        assert!(pfx_key.matches_certificate(&leaf));
        assert!(psign_signing::pkcs12::parse_pfx_identity(&pfx, "wrong password").is_err());

        // PKCS#8 key file (seed form) matches the same certificate.
        let key_file = std::fs::read(pki(set, "code-signing.key")).expect("read key");
        let key = psign_signing::ml_dsa_key::MlDsaPrivateKey::from_pem_or_der(&key_file)
            .expect("parse PKCS#8 key")
            .expect("PKCS#8 key is ML-DSA");
        assert!(key.matches_certificate(&leaf));
        assert!(
            key.seed().is_some(),
            "committed key keeps the RFC 9881 seed form"
        );
    }
}

#[test]
fn committed_signed_fixtures_verify_with_their_root_only() {
    for entry in entries().iter().filter(|e| e["kind"] == "signed") {
        let rel = entry["path"].as_str().expect("path");
        let set = entry["parameter_set"].as_str().expect("parameter_set");
        let format = entry["format"].as_str().expect("format");
        let path = repo().join(rel);
        verify(format, &path, &pki(set, "root-ca.crt")).success();
        let other = SETS
            .iter()
            .map(|(name, _)| *name)
            .find(|name| *name != set)
            .expect("another set");
        verify(format, &path, &pki(other, "root-ca.crt")).failure();
    }
}

#[test]
fn committed_pe_and_catalog_signers_use_ml_dsa_and_manifest_digest() {
    for entry in entries()
        .iter()
        .filter(|e| e["kind"] == "signed" && matches!(e["format"].as_str(), Some("pe" | "catalog")))
    {
        let rel = entry["path"].as_str().expect("path");
        let bytes = std::fs::read(repo().join(rel)).expect("read fixture");
        let pkcs7 = if entry["format"] == "pe" {
            psign_core::verify_pe::pe_nth_pkcs7_signed_data_der(&bytes, 0).expect("PE PKCS#7")
        } else {
            bytes
        };
        let sd = psign_core::pkcs7::parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let set = SETS
            .iter()
            .find(|(name, _)| entry["parameter_set"] == *name)
            .expect("known set")
            .1;
        assert_eq!(
            psign_core::pkcs7::signed_data_signer_key_kind(&sd, 0).expect("signer kind"),
            CmsSignerKeyKind::MlDsa(set),
            "{rel}"
        );
        let si = &sd.signer_infos.0.as_slice()[0];
        assert!(si.signature_algorithm.parameters.is_none(), "{rel}");
        assert_eq!(si.signature.as_bytes().len(), set.signature_len(), "{rel}");
        let expected_digest = match entry["digest"].as_str().expect("digest") {
            "sha256" => "2.16.840.1.101.3.4.2.1",
            "sha384" => "2.16.840.1.101.3.4.2.2",
            "sha512" => "2.16.840.1.101.3.4.2.3",
            other => panic!("unexpected digest {other}"),
        };
        assert_eq!(si.digest_alg.oid.to_string(), expected_digest, "{rel}");
    }
}

/// Deterministic ML-DSA: re-signing the committed source with the committed key reproduces the
/// committed fixture byte for byte (catches any drift in CMS/Authenticode encoding or signing).
#[test]
fn reproducible_fixtures_resign_byte_identically() {
    let temp = tempfile::tempdir().expect("tempdir");
    let password = password();
    let mut checked = 0;
    for entry in entries()
        .iter()
        .filter(|e| e["kind"] == "signed" && e["reproducible"] == true)
    {
        let rel = entry["path"].as_str().expect("path");
        let set = entry["parameter_set"].as_str().expect("parameter_set");
        let digest = entry["digest"].as_str().expect("digest");
        let source = repo().join(entry["source"].as_str().expect("source"));
        let name = Path::new(rel).file_name().expect("file name");
        let out = temp
            .path()
            .join(format!("{set}-{}", name.to_string_lossy()));
        let source_is_catalog = source.extension().is_some_and(|e| e == "cat");
        if entry["format"] == "catalog" && !source_is_catalog {
            psign_tool()
                .args(["portable", "sign-catalog", "--cert"])
                .arg(pki(set, "code-signing.crt"))
                .arg("--key")
                .arg(pki(set, "code-signing.key"))
                .arg("--chain-cert")
                .arg(pki(set, "root-ca.crt"))
                .args(["--digest", digest, "--output"])
                .arg(&out)
                .arg(&source)
                .assert()
                .success();
        } else {
            std::fs::copy(&source, &out).expect("copy source");
            psign_tool()
                .args(["--mode", "portable", "sign", "--pfx"])
                .arg(pki(set, "code-signing.pfx"))
                .args(["--password", &password, "--digest", digest])
                .arg(&out)
                .assert()
                .success();
        }
        assert!(
            std::fs::read(&out).expect("read re-signed")
                == std::fs::read(repo().join(rel)).unwrap(),
            "re-signing {} does not reproduce {rel}",
            source.display()
        );
        checked += 1;
    }
    assert_eq!(checked, 39, "reproducible fixture count changed");
}

/// Native Windows SDK `signtool.exe` ML-DSA signatures (hedged, so only verified, not reproduced).
#[test]
fn native_signtool_fixtures_are_ml_dsa_authenticode() {
    let native: Vec<Value> = entries()
        .into_iter()
        .filter(|e| e["signer"] == "signtool")
        .collect();
    assert_eq!(
        native.len(),
        3 * 8,
        "native signtool vectors for eight formats per parameter set"
    );
    for (set, _) in SETS {
        for format in [
            "pe", "cab", "msi", "vbscript", "jscript", "wsf", "wim", "catalog",
        ] {
            assert!(
                native
                    .iter()
                    .any(|e| e["parameter_set"] == set && e["format"] == format),
                "missing native signtool {format} fixture for {set}"
            );
        }
    }
    for entry in native.iter().filter(|e| e["format"] == "pe") {
        let rel = entry["path"].as_str().expect("path");
        let bytes = std::fs::read(repo().join(rel)).expect("read native fixture");
        let pkcs7 = psign_core::verify_pe::pe_nth_pkcs7_signed_data_der(&bytes, 0).expect("PKCS#7");
        let sd = psign_core::pkcs7::parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        assert!(matches!(
            psign_core::pkcs7::signed_data_signer_key_kind(&sd, 0).expect("signer kind"),
            CmsSignerKeyKind::MlDsa(_)
        ));
        // signtool adds SpcSpOpusInfo and SpcStatementType; psign's verifier must accept them.
        let attrs = sd.signer_infos.0.as_slice()[0]
            .signed_attrs
            .as_ref()
            .expect("signed attributes");
        assert!(
            attrs
                .iter()
                .any(|a| a.oid.to_string() == "1.3.6.1.4.1.311.2.1.12"),
            "{rel} should be a genuine signtool signature (SpcSpOpusInfo)"
        );
    }
}

/// Windows `WinVerifyTrust` accepts psign's ML-DSA signatures: verification of every committed
/// psign-signed Authenticode fixture (PE, CAB, MSI, PowerShell, WSH, WIM/ESD, catalogs) stops only at trust of the test root (`CERT_E_UNTRUSTEDROOT` when the
/// root is embedded, as psign does; `CERT_E_CHAINING` when it is not, as signtool does), never at a
/// digest or signature error. Skipped when the OS cannot verify ML-DSA (probed with the native
/// signtool fixture).
#[cfg(windows)]
#[test]
fn windows_winverifytrust_accepts_psign_ml_dsa_signatures() {
    const UNTRUSTED_ROOT: &str = "0x800B0109";
    const CHAINING: &str = "0x800B010A";
    let native_verify = |path: &Path| {
        let output = psign_tool()
            .args(["verify", "--policy", "pa"])
            .arg(path)
            .output()
            .expect("run psign-tool verify");
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    let probe = native_verify(
        &fixture_dir()
            .join("native")
            .join("ml-dsa-65-signtool-tiny32-pe-alias.exe"),
    );
    if !(probe.contains(UNTRUSTED_ROOT) || probe.contains(CHAINING)) {
        eprintln!("skipping: this Windows build cannot verify ML-DSA Authenticode\n{probe}");
        return;
    }
    let mut checked = 0;
    for entry in entries().iter().filter(|e| {
        e["kind"] == "signed"
            && e["signer"] == "psign"
            && matches!(
                e["format"].as_str(),
                Some(
                    "pe" | "cab"
                        | "msi"
                        | "powershell"
                        | "vbscript"
                        | "jscript"
                        | "wsf"
                        | "wim"
                        | "esd"
                        | "catalog"
                )
            )
    }) {
        let rel = entry["path"].as_str().expect("path");
        let text = native_verify(&repo().join(rel));
        assert!(
            text.contains(UNTRUSTED_ROOT),
            "WinVerifyTrust should only reject {rel} for its untrusted test root\n{text}"
        );
        checked += 1;
    }
    assert_eq!(checked, 3 * 11);
}
