//! Composite ML-DSA (RFC 10073 / RFC 10082) Authenticode end to end: test PKI generation, portable
//! signing of every CMS-based format, portable trust verification, PFX / certificate-store round
//! trips, mixed RSA / pure ML-DSA / composite chains, and the RFC 10082 digest rule.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;

const PASSWORD: &str = "CompositePass123!";

fn psign_tool() -> Command {
    Command::cargo_bin("psign-tool").expect("psign-tool binary")
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

struct Root {
    cer: PathBuf,
    pfx: PathBuf,
}

struct Leaf {
    pfx: PathBuf,
    cer: PathBuf,
    key: PathBuf,
    subject: String,
}

fn generate_root(dir: &Path, algorithm: &str) -> Root {
    let cer = dir.join(format!("{algorithm}-root.cer"));
    let pfx = dir.join(format!("{algorithm}-root.pfx"));
    psign_tool()
        .args([
            "portable",
            "generate-root-ca",
            "--key-algorithm",
            algorithm,
            "--subject",
        ])
        .arg(format!("CN=psign {algorithm} Test Root CA, C=CA"))
        .arg("--cert-out")
        .arg(&cer)
        .arg("--pfx-out")
        .arg(&pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();
    Root { cer, pfx }
}

fn issue_leaf(dir: &Path, root: &Root, algorithm: &str) -> Leaf {
    let subject = format!("CN=psign {algorithm} Code Signing, C=CA");
    let pfx = dir.join(format!("{algorithm}-leaf.pfx"));
    let cer = dir.join(format!("{algorithm}-leaf.cer"));
    let key = dir.join(format!("{algorithm}-leaf.key"));
    psign_tool()
        .args([
            "portable",
            "issue-code-signing-cert",
            "--key-algorithm",
            algorithm,
            "--ca-pfx",
        ])
        .arg(&root.pfx)
        .args([
            "--ca-password",
            PASSWORD,
            "--subject",
            &subject,
            "--pfx-out",
        ])
        .arg(&pfx)
        .args(["--password", PASSWORD, "--cert-out"])
        .arg(&cer)
        .arg("--key-out")
        .arg(&key)
        .assert()
        .success();
    Leaf {
        pfx,
        cer,
        key,
        subject,
    }
}

fn sign_portable(leaf: &Leaf, digest: &str, path: &Path) -> assert_cmd::assert::Assert {
    psign_tool()
        .args(["--mode", "portable", "sign", "--pfx"])
        .arg(&leaf.pfx)
        .args(["--password", PASSWORD, "--digest", digest])
        .arg(path)
        .assert()
}

fn verify_portable(trusted_ca: &Path, path: &Path) -> assert_cmd::assert::Assert {
    psign_tool()
        .args(["--mode", "portable", "verify", "--trusted-ca"])
        .arg(trusted_ca)
        .arg(path)
        .assert()
}

fn copy_fixture(dir: &Path, prefix: &str, rel: &str) -> PathBuf {
    let name = Path::new(rel).file_name().expect("fixture name");
    let target = dir.join(format!("{prefix}-{}", name.to_string_lossy()));
    std::fs::copy(fixture(rel), &target).expect("copy fixture");
    target
}

/// Every CMS-based Authenticode format portable signing supports; each is signed twice (re-signing
/// replaces the signature) and verified after both passes.
const FORMATS: &[&str] = &[
    "generated-unsigned/pe/tiny32-pe-alias.exe",
    "generated-unsigned/winmd/tiny64-pe-copy.winmd",
    "generated-unsigned/cab/sample.cab",
    "generated-unsigned/installer/tiny.msi",
    "generated-unsigned/wim-esd/tiny.wim",
    "generated-unsigned/wim-esd/tiny.esd",
    "generated-unsigned/catalog/sample.cat",
    "unsigned-sample.ps1",
    "unsigned-sample.vbs",
    "unsigned-sample.js",
    "unsigned-sample.wsf",
    "zip-authenticode/unsigned/sample.zip",
    "package-signing/unsigned/sample.nupkg",
];

#[test]
fn composite_sign_and_trust_verify_every_authenticode_format() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    for (algorithm, digest) in [
        ("mldsa65-ecdsa-p256-sha512", "sha512"),
        ("mldsa44-rsa2048-pss-sha256", "sha256"),
    ] {
        let root = generate_root(dir, algorithm);
        let leaf = issue_leaf(dir, &root, algorithm);
        for rel in FORMATS {
            let target = copy_fixture(dir, algorithm, rel);
            let passes = if rel.ends_with(".nupkg") || rel.ends_with(".zip") {
                1
            } else {
                2
            };
            for _ in 0..passes {
                sign_portable(&leaf, digest, &target).success();
                verify_portable(&root.cer, &target).success();
            }
        }

        // MSIX: the package Publisher must match the signer subject.
        let msix = dir.join(format!("{algorithm}-sample.msix"));
        psign_tool()
            .args(["portable", "msix-set-publisher"])
            .arg(fixture("generated-unsigned/msix/sample.msix"))
            .args(["--publisher", &leaf.subject, "--output"])
            .arg(&msix)
            .assert()
            .success();
        sign_portable(&leaf, digest, &msix).success();
        psign_tool()
            .args(["portable", "trust-verify-msix"])
            .arg(&msix)
            .arg("--trusted-ca")
            .arg(&root.cer)
            .assert()
            .success();

        // Catalog via certificate + PKCS#8 key files.
        let member = copy_fixture(dir, algorithm, "generated-unsigned/catalog/member.sys");
        let catalog = dir.join(format!("{algorithm}.cat"));
        psign_tool()
            .args(["portable", "sign-catalog", "--cert"])
            .arg(&leaf.cer)
            .arg("--key")
            .arg(&leaf.key)
            .arg("--chain-cert")
            .arg(&root.cer)
            .args(["--digest", digest, "--output"])
            .arg(&catalog)
            .arg(&member)
            .assert()
            .success();
        psign_tool()
            .args(["portable", "trust-verify-catalog"])
            .arg(&catalog)
            .arg("--trusted-ca")
            .arg(&root.cer)
            .assert()
            .success();
    }
}

/// Every supported composite algorithm except the RSA-4096 ones (whose key generation takes about a
/// minute in debug builds; the RFC 10073 vector tests cover them) signs and verifies a PE as a leaf
/// under a composite root.
#[test]
fn every_supported_composite_leaf_signs_a_pe() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa87-ecdsa-p384-sha512");
    for alg in psign_core::composite_ml_dsa::CompositeMlDsaAlgorithm::SUPPORTED {
        if matches!(
            alg.traditional(),
            psign_core::composite_ml_dsa::CompositeTraditional::RsaPss {
                modulus_bits: 4096,
                ..
            } | psign_core::composite_ml_dsa::CompositeTraditional::RsaPkcs1v15 {
                modulus_bits: 4096,
                ..
            }
        ) {
            continue;
        }
        let name = alg.cli_name();
        let digest = match alg.prehash() {
            psign_core::composite_ml_dsa::CompositePreHash::Sha256 => "sha256",
            _ => "sha512",
        };
        let leaf = issue_leaf(dir, &root, name);
        let pe = copy_fixture(dir, name, "generated-unsigned/pe/tiny32-pe-alias.exe");
        sign_portable(&leaf, digest, &pe).success();
        verify_portable(&root.cer, &pe).success();
    }
}

#[test]
fn composite_requires_the_prehash_digest() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa65-ecdsa-p256-sha512");
    let leaf = issue_leaf(dir, &root, "mldsa65-ecdsa-p256-sha512");
    for rel in [
        "generated-unsigned/pe/tiny32-pe-alias.exe",
        "unsigned-sample.ps1",
        "generated-unsigned/cab/sample.cab",
    ] {
        let target = copy_fixture(dir, "digest", rel);
        for digest in ["sha256", "sha384"] {
            sign_portable(&leaf, digest, &target)
                .failure()
                .stderr(predicate::str::contains("require the SHA-512 file digest"));
        }
    }
}

#[test]
fn composite_signature_rejects_wrong_root_and_tampering() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa44-ecdsa-p256-sha256");
    let leaf = issue_leaf(dir, &root, "mldsa44-ecdsa-p256-sha256");
    let pe = copy_fixture(dir, "signed", "generated-unsigned/pe/tiny32-pe-alias.exe");
    sign_portable(&leaf, "sha256", &pe).success();
    verify_portable(&root.cer, &pe).success();

    let other_dir = dir.join("other");
    std::fs::create_dir(&other_dir).expect("mkdir");
    let other = generate_root(&other_dir, "mldsa44-ecdsa-p256-sha256");
    verify_portable(&other.cer, &pe).failure();

    // The ECDSA component sits at the end of the composite signature, at the end of the PKCS#7
    // blob; the ML-DSA component precedes it. Flip a byte in each.
    let bytes = std::fs::read(&pe).expect("read signed PE");
    for offset in [40usize, 400] {
        let mut tampered_bytes = bytes.clone();
        let index = tampered_bytes.len() - offset;
        tampered_bytes[index] ^= 0x01;
        let tampered = dir.join(format!("tampered-{offset}.exe"));
        std::fs::write(&tampered, tampered_bytes).expect("write tampered PE");
        verify_portable(&root.cer, &tampered).failure();
    }
}

/// Verifier side of RFC 10082: a composite `SignerInfo` whose `digestAlgorithm` is not the composite
/// pre-hash is rejected. psign refuses to sign that way, so the test signs with SHA-512 and rewrites
/// the `SignerInfo.digestAlgorithm` OID (the last SHA-512 OID in the PKCS#7, after the certificates)
/// to SHA-256. The file-level verifier would stop earlier, at the SpcIndirectData digest algorithm
/// check, so the CMS signature check is called directly.
#[test]
fn composite_verifier_rejects_a_signer_info_digest_other_than_the_prehash() {
    const SHA512_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
    ];
    const SIGNED_DATA_OID: &[u8] = &[
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
    ];
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa65-ecdsa-p256-sha512");
    let leaf = issue_leaf(dir, &root, "mldsa65-ecdsa-p256-sha512");
    let pe = copy_fixture(dir, "rfc10082", "generated-unsigned/pe/tiny32-pe-alias.exe");
    sign_portable(&leaf, "sha512", &pe).success();

    // The embedded PKCS#7 ContentInfo: SEQUENCE (30 82 LL LL) { id-signedData, ... }.
    let bytes = std::fs::read(&pe).expect("read signed PE");
    let oid_at = bytes
        .windows(SIGNED_DATA_OID.len())
        .position(|w| w == SIGNED_DATA_OID)
        .expect("PKCS#7 ContentInfo");
    let start = oid_at - 4;
    assert_eq!(&bytes[start..start + 2], &[0x30, 0x82]);
    let len = usize::from(bytes[start + 2]) << 8 | usize::from(bytes[start + 3]);
    let mut pkcs7 = bytes[start..start + 4 + len].to_vec();

    let sd = psign_core::pkcs7::parse_pkcs7_signed_data_der(&pkcs7).expect("parse SignedData");
    psign_core::pkcs7::verify_signed_data_ml_dsa_signature(&sd, 0)
        .expect("SHA-512 signer verifies");

    let last = pkcs7
        .windows(SHA512_OID.len())
        .rposition(|w| w == SHA512_OID)
        .expect("SignerInfo.digestAlgorithm");
    pkcs7[last + SHA512_OID.len() - 1] = 0x01; // id-sha256
    let sd =
        psign_core::pkcs7::parse_pkcs7_signed_data_der(&pkcs7).expect("parse patched SignedData");
    let err = psign_core::pkcs7::verify_signed_data_ml_dsa_signature(&sd, 0).unwrap_err();
    assert_eq!(
        err.to_string(),
        "MLDSA65-ECDSA-P256-SHA512 SignerInfo digestAlgorithm must be SHA-512 (RFC 10082); got 2.16.840.1.101.3.4.2.1"
    );
}

#[test]
fn mixed_rsa_ml_dsa_and_composite_chains_verify() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    for (root_alg, leaf_alg, digest) in [
        ("rsa", "mldsa65-ecdsa-p384-sha512", "sha512"),
        ("ml-dsa-65", "mldsa44-ecdsa-p256-sha256", "sha256"),
        ("mldsa65-ecdsa-p256-sha512", "ml-dsa-44", "sha384"),
        ("mldsa65-ecdsa-p256-sha512", "rsa", "sha256"),
    ] {
        let sub = dir.join(format!("{root_alg}-{leaf_alg}"));
        std::fs::create_dir(&sub).expect("mkdir");
        let root = generate_root(&sub, root_alg);
        let leaf = issue_leaf(&sub, &root, leaf_alg);
        let pe = copy_fixture(&sub, leaf_alg, "generated-unsigned/pe/tiny32-pe-alias.exe");
        sign_portable(&leaf, digest, &pe).success();
        verify_portable(&root.cer, &pe).success();
    }
}

#[test]
fn composite_cert_store_import_and_thumbprint_signing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa65-ecdsa-p256-sha512");
    let leaf = issue_leaf(dir, &root, "mldsa65-ecdsa-p256-sha512");
    let store = dir.join("store");
    psign_tool()
        .args(["cert-store", "import-pfx", "--cert-store-dir"])
        .arg(&store)
        .args(["--password", PASSWORD])
        .arg(&leaf.pfx)
        .assert()
        .success()
        .stdout(predicate::str::contains("Imported private key"));
    psign_tool()
        .args(["cert-store", "import", "--cert-store-dir"])
        .arg(&store)
        .args(["--store", "Other", "--key"])
        .arg(&leaf.key)
        .arg(&leaf.cer)
        .assert()
        .success();

    use sha1::Digest as _;
    let thumbprint: String = sha1::Sha1::digest(std::fs::read(&leaf.cer).expect("read cer"))
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let pe = copy_fixture(dir, "store", "generated-unsigned/pe/tiny32-pe-alias.exe");
    psign_tool()
        .env("PSIGN_CERT_STORE", &store)
        .args([
            "--mode",
            "portable",
            "sign",
            "--cert-sha1",
            &thumbprint,
            "--digest",
            "sha512",
        ])
        .arg(&pe)
        .assert()
        .success();
    verify_portable(&root.cer, &pe).success();
}

#[test]
fn composite_xml_signature_formats_are_rejected_with_clear_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa44-ecdsa-p256-sha256");
    let leaf = issue_leaf(dir, &root, "mldsa44-ecdsa-p256-sha256");
    let vsix = copy_fixture(dir, "xml", "package-signing/unsigned/sample.vsix");
    sign_portable(&leaf, "sha256", &vsix)
        .failure()
        .stderr(predicate::str::contains("XMLDSig defines no ML-DSA"));
}

#[test]
fn unsupported_composite_key_algorithms_are_rejected() {
    let temp = tempfile::tempdir().expect("tempdir");
    psign_tool()
        .args([
            "portable",
            "generate-root-ca",
            "--key-algorithm",
            "mldsa65-ed25519-sha512",
            "--subject",
            "CN=unsupported",
            "--cert-out",
        ])
        .arg(temp.path().join("x.cer"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("invalid value"));
}

/// Windows SDK `signtool.exe` signs with psign-generated composite PFX files and psign's portable
/// verifier accepts the native signatures. Windows 11 (build 26200) implements only the four
/// ML-DSA + NIST P-256/P-384 composites below; it rejects the RSA and P-521 composites
/// (`NTE_BAD_ALGID`), so they are not exercised here.
#[cfg(windows)]
#[test]
fn native_signtool_composite_signatures_verify_with_portable_trust() {
    let Some(signtool) = native_signtool() else {
        eprintln!("skipping: Windows SDK signtool.exe not found");
        return;
    };
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let root = generate_root(dir, "mldsa87-ecdsa-p384-sha512");
    for (algorithm, digest) in [
        ("mldsa44-ecdsa-p256-sha256", "sha256"),
        ("mldsa65-ecdsa-p256-sha512", "sha512"),
        ("mldsa65-ecdsa-p384-sha512", "sha512"),
        ("mldsa87-ecdsa-p384-sha512", "sha512"),
    ] {
        let leaf = issue_leaf(dir, &root, algorithm);
        let pe = dir.join(format!("native-{algorithm}.exe"));
        std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
        let output = std::process::Command::new(&signtool)
            .args(["sign", "/f"])
            .arg(&leaf.pfx)
            .args(["/p", PASSWORD, "/fd", digest])
            .arg(&pe)
            .output()
            .expect("run signtool");
        if !output.status.success() {
            // Windows builds without composite ML-DSA in CNG cannot import or sign with the key.
            eprintln!(
                "skipping {algorithm}: native signtool could not sign on this Windows build\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            continue;
        }
        verify_portable(&root.cer, &pe).success();
    }
}

#[cfg(windows)]
fn native_signtool() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("PSIGN_NATIVE_SIGNTOOL").map(PathBuf::from) {
        return path.is_file().then_some(path);
    }
    let bin = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&bin)
        .ok()?
        .filter_map(|entry| {
            entry
                .ok()
                .map(|e| e.path().join("x64").join("signtool.exe"))
        })
        .filter(|path| path.is_file())
        .collect();
    candidates.sort();
    candidates.pop()
}
