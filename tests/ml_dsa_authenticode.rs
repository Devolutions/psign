//! Pure ML-DSA (FIPS 204) Authenticode end to end: test PKI generation, portable signing of every
//! CMS-based format with ML-DSA-44/65/87 (the AD CS code-signing parameter sets), portable trust
//! verification, PFX / certificate-store round trips, and interop with native `signtool.exe`.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;

const PASSWORD: &str = "MlDsaPass123!";

fn psign_tool() -> Command {
    Command::cargo_bin("psign-tool").expect("psign-tool binary")
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

struct MlDsaPki {
    root_cer: PathBuf,
    leaf_pfx: PathBuf,
    leaf_cer: PathBuf,
    leaf_key: PathBuf,
    subject: String,
}

fn generate_pki(dir: &Path, algorithm: &str) -> MlDsaPki {
    let root_cer = dir.join(format!("{algorithm}-root.cer"));
    let root_pfx = dir.join(format!("{algorithm}-root.pfx"));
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
        .arg(&root_cer)
        .arg("--pfx-out")
        .arg(&root_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let subject = format!("CN=psign {algorithm} Code Signing, C=CA");
    let leaf_pfx = dir.join(format!("{algorithm}-leaf.pfx"));
    let leaf_cer = dir.join(format!("{algorithm}-leaf.cer"));
    let leaf_key = dir.join(format!("{algorithm}-leaf.key"));
    let out = psign_tool()
        .args([
            "portable",
            "issue-code-signing-cert",
            "--key-algorithm",
            algorithm,
            "--ca-pfx",
        ])
        .arg(&root_pfx)
        .args([
            "--ca-password",
            PASSWORD,
            "--subject",
            &subject,
            "--pfx-out",
        ])
        .arg(&leaf_pfx)
        .args(["--password", PASSWORD, "--cert-out"])
        .arg(&leaf_cer)
        .arg("--key-out")
        .arg(&leaf_key)
        .arg("--json")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&out).expect("parse leaf JSON");
    assert_eq!(json["chain_certificate_count"], 1);
    MlDsaPki {
        root_cer,
        leaf_pfx,
        leaf_cer,
        leaf_key,
        subject,
    }
}

fn sign_portable(pki: &MlDsaPki, digest: &str, path: &Path) {
    psign_tool()
        .args(["--mode", "portable", "sign", "--pfx"])
        .arg(&pki.leaf_pfx)
        .args(["--password", PASSWORD, "--digest", digest])
        .arg(path)
        .assert()
        .success();
}

fn verify_portable(trusted_ca: &Path, path: &Path) -> assert_cmd::assert::Assert {
    psign_tool()
        .args(["--mode", "portable", "verify", "--trusted-ca"])
        .arg(trusted_ca)
        .arg(path)
        .assert()
}

#[test]
fn ml_dsa_44_65_87_sign_and_trust_verify_authenticode_formats() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    for (algorithm, digest) in [
        ("ml-dsa-44", "sha256"),
        ("ml-dsa-65", "sha384"),
        ("ml-dsa-87", "sha512"),
    ] {
        let pki = generate_pki(dir, algorithm);
        for rel in [
            "generated-unsigned/pe/tiny32-pe-alias.exe",
            "generated-unsigned/winmd/tiny64-pe-copy.winmd",
            "generated-unsigned/cab/sample.cab",
            "generated-unsigned/installer/tiny.msi",
            "unsigned-sample.ps1",
            "zip-authenticode/unsigned/sample.zip",
            "package-signing/unsigned/sample.nupkg",
        ] {
            let name = Path::new(rel).file_name().expect("fixture name");
            let target = dir.join(format!("{algorithm}-{}", name.to_string_lossy()));
            std::fs::copy(fixture(rel), &target).expect("copy fixture");
            sign_portable(&pki, digest, &target);
            verify_portable(&pki.root_cer, &target).success();
        }

        for_each_resign_format(dir, algorithm, |target| {
            sign_portable(&pki, digest, target);
            verify_portable(&pki.root_cer, target).success();
        });

        // MSIX: the package Publisher must match the signer subject.
        let msix = dir.join(format!("{algorithm}-sample.msix"));
        psign_tool()
            .args(["portable", "msix-set-publisher"])
            .arg(fixture("generated-unsigned/msix/sample.msix"))
            .args(["--publisher", &pki.subject, "--output"])
            .arg(&msix)
            .assert()
            .success();
        sign_portable(&pki, digest, &msix);
        psign_tool()
            .args(["portable", "trust-verify-msix"])
            .arg(&msix)
            .arg("--trusted-ca")
            .arg(&pki.root_cer)
            .assert()
            .success();

        // Catalog via certificate + PKCS#8 key files.
        let member = dir.join(format!("{algorithm}-member.sys"));
        std::fs::copy(fixture("generated-unsigned/catalog/member.sys"), &member)
            .expect("copy catalog member");
        let catalog = dir.join(format!("{algorithm}.cat"));
        psign_tool()
            .args(["portable", "sign-catalog", "--cert"])
            .arg(&pki.leaf_cer)
            .arg("--key")
            .arg(&pki.leaf_key)
            .arg("--chain-cert")
            .arg(&pki.root_cer)
            .args(["--digest", digest, "--output"])
            .arg(&catalog)
            .arg(&member)
            .assert()
            .success();
        psign_tool()
            .args(["portable", "trust-verify-catalog"])
            .arg(&catalog)
            .arg("--trusted-ca")
            .arg(&pki.root_cer)
            .assert()
            .success();
    }
}

/// Formats whose portable signing replaces an existing signature: each is signed twice and must
/// verify after both passes.
const RESIGN_FORMATS: &[&str] = &[
    "generated-unsigned/pe/tiny32-pe-alias.exe",
    "generated-unsigned/cab/sample.cab",
    "generated-unsigned/installer/tiny.msi",
    "generated-unsigned/wim-esd/tiny.wim",
    "generated-unsigned/wim-esd/tiny.esd",
    "generated-unsigned/catalog/sample.cat",
    "unsigned-sample.ps1",
    "unsigned-sample.vbs",
    "unsigned-sample.js",
    "unsigned-sample.wsf",
    "generated-unsigned/scripts/wsh/vbs/utf16le-bom-crlf.vbs",
    "generated-unsigned/scripts/wsh/js/utf8-bom-lf.js",
    "generated-unsigned/scripts/wsh/wsf/utf16be-bom-crlf.wsf",
];

fn for_each_resign_format(dir: &Path, prefix: &str, mut sign_and_verify: impl FnMut(&Path)) {
    for rel in RESIGN_FORMATS {
        let name = Path::new(rel).file_name().expect("fixture name");
        let target = dir.join(format!("{prefix}-resign-{}", name.to_string_lossy()));
        std::fs::copy(fixture(rel), &target).expect("copy fixture");
        for _pass in 0..2 {
            sign_and_verify(&target);
        }
    }
}

#[test]
fn rsa_portable_sign_resigns_every_authenticode_format() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "rsa");
    // Sign with SHA-256, re-sign with SHA-384, then SHA-512 on a second copy: the RSA CMS
    // verifier must accept every Authenticode digest signtool offers (`/fd sha256|sha384|sha512`).
    for (prefix, digests) in [
        ("rsa-a", ["sha256", "sha384"]),
        ("rsa-b", ["sha512", "sha256"]),
    ] {
        let mut pass = 0usize;
        for_each_resign_format(dir, prefix, |target| {
            // Microsoft Defender quarantines some freshly RSA-signed .js files on Windows hosts
            // (os error 225); the ML-DSA test above covers the same JScript signing path.
            if cfg!(windows) && target.extension().is_some_and(|e| e == "js") {
                return;
            }
            sign_portable(&pki, digests[pass % 2], target);
            verify_portable(&pki.root_cer, target).success();
            pass += 1;
        });
    }
}

#[test]
fn ml_dsa_signature_rejects_wrong_root_and_tampering() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "ml-dsa-65");
    let pe = dir.join("signed.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
    sign_portable(&pki, "sha256", &pe);
    verify_portable(&pki.root_cer, &pe).success();

    let other = generate_pki(&dir.join("other").tap_mkdir(), "ml-dsa-65");
    verify_portable(&other.root_cer, &pe).failure();

    // Flip a byte inside the ML-DSA signature value at the end of the PKCS#7 blob.
    let mut bytes = std::fs::read(&pe).expect("read signed PE");
    let index = bytes.len() - 300;
    bytes[index] ^= 0x01;
    let tampered = dir.join("tampered.exe");
    std::fs::write(&tampered, bytes).expect("write tampered PE");
    verify_portable(&pki.root_cer, &tampered)
        .failure()
        .stderr(predicate::str::contains("ML-DSA"));
}

#[test]
fn ml_dsa_xml_signature_formats_are_rejected_with_clear_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "ml-dsa-44");
    let vsix = dir.join("sample.vsix");
    std::fs::copy(fixture("package-signing/unsigned/sample.vsix"), &vsix).expect("copy VSIX");
    psign_tool()
        .args(["--mode", "portable", "sign", "--pfx"])
        .arg(&pki.leaf_pfx)
        .args(["--password", PASSWORD, "--digest", "sha256"])
        .arg(&vsix)
        .assert()
        .failure()
        .stderr(predicate::str::contains("XMLDSig defines no ML-DSA"));
    psign_tool()
        .args(["portable", "vsix-sign", "--cert"])
        .arg(&pki.leaf_cer)
        .arg("--key")
        .arg(&pki.leaf_key)
        .arg("--output")
        .arg(dir.join("out.vsix"))
        .arg(&vsix)
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires an RSA key"));
}

#[test]
fn ml_dsa_cert_store_import_and_thumbprint_signing() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "ml-dsa-87");
    let store = dir.join("store");
    psign_tool()
        .args(["cert-store", "import-pfx", "--cert-store-dir"])
        .arg(&store)
        .args(["--password", PASSWORD])
        .arg(&pki.leaf_pfx)
        .assert()
        .success()
        .stdout(predicate::str::contains("Imported private key"));
    psign_tool()
        .args(["cert-store", "import", "--cert-store-dir"])
        .arg(&store)
        .args(["--store", "Other", "--key"])
        .arg(&pki.leaf_key)
        .arg(&pki.leaf_cer)
        .assert()
        .success();

    use sha1::Digest as _;
    let thumbprint: String = sha1::Sha1::digest(std::fs::read(&pki.leaf_cer).expect("read cer"))
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let pe = dir.join("store-signed.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
    psign_tool()
        .env("PSIGN_CERT_STORE", &store)
        .args([
            "--mode",
            "portable",
            "sign",
            "--cert-sha1",
            &thumbprint,
            "--digest",
            "sha256",
        ])
        .arg(&pe)
        .assert()
        .success();
    verify_portable(&pki.root_cer, &pe).success();
}

/// Windows SDK `signtool.exe` signs with the psign-generated ML-DSA PFX (Windows imports it into
/// CNG) and psign's portable verifier accepts the native ML-DSA Authenticode signature.
#[cfg(windows)]
#[test]
fn native_signtool_ml_dsa_signature_verifies_with_portable_trust() {
    let Some(signtool) = native_signtool() else {
        eprintln!("skipping: Windows SDK signtool.exe not found");
        return;
    };
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "ml-dsa-65");
    let pe = dir.join("native.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
    let output = std::process::Command::new(&signtool)
        .args(["sign", "/f"])
        .arg(&pki.leaf_pfx)
        .args(["/p", PASSWORD, "/fd", "sha256"])
        .arg(&pe)
        .output()
        .expect("run signtool");
    if !output.status.success() {
        // Windows builds without ML-DSA in CNG / mssign32 cannot import or sign with the key.
        eprintln!(
            "skipping: native signtool could not sign with ML-DSA on this Windows build\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    verify_portable(&pki.root_cer, &pe).success();
}

#[test]
fn ml_dsa_terminal_root_and_inspect_work_on_signed_pe() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();
    let pki = generate_pki(dir, "ml-dsa-65");
    let pe = dir.join("signed.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
    sign_portable(&pki, "sha256", &pe);

    let pe_bytes = std::fs::read(&pe).expect("read signed PE");
    let root = psign_core::trust_verify_pe::pe_first_pkcs7_terminal_root(&pe_bytes)
        .expect("extract ML-DSA terminal root from PE");
    let expected_root_der = std::fs::read(&pki.root_cer).expect("read root cer");
    assert_eq!(root.to_der().expect("root der"), expected_root_der);

    let inspect = psign_core::inspect::inspect_pe_authenticode(&pe_bytes).expect("inspect PE");
    assert_eq!(inspect.entries.len(), 1);
    let digest = inspect.entries[0]
        .pkcs7
        .authenticode_digest
        .as_ref()
        .expect("authenticode digest");
    assert_eq!(digest.digest_algorithm_oid, "2.16.840.1.101.3.4.2.1");
}

#[test]
fn same_dn_rsa_and_ml_dsa_ca_rotation_and_bom_pem_bundle_verify() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path();

    // Generate both an RSA root and an ML-DSA-65 root sharing the EXACT same Subject DN.
    let shared_subject = "CN=psign Shared Rotation Root CA, C=CA";
    let rsa_root_pem = dir.join("01-rsa-root.pem");
    let rsa_root_pfx = dir.join("01-rsa-root.pfx");
    psign_tool()
        .args([
            "portable",
            "generate-root-ca",
            "--key-algorithm",
            "rsa",
            "--subject",
            shared_subject,
            "--cert-out",
        ])
        .arg(&rsa_root_pem)
        .arg("--pfx-out")
        .arg(&rsa_root_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let mldsa_root_pem = dir.join("02-mldsa-root.pem");
    let mldsa_root_pfx = dir.join("02-mldsa-root.pfx");
    psign_tool()
        .args([
            "portable",
            "generate-root-ca",
            "--key-algorithm",
            "ml-dsa-65",
            "--subject",
            shared_subject,
            "--cert-out",
        ])
        .arg(&mldsa_root_pem)
        .arg("--pfx-out")
        .arg(&mldsa_root_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();

    let leaf_pfx = dir.join("mldsa-leaf.pfx");
    psign_tool()
        .args(["portable", "issue-code-signing-cert", "--ca-pfx"])
        .arg(&mldsa_root_pfx)
        .args([
            "--ca-password",
            PASSWORD,
            "--key-algorithm",
            "ml-dsa-65",
            "--subject",
            "CN=psign Rotation Leaf, C=CA",
            "--pfx-out",
        ])
        .arg(&leaf_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();

    // Combine both roots into a single UTF-8 BOM-prefixed PEM bundle (RSA first, ML-DSA second).
    use base64::Engine as _;
    let to_pem = |der: &[u8]| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            s.push_str(std::str::from_utf8(chunk).expect("ascii"));
            s.push('\n');
        }
        s.push_str("-----END CERTIFICATE-----\n");
        s
    };
    let mut bundle = vec![0xEF, 0xBB, 0xBF];
    bundle
        .extend_from_slice(to_pem(&std::fs::read(&rsa_root_pem).expect("read rsa der")).as_bytes());
    bundle.extend_from_slice(
        to_pem(&std::fs::read(&mldsa_root_pem).expect("read mldsa der")).as_bytes(),
    );
    let bundle_path = dir.join("roots-bom-bundle.pem");
    std::fs::write(&bundle_path, bundle).expect("write bom bundle");

    let pe = dir.join("rotated.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).expect("copy PE");
    psign_tool()
        .args(["--mode", "portable", "sign", "--pfx"])
        .arg(&leaf_pfx)
        .args(["--password", PASSWORD, "--digest", "sha256"])
        .arg(&pe)
        .assert()
        .success();

    verify_portable(&bundle_path, &pe).success();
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

trait TapMkdir {
    fn tap_mkdir(self) -> Self;
}

impl TapMkdir for PathBuf {
    fn tap_mkdir(self) -> Self {
        std::fs::create_dir_all(&self).expect("create directory");
        self
    }
}
