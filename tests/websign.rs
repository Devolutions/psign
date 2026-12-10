//! WebSign end to end: interop with the reference implementation's fixture, the unsigned-entry
//! and PKCS#7-attribute carriers, Authenticode preservation (portable and native
//! `WinVerifyTrust` / `signtool.exe`), tamper detection, key records and the CLI.

use std::path::{Path, PathBuf};

use assert_cmd::Command;
use predicates::prelude::*;
use psign_websign::{
    self as websign, FORMAT_VERSION, PAYLOAD_LEN, UNSIGNED_ENTRY_CERTIFICATE_TYPE,
    UNSIGNED_ENTRY_REVISION, WebSignCarrier, WebSignVerifyError,
};
use psign_websign::{WebSignSigningKey, sign_pe_websign};

const PASSWORD: &str = "WebSignPass123!";
const REFERENCE_KID: &str = "Dv79_-A3-grnUj2SaMuyaPPoFi0jfNSP-L5mypBL59k";
const REFERENCE_X: &str = "K3uMHmMe8uzykBfUCnDUtQfIz4DzSeBwDSJs4sgGqOI";

fn psign_tool() -> Command {
    Command::cargo_bin("psign-tool").expect("psign-tool binary")
}

fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

fn read_fixture(rel: &str) -> Vec<u8> {
    std::fs::read(fixture(rel)).expect("read fixture")
}

fn key(seed: u8) -> WebSignSigningKey {
    WebSignSigningKey::from_seed(&[seed; 32])
}

fn verify_error(pe: &[u8], public_key: &[u8; 32]) -> WebSignVerifyError {
    websign::verify_pe_websign(pe, public_key)
        .expect_err("verification should fail")
        .downcast::<WebSignVerifyError>()
        .expect("semantic WebSign error")
}

fn security_dir(pe: &[u8]) -> (usize, usize) {
    let layout = websign::pe_layout(pe).unwrap();
    (layout.cert_offset, layout.cert_size)
}

// -----------------------------------------------------------------------------------------------
// Reference implementation interop
// -----------------------------------------------------------------------------------------------

/// The reference fixture predates the spec revision that added the key domain to the signed
/// message: its signature covers only the 32-byte digest. That proves psign computes the same
/// digest and kid as the reference, while the current-spec verifier must reject it (otherwise the
/// embedded domain could be swapped freely).
#[test]
fn reference_fixture_payload_digest_and_kid_match() {
    let pe = read_fixture("websign/reference-hello-signed.exe");
    let extracted = websign::extract_pe_websign(&pe).unwrap().expect("payload");
    assert_eq!(extracted.carrier, WebSignCarrier::UnsignedEntry);
    assert_eq!(extracted.format_version, FORMAT_VERSION);
    assert_eq!(extracted.payload.key_domain, "sherief.fyi");
    assert_eq!(extracted.payload.kid_b64(), REFERENCE_KID);

    let record = websign::parse_webkey_record(
        &std::fs::read_to_string(fixture("websign/reference-webkey.json")).unwrap(),
        Some(REFERENCE_KID),
    )
    .unwrap();
    record.ensure_active().unwrap();
    assert_eq!(
        websign::base64url_encode(&record.jwk.public_key),
        REFERENCE_X
    );
    assert_eq!(
        websign::jwk_thumbprint(&record.jwk.public_key),
        extracted.payload.kid
    );

    let digest = websign::websign_pe_digest(&pe).unwrap();
    assert!(
        websign::verify_ed25519(
            &record.jwk.public_key,
            &digest,
            &extracted.payload.signature
        ),
        "reference signature must cover psign's digest"
    );
    assert_eq!(
        verify_error(&pe, &record.jwk.public_key),
        WebSignVerifyError::BadSignature
    );
}

/// Removing the payload and re-embedding the same bytes reproduces the reference file exactly,
/// so psign writes the carrier entry, padding and security directory the same way.
#[test]
fn reference_fixture_carrier_round_trips_byte_for_byte() {
    let pe = read_fixture("websign/reference-hello-signed.exe");
    let extracted = websign::extract_pe_websign(&pe).unwrap().unwrap();
    let (unsigned, removed) = websign::remove_pe_websign(&pe).unwrap();
    assert!(removed);
    assert_eq!(security_dir(&unsigned), (0, 0));
    assert_eq!(unsigned.len(), 107_520);
    assert!(websign::extract_pe_websign(&unsigned).unwrap().is_none());
    assert_eq!(
        websign::websign_pe_digest(&unsigned).unwrap(),
        websign::websign_pe_digest(&pe).unwrap()
    );

    let prepared = websign::prepare_pe_for_websign(unsigned).unwrap();
    let rebuilt =
        websign::embed_pe_websign(&prepared, &extracted.payload.to_bytes().unwrap()).unwrap();
    assert_eq!(rebuilt, pe);
}

#[test]
fn reference_fixture_cli_inspect_and_verify() {
    let pe = fixture("websign/reference-hello-signed.exe");
    psign_tool()
        .args(["portable", "websign-inspect"])
        .arg(&pe)
        .assert()
        .success()
        .stdout(predicate::str::contains("carrier: unsigned-entry"))
        .stdout(predicate::str::contains(format!("kid: {REFERENCE_KID}")))
        .stdout(predicate::str::contains("key_domain: sherief.fyi"))
        .stdout(predicate::str::contains(format!(
            "webkey_url: https://sherief.fyi/.well-known/webkeys/v1/{REFERENCE_KID}"
        )));
    psign_tool()
        .args(["portable", "websign-verify", "--key-jwk"])
        .arg(fixture("websign/reference-webkey.json"))
        .arg(&pe)
        .assert()
        .failure()
        .stderr(predicate::str::contains("signature verification failed"));
}

/// Live HTTPS fetch of the reference key record (opt in with `PSIGN_WEBSIGN_ONLINE_TESTS=1`).
#[test]
fn reference_key_record_online_fetch() {
    if std::env::var("PSIGN_WEBSIGN_ONLINE_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping: set PSIGN_WEBSIGN_ONLINE_TESTS=1 to fetch the live key record");
        return;
    }
    let record = psign_websign::fetch_webkey_record("sherief.fyi", REFERENCE_KID)
        .expect("fetch live key record");
    assert_eq!(
        websign::base64url_encode(&record.jwk.public_key),
        REFERENCE_X
    );
    // The online path fetches the same record, then rejects the legacy digest-only signature.
    psign_tool()
        .args(["portable", "websign-verify", "--online"])
        .arg(fixture("websign/reference-hello-signed.exe"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("signature verification failed"));
    let err = psign_websign::fetch_webkey_record(
        "sherief.fyi",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("HTTP 404"), "{err:#}");
}

// -----------------------------------------------------------------------------------------------
// Unsigned carrier
// -----------------------------------------------------------------------------------------------

#[test]
fn unsigned_pe_sign_verify_layout_and_determinism() {
    let input = read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe");
    let k = key(1);
    let signed = sign_pe_websign(input.clone(), &k, "Example.COM").unwrap();
    assert_eq!(signed.payload.key_domain, "example.com");

    let pe = &signed.image;
    let (cert_offset, cert_size) = security_dir(pe);
    assert_eq!(cert_offset, input.len());
    assert_eq!(cert_size, 376);
    assert_eq!(pe.len(), input.len() + 376);
    let entry = &pe[cert_offset..];
    assert_eq!(u32::from_le_bytes(entry[0..4].try_into().unwrap()), 372);
    assert_eq!(
        u16::from_le_bytes(entry[4..6].try_into().unwrap()),
        UNSIGNED_ENTRY_REVISION
    );
    assert_eq!(
        u16::from_le_bytes(entry[6..8].try_into().unwrap()),
        UNSIGNED_ENTRY_CERTIFICATE_TYPE
    );
    assert_eq!(&entry[8..16], b"WEBSIGN\0");
    assert_eq!(u16::from_le_bytes(entry[16..18].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(entry[18..20].try_into().unwrap()), 352);
    assert_eq!(
        &entry[20..20 + PAYLOAD_LEN],
        signed.payload.to_bytes().unwrap()
    );
    assert!(entry[372..].iter().all(|&b| b == 0));
    // Everything outside the security directory entry is untouched.
    let layout = websign::pe_layout(pe).unwrap();
    assert_eq!(
        pe[..layout.security_dir_offset],
        input[..layout.security_dir_offset]
    );
    assert_eq!(
        pe[layout.security_dir_offset + 8..input.len()],
        input[layout.security_dir_offset + 8..]
    );

    let v = websign::verify_pe_websign(pe, &k.public_key()).unwrap();
    assert_eq!(v.digest, websign::websign_pe_digest(&input).unwrap());
    assert_eq!(v.extracted.carrier, WebSignCarrier::UnsignedEntry);

    // Ed25519 is deterministic: same input, key and domain give identical bytes.
    let again = sign_pe_websign(input, &k, "example.com").unwrap();
    assert_eq!(&again.image, pe);
}

/// An unsigned file that is not 8-byte aligned is padded before hashing, so the digest the
/// verifier recomputes (which includes the padding before the certificate table) matches.
#[test]
fn unaligned_unsigned_pe_is_padded_before_hashing() {
    let mut input = read_fixture("generated-unsigned/pe/tiny32-pe-alias.exe");
    input.extend_from_slice(b"overlay");
    assert_ne!(input.len() % 8, 0);
    let k = key(2);
    let signed = sign_pe_websign(input.clone(), &k, "example.com").unwrap();
    let (cert_offset, _) = security_dir(&signed.image);
    assert_eq!(cert_offset, input.len().next_multiple_of(8));
    websign::verify_pe_websign(&signed.image, &k.public_key()).unwrap();
}

#[test]
fn resigning_replaces_payload_instead_of_duplicating() {
    let input = read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe");
    let first = sign_pe_websign(input.clone(), &key(1), "one.example").unwrap();
    let second = sign_pe_websign(first.image.clone(), &key(2), "two.example").unwrap();
    assert_eq!(second.image.len(), first.image.len());
    assert_eq!(
        verify_error(&second.image, &key(1).public_key()),
        WebSignVerifyError::BadSignature
    );
    let v = websign::verify_pe_websign(&second.image, &key(2).public_key()).unwrap();
    assert_eq!(v.extracted.payload.key_domain, "two.example");
    // Same digest as the original unsigned file.
    assert_eq!(v.digest, websign::websign_pe_digest(&input).unwrap());
}

#[test]
fn unknown_versions_are_ignored_and_duplicates_rejected() {
    let input = read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe");
    let k = key(4);
    let signed = sign_pe_websign(input, &k, "example.com").unwrap();
    let (cert_offset, cert_size) = security_dir(&signed.image);
    let entry = signed.image[cert_offset..cert_offset + cert_size].to_vec();

    // Append a "version 2" entry: ignored.
    let mut v2 = entry.clone();
    v2[16] = 2;
    let mut with_v2 = signed.image.clone();
    with_v2.extend_from_slice(&v2);
    set_cert_size(&mut with_v2, cert_size * 2);
    websign::verify_pe_websign(&with_v2, &k.public_key()).unwrap();

    // Only an unknown version: no usable payload.
    let mut only_v2 = signed.image.clone();
    only_v2[cert_offset + 16] = 2;
    assert!(websign::extract_pe_websign(&only_v2).unwrap().is_none());
    assert_eq!(
        verify_error(&only_v2, &k.public_key()),
        WebSignVerifyError::NotSigned
    );

    // Two version-1 entries: rejected.
    let mut dup = signed.image.clone();
    dup.extend_from_slice(&entry);
    set_cert_size(&mut dup, cert_size * 2);
    let err = websign::extract_pe_websign(&dup).unwrap_err();
    assert!(err.to_string().contains("more than one"), "{err}");

    // Bad envelope length for version 1: rejected rather than ignored.
    let mut bad_len = signed.image.clone();
    bad_len[cert_offset + 18] = 0x5F;
    assert!(websign::extract_pe_websign(&bad_len).is_err());
}

fn set_cert_size(pe: &mut [u8], size: usize) {
    let layout = websign::pe_layout(pe).unwrap();
    pe[layout.security_dir_offset + 4..layout.security_dir_offset + 8]
        .copy_from_slice(&(size as u32).to_le_bytes());
}

#[test]
fn tampering_is_detected() {
    let input = read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe");
    let k = key(5);
    let signed = sign_pe_websign(input, &k, "websign-test").unwrap();
    let (cert_offset, _) = security_dir(&signed.image);
    let payload_offset = cert_offset + 20;

    // Image byte flipped.
    let mut image = signed.image.clone();
    image[0x200] ^= 0x01;
    assert_eq!(
        verify_error(&image, &k.public_key()),
        WebSignVerifyError::BadSignature
    );

    // CheckSum is excluded from the digest.
    let layout = websign::pe_layout(&signed.image).unwrap();
    let mut checksum = signed.image.clone();
    checksum[layout.checksum_offset] ^= 0xFF;
    websign::verify_pe_websign(&checksum, &k.public_key()).unwrap();

    // Embedded domain swapped for another canonical domain of the same length.
    let mut domain = signed.image.clone();
    domain[payload_offset + 96..payload_offset + 108].copy_from_slice(b"websign-best");
    assert_eq!(
        verify_error(&domain, &k.public_key()),
        WebSignVerifyError::BadSignature
    );

    // Non-canonical embedded domain: rejected while parsing.
    let mut upper = signed.image.clone();
    upper[payload_offset + 96] = b'W';
    assert!(websign::extract_pe_websign(&upper).is_err());

    // kid replaced with another key's thumbprint: signature still valid, binding is not.
    let mut kid = signed.image.clone();
    kid[payload_offset + 64..payload_offset + 96]
        .copy_from_slice(&websign::jwk_thumbprint(&key(6).public_key()));
    assert_eq!(
        verify_error(&kid, &k.public_key()),
        WebSignVerifyError::KeyMismatch
    );

    // Signature byte flipped.
    let mut sig = signed.image.clone();
    sig[payload_offset] ^= 0x80;
    assert_eq!(
        verify_error(&sig, &k.public_key()),
        WebSignVerifyError::BadSignature
    );

    // Wrong key.
    assert_eq!(
        verify_error(&signed.image, &key(7).public_key()),
        WebSignVerifyError::BadSignature
    );

    // Unsigned file.
    assert_eq!(
        verify_error(
            &read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe"),
            &k.public_key()
        ),
        WebSignVerifyError::NotSigned
    );
}

#[test]
fn non_pe_and_bad_domains_are_rejected() {
    let not_pe = read_fixture("generated-unsigned/negative/not-pe.exe");
    assert!(sign_pe_websign(not_pe, &key(1), "example.com").is_err());
    let pe = read_fixture("generated-unsigned/pe/tiny64-pe-alias.exe");
    for bad in [
        "127.0.0.1",
        "https://example.com",
        "example.com.",
        "ex ample.com",
        "bücher.de",
    ] {
        assert!(sign_pe_websign(pe.clone(), &key(1), bad).is_err(), "{bad}");
    }
}

// -----------------------------------------------------------------------------------------------
// Authenticode-signed PE (PKCS#7 attribute carrier)
// -----------------------------------------------------------------------------------------------

fn pkcs7_body(pe: &[u8]) -> &[u8] {
    let (offset, _) = security_dir(pe);
    let len = u32::from_le_bytes(pe[offset..offset + 4].try_into().unwrap()) as usize;
    &pe[offset + 8..offset + len]
}

#[test]
fn signed_pe_carries_payload_in_signer_info_and_keeps_authenticode() {
    let input = read_fixture("generated-signed/pe/tiny64-pe-alias.exe");
    let k = key(8);
    let signed = sign_pe_websign(input.clone(), &k, "example.com").unwrap();
    let v = websign::verify_pe_websign(&signed.image, &k.public_key()).unwrap();
    assert_eq!(v.extracted.carrier, WebSignCarrier::Pkcs7Attribute);
    // No extra WIN_CERTIFICATE entry; the attribute DER is inside the PKCS#7.
    let body = pkcs7_body(&signed.image);
    let attr = websign::websign_attribute_der(&signed.payload.to_bytes().unwrap());
    assert!(body.windows(attr.len()).any(|w| w == attr.as_slice()));
    // Image bytes before the certificate table are unchanged except the security directory size.
    let (cert_offset, _) = security_dir(&input);
    let layout = websign::pe_layout(&input).unwrap();
    assert_eq!(
        signed.image[..layout.security_dir_offset + 4],
        input[..layout.security_dir_offset + 4]
    );
    assert_eq!(
        signed.image[layout.security_dir_offset + 8..cert_offset],
        input[layout.security_dir_offset + 8..cert_offset]
    );

    // Portable Authenticode digest consistency still holds.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signed-websign.exe");
    std::fs::write(&path, &signed.image).unwrap();
    psign_tool()
        .args(["portable", "verify-pe"])
        .arg(&path)
        .assert()
        .success();

    // Re-signing replaces the attribute; removing restores the original Authenticode bytes.
    let resigned = sign_pe_websign(signed.image.clone(), &key(9), "other.example").unwrap();
    // The payload is fixed-size, so replacing it keeps the file length.
    assert_eq!(resigned.image.len(), signed.image.len());
    let body = pkcs7_body(&resigned.image);
    assert_eq!(
        body.windows(websign::WEBSIGN_ATTRIBUTE_OID_DER.len())
            .filter(|w| *w == websign::WEBSIGN_ATTRIBUTE_OID_DER)
            .count(),
        1
    );
    websign::verify_pe_websign(&resigned.image, &key(9).public_key()).unwrap();
    let (removed, did) = websign::remove_pe_websign(&resigned.image).unwrap();
    assert!(did);
    assert_eq!(removed, input);
}

/// An unsigned-entry payload left next to a later Authenticode signature is moved into the
/// SignerInfo on re-signing (never duplicated), and a file carrying both is rejected.
#[test]
fn both_carriers_present_is_rejected_and_resign_consolidates() {
    let signed_input = read_fixture("generated-signed/pe/tiny64-pe-alias.exe");
    let k = key(10);
    let with_attr = sign_pe_websign(signed_input, &k, "example.com").unwrap();
    // Append a carrier entry as well.
    let mut both = with_attr.image.clone();
    let (_, size) = security_dir(&both);
    both.extend_from_slice(&websign::unsigned_entry_bytes(
        &with_attr.payload.to_bytes().unwrap(),
    ));
    set_cert_size(&mut both, size + 376);
    assert!(websign::extract_pe_websign(&both).is_err());

    let fixed = sign_pe_websign(both, &k, "example.com").unwrap();
    assert_eq!(fixed.image, with_attr.image);
}

#[test]
fn psign_authenticode_then_websign_trust_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let root_cer = dir.path().join("root.cer");
    let root_pfx = dir.path().join("root.pfx");
    psign_tool()
        .args([
            "portable",
            "generate-root-ca",
            "--key-algorithm",
            "rsa",
            "--subject",
        ])
        .arg("CN=psign WebSign Test Root, C=CA")
        .arg("--cert-out")
        .arg(&root_cer)
        .arg("--pfx-out")
        .arg(&root_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();
    let leaf_pfx = dir.path().join("leaf.pfx");
    psign_tool()
        .args(["portable", "issue-code-signing-cert", "--ca-pfx"])
        .arg(&root_pfx)
        .args([
            "--ca-password",
            PASSWORD,
            "--subject",
            "CN=psign WebSign Code Signing, C=CA",
            "--pfx-out",
        ])
        .arg(&leaf_pfx)
        .args(["--password", PASSWORD])
        .assert()
        .success();
    let pe = dir.path().join("app.exe");
    std::fs::copy(fixture("generated-unsigned/pe/tiny32-pe-alias.exe"), &pe).unwrap();
    psign_tool()
        .args(["--mode", "portable", "sign", "--pfx"])
        .arg(&leaf_pfx)
        .args(["--password", PASSWORD, "--digest", "sha256"])
        .arg(&pe)
        .assert()
        .success();
    let k = key(11);
    let key_path = dir.path().join("key.jwk");
    std::fs::write(&key_path, k.private_jwk_json().as_bytes()).unwrap();
    psign_tool()
        .args([
            "portable",
            "websign-sign",
            "--in-place",
            "--key-domain",
            "example.com",
            "--key-jwk",
        ])
        .arg(&key_path)
        .arg(&pe)
        .assert()
        .success();
    psign_tool()
        .args(["--mode", "portable", "verify", "--trusted-ca"])
        .arg(&root_cer)
        .arg(&pe)
        .assert()
        .success();
    psign_tool()
        .args(["portable", "websign-verify", "--key-jwk"])
        .arg(&key_path)
        .arg(&pe)
        .assert()
        .success()
        .stdout(predicate::str::contains("carrier: pkcs7-attribute"))
        .stdout(predicate::str::contains("key_source: jwk"));
}

#[cfg(windows)]
#[test]
fn native_winverifytrust_and_signtool_accept_websigned_authenticode() {
    let dir = tempfile::tempdir().unwrap();
    let original = fixture("generated-signed/pe/tiny64-pe-alias.exe");
    // Only meaningful where the fixture's signature is trusted by this machine.
    let baseline = psign_tool()
        .args(["verify", "--policy", "pa"])
        .arg(&original)
        .output()
        .unwrap();
    if !baseline.status.success() {
        eprintln!("skipping: fixture Authenticode signature is not trusted on this machine");
        return;
    }
    let signed =
        sign_pe_websign(std::fs::read(&original).unwrap(), &key(12), "example.com").unwrap();
    let path = dir.path().join("websigned.exe");
    std::fs::write(&path, &signed.image).unwrap();
    psign_tool()
        .args(["verify", "--policy", "pa"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicate::str::contains("Successfully verified"));
    if let Some(signtool) = native_signtool() {
        let out = std::process::Command::new(signtool)
            .args(["verify", "/pa"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "signtool verify /pa failed:\n{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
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

// -----------------------------------------------------------------------------------------------
// CLI flows
// -----------------------------------------------------------------------------------------------

fn write_unsigned(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::copy(fixture("generated-unsigned/pe/tiny64-pe-alias.exe"), &path).unwrap();
    path
}

#[test]
fn cli_keygen_webkey_sign_inspect_verify_remove() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let private = d.join("key.jwk");
    let public = d.join("public.jwk");
    psign_tool()
        .args(["portable", "websign-keygen", "-o"])
        .arg(&private)
        .arg("-p")
        .arg(&public)
        .assert()
        .success();
    let jwk = websign::parse_public_jwk(&std::fs::read_to_string(&public).unwrap()).unwrap();
    let sk = WebSignSigningKey::from_private_jwk_json(&std::fs::read_to_string(&private).unwrap())
        .unwrap();
    assert_eq!(sk.public_key(), jwk.public_key);

    // Key record from the private JWK must not leak d.
    let record_path = d.join("record.json");
    psign_tool()
        .args(["portable", "websign-webkey", "--jwk"])
        .arg(&private)
        .args(["--description", "Primary \"prod\" key", "--output"])
        .arg(&record_path)
        .assert()
        .success();
    let record_text = std::fs::read_to_string(&record_path).unwrap();
    assert!(!record_text.contains("\"d\""));
    assert_eq!(
        record_text,
        format!(
            "{{\"jwk\":{},\"status\":{{\"state\":\"active\"}},\"description\":\"Primary \\\"prod\\\" key\"}}",
            jwk.to_json()
        )
    );

    let input = write_unsigned(d, "app.exe");
    let output = d.join("app-signed.exe");
    psign_tool()
        .args([
            "portable",
            "websign-sign",
            "--key-domain",
            "Downloads.Example.com",
            "--key-jwk",
        ])
        .arg(&private)
        .arg("-o")
        .arg(&output)
        .arg(&input)
        .assert()
        .success()
        .stdout(predicate::str::contains(format!("kid: {}", jwk.kid)))
        .stdout(predicate::str::contains(
            "key_domain: downloads.example.com",
        ))
        .stdout(predicate::str::contains(format!(
            "webkey_url: https://downloads.example.com/.well-known/webkeys/v1/{}",
            jwk.kid
        )));

    let inspect = psign_tool()
        .args(["portable", "websign-inspect", "--json"])
        .arg(&output)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let json: serde_json::Value = serde_json::from_slice(&inspect).unwrap();
    assert_eq!(json["format_version"], 1);
    assert_eq!(json["carrier"], "unsigned-entry");
    assert_eq!(json["kid"], jwk.kid.as_str());
    assert_eq!(json["key_domain"], "downloads.example.com");
    assert_eq!(json["signature"].as_str().unwrap().len(), 128);

    for (key_file, source) in [
        (&public, "jwk"),
        (&private, "jwk"),
        (&record_path, "webkey-record"),
    ] {
        psign_tool()
            .args(["portable", "websign-verify", "--key-jwk"])
            .arg(key_file)
            .arg(&output)
            .assert()
            .success()
            .stdout(predicate::str::contains("signature: valid"))
            .stdout(predicate::str::contains(format!("key_source: {source}")));
    }

    // Revoked record: refused before verification.
    let revoked = d.join("revoked.json");
    psign_tool()
        .args(["portable", "websign-webkey", "--jwk"])
        .arg(&public)
        .args([
            "--state",
            "revoked",
            "--revoked-at",
            "2026-06-06T00:00:00Z",
            "--revocation-reason",
            "compromised",
            "-o",
        ])
        .arg(&revoked)
        .assert()
        .success();
    psign_tool()
        .args(["portable", "websign-verify", "--key-jwk"])
        .arg(&revoked)
        .arg(&output)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "was revoked at 2026-06-06T00:00:00Z (compromised)",
        ));

    // Another key: signature failure.
    let other = d.join("other.jwk");
    psign_tool()
        .args(["portable", "websign-keygen", "-o"])
        .arg(&other)
        .assert()
        .success();
    psign_tool()
        .args(["portable", "websign-verify", "--key-jwk"])
        .arg(&other)
        .arg(&output)
        .assert()
        .failure()
        .stderr(predicate::str::contains("signature verification failed"));

    // Remove restores the original bytes.
    let stripped = d.join("stripped.exe");
    psign_tool()
        .args(["portable", "websign-remove", "-o"])
        .arg(&stripped)
        .arg(&output)
        .assert()
        .success();
    assert_eq!(
        std::fs::read(&stripped).unwrap(),
        std::fs::read(&input).unwrap()
    );
    psign_tool()
        .args(["portable", "websign-inspect"])
        .arg(&stripped)
        .assert()
        .failure()
        .stderr(predicate::str::contains("file has no WebSign signature"));
}

#[test]
fn cli_ephemeral_and_raw_keys() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let input = write_unsigned(d, "app.exe");
    let public = d.join("ephemeral.jwk");
    psign_tool()
        .args([
            "portable",
            "websign-sign",
            "--ephemeral",
            "--key-domain",
            "WebSign-Test",
            "--public-output",
        ])
        .arg(&public)
        .arg("--in-place")
        .arg(&input)
        .assert()
        .success();
    psign_tool()
        .args(["portable", "websign-verify", "--key-jwk"])
        .arg(&public)
        .arg(&input)
        .assert()
        .success()
        .stdout(predicate::str::contains("key_domain: websign-test"));

    let raw = d.join("seed.bin");
    std::fs::write(&raw, [42u8; 32]).unwrap();
    let raw_out = d.join("raw.exe");
    psign_tool()
        .args([
            "portable",
            "websign-sign",
            "--key-domain",
            "example.com",
            "--key-raw",
        ])
        .arg(&raw)
        .arg("-o")
        .arg(&raw_out)
        .arg(&input)
        .assert()
        .success();
    let pk = WebSignSigningKey::from_seed(&[42u8; 32]).public_key();
    websign::verify_pe_websign(&std::fs::read(&raw_out).unwrap(), &pk).unwrap();
}

#[test]
fn cli_argument_errors() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let input = write_unsigned(d, "app.exe");
    let key_path = d.join("key.jwk");
    std::fs::write(&key_path, key(1).private_jwk_json().as_bytes()).unwrap();
    let cases: Vec<(Vec<String>, &str)> = vec![
        (
            vec![
                "--key-domain".into(),
                "127.0.0.1".into(),
                "--key-jwk".into(),
                key_path.display().to_string(),
                "--in-place".into(),
            ],
            "must not be an IP literal",
        ),
        (
            vec![
                "--key-domain".into(),
                "example.com".into(),
                "--key-jwk".into(),
                key_path.display().to_string(),
            ],
            "--output is required unless --in-place is set",
        ),
        (
            vec![
                "--key-domain".into(),
                "example.com".into(),
                "--key-jwk".into(),
                key_path.display().to_string(),
                "--in-place".into(),
                "-o".into(),
                "x.exe".into(),
            ],
            "use either --output or --in-place, not both",
        ),
        (
            vec![
                "--key-domain".into(),
                "example.com".into(),
                "--in-place".into(),
            ],
            "specify exactly one of --key-jwk, --key-raw or --ephemeral",
        ),
        (
            vec![
                "--key-domain".into(),
                "example.com".into(),
                "--ephemeral".into(),
                "--in-place".into(),
            ],
            "--ephemeral and --public-output must be used together",
        ),
    ];
    for (args, expected) in cases {
        psign_tool()
            .args(["portable", "websign-sign"])
            .args(&args)
            .arg(&input)
            .assert()
            .failure()
            .stderr(predicate::str::contains(expected));
    }
    psign_tool()
        .args(["portable", "websign-verify"])
        .arg(&input)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "specify exactly one of --key-jwk or --online",
        ));
    psign_tool()
        .args(["portable", "websign-webkey", "--jwk"])
        .arg(&key_path)
        .args(["--state", "revoked"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--state revoked requires --revoked-at and --revocation-reason",
        ));
    psign_tool()
        .args(["portable", "websign-webkey", "--jwk"])
        .arg(&key_path)
        .args(["--revoked-at", "2026-06-06T00:00:00Z"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "revocation fields are only valid with --state revoked",
        ));
    psign_tool()
        .args(["portable", "websign-webkey", "--jwk"])
        .arg(&key_path)
        .args([
            "--state",
            "revoked",
            "--revoked-at",
            "yesterday",
            "--revocation-reason",
            "policy",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("RFC 3339 UTC timestamp"));
}
