#![cfg(windows)]

//! Integration-style checks for experimental Rust SIP PE digest logic.

#[test]
fn windows_sign_with_rust_pe_sip_signs_com_pe() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("launcher.com");
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let pfx = fixtures.join("devolutions-authenticode/authenticode-test-cert.pfx");
    std::fs::copy(
        fixtures.join("pe-authenticode-upstream/tiny32.efi"),
        &target,
    )
    .unwrap();

    assert_cmd::Command::cargo_bin("psign-tool")
        .expect("psign-tool binary")
        .args(["--mode", "windows", "--debug", "sign", "--pfx"])
        .arg(pfx)
        .args([
            "--password",
            "CodeSign123!",
            "--fd",
            "sha256",
            "--rust-sip",
            "pe",
        ])
        .arg(&target)
        .assert()
        .success()
        // Windows SIP might sign the file even when the Rust parity check is skipped.
        .stderr(predicates::str::contains("rust_sip_pe digest_hex="));

    assert_cmd::Command::cargo_bin("psign-tool")
        .expect("psign-tool binary")
        .args(["portable", "verify-pe"])
        .arg(target)
        .assert()
        .success();
}

#[test]
fn upstream_signed_tiny32_digest_consistency() {
    let bytes = include_bytes!("fixtures/pe-authenticode-upstream/tiny32.signed.efi");
    psign::win::sip_rust::verify_pe::verify_pe_authenticode_digest_consistency(bytes)
        .expect("tiny32.signed.efi digest should match PKCS#7 indirect digest");
}

#[test]
fn upstream_signed_tiny64_digest_consistency() {
    let bytes = include_bytes!("fixtures/pe-authenticode-upstream/tiny64.signed.efi");
    psign::win::sip_rust::verify_pe::verify_pe_authenticode_digest_consistency(bytes)
        .expect("tiny64.signed.efi digest should match PKCS#7 indirect digest");
}

#[test]
#[ignore = "set PSIGN_SIGNED_FIXTURE to a WinTrust-verifiable signed PE"]
fn signed_fixture_digest_check_after_trust() {
    let path = std::env::var_os("PSIGN_SIGNED_FIXTURE")
        .expect("PSIGN_SIGNED_FIXTURE must be set when running this ignored test");
    let path = std::path::Path::new(&path);
    let mut verify = assert_cmd::Command::cargo_bin("psign-tool").expect("binary");
    verify.args([
        "verify",
        "--policy",
        "pa",
        "--rust-sip-pe-digest-check",
        "--verbose",
    ]);
    verify.arg(path);
    verify.assert().success();
}
