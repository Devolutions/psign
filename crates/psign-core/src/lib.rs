//! Portable Authenticode digest recomputation, CMS/OPC package primitives, and trust verification.
//!
//! `psign-core` mirrors `Devolutions.Psign.Core` on the .NET side: it covers format parsing,
//! digest computation, PKCS#7 / CMS inspection, OPC / VSIX / NuGet primitives, and portable
//! X.509 / Authenticode / Artifact Signing trust verification with no HTTP client or signing
//! provider dependencies.

// Format digests, CMS, and package primitives
pub mod appx_package;
pub mod cab_digest;
pub mod catalog_digest;
pub mod esd_digest;
pub mod msi_digest;
pub mod msix_digest;
pub mod nuget;
pub mod opc;
pub mod page_hashes;
pub mod pe_digest;
pub mod pe_embed;
pub mod pkcs7;
pub mod pkcs7_wire;
pub mod ps_script;
pub mod rdp;
pub mod timestamp;
pub mod verify_pe;
pub mod vsix;
pub mod wsh_script;
pub mod zip_authenticode;

// Trust verification, anchors, AuthRoot, Artifact Signing, and inspection
pub mod anchor;
pub mod artifact_signing;
pub mod authroot_cab;
pub mod authroot_cache;
pub mod authroot_ctl;
pub mod chain;
pub mod composite_ml_dsa;
pub mod inspect;
pub mod ml_dsa;
pub mod online;
pub mod policy;
pub mod rfc3161_extract;
pub mod trust_pkcs7;
pub mod trust_verify_cab;
pub mod trust_verify_catalog;
pub mod trust_verify_detached;
pub mod trust_verify_esd;
pub mod trust_verify_file;
pub mod trust_verify_msi;
pub mod trust_verify_msix;
pub mod trust_verify_nuget;
pub mod trust_verify_pe;
pub mod trust_verify_script;
pub mod trust_verify_vsix;
pub mod trust_verify_zip;
pub mod verification_instant;
#[cfg(windows)]
pub mod windows;
mod xml_c14n;

use anyhow::Result;

pub use anchor::{
    cert_der_sha1_hex, cert_der_sha256_hex, cert_sha1_thumbprint, cert_sha256_thumbprint,
};
pub use artifact_signing::{
    ArtifactSigningCertificateKind, ArtifactSigningIdentity, ArtifactSigningPolicy,
    ArtifactSigningVerifiedSignature, artifact_signing_identities_from_pe,
    artifact_signing_identity_from_cert_bytes, artifact_signing_identity_from_pkcs7_der,
    verify_artifact_signing_pkcs7,
};
pub use inspect::{
    InspectAuthenticodeDigest, InspectPeEntry, InspectPeFileReport, InspectPkcs7Report,
    InspectSigner, TimestampHint, inspect_authenticode_pkcs7_der, inspect_pe_authenticode,
};
pub use policy::AuthenticodeTrustPolicy;
pub use trust_verify_cab::trust_verify_cab_bytes;
pub use trust_verify_catalog::trust_verify_catalog_bytes;
pub use trust_verify_detached::trust_verify_detached_bytes;
pub use trust_verify_esd::trust_verify_wim_esd_path;
pub use trust_verify_file::trust_verify_path;
pub use trust_verify_msi::trust_verify_msi_bytes;
pub use trust_verify_msix::{
    MsixPinVerifyOptions, MsixRecommendedPin, MsixVerifiedSigner, msix_options_with_auto_authroot,
    trust_verify_msix_bytes, trust_verify_msix_current_or_timestamp, verify_msix_for_pinning,
    verify_msix_signature_without_trust, verify_msix_with_pins,
};
pub use trust_verify_nuget::{nuget_verified_signature_content, trust_verify_nuget_bytes};
pub use trust_verify_pe::{
    TrustVerifyPeOptions, TrustVerifyPeReport, VerifiedSignature, load_trust_material,
    pe_first_pkcs7_terminal_root, pkcs7_signed_data_der_terminal_root, trust_verify_pe_bytes,
};
pub use trust_verify_script::trust_verify_script_bytes;
pub use trust_verify_vsix::{VsixSignature, trust_verify_vsix_bytes, verify_vsix_signature_bytes};
pub use trust_verify_zip::trust_verify_zip_bytes;
pub use verification_instant::parse_verification_date_ymd;

/// Verified script digest binding (PKCS#7 plus digests) for PowerShell-class or WSH scripts.
///
/// # Errors
///
/// Returns an error if the script is unsigned, malformed, or fails digest recomputation.
pub fn script_digest_report(
    raw: &[u8],
    ext: &str,
) -> Result<ps_script::ScriptAuthenticodeDigestReport> {
    let ext_l = ext.to_ascii_lowercase();
    if ps_script::is_wsh_extension(&ext_l) {
        wsh_script::wsh_digest_report(raw, &ext_l)
    } else {
        ps_script::powershell_class_digest_report(raw, &ext_l)
    }
}

/// Verifies PowerShell-class (`pwrshsip.dll`) or WSH (`wshext.dll`) script digest consistency
/// against its embedded Authenticode PKCS#7 indirect data.
///
/// # Errors
///
/// Returns an error if the script is unsigned, malformed, or its digest does not match.
pub fn verify_script_digest_consistency(raw: &[u8], ext: &str) -> Result<()> {
    let ext_l = ext.to_ascii_lowercase();
    if ps_script::is_wsh_extension(&ext_l) {
        wsh_script::verify_wsh_digest_consistency(raw, &ext_l)
    } else {
        ps_script::verify_powershell_class_digest(raw, &ext_l)
    }
}
