//! Portable Authenticode and package signing, PKCS#12/cert-store loading, timestamping, and
//! Azure remote signing APIs.
//!
//! `psign-signing` mirrors `Devolutions.Psign.Signing` on the .NET side and builds on
//! [`psign_core`].

#[cfg(feature = "artifact-signing")]
pub mod artifact_signing;
#[cfg(feature = "azure-kv")]
pub mod azure_kv;
pub mod cert_store;
pub mod composite_ml_dsa_key;
pub mod ml_dsa_key;
pub mod pe_sign;
pub mod pkcs12;
mod pkcs8_pbe;
pub mod response_file;
pub mod test_pki;

pub use pkcs12::{ParsedPfxIdentity, parse_pfx_identity};

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use authenticode::SpcIndirectDataContent;
use base64::Engine as _;
use der::Encode as _;
use der::asn1::ObjectIdentifier;
use picky::x509::date::UtcDate;
use psign_core::pkcs7::AuthenticodeSigningDigest;
use psign_core::policy::{OnlineTrustOptions, RevocationMode};
#[cfg(feature = "timestamp-http")]
use psign_core::timestamp;
use psign_core::verify_pe::{
    pe_nth_pkcs7_signed_data_der, verify_pe_authenticode_digest_consistency,
    verify_pe_authenticode_digest_consistency_if_signed,
};
use psign_core::{
    ArtifactSigningIdentity, ArtifactSigningPolicy, ArtifactSigningVerifiedSignature,
    AuthenticodeTrustPolicy, TrustVerifyPeOptions, artifact_signing_identity_from_cert_bytes,
    inspect_authenticode_pkcs7_der, inspect_pe_authenticode, nuget_verified_signature_content,
    trust_verify_cab_bytes, trust_verify_catalog_bytes, trust_verify_msi_bytes,
    trust_verify_msix_bytes, trust_verify_nuget_bytes, trust_verify_pe_bytes,
    trust_verify_script_bytes, trust_verify_vsix_bytes, trust_verify_zip_bytes,
    verify_vsix_signature_bytes,
};
use psign_core::{
    appx_package, cab_digest, catalog_digest, esd_digest, msi_digest, msix_digest, pe_digest,
    pe_embed, pkcs7, ps_script, rdp, verify_script_digest_consistency, wsh_script,
    zip_authenticode,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "timestamp-http")]
use sha2::Digest as _;
use zip::{CompressionMethod, ZipArchive};

const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableFileFormat {
    Pe,
    Cab,
    Msi,
    Msix,
    MsixUpload,
    MsixEncrypted,
    Catalog,
    Zip,
    NuGet,
    Vsix,
    ClickOnceManifest,
    AppInstaller,
    PowerShellScript,
    WshScript,
    /// Windows imaging (`.wim`) and electronic software download (`.esd`) images (`EsdSip`).
    Wim,
    Unknown,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableSignatureStatus {
    Valid,
    NotSigned,
    HashMismatch,
    NotTrusted,
    NotSupportedFileFormat,
    Incompatible,
    UnknownError,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableDigestAlgorithm {
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableTimestampDigestAlgorithm {
    Sha1,
    #[default]
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableRevocationMode {
    #[default]
    Off,
    BestEffort,
    Require,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableCatalogValidationStatus {
    Valid,
    ValidationFailed,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableCatalogItemStatus {
    Valid,
    Missing,
    HashMismatch,
    NotInCatalog,
    Skipped,
}

impl From<PortableRevocationMode> for RevocationMode {
    fn from(value: PortableRevocationMode) -> Self {
        match value {
            PortableRevocationMode::Off => Self::Off,
            PortableRevocationMode::BestEffort => Self::BestEffort,
            PortableRevocationMode::Require => Self::Require,
        }
    }
}

impl From<PortableDigestAlgorithm> for AuthenticodeSigningDigest {
    fn from(value: PortableDigestAlgorithm) -> Self {
        match value {
            PortableDigestAlgorithm::Sha256 => Self::Sha256,
            PortableDigestAlgorithm::Sha384 => Self::Sha384,
            PortableDigestAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableGetSignatureRequest {
    pub path: PathBuf,
    #[serde(default)]
    pub trusted_certificate_paths: Vec<PathBuf>,
    #[serde(default)]
    pub trusted_certificates_der_base64: Vec<String>,
    #[serde(default)]
    pub anchor_directory: Option<PathBuf>,
    #[serde(default)]
    pub authroot_cab: Option<PathBuf>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub prefer_timestamp_signing_time: bool,
    #[serde(default)]
    pub require_valid_timestamp: bool,
    #[serde(default)]
    pub online_aia: bool,
    #[serde(default)]
    pub online_ocsp: bool,
    #[serde(default)]
    pub revocation_mode: PortableRevocationMode,
    /// Validate as Azure Artifact Signing (pinned Microsoft roots) instead of the anchors above.
    #[serde(default)]
    pub artifact_signing: Option<PortableArtifactSigningOptions>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortableArtifactSigningOptions {
    /// When non-empty, the signer's publisher ID must equal one of these values.
    #[serde(default)]
    pub publisher_ids: Vec<String>,
    /// Subscriber roots for Private Trust / Public Trust Test signatures.
    #[serde(default)]
    pub private_trust_root_paths: Vec<PathBuf>,
    #[serde(default)]
    pub allow_missing_timestamp: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableArtifactSigningIdentityRequest {
    pub certificate_der_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableArtifactSigningIdentityResponse {
    pub schema_version: u32,
    pub identity: Option<ArtifactSigningIdentity>,
}

impl PortableGetSignatureRequest {
    pub fn path_only(path: PathBuf) -> Self {
        Self {
            path,
            trusted_certificate_paths: Vec::new(),
            trusted_certificates_der_base64: Vec::new(),
            anchor_directory: None,
            authroot_cab: None,
            as_of: None,
            prefer_timestamp_signing_time: false,
            require_valid_timestamp: false,
            online_aia: false,
            online_ocsp: false,
            revocation_mode: PortableRevocationMode::Off,
            artifact_signing: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableNewFileCatalogRequest {
    pub catalog_file_path: PathBuf,
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub catalog_version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableTestFileCatalogRequest {
    pub catalog_file_path: PathBuf,
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub files_to_skip: Vec<String>,
    #[serde(default)]
    pub trusted_certificate_paths: Vec<PathBuf>,
    #[serde(default)]
    pub trusted_certificates_der_base64: Vec<String>,
    #[serde(default)]
    pub anchor_directory: Option<PathBuf>,
    #[serde(default)]
    pub authroot_cab: Option<PathBuf>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub prefer_timestamp_signing_time: bool,
    #[serde(default)]
    pub require_valid_timestamp: bool,
    #[serde(default)]
    pub online_aia: bool,
    #[serde(default)]
    pub online_ocsp: bool,
    #[serde(default)]
    pub revocation_mode: PortableRevocationMode,
}

impl PortableTestFileCatalogRequest {
    fn signature_request(&self) -> PortableGetSignatureRequest {
        PortableGetSignatureRequest {
            path: self.catalog_file_path.clone(),
            trusted_certificate_paths: self.trusted_certificate_paths.clone(),
            trusted_certificates_der_base64: self.trusted_certificates_der_base64.clone(),
            anchor_directory: self.anchor_directory.clone(),
            authroot_cab: self.authroot_cab.clone(),
            as_of: self.as_of.clone(),
            prefer_timestamp_signing_time: self.prefer_timestamp_signing_time,
            require_valid_timestamp: self.require_valid_timestamp,
            online_aia: self.online_aia,
            online_ocsp: self.online_ocsp,
            revocation_mode: self.revocation_mode,
            artifact_signing: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableValidatePowerShellRequest {
    pub source_path_or_extension: PathBuf,
    pub content_base64: String,
    #[serde(default)]
    pub trusted_certificate_paths: Vec<PathBuf>,
    #[serde(default)]
    pub trusted_certificates_der_base64: Vec<String>,
    #[serde(default)]
    pub anchor_directory: Option<PathBuf>,
    #[serde(default)]
    pub authroot_cab: Option<PathBuf>,
    #[serde(default)]
    pub as_of: Option<String>,
    #[serde(default)]
    pub prefer_timestamp_signing_time: bool,
    #[serde(default)]
    pub require_valid_timestamp: bool,
    #[serde(default)]
    pub online_aia: bool,
    #[serde(default)]
    pub online_ocsp: bool,
    #[serde(default)]
    pub revocation_mode: PortableRevocationMode,
}

impl PortableValidatePowerShellRequest {
    fn trust_request(&self) -> PortableGetSignatureRequest {
        PortableGetSignatureRequest {
            path: self.source_path_or_extension.clone(),
            trusted_certificate_paths: self.trusted_certificate_paths.clone(),
            trusted_certificates_der_base64: self.trusted_certificates_der_base64.clone(),
            anchor_directory: self.anchor_directory.clone(),
            authroot_cab: self.authroot_cab.clone(),
            as_of: self.as_of.clone(),
            prefer_timestamp_signing_time: self.prefer_timestamp_signing_time,
            require_valid_timestamp: self.require_valid_timestamp,
            online_aia: self.online_aia,
            online_ocsp: self.online_ocsp,
            revocation_mode: self.revocation_mode,
            artifact_signing: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct PortableSignRequest {
    pub path: PathBuf,
    #[serde(default)]
    pub append_signature: bool,
    #[serde(default)]
    pub skip_signed: bool,
    #[serde(default)]
    pub output_path: Option<PathBuf>,
    #[serde(default)]
    pub hash_algorithm: PortableDigestAlgorithm,
    #[serde(default)]
    pub certificate_path: Option<PathBuf>,
    #[serde(default)]
    pub private_key_path: Option<PathBuf>,
    #[serde(default)]
    pub certificate_der_base64: Option<String>,
    #[serde(default)]
    pub private_key_der_base64: Option<String>,
    #[serde(default)]
    pub pfx_path: Option<PathBuf>,
    #[serde(default)]
    pub pfx_password: Option<String>,
    #[serde(default)]
    pub chain_certificate_paths: Vec<PathBuf>,
    #[serde(default)]
    pub chain_certificates_der_base64: Vec<String>,
    #[serde(default)]
    pub timestamp_server: Option<String>,
    #[serde(default)]
    pub timestamp_hash_algorithm: Option<PortableTimestampDigestAlgorithm>,
    // Azure Key Vault cloud signing
    #[serde(default)]
    pub azure_key_vault_url: Option<String>,
    #[serde(default)]
    pub azure_key_vault_certificate: Option<String>,
    #[serde(default)]
    pub azure_key_vault_certificate_version: Option<String>,
    #[serde(default)]
    pub azure_key_vault_access_token: Option<String>,
    #[serde(default)]
    pub azure_key_vault_client_id: Option<String>,
    #[serde(default)]
    pub azure_key_vault_client_secret: Option<String>,
    #[serde(default)]
    pub azure_key_vault_tenant_id: Option<String>,
    #[serde(default)]
    pub azure_key_vault_managed_identity: Option<bool>,
    #[serde(default)]
    pub azure_authority: Option<String>,
    // Azure Artifact Signing / Trusted Signing
    #[serde(default)]
    pub artifact_signing_endpoint: Option<String>,
    #[serde(default)]
    pub artifact_signing_account_name: Option<String>,
    #[serde(default)]
    pub artifact_signing_profile_name: Option<String>,
    #[serde(default)]
    pub artifact_signing_access_token: Option<String>,
    #[serde(default)]
    pub artifact_signing_managed_identity: Option<bool>,
    #[serde(default)]
    pub artifact_signing_managed_identity_resource_id: Option<String>,
    #[serde(default)]
    pub artifact_signing_credential_type: Option<String>,
    #[serde(default)]
    pub artifact_signing_tenant_id: Option<String>,
    #[serde(default)]
    pub artifact_signing_client_id: Option<String>,
    #[serde(default)]
    pub artifact_signing_client_secret: Option<String>,
    #[serde(default)]
    pub artifact_signing_federated_token_file: Option<String>,
    #[serde(default)]
    pub artifact_signing_exclude_credentials: Vec<String>,
    #[serde(default)]
    pub artifact_signing_correlation_id: Option<String>,
    // Portable file-backed certificate store (`~/.psign/cert-store` or `PSIGN_CERT_STORE`)
    #[serde(default)]
    pub cert_sha1: Option<String>,
    #[serde(default)]
    pub cert_store_dir: Option<PathBuf>,
    #[serde(default)]
    pub machine_store: bool,
    #[serde(default)]
    pub store_name: Option<String>,
    // Additional Artifact Signing overrides and metadata resolution
    #[serde(default)]
    pub artifact_signing_metadata: Option<PathBuf>,
    #[serde(default)]
    pub artifact_signing_region: Option<String>,
    #[serde(default)]
    pub artifact_signing_authority: Option<String>,
    #[serde(default)]
    pub artifact_signing_api_version: Option<String>,
    #[serde(default)]
    pub artifact_signing_signature_algorithm: Option<String>,
}

impl std::fmt::Debug for PortableSignRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortableSignRequest")
            .field("path", &self.path)
            .field("append_signature", &self.append_signature)
            .field("skip_signed", &self.skip_signed)
            .field("output_path", &self.output_path)
            .field("hash_algorithm", &self.hash_algorithm)
            .field("certificate_path", &self.certificate_path)
            .field("private_key_path", &self.private_key_path)
            .field(
                "certificate_der_base64",
                &self.certificate_der_base64.as_ref().map(|_| "<present>"),
            )
            .field(
                "private_key_der_base64",
                &self.private_key_der_base64.as_ref().map(|_| "<redacted>"),
            )
            .field("pfx_path", &self.pfx_path)
            .field(
                "pfx_password",
                &self.pfx_password.as_ref().map(|_| "<redacted>"),
            )
            .field("cert_sha1", &self.cert_sha1)
            .field("timestamp_server", &self.timestamp_server)
            .field("azure_key_vault_url", &self.azure_key_vault_url)
            .field(
                "azure_key_vault_access_token",
                &self
                    .azure_key_vault_access_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "azure_key_vault_client_secret",
                &self
                    .azure_key_vault_client_secret
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field("artifact_signing_endpoint", &self.artifact_signing_endpoint)
            .field(
                "artifact_signing_access_token",
                &self
                    .artifact_signing_access_token
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .field(
                "artifact_signing_client_secret",
                &self
                    .artifact_signing_client_secret
                    .as_ref()
                    .map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

/// Microsoft Artifact Signing metadata JSON (`metadata.json` / `/dmdf`).
#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArtifactSigningMetadata {
    #[serde(rename = "Endpoint")]
    pub endpoint: String,
    #[serde(rename = "CodeSigningAccountName")]
    pub code_signing_account_name: String,
    #[serde(rename = "CertificateProfileName")]
    pub certificate_profile_name: String,
    #[serde(rename = "CorrelationId", default)]
    pub correlation_id: Option<String>,
    #[serde(rename = "ExcludeCredentials", default)]
    pub exclude_credentials: Option<Vec<String>>,
}

impl ArtifactSigningMetadata {
    /// Parse Artifact Signing metadata from JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON does not match the Artifact Signing metadata schema.
    pub fn parse(json: &[u8]) -> Result<Self> {
        serde_json::from_slice(json).context("parse Artifact Signing metadata JSON")
    }

    /// Read and parse Artifact Signing metadata from a JSON file.
    ///
    /// # Errors
    ///
    /// Returns an error if reading the file or parsing its JSON fails.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read(path).with_context(|| format!("read '{}'", path.display()))?;
        serde_json::from_slice(&raw)
            .with_context(|| format!("parse Artifact Signing metadata '{}'", path.display()))
    }
}

/// Construct the Artifact Signing data-plane endpoint URL for a regional hostname segment (e.g. `westus`).
#[must_use]
pub fn artifact_signing_endpoint_from_region(region: &str) -> String {
    format!("https://{}.codesigning.azure.net", region.trim())
}

impl Default for PortableSignRequest {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            append_signature: false,
            skip_signed: false,
            output_path: None,
            hash_algorithm: PortableDigestAlgorithm::default(),
            certificate_path: None,
            private_key_path: None,
            certificate_der_base64: None,
            private_key_der_base64: None,
            pfx_path: None,
            pfx_password: None,
            chain_certificate_paths: Vec::new(),
            chain_certificates_der_base64: Vec::new(),
            timestamp_server: None,
            timestamp_hash_algorithm: None,
            azure_key_vault_url: None,
            azure_key_vault_certificate: None,
            azure_key_vault_certificate_version: None,
            azure_key_vault_access_token: None,
            azure_key_vault_client_id: None,
            azure_key_vault_client_secret: None,
            azure_key_vault_tenant_id: None,
            azure_key_vault_managed_identity: None,
            azure_authority: None,
            artifact_signing_endpoint: None,
            artifact_signing_account_name: None,
            artifact_signing_profile_name: None,
            artifact_signing_access_token: None,
            artifact_signing_managed_identity: None,
            artifact_signing_managed_identity_resource_id: None,
            artifact_signing_credential_type: None,
            artifact_signing_tenant_id: None,
            artifact_signing_client_id: None,
            artifact_signing_client_secret: None,
            artifact_signing_federated_token_file: None,
            artifact_signing_exclude_credentials: Vec::new(),
            artifact_signing_correlation_id: None,
            cert_sha1: None,
            cert_store_dir: None,
            machine_store: false,
            store_name: None,
            artifact_signing_metadata: None,
            artifact_signing_region: None,
            artifact_signing_authority: None,
            artifact_signing_api_version: None,
            artifact_signing_signature_algorithm: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableSignatureResponse {
    pub schema_version: u32,
    pub path: PathBuf,
    pub format: PortableFileFormat,
    pub status: PortableSignatureStatus,
    pub status_message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_status: Option<PortableSignatureStatus>,
    pub signature_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_certificate_der_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamper_certificate_der_base64: Option<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub embedded_certificate_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timestamp_kinds: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp_signing_time: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkcs7_der_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    /// Azure Artifact Signing identity of the signer certificate (decoded, not trust-verified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_signing: Option<ArtifactSigningIdentity>,
    /// Set when `artifact_signing` validation was requested and succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_signing_verification: Option<ArtifactSigningVerifiedSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableCatalogItem {
    pub path: String,
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableCatalogPathItem {
    pub path: String,
    pub hash: Option<String>,
    pub status: PortableCatalogItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableNewFileCatalogResponse {
    pub schema_version: u32,
    pub catalog_file_path: PathBuf,
    pub catalog_version: u32,
    pub hash_algorithm: String,
    pub item_count: usize,
    pub catalog_items: Vec<PortableCatalogItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableTestFileCatalogResponse {
    pub schema_version: u32,
    pub catalog_file_path: PathBuf,
    pub status: PortableCatalogValidationStatus,
    pub hash_algorithm: String,
    pub catalog_items: Vec<PortableCatalogItem>,
    pub path_items: Vec<PortableCatalogPathItem>,
    pub skipped_items: Vec<String>,
    pub signature: PortableSignatureResponse,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableSignResponse {
    pub schema_version: u32,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub format: PortableFileFormat,
    pub signature: PortableSignatureResponse,
    #[serde(default, skip_serializing_if = "is_false")]
    pub skipped: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableClearSignatureRequest {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableClearSignatureResponse {
    pub schema_version: u32,
    pub path: PathBuf,
    pub format: PortableFileFormat,
    pub signature_removed: bool,
    pub bytes_removed: usize,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableVersionResponse {
    pub schema_version: u32,
    pub crate_name: &'static str,
    pub crate_version: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableErrorResponse {
    pub schema_version: u32,
    pub code: PortableErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum PortableErrorCode {
    InvalidRequest,
    Io,
    NotSupportedFileFormat,
    UnsupportedOperation,
    OperationFailed,
    Panic,
}

pub fn version() -> PortableVersionResponse {
    PortableVersionResponse {
        schema_version: SCHEMA_VERSION,
        crate_name: env!("CARGO_PKG_NAME"),
        crate_version: env!("CARGO_PKG_VERSION"),
    }
}

pub fn portable_sign(request: PortableSignRequest) -> Result<PortableSignResponse> {
    let format = infer_format(&request.path);
    let output_path = request
        .output_path
        .clone()
        .unwrap_or_else(|| request.path.clone());

    let skipped = match format {
        PortableFileFormat::Pe => sign_pe(&request, &output_path)?,
        PortableFileFormat::Cab => {
            sign_cab(&request, &output_path)?;
            false
        }
        PortableFileFormat::Msi => {
            sign_msi(&request, &output_path)?;
            false
        }
        PortableFileFormat::Msix => sign_msix(&request, &output_path)?,
        PortableFileFormat::MsixUpload => bail!(
            "portable signing does not support MSIX/AppX upload bundles (.appxupload/.msixupload); they are dotnet/SignTool packaging containers whose nested flat packages should be prepared and signed individually"
        ),
        PortableFileFormat::MsixEncrypted => bail!(
            "portable signing does not support encrypted MSIX/AppX packages (.eappx/.eappxbundle/.emsix/.emsixbundle); encrypted packages require Windows AppxSip OS delegation"
        ),
        PortableFileFormat::NuGet => {
            sign_nuget(&request, &output_path)?;
            false
        }
        PortableFileFormat::Vsix => {
            sign_vsix(&request, &output_path)?;
            false
        }
        PortableFileFormat::ClickOnceManifest => {
            sign_clickonce_manifest(&request, &output_path)?;
            false
        }
        PortableFileFormat::AppInstaller => {
            sign_appinstaller(&request, &output_path)?;
            false
        }
        PortableFileFormat::Zip => {
            sign_zip(&request, &output_path)?;
            false
        }
        PortableFileFormat::PowerShellScript => {
            sign_script(&request, &output_path)?;
            false
        }
        PortableFileFormat::WshScript => {
            sign_wsh_script(&request, &output_path)?;
            false
        }
        PortableFileFormat::Catalog => {
            sign_catalog_file(&request, &output_path)?;
            false
        }
        PortableFileFormat::Wim => {
            sign_wim(&request, &output_path)?;
            false
        }
        PortableFileFormat::Unknown => {
            bail!(
                "unsupported portable signing format: {}",
                request.path.display()
            )
        }
    };

    let inspect_request = PortableGetSignatureRequest::path_only(output_path.clone());
    let signature = portable_get_signature(inspect_request)?;

    Ok(PortableSignResponse {
        schema_version: SCHEMA_VERSION,
        input_path: request.path,
        output_path,
        format,
        signature,
        skipped,
    })
}

/// Sign a file into a temporary sibling file, verify that the resulting signature self-checks as
/// [`PortableSignatureStatus::Valid`], and atomically replace the destination path on success.
///
/// If signing or self-verification fails, the temporary file is deleted and the target file is
/// left untouched.
///
/// # Errors
///
/// Returns an error if signing fails, the produced signature does not self-verify as `Valid`,
/// or the temporary file cannot be moved into place.
pub fn portable_sign_file_verified(
    mut request: PortableSignRequest,
) -> Result<PortableSignResponse> {
    let target = request.path.clone();
    let final_output = request
        .output_path
        .clone()
        .unwrap_or_else(|| target.clone());
    let temp_output = unique_temp_output_path(&final_output, &target);
    let format = infer_format(&target);
    let temp_companion = (format == PortableFileFormat::AppInstaller)
        .then(|| appinstaller_companion_path(&temp_output));

    struct TempCleanupGuard {
        paths: Vec<PathBuf>,
        active: bool,
    }
    impl Drop for TempCleanupGuard {
        fn drop(&mut self) {
            if self.active {
                for path in &self.paths {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    let mut cleanup_paths = vec![temp_output.clone()];
    if let Some(companion) = &temp_companion {
        cleanup_paths.push(companion.clone());
    }
    let mut guard = TempCleanupGuard {
        paths: cleanup_paths,
        active: true,
    };

    request.output_path = Some(temp_output.clone());
    let mut response = portable_sign(request)?;
    if response.signature.status != PortableSignatureStatus::Valid {
        bail!(
            "portable sign produced a signature that failed self-verification for '{}': {:?} ({})",
            target.display(),
            response.signature.status,
            response.signature.status_message
        );
    }

    if response.skipped && same_path_best_effort(&final_output, &target) {
        response.output_path = final_output.clone();
        response.signature.path = final_output;
        return Ok(response);
    }

    replace_file_atomic(&temp_output, &final_output).with_context(|| {
        format!(
            "replace '{}' with signed output '{}'",
            final_output.display(),
            temp_output.display()
        )
    })?;
    if let Some(companion) = &temp_companion {
        let final_companion = appinstaller_companion_path(&final_output);
        replace_file_atomic(companion, &final_companion).with_context(|| {
            format!(
                "replace App Installer companion '{}' with '{}'",
                final_companion.display(),
                companion.display()
            )
        })?;
    }
    guard.active = false;
    response.output_path = final_output.clone();
    response.signature.path = final_output;
    Ok(response)
}

fn appinstaller_companion_path(path: &Path) -> PathBuf {
    path.with_extension(
        path.extension()
            .map(|e| format!("{}.p7", e.to_string_lossy()))
            .unwrap_or_else(|| "p7".to_string()),
    )
}

fn unique_temp_output_path(final_output: &Path, input_path: &Path) -> PathBuf {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let stem = final_output
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("signed-output");
    let ext = input_path
        .extension()
        .or_else(|| final_output.extension())
        .and_then(|s| s.to_str());
    let file_name = match ext {
        Some(ext) if !ext.is_empty() => format!("{stem}.psign-{pid}-{seq:x}.{ext}"),
        _ => format!("{stem}.psign-{pid}-{seq:x}"),
    };
    final_output.with_file_name(file_name)
}

fn same_path_best_effort(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn replace_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(rename_err) => {
            // Fall back to copy + delete when rename fails (for example across filesystems or
            // certain Windows sharing states where destination overwrite via rename is refused).
            std::fs::copy(src, dst).with_context(|| {
                format!(
                    "rename '{}' to '{}' failed ({rename_err}); fallback copy also failed",
                    src.display(),
                    dst.display()
                )
            })?;
            let _ = std::fs::remove_file(src);
            Ok(())
        }
    }
}

pub fn portable_get_signature(
    request: PortableGetSignatureRequest,
) -> Result<PortableSignatureResponse> {
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let format = infer_format_from_path_or_data(&request.path, &data);

    let mut response = match format {
        PortableFileFormat::Pe => inspect_pe(&request.path, &data),
        PortableFileFormat::Cab => inspect_cab(&request.path),
        PortableFileFormat::Msi => inspect_msi(&request.path),
        PortableFileFormat::Msix => inspect_msix(&request.path),
        PortableFileFormat::MsixUpload => Err(anyhow::anyhow!(
            "MSIX/AppX upload bundles (.appxupload/.msixupload) are dotnet/SignTool packaging containers, not AppX SIP verify subjects"
        )),
        PortableFileFormat::MsixEncrypted => Err(anyhow::anyhow!(
            "encrypted MSIX/AppX packages require Windows AppxSip OS delegation; portable cleartext digest validation does not apply"
        )),
        PortableFileFormat::NuGet => inspect_nuget(&request.path, &data),
        PortableFileFormat::Vsix => inspect_vsix_opc(&request.path, &data),
        PortableFileFormat::ClickOnceManifest => inspect_clickonce_manifest(&request.path, &data),
        PortableFileFormat::AppInstaller => inspect_appinstaller(&request.path),
        PortableFileFormat::Zip => inspect_zip(&request.path, &data),
        PortableFileFormat::PowerShellScript | PortableFileFormat::WshScript => {
            inspect_script(&request.path, &data)
        }
        PortableFileFormat::Catalog => inspect_pkcs7_file(&request.path, format),
        PortableFileFormat::Wim => inspect_wim(&request.path),
        PortableFileFormat::Unknown => Ok(base_response(
            request.path.clone(),
            format,
            PortableSignatureStatus::NotSupportedFileFormat,
            "Unsupported file format for portable Authenticode inspection.",
        )),
    }?;

    response.artifact_signing = response
        .signer_certificate_der_base64
        .as_deref()
        .and_then(|der| base64::engine::general_purpose::STANDARD.decode(der).ok())
        .and_then(|der| {
            artifact_signing_identity_from_cert_bytes(&der)
                .ok()
                .flatten()
        });

    apply_trust_if_requested(&request, format, &data, &mut response)?;

    Ok(response)
}

/// Decode the Azure Artifact Signing identity (publisher ID) of a DER certificate.
pub fn portable_get_artifact_signing_identity(
    request: PortableArtifactSigningIdentityRequest,
) -> Result<PortableArtifactSigningIdentityResponse> {
    let der = base64::engine::general_purpose::STANDARD
        .decode(request.certificate_der_base64.trim())
        .context("decode certificate_der_base64")?;
    Ok(PortableArtifactSigningIdentityResponse {
        schema_version: SCHEMA_VERSION,
        identity: artifact_signing_identity_from_cert_bytes(&der)?,
    })
}

pub fn portable_clear_signature(
    request: PortableClearSignatureRequest,
) -> Result<PortableClearSignatureResponse> {
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let format = infer_format_from_path_or_data(&request.path, &data);
    match format {
        PortableFileFormat::Pe => clear_pe_signature(&request.path, format),
        PortableFileFormat::Unknown => bail!(
            "unsupported portable signature clear format: {}",
            request.path.display()
        ),
        _ => bail!(
            "portable signature clear is not supported for {format:?}; use script signature removal for PowerShell files"
        ),
    }
}

pub fn portable_new_file_catalog(
    request: PortableNewFileCatalogRequest,
) -> Result<PortableNewFileCatalogResponse> {
    let catalog_file_path = resolve_catalog_output_path(&request.catalog_file_path);
    let catalog_version = effective_catalog_version(request.catalog_version)?;
    let hash_algorithm = catalog_hash_algorithm_for_version(catalog_version)?;
    let subjects = collect_catalog_subjects(&request.paths, Some(&catalog_file_path))?;
    let inputs = subjects
        .into_iter()
        .map(|subject| {
            let bytes = std::fs::read(&subject.path)
                .with_context(|| format!("read catalog subject {}", subject.path.display()))?;
            Ok(catalog_digest::CatalogSubjectInput {
                name: subject.member_name,
                bytes,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let catalog = catalog_digest::create_unsigned_catalog_pkcs7_der(&inputs, hash_algorithm)
        .with_context(|| format!("create file catalog {}", catalog_file_path.display()))?;
    std::fs::write(&catalog_file_path, &catalog.pkcs7_der)
        .with_context(|| format!("write {}", catalog_file_path.display()))?;
    let catalog_items = catalog
        .members
        .iter()
        .map(portable_catalog_item_from_member)
        .collect::<Vec<_>>();
    Ok(PortableNewFileCatalogResponse {
        schema_version: SCHEMA_VERSION,
        catalog_file_path,
        catalog_version,
        hash_algorithm: catalog_hash_algorithm_label(hash_algorithm).to_string(),
        item_count: catalog_items.len(),
        catalog_items,
    })
}

pub fn portable_test_file_catalog(
    request: PortableTestFileCatalogRequest,
) -> Result<PortableTestFileCatalogResponse> {
    let catalog_file_path = request.catalog_file_path.clone();
    let catalog_bytes = std::fs::read(&catalog_file_path)
        .with_context(|| format!("read catalog {}", catalog_file_path.display()))?;
    let members = catalog_digest::catalog_members_bytes(&catalog_bytes)
        .with_context(|| format!("parse catalog members {}", catalog_file_path.display()))?;
    let catalog_items = members
        .iter()
        .map(portable_catalog_item_from_member)
        .collect::<Vec<_>>();
    let hash_algorithm = members
        .first()
        .map(|m| catalog_hash_algorithm_label_for_oid(m.digest_algorithm_oid).to_string())
        .unwrap_or_else(|| "Unknown".to_string());
    let mut member_by_name = std::collections::HashMap::with_capacity(members.len());
    for member in members {
        if let Some(name) = member.subject_name.as_ref() {
            member_by_name.insert(normalize_catalog_member_key(name), member);
        }
    }

    let skip_keys = request
        .files_to_skip
        .iter()
        .flat_map(|skip| catalog_skip_keys(skip))
        .collect::<std::collections::HashSet<_>>();
    let subjects = collect_catalog_subjects(&request.paths, Some(&catalog_file_path))?;
    let mut seen_path_keys = std::collections::HashSet::with_capacity(subjects.len());
    let mut skipped_items = Vec::new();
    let mut path_items = Vec::new();

    for subject in subjects {
        let member_key = normalize_catalog_member_key(&subject.member_name);
        if skip_keys.contains(&member_key)
            || skip_keys.contains(&normalize_catalog_member_key(
                &subject.path.to_string_lossy(),
            ))
            || subject
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| skip_keys.contains(&normalize_catalog_member_key(name)))
        {
            skipped_items.push(subject.member_name);
            continue;
        }

        seen_path_keys.insert(member_key.clone());
        let Some(member) = member_by_name.get(&member_key) else {
            path_items.push(PortableCatalogPathItem {
                path: subject.member_name,
                hash: None,
                status: PortableCatalogItemStatus::NotInCatalog,
                message: Some("File is not listed in the catalog.".to_string()),
            });
            continue;
        };
        let bytes = std::fs::read(&subject.path).with_context(|| {
            format!("read catalog validation subject {}", subject.path.display())
        })?;
        let actual = catalog_digest::catalog_member_digest_for_subject(member, &bytes)
            .with_context(|| {
                format!("hash catalog validation subject {}", subject.path.display())
            })?;
        let actual_hex = hex_lower(&actual);
        let status = if actual == member.digest {
            PortableCatalogItemStatus::Valid
        } else {
            PortableCatalogItemStatus::HashMismatch
        };
        let message = (status == PortableCatalogItemStatus::HashMismatch)
            .then(|| "File hash does not match the catalog.".to_string());
        path_items.push(PortableCatalogPathItem {
            path: subject.member_name,
            hash: Some(actual_hex),
            status,
            message,
        });
    }

    for (key, member) in member_by_name {
        if seen_path_keys.contains(&key) || skip_keys.contains(&key) {
            continue;
        }
        path_items.push(PortableCatalogPathItem {
            path: member
                .subject_name
                .unwrap_or_else(|| hex_lower(&member.subject_identifier)),
            hash: None,
            status: PortableCatalogItemStatus::Missing,
            message: Some("Catalog member was not found under the supplied path.".to_string()),
        });
    }

    path_items.sort_by_key(|item| catalog_path_sort_key(&item.path));
    skipped_items.sort_by_key(|item| catalog_path_sort_key(item));
    let signature = portable_get_signature(request.signature_request())?;
    let status = if path_items
        .iter()
        .all(|item| item.status == PortableCatalogItemStatus::Valid)
    {
        PortableCatalogValidationStatus::Valid
    } else {
        PortableCatalogValidationStatus::ValidationFailed
    };

    Ok(PortableTestFileCatalogResponse {
        schema_version: SCHEMA_VERSION,
        catalog_file_path,
        status,
        hash_algorithm,
        catalog_items,
        path_items,
        skipped_items,
        signature,
    })
}

pub fn portable_validate_powershell_script(
    request: PortableValidatePowerShellRequest,
) -> Result<PortableSignatureResponse> {
    let data = base64::engine::general_purpose::STANDARD
        .decode(&request.content_base64)
        .context("decode content_base64")?;
    let format = infer_powershell_source_format(&request.source_path_or_extension);
    if format != PortableFileFormat::PowerShellScript {
        return Ok(base_response(
            request.source_path_or_extension,
            format,
            PortableSignatureStatus::NotSupportedFileFormat,
            "Unsupported file format for portable PowerShell signature validation.",
        ));
    }

    let mut response = inspect_script(&request.source_path_or_extension, &data)?;
    let trust_request = request.trust_request();
    apply_trust_if_requested(&trust_request, format, &data, &mut response)?;

    Ok(response)
}

pub fn infer_format(path: &Path) -> PortableFileFormat {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return PortableFileFormat::Unknown;
    };
    match ext.to_ascii_lowercase().as_str() {
        "exe" | "com" | "dll" | "sys" | "efi" | "winmd" | "mui" | "ocx" | "scr" | "cpl" => {
            PortableFileFormat::Pe
        }
        "cab" => PortableFileFormat::Cab,
        "msi" | "msp" => PortableFileFormat::Msi,
        "msix" | "appx" | "msixbundle" | "appxbundle" => PortableFileFormat::Msix,
        "appxupload" | "msixupload" => PortableFileFormat::MsixUpload,
        "eappx" | "eappxbundle" | "emsix" | "emsixbundle" => PortableFileFormat::MsixEncrypted,
        "cat" => PortableFileFormat::Catalog,
        "nupkg" | "snupkg" => PortableFileFormat::NuGet,
        "vsix" => PortableFileFormat::Vsix,
        "manifest" | "application" | "vsto" => PortableFileFormat::ClickOnceManifest,
        "appinstaller" => PortableFileFormat::AppInstaller,
        "zip" => PortableFileFormat::Zip,
        "ps1" | "psm1" | "psd1" | "ps1xml" | "psc1" | "cdxml" | "mof" => {
            PortableFileFormat::PowerShellScript
        }
        "vbs" | "vbe" | "js" | "jse" | "wsf" => PortableFileFormat::WshScript,
        "wim" | "esd" => PortableFileFormat::Wim,
        _ => PortableFileFormat::Unknown,
    }
}

fn infer_format_from_path_or_data(path: &Path, data: &[u8]) -> PortableFileFormat {
    let format = infer_format(path);
    if format != PortableFileFormat::Unknown {
        return format;
    }
    if is_probably_pe(data) {
        PortableFileFormat::Pe
    } else {
        PortableFileFormat::Unknown
    }
}

fn is_probably_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || data.get(0..2) != Some(b"MZ") {
        return false;
    }
    let pe_offset = u32::from_le_bytes(data[0x3c..0x40].try_into().unwrap()) as usize;
    pe_offset
        .checked_add(4)
        .is_some_and(|end| end <= data.len() && data.get(pe_offset..end) == Some(b"PE\0\0"))
}

fn infer_powershell_source_format(path: &Path) -> PortableFileFormat {
    let format = infer_format(path);
    if format != PortableFileFormat::Unknown {
        return format;
    }

    let Some(source) = path.file_name().and_then(|name| name.to_str()) else {
        return PortableFileFormat::Unknown;
    };
    let extension = source.trim_start_matches('.');
    if ps_script::extension_supported(extension) {
        PortableFileFormat::PowerShellScript
    } else {
        PortableFileFormat::Unknown
    }
}

fn script_extension_for(path: &Path) -> String {
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        return ext.to_ascii_lowercase();
    }
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let bare = name.trim_start_matches('.').to_ascii_lowercase();
        if matches!(
            bare.as_str(),
            "ps1" | "psm1" | "psd1" | "ps1xml" | "psc1" | "cdxml" | "mof"
        ) {
            return bare;
        }
    }
    "ps1".to_string()
}

#[derive(Debug, Clone)]
struct CatalogSubjectPlan {
    path: PathBuf,
    member_name: String,
}

fn resolve_catalog_output_path(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join("catalog.cat")
    } else {
        path.to_path_buf()
    }
}

fn effective_catalog_version(version: u32) -> Result<u32> {
    match version {
        0 => Ok(2),
        1 | 2 => Ok(version),
        _ => bail!("catalog_version must be 1 or 2"),
    }
}

fn catalog_hash_algorithm_for_version(
    version: u32,
) -> Result<catalog_digest::CatalogHashAlgorithm> {
    match version {
        1 => Ok(catalog_digest::CatalogHashAlgorithm::Sha1),
        2 => Ok(catalog_digest::CatalogHashAlgorithm::Sha256),
        _ => bail!("catalog_version must be 1 or 2"),
    }
}

fn catalog_hash_algorithm_label(algorithm: catalog_digest::CatalogHashAlgorithm) -> &'static str {
    match algorithm {
        catalog_digest::CatalogHashAlgorithm::Sha1 => "SHA1",
        catalog_digest::CatalogHashAlgorithm::Sha256 => "SHA256",
        catalog_digest::CatalogHashAlgorithm::Sha384 => "SHA384",
        catalog_digest::CatalogHashAlgorithm::Sha512 => "SHA512",
    }
}

fn catalog_hash_algorithm_label_for_oid(oid: ObjectIdentifier) -> &'static str {
    if oid == ObjectIdentifier::new_unwrap("1.3.14.3.2.26") {
        "SHA1"
    } else if oid == ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1") {
        "SHA256"
    } else if oid == ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2") {
        "SHA384"
    } else if oid == ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3") {
        "SHA512"
    } else {
        "Unknown"
    }
}

fn portable_catalog_item_from_member(
    member: &catalog_digest::CatalogMember,
) -> PortableCatalogItem {
    PortableCatalogItem {
        path: member
            .subject_name
            .clone()
            .unwrap_or_else(|| hex_lower(&member.subject_identifier)),
        hash: hex_lower(&member.digest),
    }
}

fn collect_catalog_subjects(
    paths: &[PathBuf],
    catalog_file_path: Option<&Path>,
) -> Result<Vec<CatalogSubjectPlan>> {
    let effective_paths = if paths.is_empty() {
        vec![std::env::current_dir().context("resolve current directory for catalog paths")?]
    } else {
        paths.to_vec()
    };
    let single_root_directory = effective_paths.len() == 1 && effective_paths[0].is_dir();
    let mut subjects = Vec::new();
    if single_root_directory {
        collect_catalog_directory_subjects(
            &effective_paths[0],
            Some(&effective_paths[0]),
            catalog_file_path,
            &mut subjects,
        )?;
    } else {
        for path in &effective_paths {
            if path.is_dir() {
                collect_catalog_directory_subjects(path, None, catalog_file_path, &mut subjects)?;
            } else if path.is_file() {
                if is_same_existing_path(path, catalog_file_path) {
                    continue;
                }
                subjects.push(CatalogSubjectPlan {
                    path: path.clone(),
                    member_name: catalog_file_name(path)?,
                });
            } else {
                bail!(
                    "catalog path does not exist or is not a file/directory: {}",
                    path.display()
                );
            }
        }
    }
    subjects.sort_by_key(|subject| {
        (
            catalog_path_sort_key(&subject.member_name),
            subject.path.clone(),
        )
    });
    reject_duplicate_catalog_member_names(&subjects)?;
    if subjects.is_empty() {
        bail!("catalog requires at least one subject file");
    }
    Ok(subjects)
}

fn collect_catalog_directory_subjects(
    directory: &Path,
    relative_base: Option<&Path>,
    catalog_file_path: Option<&Path>,
    subjects: &mut Vec<CatalogSubjectPlan>,
) -> Result<()> {
    let mut entries = std::fs::read_dir(directory)
        .with_context(|| format!("read directory {}", directory.display()))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read directory entry {}", directory.display()))?;
    entries.sort_by_key(|entry| entry.path());
    for entry in entries {
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("stat directory entry {}", path.display()))?;
        if file_type.is_dir() {
            collect_catalog_directory_subjects(&path, relative_base, catalog_file_path, subjects)?;
        } else if file_type.is_file() {
            if is_same_existing_path(&path, catalog_file_path) {
                continue;
            }
            let member_name = match relative_base {
                Some(base) => catalog_relative_name(base, &path)?,
                None => catalog_file_name(&path)?,
            };
            subjects.push(CatalogSubjectPlan { path, member_name });
        }
    }
    Ok(())
}

fn catalog_file_name(path: &Path) -> Result<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .map(str::to_owned)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "catalog subject path has no UTF-8 file name: {}",
                path.display()
            )
        })
}

fn catalog_relative_name(base: &Path, path: &Path) -> Result<String> {
    let relative = path
        .strip_prefix(base)
        .with_context(|| format!("make {} relative to {}", path.display(), base.display()))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let std::path::Component::Normal(part) = component else {
            continue;
        };
        let Some(part) = part.to_str() else {
            bail!(
                "catalog relative path contains non-UTF-8 component: {}",
                path.display()
            );
        };
        parts.push(part);
    }
    if parts.is_empty() {
        bail!("catalog relative path is empty for {}", path.display());
    }
    Ok(parts.join("/"))
}

fn reject_duplicate_catalog_member_names(subjects: &[CatalogSubjectPlan]) -> Result<()> {
    let mut seen = std::collections::HashSet::with_capacity(subjects.len());
    for subject in subjects {
        let key = normalize_catalog_member_key(&subject.member_name);
        if !seen.insert(key) {
            bail!(
                "catalog contains duplicate subject file name {}",
                subject.member_name
            );
        }
    }
    Ok(())
}

fn is_same_existing_path(path: &Path, other: Option<&Path>) -> bool {
    let Some(other) = other else {
        return false;
    };
    let Ok(left) = path.canonicalize() else {
        return false;
    };
    let Ok(right) = other.canonicalize() else {
        return false;
    };
    left == right
}

fn normalize_catalog_member_key(path: &str) -> String {
    path.replace('\\', "/").to_ascii_lowercase()
}

fn catalog_skip_keys(skip: &str) -> Vec<String> {
    let normalized = normalize_catalog_member_key(skip);
    let file_name = normalized
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    match file_name {
        Some(file_name) if file_name != normalized => vec![normalized, file_name],
        _ => vec![normalized],
    }
}

fn catalog_path_sort_key(path: &str) -> String {
    normalize_catalog_member_key(path)
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn portable_error_response(
    code: PortableErrorCode,
    error: impl std::fmt::Display,
) -> PortableErrorResponse {
    PortableErrorResponse {
        schema_version: SCHEMA_VERSION,
        code,
        message: error.to_string(),
    }
}

enum SigningProvider {
    Local(Box<LocalSigningProvider>),
    #[cfg(feature = "azure-kv")]
    AzureKeyVault(Box<AzureKeyVaultSigningProvider>),
    #[cfg(feature = "artifact-signing")]
    ArtifactSigning(Box<ArtifactSigningProvider>),
}

struct LocalSigningProvider {
    signer_cert: x509_cert::Certificate,
    private_key: LocalSigningKey,
    chain: Vec<x509_cert::Certificate>,
}

/// Local signing key: RSA (PKCS#1 v1.5), pure ML-DSA-44/65/87 (FIPS 204; RFC 9882 in CMS), or
/// composite ML-DSA (RFC 10073; RFC 10082 in CMS).
///
/// ML-DSA signers sign the DER `SignedAttributes` directly (pure mode, empty context,
/// deterministic), set `SignerInfo.signatureAlgorithm` to `id-ml-dsa-*` with absent parameters, and
/// keep the Authenticode SHA-2 `digestAlgorithm`. Composite signers also sign the DER
/// `SignedAttributes` directly, with an `id-MLDSA*-*` `signatureAlgorithm`, and require the composite
/// pre-hash (SHA-256 or SHA-512) as `digestAlgorithm`.
#[derive(Clone)]
#[non_exhaustive]
pub enum LocalSigningKey {
    Rsa(Box<rsa::RsaPrivateKey>),
    MlDsa(Box<crate::ml_dsa_key::MlDsaPrivateKey>),
    CompositeMlDsa(Box<crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey>),
}

impl std::fmt::Debug for LocalSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rsa(_) => f.write_str("LocalSigningKey::Rsa(<redacted>)"),
            Self::MlDsa(key) => f.debug_tuple("LocalSigningKey::MlDsa").field(key).finish(),
            Self::CompositeMlDsa(key) => f
                .debug_tuple("LocalSigningKey::CompositeMlDsa")
                .field(key)
                .finish(),
        }
    }
}

/// A local key that signs whole messages (pure or composite ML-DSA) rather than RSA digests.
enum MessageSigner<'a> {
    MlDsa(&'a crate::ml_dsa_key::MlDsaPrivateKey),
    CompositeMlDsa(&'a crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey),
}

impl MessageSigner<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa(key) => key.sign(message),
            Self::CompositeMlDsa(key) => key.sign(message),
        }
    }

    fn algorithm_identifier(&self) -> x509_cert::spki::AlgorithmIdentifierOwned {
        match self {
            Self::MlDsa(key) => key.parameter_set().algorithm_identifier(),
            Self::CompositeMlDsa(key) => key.algorithm().algorithm_identifier(),
        }
    }

    /// Composite signers require `digest_algorithm` to be the composite pre-hash (RFC 10082).
    fn ensure_digest(&self, digest_algorithm: AuthenticodeSigningDigest) -> Result<()> {
        let Self::CompositeMlDsa(key) = self else {
            return Ok(());
        };
        let alg = key.algorithm();
        let required = match alg.prehash() {
            psign_core::composite_ml_dsa::CompositePreHash::Sha256 => {
                AuthenticodeSigningDigest::Sha256
            }
            psign_core::composite_ml_dsa::CompositePreHash::Sha512 => {
                AuthenticodeSigningDigest::Sha512
            }
            psign_core::composite_ml_dsa::CompositePreHash::Shake256 => {
                bail!("{} (SHAKE256 pre-hash) is not supported", alg.name())
            }
        };
        if digest_algorithm != required {
            let name = if required == AuthenticodeSigningDigest::Sha256 {
                "sha256"
            } else {
                "sha512"
            };
            bail!(
                "{} signatures require the {} file digest (RFC 10082 ties the CMS digestAlgorithm to the composite pre-hash); sign with --digest {name} (signtool /fd {name})",
                alg.name(),
                alg.prehash().name(),
            );
        }
        Ok(())
    }
}

impl LocalSigningKey {
    /// Parse a PKCS#8 / PKCS#1 private key (PEM or DER) for `signer_cert`: ML-DSA keys are
    /// recognized by their `id-ml-dsa-*` PKCS#8 algorithm and must match the certificate; anything
    /// else is parsed as RSA.
    ///
    /// # Errors
    ///
    /// Returns an error if the key cannot be parsed, or an ML-DSA key does not match `signer_cert`
    /// (or the certificate is ML-DSA but the key is not).
    pub fn from_pem_or_der(key_bytes: &[u8], signer_cert: &x509_cert::Certificate) -> Result<Self> {
        if let Some(key) = crate::ml_dsa_key::MlDsaPrivateKey::from_pem_or_der(key_bytes)
            .context("parse ML-DSA private key")?
        {
            key.ensure_matches_certificate(signer_cert)?;
            return Ok(Self::MlDsa(Box::new(key)));
        }
        if let Some(key) =
            crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey::from_pem_or_der(key_bytes)
                .context("parse composite ML-DSA private key")?
        {
            key.ensure_matches_certificate(signer_cert)?;
            return Ok(Self::CompositeMlDsa(Box::new(key)));
        }
        if psign_core::ml_dsa::certificate_parameter_set(signer_cert).is_some() {
            bail!("signer certificate has an ML-DSA public key but the private key is not ML-DSA");
        }
        if let Some(alg) = psign_core::composite_ml_dsa::certificate_algorithm(signer_cert) {
            bail!(
                "signer certificate has a composite {} public key but the private key is not composite ML-DSA",
                alg.name()
            );
        }
        rdp::parse_rsa_private_key(key_bytes)
            .context("parse RSA private key")
            .map(|key| Self::Rsa(Box::new(key)))
    }

    /// Whether this is a pure or composite ML-DSA key (signs whole messages, not RSA digests).
    #[must_use]
    pub fn is_ml_dsa(&self) -> bool {
        matches!(self, Self::MlDsa(_) | Self::CompositeMlDsa(_))
    }

    /// Whether this is a composite ML-DSA key.
    #[must_use]
    pub fn is_composite_ml_dsa(&self) -> bool {
        matches!(self, Self::CompositeMlDsa(_))
    }

    /// The file / CMS digest this key requires, if it constrains it: composite ML-DSA keys need
    /// their pre-hash (RFC 10082); other keys accept SHA-256, SHA-384 and SHA-512.
    #[must_use]
    pub fn required_digest(&self) -> Option<AuthenticodeSigningDigest> {
        match self {
            Self::CompositeMlDsa(key) => match key.algorithm().prehash() {
                psign_core::composite_ml_dsa::CompositePreHash::Sha256 => {
                    Some(AuthenticodeSigningDigest::Sha256)
                }
                psign_core::composite_ml_dsa::CompositePreHash::Sha512 => {
                    Some(AuthenticodeSigningDigest::Sha512)
                }
                psign_core::composite_ml_dsa::CompositePreHash::Shake256 => None,
            },
            _ => None,
        }
    }

    fn message_signer(&self) -> Option<MessageSigner<'_>> {
        match self {
            Self::Rsa(_) => None,
            Self::MlDsa(key) => Some(MessageSigner::MlDsa(key)),
            Self::CompositeMlDsa(key) => Some(MessageSigner::CompositeMlDsa(key)),
        }
    }

    /// RSA key, or an error naming `format` when this key is ML-DSA (for RSA-only formats such as
    /// XMLDSig or RDP signatures).
    ///
    /// # Errors
    ///
    /// Returns an error when this key is not RSA.
    pub fn require_rsa(&self, format: &str) -> Result<&rsa::RsaPrivateKey> {
        match self {
            Self::Rsa(key) => Ok(key),
            Self::MlDsa(key) => bail!(
                "{format} signing requires an RSA key; {} keys are supported for Authenticode, catalog, NuGet, MSIX, and CMS signatures",
                key.parameter_set()
            ),
            Self::CompositeMlDsa(key) => bail!(
                "{format} signing requires an RSA key; composite {} keys are supported for Authenticode, catalog, NuGet, MSIX, and CMS signatures",
                key.algorithm()
            ),
        }
    }

    /// Create Authenticode PKCS#7 `ContentInfo(SignedData)` DER over `indirect`.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding or signing fails.
    pub fn create_authenticode_pkcs7_der(
        &self,
        indirect: SpcIndirectDataContent,
        digest_algorithm: AuthenticodeSigningDigest,
        signer_cert: x509_cert::Certificate,
        chain_certs: Vec<x509_cert::Certificate>,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Rsa(key) => pkcs7::create_authenticode_pkcs7_der_rsa(
                indirect,
                digest_algorithm,
                signer_cert,
                chain_certs,
                (**key).clone(),
            ),
            Self::MlDsa(_) | Self::CompositeMlDsa(_) => {
                let signer = self.message_signer().expect("message signer");
                signer.ensure_digest(digest_algorithm)?;
                let attrs_der = pkcs7::authenticode_signed_attrs_der(&indirect, digest_algorithm)?;
                let signature = signer.sign(&attrs_der)?;
                pkcs7::create_authenticode_pkcs7_der_with_signature(
                    indirect,
                    digest_algorithm,
                    signer_cert,
                    chain_certs,
                    &signature,
                    signer.algorithm_identifier(),
                )
            }
        }
    }

    /// Sign DER CMS `SignedAttributes` (the `SET OF Attribute` encoding) and return the
    /// `SignerInfo.signature` value: RSA PKCS#1 v1.5 over the `digest_algorithm` hash, or pure or
    /// composite ML-DSA over the attribute bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if signing fails.
    pub fn sign_signed_attributes(
        &self,
        signed_attrs_der: &[u8],
        digest_algorithm: AuthenticodeSigningDigest,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Rsa(key) => sign_xml_signed_info_rsa(
                vsix_algorithm_from_authenticode_digest(digest_algorithm),
                signed_attrs_der,
                key,
            ),
            Self::MlDsa(_) | Self::CompositeMlDsa(_) => {
                let signer = self.message_signer().expect("message signer");
                signer.ensure_digest(digest_algorithm)?;
                signer.sign(signed_attrs_der)
            }
        }
    }

    /// Assemble CMS `ContentInfo(SignedData)` DER from `input`, whose `encrypted_digest` came from
    /// [`Self::sign_signed_attributes`] over `input.signed_attrs`; sets the matching
    /// `SignerInfo.signatureAlgorithm`.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding fails.
    pub fn create_pkcs7_signed_data_der_with_signed_attrs(
        &self,
        input: pkcs7::Pkcs7SignedDataDerInput<'_>,
    ) -> Result<Vec<u8>> {
        match self {
            Self::Rsa(_) => {
                pkcs7::create_pkcs7_signed_data_der_with_signed_attrs_and_rsa_signature(input)
            }
            Self::MlDsa(_) | Self::CompositeMlDsa(_) => {
                let signer = self.message_signer().expect("message signer");
                signer.ensure_digest(input.digest_algorithm)?;
                pkcs7::create_pkcs7_signed_data_der_with_signed_attrs_and_signature(
                    input,
                    signer.algorithm_identifier(),
                )
            }
        }
    }

    /// Create CMS `ContentInfo(SignedData)` DER with basic signed attributes over `econtent_der`
    /// (attached or detached), as used for catalogs and detached PKCS#7.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding or signing fails.
    pub fn create_pkcs7_signed_data_der(
        &self,
        econtent_type: der::asn1::ObjectIdentifier,
        econtent_der: &[u8],
        digest_algorithm: AuthenticodeSigningDigest,
        signer_cert: x509_cert::Certificate,
        chain_certs: Vec<x509_cert::Certificate>,
        content_mode: pkcs7::Pkcs7ContentMode,
    ) -> Result<Vec<u8>> {
        let key = match self {
            Self::Rsa(key) => key,
            Self::MlDsa(_) | Self::CompositeMlDsa(_) => {
                let signer = self.message_signer().expect("message signer");
                signer.ensure_digest(digest_algorithm)?;
                let signed_attrs = pkcs7::pkcs7_signed_attrs(
                    econtent_type,
                    econtent_der,
                    digest_algorithm,
                    pkcs7::Pkcs7SignedAttributeProfile::Basic,
                    None,
                )?;
                let signature = signer.sign(&pkcs7::pkcs7_signed_attrs_der(&signed_attrs)?)?;
                return pkcs7::create_pkcs7_signed_data_der_with_signed_attrs_and_signature(
                    pkcs7::Pkcs7SignedDataDerInput {
                        econtent_type,
                        econtent_der,
                        digest_algorithm,
                        signer_cert,
                        chain_certs,
                        encrypted_digest: &signature,
                        content_mode,
                        signed_attrs,
                    },
                    signer.algorithm_identifier(),
                );
            }
        };
        let pkcs7_bytes = pkcs7::create_pkcs7_signed_data_der_rsa(
            econtent_type,
            econtent_der,
            digest_algorithm,
            signer_cert,
            chain_certs,
            (**key).clone(),
        )?;
        if content_mode == pkcs7::Pkcs7ContentMode::Attached {
            return Ok(pkcs7_bytes);
        }
        let mut sd = pkcs7::parse_pkcs7_signed_data_der(&pkcs7_bytes)
            .context("parse generated CMS before detaching eContent")?;
        sd.encap_content_info.econtent = None;
        pkcs7::encode_pkcs7_content_info_signed_data_der(&sd)
    }
}

/// Parse a local private key for `signer_cert` (see [`LocalSigningKey::from_pem_or_der`]).
fn parse_local_private_key(
    key_bytes: &[u8],
    signer_cert: &x509_cert::Certificate,
) -> Result<LocalSigningKey> {
    LocalSigningKey::from_pem_or_der(key_bytes, signer_cert)
}

/// XML digital signatures (VSIX, ClickOnce, App Installer) have no pure or composite ML-DSA
/// `SignatureMethod`.
fn ml_dsa_xml_signature_unsupported() -> anyhow::Error {
    anyhow::anyhow!(
        "ML-DSA and composite ML-DSA keys cannot produce XML digital signatures (VSIX, ClickOnce, App Installer): XMLDSig defines no ML-DSA SignatureMethod; use an RSA certificate for these formats"
    )
}

#[cfg(feature = "azure-kv")]
struct AzureKeyVaultSigningProvider {
    http: reqwest::blocking::Client,
    token: String,
    key_vault_certificate: crate::azure_kv::KeyVaultCertificate,
    signer_cert: x509_cert::Certificate,
    chain: Vec<x509_cert::Certificate>,
}

#[cfg(feature = "artifact-signing")]
struct ArtifactSigningProvider {
    endpoint: String,
    account_name: String,
    profile_name: String,
    signature_algorithm: Option<String>,
    api_version: String,
    correlation_id: Option<String>,
    authority: Option<String>,
    auth: crate::artifact_signing::CodesigningAuth,
    chain: Vec<x509_cert::Certificate>,
}

#[cfg(any(feature = "azure-kv", feature = "artifact-signing"))]
struct RemoteSignature {
    signature: Vec<u8>,
    signer_cert: x509_cert::Certificate,
    chain: Vec<x509_cert::Certificate>,
}

impl SigningProvider {
    fn create_authenticode_pkcs7(
        &self,
        indirect: SpcIndirectDataContent,
        digest_algorithm: AuthenticodeSigningDigest,
    ) -> Result<Vec<u8>> {
        match self {
            SigningProvider::Local(local) => local.private_key.create_authenticode_pkcs7_der(
                indirect,
                digest_algorithm,
                local.signer_cert.clone(),
                local.chain.clone(),
            ),
            #[cfg(feature = "azure-kv")]
            SigningProvider::AzureKeyVault(_) => {
                let prehash = pkcs7::authenticode_remote_rsa_signed_attrs_digest(
                    &indirect,
                    digest_algorithm,
                )?;
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                pkcs7::create_authenticode_pkcs7_der_with_rsa_signature(
                    indirect,
                    digest_algorithm,
                    signed.signer_cert,
                    signed.chain,
                    &signed.signature,
                )
            }
            #[cfg(feature = "artifact-signing")]
            SigningProvider::ArtifactSigning(_) => {
                let prehash = pkcs7::authenticode_remote_rsa_signed_attrs_digest(
                    &indirect,
                    digest_algorithm,
                )?;
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                pkcs7::create_authenticode_pkcs7_der_with_rsa_signature(
                    indirect,
                    digest_algorithm,
                    signed.signer_cert,
                    signed.chain,
                    &signed.signature,
                )
            }
        }
    }

    /// NuGet author signature: id-data CMS that embeds the signature content (as NuGet clients
    /// require). Local keys add the NuGet author attributes (signing time, commitment type, and
    /// signing-certificate-v2); remote signers only learn their certificate when signing, so they
    /// keep the basic attribute set.
    fn create_nuget_author_signature(
        &self,
        content: &[u8],
        digest_algorithm: AuthenticodeSigningDigest,
    ) -> Result<Vec<u8>> {
        let econtent_der = der_encode_octet_string(content)?;
        let id_data = der::asn1::ObjectIdentifier::new_unwrap(pkcs7::PKCS7_ID_DATA_OID);
        match self {
            SigningProvider::Local(local) => {
                let signed_attrs = pkcs7::pkcs7_signed_attrs(
                    id_data,
                    &econtent_der,
                    digest_algorithm,
                    pkcs7::Pkcs7SignedAttributeProfile::NuGetAuthor,
                    Some(&local.signer_cert),
                )?;
                let attrs_der = signed_attrs
                    .to_der()
                    .context("encode NuGet signed attributes")?;
                let (signature, signature_algorithm) = match &local.private_key {
                    LocalSigningKey::Rsa(key) => (
                        sign_xml_signed_info_rsa(
                            vsix_algorithm_from_authenticode_digest(digest_algorithm),
                            &attrs_der,
                            key,
                        )?,
                        None,
                    ),
                    LocalSigningKey::MlDsa(_) | LocalSigningKey::CompositeMlDsa(_) => {
                        let signer = local.private_key.message_signer().expect("message signer");
                        signer.ensure_digest(digest_algorithm)?;
                        (
                            signer.sign(&attrs_der)?,
                            Some(signer.algorithm_identifier()),
                        )
                    }
                };
                let input = pkcs7::Pkcs7SignedDataDerInput {
                    econtent_type: id_data,
                    econtent_der: &econtent_der,
                    digest_algorithm,
                    signer_cert: local.signer_cert.clone(),
                    chain_certs: local.chain.clone(),
                    encrypted_digest: &signature,
                    content_mode: pkcs7::Pkcs7ContentMode::Attached,
                    signed_attrs,
                };
                match signature_algorithm {
                    None => {
                        pkcs7::create_pkcs7_signed_data_der_with_signed_attrs_and_rsa_signature(
                            input,
                        )
                    }
                    Some(alg) => {
                        pkcs7::create_pkcs7_signed_data_der_with_signed_attrs_and_signature(
                            input, alg,
                        )
                    }
                }
            }
            // Remote providers exist only with their features.
            #[cfg(any(feature = "azure-kv", feature = "artifact-signing"))]
            _ => self.create_pkcs7_signed_data(
                id_data,
                &econtent_der,
                digest_algorithm,
                pkcs7::Pkcs7ContentMode::Attached,
            ),
        }
    }

    fn create_pkcs7_signed_data(
        &self,
        econtent_type: der::asn1::ObjectIdentifier,
        econtent_der: &[u8],
        digest_algorithm: AuthenticodeSigningDigest,
        content_mode: pkcs7::Pkcs7ContentMode,
    ) -> Result<Vec<u8>> {
        match self {
            SigningProvider::Local(local) => local.private_key.create_pkcs7_signed_data_der(
                econtent_type,
                econtent_der,
                digest_algorithm,
                local.signer_cert.clone(),
                local.chain.clone(),
                content_mode,
            ),
            #[cfg(feature = "azure-kv")]
            SigningProvider::AzureKeyVault(_) => {
                let prehash = pkcs7::pkcs7_remote_rsa_signed_attrs_digest(
                    econtent_type,
                    econtent_der,
                    digest_algorithm,
                )?;
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                pkcs7::create_pkcs7_signed_data_der_with_rsa_signature(
                    econtent_type,
                    econtent_der,
                    digest_algorithm,
                    signed.signer_cert,
                    signed.chain,
                    &signed.signature,
                    content_mode,
                )
            }
            #[cfg(feature = "artifact-signing")]
            SigningProvider::ArtifactSigning(_) => {
                let prehash = pkcs7::pkcs7_remote_rsa_signed_attrs_digest(
                    econtent_type,
                    econtent_der,
                    digest_algorithm,
                )?;
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                pkcs7::create_pkcs7_signed_data_der_with_rsa_signature(
                    econtent_type,
                    econtent_der,
                    digest_algorithm,
                    signed.signer_cert,
                    signed.chain,
                    &signed.signature,
                    content_mode,
                )
            }
        }
    }

    fn sign_xml_signed_info(
        &self,
        algorithm: psign_core::vsix::VsixHashAlgorithm,
        signed_info: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        match self {
            SigningProvider::Local(local) => {
                let cert_der = local
                    .signer_cert
                    .to_der()
                    .context("encode signer cert DER")?;
                let LocalSigningKey::Rsa(key) = &local.private_key else {
                    return Err(ml_dsa_xml_signature_unsupported());
                };
                let signature = sign_xml_signed_info_rsa(algorithm, signed_info, key)?;
                Ok((signature, cert_der))
            }
            #[cfg(feature = "azure-kv")]
            SigningProvider::AzureKeyVault(_) => {
                let digest_algorithm = authenticode_digest_from_vsix_algorithm(algorithm);
                let prehash = algorithm.hash(signed_info);
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                let cert_der = signed
                    .signer_cert
                    .to_der()
                    .context("encode signer cert DER")?;
                Ok((signed.signature, cert_der))
            }
            #[cfg(feature = "artifact-signing")]
            SigningProvider::ArtifactSigning(_) => {
                let digest_algorithm = authenticode_digest_from_vsix_algorithm(algorithm);
                let prehash = algorithm.hash(signed_info);
                let signed = self.sign_remote_digest(digest_algorithm, &prehash)?;
                let cert_der = signed
                    .signer_cert
                    .to_der()
                    .context("encode signer cert DER")?;
                Ok((signed.signature, cert_der))
            }
        }
    }

    #[cfg(any(feature = "azure-kv", feature = "artifact-signing"))]
    fn sign_remote_digest(
        &self,
        digest_algorithm: AuthenticodeSigningDigest,
        digest: &[u8],
    ) -> Result<RemoteSignature> {
        match self {
            SigningProvider::Local(_) => {
                bail!("internal error: local signing provider cannot remote-sign a digest")
            }
            #[cfg(feature = "azure-kv")]
            SigningProvider::AzureKeyVault(provider) => {
                let signature = crate::azure_kv::kv_sign_digest_from_certificate(
                    &provider.http,
                    &provider.token,
                    &provider.key_vault_certificate,
                    kv_hash_algorithm(digest_algorithm),
                    digest,
                )?;
                Ok(RemoteSignature {
                    signature,
                    signer_cert: provider.signer_cert.clone(),
                    chain: provider.chain.clone(),
                })
            }
            #[cfg(feature = "artifact-signing")]
            SigningProvider::ArtifactSigning(provider) => {
                let sig_alg = provider
                    .signature_algorithm
                    .as_deref()
                    .unwrap_or_else(|| artifact_signature_algorithm(digest_algorithm))
                    .to_string();
                let params = crate::artifact_signing::CodesigningSubmitParams {
                    region: "unused".to_string(),
                    account_name: provider.account_name.clone(),
                    profile_name: provider.profile_name.clone(),
                    digest: digest.to_vec(),
                    signature_algorithm: sig_alg,
                    api_version: provider.api_version.clone(),
                    correlation_id: provider.correlation_id.clone(),
                    authority: provider.authority.clone(),
                    auth: provider.auth.clone(),
                    endpoint_base_url: Some(provider.endpoint.clone()),
                };
                let debug_portable = std::env::var_os("SIGNTOOL_PORTABLE_DEBUG").is_some();
                let signed = crate::artifact_signing::submit_codesign_hash_signature_blocking(
                    &params,
                    |msg| {
                        if debug_portable {
                            eprintln!("[debug] {msg}");
                        }
                    },
                )?;
                let (signer_cert, mut returned_chain) =
                    pkcs7::parse_artifact_signing_certificates(&signed.signing_certificate)?;
                returned_chain.extend(provider.chain.clone());
                Ok(RemoteSignature {
                    signature: signed.signature,
                    signer_cert,
                    chain: returned_chain,
                })
            }
        }
    }
}

fn load_signing_provider(request: &PortableSignRequest) -> Result<SigningProvider> {
    validate_signing_provider_selection(request)?;
    if has_azure_key_vault_provider(request) {
        return load_azure_key_vault_signing_provider(request);
    }
    if has_artifact_signing_provider(request) {
        return load_artifact_signing_provider(request);
    }
    let (signer_cert, private_key, chain) = load_signing_material(request)?;
    Ok(SigningProvider::Local(Box::new(LocalSigningProvider {
        signer_cert,
        private_key,
        chain,
    })))
}

#[cfg(feature = "azure-kv")]
enum ResolvedKvAuth {
    AccessToken(String),
    ManagedIdentity {
        client_id: Option<String>,
    },
    ClientCredentials {
        tenant_id: String,
        client_id: String,
        client_secret: String,
    },
    WorkloadIdentity {
        tenant_id: String,
        client_id: String,
        federated_token_file: String,
    },
}

#[cfg(feature = "azure-kv")]
fn env_text_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().and_then(|v| text_opt(Some(&v)))
}

#[cfg(feature = "azure-kv")]
fn resolve_kv_auth_inputs(request: &PortableSignRequest) -> Result<ResolvedKvAuth> {
    let token = text_opt(request.azure_key_vault_access_token.as_deref());
    let secret = text_opt(request.azure_key_vault_client_secret.as_deref());
    let tenant = text_opt(request.azure_key_vault_tenant_id.as_deref());
    let client = text_opt(request.azure_key_vault_client_id.as_deref());
    let managed_identity = request.azure_key_vault_managed_identity.unwrap_or(false);

    let has_sp = secret.is_some();
    let has_tenant = tenant.is_some();
    let has_client = client.is_some();
    let has_token = token.is_some();
    let sp_count = has_sp as u8 + has_tenant as u8 + has_client as u8;

    if has_token && (managed_identity || sp_count == 3) {
        bail!(
            "use either Azure Key Vault access token or managed identity / client credentials, not multiple"
        );
    }
    if managed_identity {
        if has_sp || has_tenant {
            bail!(
                "Azure Key Vault managed identity cannot be combined with access tokens or client secrets"
            );
        }
        let client_id = client
            .or_else(|| env_text_opt("AZURE_MANAGED_IDENTITY_CLIENT_ID"))
            .or_else(|| env_text_opt("AZURE_CLIENT_ID"));
        return Ok(ResolvedKvAuth::ManagedIdentity { client_id });
    }
    if sp_count != 0 && sp_count != 3 {
        bail!(
            "Azure AD client credentials require azure_key_vault_client_id, azure_key_vault_client_secret, and azure_key_vault_tenant_id"
        );
    }
    if let Some(tok) = token {
        return Ok(ResolvedKvAuth::AccessToken(tok));
    }
    if sp_count == 3 {
        return Ok(ResolvedKvAuth::ClientCredentials {
            tenant_id: tenant.expect("tenant checked"),
            client_id: client.expect("client checked"),
            client_secret: secret.expect("secret checked"),
        });
    }

    // Standard Azure environment-variable fallback when no explicit AKV credentials were supplied.
    if let (Some(tenant_id), Some(client_id), Some(client_secret)) = (
        env_text_opt("AZURE_TENANT_ID"),
        env_text_opt("AZURE_CLIENT_ID"),
        env_text_opt("AZURE_CLIENT_SECRET"),
    ) {
        return Ok(ResolvedKvAuth::ClientCredentials {
            tenant_id,
            client_id,
            client_secret,
        });
    }
    if let (Some(tenant_id), Some(client_id), Some(federated_token_file)) = (
        env_text_opt("AZURE_TENANT_ID"),
        env_text_opt("AZURE_CLIENT_ID"),
        env_text_opt("AZURE_FEDERATED_TOKEN_FILE"),
    ) {
        return Ok(ResolvedKvAuth::WorkloadIdentity {
            tenant_id,
            client_id,
            federated_token_file,
        });
    }

    bail!(
        "choose Azure Key Vault authentication: access token, managed identity, or client id/secret/tenant"
    )
}

#[cfg(feature = "azure-kv")]
fn load_azure_key_vault_signing_provider(request: &PortableSignRequest) -> Result<SigningProvider> {
    use std::time::Duration;

    let vault_url = text_opt(request.azure_key_vault_url.as_deref())
        .ok_or_else(|| anyhow::anyhow!("Azure Key Vault signing requires azure_key_vault_url"))?;
    let certificate =
        text_opt(request.azure_key_vault_certificate.as_deref()).ok_or_else(|| {
            anyhow::anyhow!("Azure Key Vault signing requires azure_key_vault_certificate")
        })?;
    let resolved_auth = resolve_kv_auth_inputs(request)?;

    let http = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|e| anyhow::anyhow!("HTTP client: {e}"))?;
    let token = match resolved_auth {
        ResolvedKvAuth::AccessToken(tok) => tok,
        ResolvedKvAuth::ManagedIdentity { client_id } => {
            let auth = crate::azure_kv::KvAuthParams {
                access_token: None,
                managed_identity: true,
                tenant_id: None,
                client_id: client_id.as_deref(),
                client_secret: None,
                authority: request.azure_authority.as_deref(),
            };
            crate::azure_kv::acquire_kv_access_token(&auth)?
        }
        ResolvedKvAuth::ClientCredentials {
            tenant_id,
            client_id,
            client_secret,
        } => {
            let auth = crate::azure_kv::KvAuthParams {
                access_token: None,
                managed_identity: false,
                tenant_id: Some(&tenant_id),
                client_id: Some(&client_id),
                client_secret: Some(&client_secret),
                authority: request.azure_authority.as_deref(),
            };
            crate::azure_kv::acquire_kv_access_token(&auth)?
        }
        ResolvedKvAuth::WorkloadIdentity {
            tenant_id,
            client_id,
            federated_token_file,
        } => crate::azure_kv::acquire_kv_workload_identity_token(
            request.azure_authority.as_deref(),
            &tenant_id,
            &client_id,
            &federated_token_file,
        )?,
    };
    let key_vault_certificate = crate::azure_kv::fetch_kv_certificate(
        &http,
        &vault_url,
        &certificate,
        request.azure_key_vault_certificate_version.as_deref(),
        &token,
    )?;
    let signer_cert_der = crate::azure_kv::kv_decode_cer_b64(&key_vault_certificate.cer)?;
    let signer_cert =
        rdp::parse_certificate(&signer_cert_der).context("parse Key Vault signer certificate")?;
    let chain = load_chain_certificates(request)?;
    Ok(SigningProvider::AzureKeyVault(Box::new(
        AzureKeyVaultSigningProvider {
            http,
            token,
            key_vault_certificate,
            signer_cert,
            chain,
        },
    )))
}

#[cfg(not(feature = "azure-kv"))]
fn load_azure_key_vault_signing_provider(
    _request: &PortableSignRequest,
) -> Result<SigningProvider> {
    bail!("Azure Key Vault signing support is not compiled into this build (feature: azure-kv)")
}

#[cfg(feature = "artifact-signing")]
fn load_artifact_signing_provider(request: &PortableSignRequest) -> Result<SigningProvider> {
    let metadata = request
        .artifact_signing_metadata
        .as_deref()
        .map(ArtifactSigningMetadata::load)
        .transpose()?;
    let endpoint = text_opt(request.artifact_signing_endpoint.as_deref())
        .or_else(|| metadata.as_ref().and_then(|m| text_opt(Some(&m.endpoint))))
        .or_else(|| {
            text_opt(request.artifact_signing_region.as_deref())
                .map(|region| artifact_signing_endpoint_from_region(&region))
        })
        .ok_or_else(|| anyhow::anyhow!("Artifact Signing requires artifact_signing_endpoint"))?;
    let account_name = text_opt(request.artifact_signing_account_name.as_deref())
        .or_else(|| {
            metadata
                .as_ref()
                .and_then(|m| text_opt(Some(&m.code_signing_account_name)))
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Artifact Signing requires artifact_signing_account_name")
        })?;
    let profile_name = text_opt(request.artifact_signing_profile_name.as_deref())
        .or_else(|| {
            metadata
                .as_ref()
                .and_then(|m| text_opt(Some(&m.certificate_profile_name)))
        })
        .ok_or_else(|| {
            anyhow::anyhow!("Artifact Signing requires artifact_signing_profile_name")
        })?;
    let correlation_id =
        text_opt(request.artifact_signing_correlation_id.as_deref()).or_else(|| {
            metadata
                .as_ref()
                .and_then(|m| text_opt(m.correlation_id.as_deref()))
        });
    let authority = text_opt(request.artifact_signing_authority.as_deref())
        .or_else(|| text_opt(request.azure_authority.as_deref()));
    let api_version = text_opt(request.artifact_signing_api_version.as_deref())
        .unwrap_or_else(|| crate::artifact_signing::DEFAULT_API_VERSION.to_string());
    let signature_algorithm = text_opt(request.artifact_signing_signature_algorithm.as_deref());
    let exclude_credentials = if !request.artifact_signing_exclude_credentials.is_empty() {
        request.artifact_signing_exclude_credentials.clone()
    } else {
        metadata
            .as_ref()
            .and_then(|m| m.exclude_credentials.clone())
            .unwrap_or_default()
    };
    let auth = artifact_signing_auth(request, exclude_credentials)?;
    let chain = load_chain_certificates(request)?;
    Ok(SigningProvider::ArtifactSigning(Box::new(
        ArtifactSigningProvider {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            account_name,
            profile_name,
            signature_algorithm,
            api_version,
            correlation_id,
            authority,
            auth,
            chain,
        },
    )))
}

#[cfg(not(feature = "artifact-signing"))]
fn load_artifact_signing_provider(_request: &PortableSignRequest) -> Result<SigningProvider> {
    bail!("Artifact Signing support is not compiled into this build (feature: artifact-signing)")
}

fn validate_signing_provider_selection(request: &PortableSignRequest) -> Result<()> {
    let has_akv = has_azure_key_vault_provider(request);
    let has_as = has_artifact_signing_provider(request);
    let has_local = has_local_signing_material(request);

    if has_akv && has_as {
        bail!(
            "provide only one cloud signing provider (Azure Key Vault or Artifact Signing), not both"
        );
    }
    if has_akv && has_local {
        bail!(
            "provide either Azure Key Vault cloud signing or local certificate/key material, not both"
        );
    }
    if has_as && has_local {
        bail!(
            "provide either Artifact Signing cloud signing or local certificate/key material, not both"
        );
    }
    Ok(())
}

fn ensure_local_signing_provider(request: &PortableSignRequest) -> Result<()> {
    validate_signing_provider_selection(request)?;
    if has_azure_key_vault_provider(request) {
        bail!("Azure Key Vault cloud signing is not wired for this portable signing format yet");
    }
    if has_artifact_signing_provider(request) {
        bail!("Artifact Signing cloud signing is not wired for this portable signing format yet");
    }
    Ok(())
}

fn text_opt(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

#[cfg(feature = "artifact-signing")]
fn artifact_signing_auth(
    request: &PortableSignRequest,
    exclude_credentials: Vec<String>,
) -> Result<crate::artifact_signing::CodesigningAuth> {
    crate::artifact_signing::resolve_codesigning_auth(
        &crate::artifact_signing::CodesigningAuthInput {
            access_token: request.artifact_signing_access_token.clone(),
            managed_identity: request.artifact_signing_managed_identity.unwrap_or(false),
            managed_identity_resource_id: request
                .artifact_signing_managed_identity_resource_id
                .clone(),
            tenant_id: request.artifact_signing_tenant_id.clone(),
            client_id: request.artifact_signing_client_id.clone(),
            client_secret: request.artifact_signing_client_secret.clone(),
            federated_token_file: request.artifact_signing_federated_token_file.clone(),
            credential_type: request
                .artifact_signing_credential_type
                .as_deref()
                .map(parse_artifact_signing_credential_type)
                .transpose()?,
            exclude_credentials,
        },
    )
}

#[cfg(feature = "artifact-signing")]
fn parse_artifact_signing_credential_type(
    value: &str,
) -> Result<crate::artifact_signing::CodesigningCredentialType> {
    let normalized = value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(|ch| ch.to_lowercase())
        .collect::<String>();
    match normalized.as_str() {
        "" | "default" | "defaultazurecredential" => {
            Ok(crate::artifact_signing::CodesigningCredentialType::Default)
        }
        "managedidentity" | "managedidentitycredential" => {
            Ok(crate::artifact_signing::CodesigningCredentialType::ManagedIdentity)
        }
        "accesstoken" | "bearer" => {
            Ok(crate::artifact_signing::CodesigningCredentialType::AccessToken)
        }
        "clientsecret" | "clientsecretcredential" => {
            Ok(crate::artifact_signing::CodesigningCredentialType::ClientSecret)
        }
        "workloadidentity" | "workloadidentitycredential" => {
            Ok(crate::artifact_signing::CodesigningCredentialType::WorkloadIdentity)
        }
        _ => bail!("unsupported Artifact Signing credential type '{value}'"),
    }
}

#[cfg(feature = "azure-kv")]
fn kv_hash_algorithm(digest_algorithm: AuthenticodeSigningDigest) -> crate::azure_kv::KvHashAlg {
    match digest_algorithm {
        AuthenticodeSigningDigest::Sha256 => crate::azure_kv::KvHashAlg::Sha256,
        AuthenticodeSigningDigest::Sha384 => crate::azure_kv::KvHashAlg::Sha384,
        AuthenticodeSigningDigest::Sha512 => crate::azure_kv::KvHashAlg::Sha512,
    }
}

#[cfg(feature = "artifact-signing")]
fn artifact_signature_algorithm(digest_algorithm: AuthenticodeSigningDigest) -> &'static str {
    match digest_algorithm {
        AuthenticodeSigningDigest::Sha256 => "RS256",
        AuthenticodeSigningDigest::Sha384 => "RS384",
        AuthenticodeSigningDigest::Sha512 => "RS512",
    }
}

#[cfg(any(feature = "azure-kv", feature = "artifact-signing"))]
fn authenticode_digest_from_vsix_algorithm(
    algorithm: psign_core::vsix::VsixHashAlgorithm,
) -> AuthenticodeSigningDigest {
    match algorithm {
        psign_core::vsix::VsixHashAlgorithm::Sha256 => AuthenticodeSigningDigest::Sha256,
        psign_core::vsix::VsixHashAlgorithm::Sha384 => AuthenticodeSigningDigest::Sha384,
        psign_core::vsix::VsixHashAlgorithm::Sha512 => AuthenticodeSigningDigest::Sha512,
    }
}

fn sign_pe(request: &PortableSignRequest, output_path: &Path) -> Result<bool> {
    let mut pe =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    if request.skip_signed
        && verify_pe_authenticode_digest_consistency_if_signed(&pe)
            .with_context(|| {
                format!(
                    "check existing PE/WinMD Authenticode signature for {}",
                    request.path.display()
                )
            })?
            .is_some()
    {
        if !same_path_best_effort(output_path, &request.path) {
            std::fs::copy(&request.path, output_path).with_context(|| {
                format!(
                    "copy {} to {}",
                    request.path.display(),
                    output_path.display()
                )
            })?;
        }
        return Ok(true);
    }

    if !request.append_signature {
        pe = pe_embed::pe_remove_authenticode_certificates(pe)
            .with_context(|| {
                format!(
                    "remove existing PE Authenticode signatures from {}",
                    request.path.display()
                )
            })?
            .0;
    }
    pe = pe_embed::pe_prepare_for_authenticode_signing(pe).with_context(|| {
        format!(
            "prepare PE certificate table alignment for {}",
            request.path.display()
        )
    })?;
    let provider = load_signing_provider(request)?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let pe_digest = pe_digest::pe_authenticode_digest(&pe, digest_algorithm.pe_hash_kind())?;
    let indirect = pkcs7::pe_spc_indirect_data(digest_algorithm, &pe_digest)?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable PE Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let signed = pe_embed::pe_append_authenticode_pkcs7_certificate(pe, &pkcs7)
        .with_context(|| format!("embed Authenticode signature in {}", request.path.display()))?;
    std::fs::write(output_path, signed)
        .with_context(|| format!("write {}", output_path.display()))?;
    Ok(false)
}

fn clear_pe_signature(
    path: &Path,
    format: PortableFileFormat,
) -> Result<PortableClearSignatureResponse> {
    let image = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let (cleared, bytes_removed) = pe_embed::pe_remove_authenticode_certificates(image)
        .with_context(|| format!("remove PE Authenticode signatures from {}", path.display()))?;

    if bytes_removed == 0 {
        return Ok(PortableClearSignatureResponse {
            schema_version: SCHEMA_VERSION,
            path: path.to_path_buf(),
            format,
            signature_removed: false,
            bytes_removed,
            message: "No PE Authenticode certificate table found.".to_string(),
        });
    }

    std::fs::write(path, cleared).with_context(|| format!("write {}", path.display()))?;
    Ok(PortableClearSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path: path.to_path_buf(),
        format,
        signature_removed: true,
        bytes_removed,
        message: "PE Authenticode certificate table removed.".to_string(),
    })
}

fn sign_cab(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let cab =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let indirect = pkcs7::cab_authenticode_spc_indirect_data(&cab, digest_algorithm)?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable CAB Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let signed = cab_digest::cab_append_authenticode_pkcs7_signature(&cab, &pkcs7)
        .with_context(|| format!("embed Authenticode signature in {}", request.path.display()))?;
    std::fs::write(output_path, signed).with_context(|| format!("write {}", output_path.display()))
}

fn sign_msi(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let msi =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let prepared =
        msi_digest::prepare_msi_for_authenticode_signing(&msi, digest_algorithm.pe_hash_kind())?;
    let indirect = pkcs7::msi_spc_indirect_data(digest_algorithm, prepared.digest())?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable MSI Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    msi_digest::msi_embed_prepared_authenticode_pkcs7_signature(&prepared, output_path, &pkcs7)
        .with_context(|| format!("embed Authenticode signature in {}", request.path.display()))
}

const MSIX_FLAT_EXTENSIONS: [&str; 2] = ["msix", "appx"];
const MSIX_BUNDLE_EXTENSIONS: [&str; 2] = ["msixbundle", "appxbundle"];

/// Cleartext MSIX family extensions accepted by portable final signing:
/// flat `.msix` / `.appx` packages and `.msixbundle` / `.appxbundle` bundles.
pub fn is_portable_msix_family_extension(ext: &str) -> bool {
    MSIX_FLAT_EXTENSIONS.contains(&ext) || MSIX_BUNDLE_EXTENSIONS.contains(&ext)
}

fn is_msix_bundle_extension(ext: &str) -> bool {
    MSIX_BUNDLE_EXTENSIONS.contains(&ext)
}

fn sign_msix(request: &PortableSignRequest, output_path: &Path) -> Result<bool> {
    let ext = request
        .path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if msix_digest::is_encrypted_msix_extension(&ext) {
        bail!(
            "portable MSIX signing does not support encrypted packages (.{ext}); encrypted packages require Windows AppxSip OS delegation"
        );
    }
    if !is_portable_msix_family_extension(&ext) {
        bail!(
            "portable MSIX signing supports flat .msix/.appx packages and .msixbundle/.appxbundle bundles; got .{ext}"
        );
    }

    let package =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    if request.skip_signed && msix_digest::msix_signature_part_present(&package)? {
        if !same_path_best_effort(output_path, &request.path) {
            std::fs::copy(&request.path, output_path).with_context(|| {
                format!(
                    "copy {} to {}",
                    request.path.display(),
                    output_path.display()
                )
            })?;
        }
        return Ok(true);
    }
    let provider = load_signing_provider(request)?;
    let signed = sign_msix_bytes_with_provider(&package, &ext, request, &provider)
        .with_context(|| format!("sign MSIX/AppX {}", request.path.display()))?;
    std::fs::write(output_path, signed)
        .with_context(|| format!("write {}", output_path.display()))?;
    Ok(false)
}

fn sign_msix_bytes_with_provider(
    package: &[u8],
    ext: &str,
    request: &PortableSignRequest,
    provider: &SigningProvider,
) -> Result<Vec<u8>> {
    let prepared_bundle;
    let source_bytes: &[u8] =
        if is_msix_bundle_extension(ext) && bundle_has_unsigned_embedded_children(package)? {
            prepared_bundle = sign_unsigned_bundle_children(package, request, provider)?;
            &prepared_bundle
        } else {
            package
        };

    let staged = stage_msix_family_for_signature(source_bytes, ext, request.hash_algorithm)
        .with_context(|| format!("stage {} for MSIX signing", request.path.display()))?;
    let digest_algorithm = request.hash_algorithm.into();
    let indirect = pkcs7::msix_spc_indirect_data(&staged, ext, digest_algorithm)?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable MSIX Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let mut p7x = b"PKCX".to_vec();
    p7x.extend_from_slice(&pkcs7);
    replace_msix_signature_part(&staged, &p7x)
        .with_context(|| format!("embed AppxSignature.p7x in {}", request.path.display()))
}

fn bundle_has_unsigned_embedded_children(package: &[u8]) -> Result<bool> {
    let mut archive = ZipArchive::new(Cursor::new(package)).context("open MSIX bundle ZIP")?;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).context("read MSIX bundle ZIP entry")?;
        if entry.name().ends_with('/') || entry.name().ends_with('\\') {
            continue;
        }
        let child_ext = entry
            .name()
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(child_ext.as_str(), "msix" | "appx") {
            let mut child_bytes = Vec::new();
            entry.read_to_end(&mut child_bytes)?;
            if !msix_digest::msix_signature_part_present(&child_bytes)? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn sign_unsigned_bundle_children(
    package: &[u8],
    request: &PortableSignRequest,
    provider: &SigningProvider,
) -> Result<Vec<u8>> {
    use std::io::Write as _;

    let mut source = ZipArchive::new(Cursor::new(package)).context("open MSIX bundle ZIP")?;
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let stored = zip::write::FileOptions::default().compression_method(CompressionMethod::Stored);
    for i in 0..source.len() {
        let mut entry = source.by_index(i).context("read MSIX bundle ZIP entry")?;
        let name = entry.name().replace('\\', "/");
        if name.ends_with('/') {
            continue;
        }
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        let child_ext = name
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase())
            .unwrap_or_default();
        let data = if matches!(child_ext.as_str(), "msix" | "appx")
            && !msix_digest::msix_signature_part_present(&data)?
        {
            sign_msix_bytes_with_provider(&data, &child_ext, request, provider)
                .with_context(|| format!("sign unsigned bundle child `{name}`"))?
        } else {
            data
        };
        writer.start_file(name, stored)?;
        writer.write_all(&data)?;
    }
    Ok(writer.finish()?.into_inner())
}

fn sign_zip(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let zip =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let digest = zip_authenticode::zip_authenticode_digest_string(&zip).with_context(|| {
        format!(
            "compute ZIP Authenticode digest for {}",
            request.path.display()
        )
    })?;
    let script = zip_authenticode::unsigned_signature_script_bytes(&digest);
    let provider = load_signing_provider(request)?;
    let pkcs7 = create_script_authenticode_pkcs7_with_provider(
        &provider,
        &script,
        request.hash_algorithm.into(),
    )
    .with_context(|| {
        format!(
            "create portable ZIP signature script Authenticode signature for {}",
            request.path.display()
        )
    })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let line = zip_authenticode::signature_comment_line_from_pkcs7_der(&digest, &pkcs7)?;
    let signed =
        zip_authenticode::embed_signature_comment_line(&zip, &line).with_context(|| {
            format!(
                "embed ZIP Authenticode comment in {}",
                request.path.display()
            )
        })?;
    std::fs::write(output_path, signed).with_context(|| format!("write {}", output_path.display()))
}

fn sign_nuget(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let nuget_alg = match request.hash_algorithm {
        PortableDigestAlgorithm::Sha256 => psign_core::nuget::NuGetHashAlgorithm::Sha256,
        PortableDigestAlgorithm::Sha384 => psign_core::nuget::NuGetHashAlgorithm::Sha384,
        PortableDigestAlgorithm::Sha512 => psign_core::nuget::NuGetHashAlgorithm::Sha512,
    };
    let unsigned = psign_core::nuget::canonical_unsigned_package_bytes(Cursor::new(data))
        .with_context(|| {
            format!(
                "canonicalize NuGet package for signing {}",
                request.path.display()
            )
        })?;
    let content = psign_core::nuget::signature_content_bytes(nuget_alg, &nuget_alg.hash(&unsigned));
    let pkcs7 = provider
        .create_nuget_author_signature(&content, request.hash_algorithm.into())
        .with_context(|| format!("create NuGet CMS signature for {}", request.path.display()))?;
    let pkcs7_final = maybe_timestamp_pkcs7_with_attr(request, pkcs7, true)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let mut out = Cursor::new(Vec::new());
    psign_core::nuget::embed_signature(Cursor::new(unsigned), &mut out, &pkcs7_final, false)
        .with_context(|| format!("embed NuGet signature into {}", request.path.display()))?;
    std::fs::write(output_path, out.into_inner())
        .with_context(|| format!("write {}", output_path.display()))
}

fn sign_vsix(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    if psign_core::vsix::inspect_vsix_path(&request.path)
        .map(|info| info.has_opc_signature)
        .unwrap_or(false)
    {
        return Err(anyhow::anyhow!(
            "package already contains OPC signature parts; pass overwrite to replace them"
        ))
        .with_context(|| format!("embed VSIX signature XML into {}", request.path.display()));
    }
    let provider = load_signing_provider(request)?;
    let vsix_alg = match request.hash_algorithm {
        PortableDigestAlgorithm::Sha256 => psign_core::vsix::VsixHashAlgorithm::Sha256,
        PortableDigestAlgorithm::Sha384 => psign_core::vsix::VsixHashAlgorithm::Sha384,
        PortableDigestAlgorithm::Sha512 => psign_core::vsix::VsixHashAlgorithm::Sha512,
    };
    let template = psign_core::vsix::signature_template(
        Cursor::new(data.clone()),
        vsix_alg,
        psign_core::vsix::VsixSigningTime::Now,
    )
    .with_context(|| format!("create VSIX signature for {}", request.path.display()))?;
    let (signature, cert_der) = provider.sign_xml_signed_info(vsix_alg, &template.signed_info)?;
    let xml = template
        .signature_xml(&signature, Some(&cert_der))
        .into_bytes();
    let xml = match request.timestamp_server.as_deref() {
        Some(server) => {
            let alg = request.timestamp_hash_algorithm.unwrap_or_default();
            let signature_value = psign_core::vsix::signature_value_from_signature_xml(&xml)?;
            let token = request_rfc3161_token(server, alg, &signature_value)
                .with_context(|| format!("timestamp {}", request.path.display()))?;
            psign_core::vsix::add_signature_timestamp(&xml, &token)?
        }
        None if request.timestamp_hash_algorithm.is_some() => {
            bail!("timestamp_hash_algorithm requires timestamp_server")
        }
        None => xml,
    };
    let mut out = Cursor::new(Vec::new());
    psign_core::vsix::embed_signature_xml(Cursor::new(data), &mut out, &xml, false)
        .with_context(|| format!("embed VSIX signature XML into {}", request.path.display()))?;
    std::fs::write(output_path, out.into_inner())
        .with_context(|| format!("write {}", output_path.display()))
}

fn sign_clickonce_manifest(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    if request.timestamp_server.is_none() && request.timestamp_hash_algorithm.is_some() {
        bail!("timestamp_hash_algorithm requires timestamp_server");
    }
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let text = std::str::from_utf8(&data).with_context(|| {
        format!(
            "read ClickOnce manifest {} as UTF-8",
            request.path.display()
        )
    })?;
    let provider = load_signing_provider(request)?;
    let vsix_alg = match request.hash_algorithm {
        PortableDigestAlgorithm::Sha256 => psign_core::vsix::VsixHashAlgorithm::Sha256,
        PortableDigestAlgorithm::Sha384 => psign_core::vsix::VsixHashAlgorithm::Sha384,
        PortableDigestAlgorithm::Sha512 => psign_core::vsix::VsixHashAlgorithm::Sha512,
    };
    let unsigned = remove_clickonce_xml_signature(text);
    let signed_info = clickonce_manifest_signed_info_xml_bytes(&unsigned, vsix_alg);
    let (signature, cert_der) = provider.sign_xml_signed_info(vsix_alg, &signed_info)?;
    let signature_xml = build_clickonce_signature_xml(&signed_info, &signature, &cert_der);
    let signed = insert_clickonce_signature_in_manifest(&unsigned, &signature_xml)?;
    std::fs::write(output_path, signed.as_bytes())
        .with_context(|| format!("write {}", output_path.display()))
}

fn sign_appinstaller(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let data =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    // Create a detached CMS over the descriptor content
    let econtent_der = der_encode_octet_string(&data)?;
    let id_data = der::asn1::ObjectIdentifier::new_unwrap(pkcs7::PKCS7_ID_DATA_OID);
    let pkcs7_detached = provider
        .create_pkcs7_signed_data(
            id_data,
            &econtent_der,
            request.hash_algorithm.into(),
            pkcs7::Pkcs7ContentMode::Detached,
        )
        .with_context(|| {
            format!(
                "create detached PKCS#7 companion signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7_final = maybe_timestamp_pkcs7(request, pkcs7_detached)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    // Write the .p7 companion alongside the output descriptor
    let companion_path = output_path.with_extension(
        output_path
            .extension()
            .map(|e| format!("{}.p7", e.to_string_lossy()))
            .unwrap_or_else(|| "p7".to_string()),
    );
    // Copy the original descriptor to output if needed
    if !same_path_best_effort(output_path, &request.path) {
        std::fs::copy(&request.path, output_path).with_context(|| {
            format!(
                "copy {} to {}",
                request.path.display(),
                output_path.display()
            )
        })?;
    }
    std::fs::write(&companion_path, pkcs7_final)
        .with_context(|| format!("write companion {}", companion_path.display()))
}

fn vsix_algorithm_from_authenticode_digest(
    digest: AuthenticodeSigningDigest,
) -> psign_core::vsix::VsixHashAlgorithm {
    match digest {
        AuthenticodeSigningDigest::Sha384 => psign_core::vsix::VsixHashAlgorithm::Sha384,
        AuthenticodeSigningDigest::Sha512 => psign_core::vsix::VsixHashAlgorithm::Sha512,
        AuthenticodeSigningDigest::Sha256 => psign_core::vsix::VsixHashAlgorithm::Sha256,
    }
}

fn sign_xml_signed_info_rsa(
    algorithm: psign_core::vsix::VsixHashAlgorithm,
    signed_info: &[u8],
    private_key: &rsa::RsaPrivateKey,
) -> Result<Vec<u8>> {
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::SignatureEncoding;
    use rsa::signature::Signer;

    let signature = match algorithm {
        psign_core::vsix::VsixHashAlgorithm::Sha256 => {
            let signing_key = SigningKey::<sha2::Sha256>::new(private_key.clone());
            signing_key.sign(signed_info).to_vec()
        }
        psign_core::vsix::VsixHashAlgorithm::Sha384 => {
            let signing_key = SigningKey::<sha2::Sha384>::new(private_key.clone());
            signing_key.sign(signed_info).to_vec()
        }
        psign_core::vsix::VsixHashAlgorithm::Sha512 => {
            let signing_key = SigningKey::<sha2::Sha512>::new(private_key.clone());
            signing_key.sign(signed_info).to_vec()
        }
    };
    Ok(signature)
}

/// Remove an existing XML `<Signature>` element from a ClickOnce manifest.
fn remove_clickonce_xml_signature(text: &str) -> String {
    // Find `<Signature xmlns=` and remove the entire element
    if let Some(start) = text.find("<Signature")
        && let Some(end) = text[start..].find("</Signature>")
    {
        let end = start + end + "</Signature>".len();
        let mut out = String::with_capacity(text.len() - (end - start));
        out.push_str(&text[..start]);
        out.push_str(&text[end..]);
        return out;
    }
    text.to_owned()
}

/// Build the SignedInfo XML for a ClickOnce manifest (enveloped signature).
fn clickonce_manifest_signed_info_xml_bytes(
    unsigned_manifest_text: &str,
    algorithm: psign_core::vsix::VsixHashAlgorithm,
) -> Vec<u8> {
    let manifest_digest = algorithm.hash(unsigned_manifest_text.as_bytes());
    let digest_b64 = base64::engine::general_purpose::STANDARD.encode(manifest_digest);
    format!(
        r#"<SignedInfo><CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><SignatureMethod Algorithm="{}"/><Reference URI=""><Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms><DigestMethod Algorithm="{}"/><DigestValue>{digest_b64}</DigestValue></Reference></SignedInfo>"#,
        algorithm.signature_uri(),
        algorithm.digest_uri(),
    )
    .into_bytes()
}

fn build_clickonce_signature_xml(signed_info: &[u8], signature: &[u8], cert_der: &[u8]) -> String {
    let signed_info_str = String::from_utf8_lossy(signed_info);
    format!(
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">{signed_info_str}<SignatureValue>{}</SignatureValue><KeyInfo><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></Signature>"#,
        base64::engine::general_purpose::STANDARD.encode(signature),
        base64::engine::general_purpose::STANDARD.encode(cert_der)
    )
}

fn insert_clickonce_signature_in_manifest(text: &str, signature_xml: &str) -> Result<String> {
    // Find the last closing tag of the root element and insert before it
    let close_pos = text.rfind("</").ok_or_else(|| {
        anyhow::anyhow!("ClickOnce manifest does not have a closing root element tag")
    })?;
    let mut out = String::with_capacity(text.len() + signature_xml.len());
    out.push_str(&text[..close_pos]);
    out.push_str(signature_xml);
    out.push_str(&text[close_pos..]);
    Ok(out)
}

fn sign_script(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let ext = script_extension_for(&request.path);
    if !matches!(
        ext.as_str(),
        "ps1" | "psd1" | "psm1" | "ps1xml" | "psc1" | "cdxml" | "mof"
    ) {
        bail!(
            "portable script signing supports ps1, psd1, psm1, ps1xml, psc1, cdxml, and mof scripts"
        );
    }

    let script =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let script = ps_script::strip_powershell_signature_block(&script, &ext)
        .with_context(|| format!("remove existing signature from {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let pkcs7 = create_script_authenticode_pkcs7_with_provider(
        &provider,
        &script,
        request.hash_algorithm.into(),
    )
    .with_context(|| {
        format!(
            "create portable script Authenticode signature for {}",
            request.path.display()
        )
    })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let block = format_powershell_signature_block(&pkcs7, &ext);
    let signed = append_script_signature_block(script, &block);
    std::fs::write(output_path, signed).with_context(|| format!("write {}", output_path.display()))
}

/// Sign a Windows Script Host script (`.vbs`/`.vbe`, `.js`/`.jse`, `.wsf`) the way `wshext.dll`
/// does, replacing an existing signature block.
fn sign_wsh_script(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let ext = script_extension_for(&request.path);
    let script =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let prepared = wsh_script::prepare_wsh_for_signing(&script, &ext)
        .with_context(|| format!("prepare WSH script {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let indirect = pkcs7::wsh_authenticode_spc_indirect_data(&prepared, digest_algorithm)?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable WSH Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    let signed = prepared.embed_pkcs7(&pkcs7)?;
    std::fs::write(output_path, signed).with_context(|| format!("write {}", output_path.display()))
}

/// Sign a WIM/ESD image the way `EsdSip.dll` does (PKCS#7 appended after the hashed image).
fn sign_wim(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let prepared = esd_digest::prepare_wim_for_signing(&request.path)
        .with_context(|| format!("prepare WIM/ESD image {}", request.path.display()))?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let digest = prepared
        .digest(&request.path, digest_algorithm.pe_hash_kind())
        .with_context(|| format!("hash WIM/ESD image {}", request.path.display()))?;
    let indirect = pkcs7::wim_spc_indirect_data(digest_algorithm, &digest)?;
    let provider = load_signing_provider(request)?;
    let pkcs7 = provider
        .create_authenticode_pkcs7(indirect, digest_algorithm)
        .with_context(|| {
            format!(
                "create portable WIM/ESD Authenticode signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    prepared
        .write_signed(&request.path, output_path, &pkcs7)
        .with_context(|| format!("write {}", output_path.display()))
}

/// Sign an existing catalog (`.cat`, e.g. MakeCat output) over its unchanged CTL content, replacing
/// any existing signers, like `signtool sign` on a catalog file.
fn sign_catalog_file(request: &PortableSignRequest, output_path: &Path) -> Result<()> {
    let catalog =
        std::fs::read(&request.path).with_context(|| format!("read {}", request.path.display()))?;
    let econtent = catalog_digest::catalog_ctl_econtent_der(&catalog)
        .with_context(|| format!("read catalog CTL content of {}", request.path.display()))?;
    let provider = load_signing_provider(request)?;
    let digest_algorithm: AuthenticodeSigningDigest = request.hash_algorithm.into();
    let pkcs7 = provider
        .create_pkcs7_signed_data(
            catalog_digest::ID_MS_CTL,
            &econtent,
            digest_algorithm,
            pkcs7::Pkcs7ContentMode::Attached,
        )
        .with_context(|| {
            format!(
                "create portable catalog signature for {}",
                request.path.display()
            )
        })?;
    let pkcs7 = maybe_timestamp_pkcs7(request, pkcs7)
        .with_context(|| format!("timestamp {}", request.path.display()))?;
    std::fs::write(output_path, pkcs7).with_context(|| format!("write {}", output_path.display()))
}

fn append_script_signature_block(mut script: Vec<u8>, block: &str) -> Vec<u8> {
    if script.starts_with(&[0xFF, 0xFE]) {
        for unit in block.encode_utf16() {
            script.extend_from_slice(&unit.to_le_bytes());
        }
    } else if script.starts_with(&[0xFE, 0xFF]) {
        for unit in block.encode_utf16() {
            script.extend_from_slice(&unit.to_be_bytes());
        }
    } else {
        script.extend_from_slice(block.as_bytes());
    }
    script
}

fn create_script_authenticode_pkcs7_with_provider(
    provider: &SigningProvider,
    script: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<Vec<u8>> {
    let indirect = pkcs7::script_authenticode_spc_indirect_data(script, digest_algorithm)?;
    provider.create_authenticode_pkcs7(indirect, digest_algorithm)
}

fn has_azure_key_vault_provider(request: &PortableSignRequest) -> bool {
    request.azure_key_vault_url.is_some() || request.azure_key_vault_certificate.is_some()
}

fn has_artifact_signing_provider(request: &PortableSignRequest) -> bool {
    request.artifact_signing_endpoint.is_some()
        || request.artifact_signing_account_name.is_some()
        || request.artifact_signing_profile_name.is_some()
        || request.artifact_signing_metadata.is_some()
        || text_opt(request.artifact_signing_region.as_deref()).is_some()
}

fn has_local_signing_material(request: &PortableSignRequest) -> bool {
    request.certificate_path.is_some()
        || request.certificate_der_base64.is_some()
        || request.pfx_path.is_some()
        || request.private_key_path.is_some()
        || request.private_key_der_base64.is_some()
        || text_opt(request.cert_sha1.as_deref()).is_some()
}

fn load_signing_material(
    request: &PortableSignRequest,
) -> Result<(
    x509_cert::Certificate,
    LocalSigningKey,
    Vec<x509_cert::Certificate>,
)> {
    ensure_local_signing_provider(request)?;

    let uses_pfx = request.pfx_path.is_some();
    let uses_cert_key = request.certificate_der_base64.is_some()
        || request.certificate_path.is_some()
        || request.private_key_der_base64.is_some()
        || request.private_key_path.is_some();
    let cert_sha1 = text_opt(request.cert_sha1.as_deref());

    if uses_pfx && uses_cert_key {
        bail!("provide either pfx_path or certificate/private key material, not both");
    }
    if cert_sha1.is_some() && uses_pfx {
        bail!("provide either pfx_path or cert_sha1, not both");
    }
    if cert_sha1.is_some() && uses_cert_key {
        bail!("provide either cert_sha1 or certificate/private key material, not both");
    }

    let (cert_bytes, key_bytes, pfx_chain_ders) = if let Some(pfx_path) = &request.pfx_path {
        let pfx_bytes =
            std::fs::read(pfx_path).with_context(|| format!("read {}", pfx_path.display()))?;
        let password = request.pfx_password.as_deref().unwrap_or_default();
        let parsed = crate::pkcs12::parse_pfx_identity(&pfx_bytes, password)
            .with_context(|| format!("parse PFX {}", pfx_path.display()))?;
        (
            parsed.signer_cert_der,
            zeroize::Zeroizing::new(parsed.private_key_pem.into_bytes()),
            parsed.chain_certs_der,
        )
    } else if let Some(sha1) = cert_sha1 {
        let store_name = text_opt(request.store_name.as_deref()).unwrap_or_else(|| "MY".into());
        let identity = cert_store::resolve_signing_identity(
            request.cert_store_dir.as_deref(),
            request.machine_store,
            &store_name,
            &sha1,
        )?;
        (
            identity.cert_der,
            zeroize::Zeroizing::new(identity.key_pem),
            Vec::new(),
        )
    } else {
        let cert_bytes = match (&request.certificate_der_base64, &request.certificate_path) {
            (Some(_), Some(_)) => {
                bail!("provide only one of certificate_der_base64 or certificate_path")
            }
            (Some(b64), None) => base64::engine::general_purpose::STANDARD
                .decode(b64)
                .context("decode certificate_der_base64")?,
            (None, Some(path)) => {
                std::fs::read(path).with_context(|| format!("read {}", path.display()))?
            }
            (None, None) => {
                bail!("portable signing requires certificate_der_base64 or certificate_path")
            }
        };
        let key_bytes = zeroize::Zeroizing::new(
            match (&request.private_key_der_base64, &request.private_key_path) {
                (Some(_), Some(_)) => {
                    bail!("provide only one of private_key_der_base64 or private_key_path")
                }
                (Some(b64), None) => base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .context("decode private_key_der_base64")?,
                (None, Some(path)) => {
                    std::fs::read(path).with_context(|| format!("read {}", path.display()))?
                }
                (None, None) => {
                    bail!("portable signing requires private_key_der_base64 or private_key_path")
                }
            },
        );
        (cert_bytes, key_bytes, Vec::new())
    };

    let signer_cert = rdp::parse_certificate(&cert_bytes).context("parse signer certificate")?;
    let private_key = parse_local_private_key(&key_bytes, &signer_cert)?;
    let mut chain =
        Vec::with_capacity(pfx_chain_ders.len() + request.chain_certificate_paths.len());
    for (index, der) in pfx_chain_ders.iter().enumerate() {
        chain.push(
            rdp::parse_certificate(der)
                .with_context(|| format!("parse PFX chain certificate[{index}]"))?,
        );
    }
    chain.extend(load_chain_certificates(request)?);

    Ok((signer_cert, private_key, chain))
}

fn load_chain_certificates(request: &PortableSignRequest) -> Result<Vec<x509_cert::Certificate>> {
    let mut chain = Vec::new();
    for path in &request.chain_certificate_paths {
        let bytes = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
        chain.push(
            rdp::parse_certificate(&bytes)
                .with_context(|| format!("parse chain certificate {}", path.display()))?,
        );
    }
    for (index, b64) in request.chain_certificates_der_base64.iter().enumerate() {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .with_context(|| format!("decode chain_certificates_der_base64[{index}]"))?;
        chain.push(
            rdp::parse_certificate(&bytes)
                .with_context(|| format!("parse chain certificate {index}"))?,
        );
    }
    Ok(chain)
}

fn maybe_timestamp_pkcs7(request: &PortableSignRequest, pkcs7_der: Vec<u8>) -> Result<Vec<u8>> {
    maybe_timestamp_pkcs7_with_attr(request, pkcs7_der, false)
}

fn maybe_timestamp_pkcs7_with_attr(
    request: &PortableSignRequest,
    pkcs7_der: Vec<u8>,
    cms_attr: bool,
) -> Result<Vec<u8>> {
    let Some(timestamp_server) = request.timestamp_server.as_deref() else {
        if request.timestamp_hash_algorithm.is_some() {
            bail!("timestamp_hash_algorithm requires timestamp_server");
        }
        return Ok(pkcs7_der);
    };
    let alg = request.timestamp_hash_algorithm.unwrap_or_default();
    timestamp_pkcs7_der_rfc3161(&pkcs7_der, timestamp_server, alg, cms_attr)
}

fn timestamp_pkcs7_der_rfc3161(
    pkcs7_der: &[u8],
    timestamp_server: &str,
    timestamp_digest: PortableTimestampDigestAlgorithm,
    cms_attr: bool,
) -> Result<Vec<u8>> {
    let normalized = psign_core::pkcs7_wire::normalize_pkcs7_der_for_authenticode(pkcs7_der);
    let sd = pkcs7::parse_pkcs7_signed_data_der(normalized.as_ref())
        .context("parse PKCS#7 SignedData")?;
    let signer = sd
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| anyhow::anyhow!("PKCS#7 SignedData has no SignerInfo to timestamp"))?;
    let token = request_rfc3161_token(
        timestamp_server,
        timestamp_digest,
        signer.signature.as_bytes(),
    )?;
    let stamped = if cms_attr {
        pkcs7::signed_data_add_pkcs9_rfc3161_timestamp_token(&sd, 0, &token)
    } else {
        pkcs7::signed_data_add_rfc3161_timestamp_token(&sd, 0, &token)
    }
    .context("attach RFC3161 timestamp token")?;
    pkcs7::encode_pkcs7_content_info_signed_data_der(&stamped)
}

/// Request an RFC3161 timestamp token (DER `ContentInfo`) whose imprint covers `stamped`.
#[cfg(feature = "timestamp-http")]
fn request_rfc3161_token(
    timestamp_server: &str,
    timestamp_digest: PortableTimestampDigestAlgorithm,
    stamped: &[u8],
) -> Result<Vec<u8>> {
    let imprint = digest_bytes_for_timestamp_alg(timestamp_digest, stamped);
    let request = timestamp::build_timestamp_request_bytes(
        &timestamp::Rfc3161TimestampRequestPlan {
            digest_alg_oid: timestamp_digest_oid(timestamp_digest),
            nonce: None,
            cert_req: true,
        },
        &imprint,
    )
    .ok_or_else(|| anyhow::anyhow!("build RFC3161 TimeStampReq"))?;
    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .context("build RFC3161 HTTP client")?;
    let response = client
        .post(timestamp_server)
        .header("Content-Type", "application/timestamp-query")
        .header("Accept", "application/timestamp-reply")
        .body(request)
        .send()
        .with_context(|| format!("POST TimeStampReq to {timestamp_server}"))?
        .error_for_status()
        .with_context(|| format!("TSA returned an HTTP error from {timestamp_server}"))?
        .bytes()
        .context("read TSA TimeStampResp body")?;
    let parsed = timestamp::parse_time_stamp_resp_der(&response)
        .ok_or_else(|| anyhow::anyhow!("could not parse TimeStampResp DER from TSA response"))?;
    if !parsed.pki_status.granted() {
        bail!(
            "TimeStampResp status is not granted (status={})",
            parsed.pki_status.as_raw_integer()
        );
    }
    parsed
        .time_stamp_token
        .map(<[u8]>::to_vec)
        .ok_or_else(|| anyhow::anyhow!("TimeStampResp has no timeStampToken"))
}

#[cfg(not(feature = "timestamp-http"))]
fn request_rfc3161_token(
    _timestamp_server: &str,
    _timestamp_digest: PortableTimestampDigestAlgorithm,
    _stamped: &[u8],
) -> Result<Vec<u8>> {
    bail!("RFC 3161 HTTP timestamping is not compiled into this build (feature: timestamp-http)")
}

#[cfg(feature = "timestamp-http")]
fn timestamp_digest_oid(alg: PortableTimestampDigestAlgorithm) -> &'static str {
    match alg {
        PortableTimestampDigestAlgorithm::Sha1 => "1.3.14.3.2.26",
        PortableTimestampDigestAlgorithm::Sha256 => "2.16.840.1.101.3.4.2.1",
        PortableTimestampDigestAlgorithm::Sha384 => "2.16.840.1.101.3.4.2.2",
        PortableTimestampDigestAlgorithm::Sha512 => "2.16.840.1.101.3.4.2.3",
    }
}

#[cfg(feature = "timestamp-http")]
fn digest_bytes_for_timestamp_alg(alg: PortableTimestampDigestAlgorithm, input: &[u8]) -> Vec<u8> {
    match alg {
        PortableTimestampDigestAlgorithm::Sha1 => sha1::Sha1::digest(input).to_vec(),
        PortableTimestampDigestAlgorithm::Sha256 => sha2::Sha256::digest(input).to_vec(),
        PortableTimestampDigestAlgorithm::Sha384 => sha2::Sha384::digest(input).to_vec(),
        PortableTimestampDigestAlgorithm::Sha512 => sha2::Sha512::digest(input).to_vec(),
    }
}

fn apply_trust_if_requested(
    request: &PortableGetSignatureRequest,
    format: PortableFileFormat,
    data: &[u8],
    response: &mut PortableSignatureResponse,
) -> Result<()> {
    if !trust_requested(request) || response.status != PortableSignatureStatus::Valid {
        return Ok(());
    }

    let (opts, temp_dir) = trust_options(request)?;
    let trust_result = match format {
        PortableFileFormat::Pe => trust_verify_pe_bytes(data, &opts),
        PortableFileFormat::Cab => trust_verify_cab_bytes(data, &opts),
        PortableFileFormat::Msi => trust_verify_msi_bytes(data, &opts),
        PortableFileFormat::Zip => trust_verify_zip_bytes(data, &opts),
        PortableFileFormat::Catalog => trust_verify_catalog_bytes(data, &opts),
        PortableFileFormat::Wim => psign_core::trust_verify_wim_esd_path(&request.path, &opts),
        PortableFileFormat::PowerShellScript | PortableFileFormat::WshScript => {
            let extension = script_extension_for(&request.path);
            trust_verify_script_bytes(data, &extension, &opts)
        }
        PortableFileFormat::Msix => {
            trust_verify_msix_bytes(data, &script_extension_for(&request.path), &opts)
        }
        PortableFileFormat::NuGet => trust_verify_nuget_bytes(data, &opts),
        PortableFileFormat::Vsix => trust_verify_vsix_bytes(data, &opts),
        PortableFileFormat::AppInstaller
        | PortableFileFormat::MsixUpload
        | PortableFileFormat::MsixEncrypted
        | PortableFileFormat::ClickOnceManifest => Err(anyhow::anyhow!(
            "explicit trust verification is not yet available for format {:?} through the portable inspection path",
            format
        )),
        _ => Err(anyhow::anyhow!(
            "explicit trust verification is not implemented for format {:?}",
            format
        )),
    };
    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }

    match trust_result {
        Ok(report) => {
            response.trust_status = Some(PortableSignatureStatus::Valid);
            if let Some(sig) = report.artifact_signing.into_iter().next() {
                response.status_message =
                    "Portable digest binding and Azure Artifact Signing verification are valid."
                        .to_string();
                response.diagnostics.push(format!(
                    "artifact_signing=valid publisher_id={} kind={} root_sha1={}",
                    sig.identity.publisher_id,
                    sig.identity.kind.as_str(),
                    sig.root_sha1
                ));
                response.artifact_signing = Some(sig.identity.clone());
                response.artifact_signing_verification = Some(sig);
            } else {
                response.status_message =
                    "Portable digest binding and explicit trust verification are valid."
                        .to_string();
                response.diagnostics.push(format!(
                    "explicit_trust=valid pkcs7_entries_verified={} anchors={}",
                    report.pkcs7_entries_verified, report.anchor_thumbprints
                ));
            }
        }
        Err(error) => {
            response.status = PortableSignatureStatus::NotTrusted;
            response.trust_status = Some(PortableSignatureStatus::NotTrusted);
            response.status_message = error.to_string();
            response
                .diagnostics
                .push("explicit_trust=failed".to_string());
        }
    }

    Ok(())
}

fn trust_requested(request: &PortableGetSignatureRequest) -> bool {
    request.artifact_signing.is_some()
        || !request.trusted_certificate_paths.is_empty()
        || !request.trusted_certificates_der_base64.is_empty()
        || request.anchor_directory.is_some()
        || request.authroot_cab.is_some()
}

fn trust_options(
    request: &PortableGetSignatureRequest,
) -> Result<(TrustVerifyPeOptions, Option<PathBuf>)> {
    if request.artifact_signing.is_some()
        && (!request.trusted_certificate_paths.is_empty()
            || !request.trusted_certificates_der_base64.is_empty()
            || request.anchor_directory.is_some()
            || request.authroot_cab.is_some())
    {
        bail!(
            "trusted certificates, anchor directory, and AuthRoot CAB cannot be combined with Artifact Signing validation, which pins its own roots"
        );
    }
    let mut trusted_ca_files = request.trusted_certificate_paths.clone();
    let mut temp_dir = None;
    if !request.trusted_certificates_der_base64.is_empty() {
        let dir = std::env::temp_dir().join(format!(
            "psign-portable-trust-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create temporary trust directory {}", dir.display()))?;
        for (index, cert) in request.trusted_certificates_der_base64.iter().enumerate() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(cert)
                .with_context(|| format!("decode trusted_certificates_der_base64[{index}]"))?;
            let path = dir.join(format!("trusted-{index}.cer"));
            std::fs::write(&path, bytes).with_context(|| format!("write {}", path.display()))?;
            trusted_ca_files.push(path);
        }
        temp_dir = Some(dir);
    }

    // When using authroot_cab, automatically enable AIA fetching so the chain builder
    // can download missing root certificates from the intermediate cert's AIA extension.
    // The AuthRoot CAB only contains SHA-1 thumbprints of trusted roots, not their DER
    // bytes. AIA fetching allows the chain builder to obtain the root cert on demand and
    // then verify its thumbprint against the anchor store.
    let effective_aia = request.online_aia || request.authroot_cab.is_some();

    Ok((
        TrustVerifyPeOptions {
            anchor_dir: request.anchor_directory.clone(),
            trusted_ca_files,
            trusted_ca_der: Vec::new(),
            authroot_cab: request.authroot_cab.clone(),
            expect_authroot_cab_sha256: None,
            verification_instant_override: request
                .as_of
                .as_deref()
                .map(parse_utc_date)
                .transpose()?,
            verbose_chain: false,
            online: OnlineTrustOptions {
                enable_aia: effective_aia,
                enable_ocsp: request.online_ocsp,
                revocation_mode: request.revocation_mode.into(),
                ..OnlineTrustOptions::default()
            },
            policy: AuthenticodeTrustPolicy {
                strict_code_signing_eku: false,
                prefer_timestamp_signing_time: request.prefer_timestamp_signing_time
                    || request.require_valid_timestamp,
                require_valid_timestamp: request.require_valid_timestamp,
            },
            artifact_signing: request
                .artifact_signing
                .as_ref()
                .map(|a| ArtifactSigningPolicy {
                    expected_publisher_ids: a.publisher_ids.clone(),
                    private_trust_root_files: a.private_trust_root_paths.clone(),
                    require_timestamp: !a.allow_missing_timestamp,
                    ..Default::default()
                }),
        },
        temp_dir,
    ))
}

fn parse_utc_date(input: &str) -> Result<UtcDate> {
    let date = input
        .split_once('T')
        .map(|(date, _)| date)
        .unwrap_or(input)
        .trim();
    let mut parts = date.split('-');
    let year = parts
        .next()
        .context("missing year in as_of date")?
        .parse::<u16>()
        .with_context(|| format!("invalid year in as_of date '{input}'"))?;
    let month = parts
        .next()
        .context("missing month in as_of date")?
        .parse::<u8>()
        .with_context(|| format!("invalid month in as_of date '{input}'"))?;
    let day = parts
        .next()
        .context("missing day in as_of date")?
        .parse::<u8>()
        .with_context(|| format!("invalid day in as_of date '{input}'"))?;
    if parts.next().is_some() {
        bail!("invalid as_of date '{input}': expected yyyy-MM-dd");
    }

    UtcDate::ymd(year, month, day).ok_or_else(|| {
        anyhow::anyhow!("invalid as_of date '{input}': expected a valid yyyy-MM-dd date")
    })
}

fn inspect_pe(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let inspect = inspect_pe_authenticode(data);
    match verify_pe_authenticode_digest_consistency(data) {
        Ok(result) => {
            let mut summary = inspect
                .ok()
                .map(|r| summarize_pkcs7_reports(r.entries.into_iter().map(|e| e.pkcs7)))
                .unwrap_or_default();
            summary.pkcs7_der_base64 =
                pe_nth_pkcs7_signed_data_der(data, result.matched_attribute_certificate_index)
                    .ok()
                    .map(|der| base64::engine::general_purpose::STANDARD.encode(der));
            Ok(PortableSignatureResponse {
                schema_version: SCHEMA_VERSION,
                path: path.to_path_buf(),
                format: PortableFileFormat::Pe,
                status: PortableSignatureStatus::Valid,
                status_message: "Portable digest binding is valid; trust was not evaluated."
                    .to_string(),
                trust_status: None,
                signature_count: result.pkcs7_authenticode_entries,
                signer_index: summary.signer_index,
                signer_certificate_der_base64: summary.signer_certificate_der_base64,
                timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
                embedded_certificate_count: summary.embedded_certificate_count,
                digest_algorithm: summary.digest_algorithm,
                timestamp_kinds: summary.timestamp_kinds,
                timestamp_signing_time: summary.timestamp_signing_time,
                pkcs7_der_base64: summary.pkcs7_der_base64,
                diagnostics: vec![format!(
                    "matched_attribute_certificate_index={}",
                    result.matched_attribute_certificate_index
                )],
                artifact_signing: None,
                artifact_signing_verification: None,
            })
        }
        Err(error) => Ok(map_digest_error(path, PortableFileFormat::Pe, error)),
    }
}

fn inspect_cab(path: &Path) -> Result<PortableSignatureResponse> {
    match cab_digest::verify_cab_digest_consistency(path) {
        Ok(()) => {
            let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let summary = cab_digest::cab_signature_pkcs7_der(&data)
                .ok()
                .and_then(summarize_pkcs7_der)
                .unwrap_or_default();
            Ok(valid_response(
                path.to_path_buf(),
                PortableFileFormat::Cab,
                "Portable digest binding is valid; trust was not evaluated.",
                summary,
            ))
        }
        Err(error) => Ok(map_digest_error(path, PortableFileFormat::Cab, error)),
    }
}

fn inspect_wim(path: &Path) -> Result<PortableSignatureResponse> {
    match esd_digest::verify_wim_esd_digest_consistency(path) {
        Ok(()) => {
            let mut header = [0u8; esd_digest::WIM_HEADER_PACKED_SIZE];
            let summary = std::fs::File::open(path)
                .and_then(|mut f| f.read_exact(&mut header))
                .ok()
                .and_then(|()| esd_digest::read_embedded_pkcs7(path, &header).ok())
                .and_then(|pkcs7| summarize_pkcs7_der(&pkcs7))
                .unwrap_or_default();
            Ok(valid_response(
                path.to_path_buf(),
                PortableFileFormat::Wim,
                "Portable digest binding is valid; trust was not evaluated.",
                summary,
            ))
        }
        Err(error) => Ok(map_digest_error(path, PortableFileFormat::Wim, error)),
    }
}

fn inspect_msi(path: &Path) -> Result<PortableSignatureResponse> {
    match msi_digest::verify_msi_digest_consistency(path) {
        Ok(()) => {
            let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let summary = msi_digest::msi_digital_signature_pkcs7_der(&data)
                .ok()
                .and_then(|pkcs7| summarize_pkcs7_der(&pkcs7))
                .unwrap_or_default();
            Ok(valid_response(
                path.to_path_buf(),
                PortableFileFormat::Msi,
                "Portable digest binding is valid; trust was not evaluated.",
                summary,
            ))
        }
        Err(error) => Ok(map_digest_error(path, PortableFileFormat::Msi, error)),
    }
}

fn inspect_msix(path: &Path) -> Result<PortableSignatureResponse> {
    match msix_digest::verify_msix_digest_consistency(path) {
        Ok(()) => {
            let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
            let summary = msix_signature_pkcs7_der(&data)
                .ok()
                .and_then(|pkcs7| summarize_pkcs7_der(&pkcs7))
                .unwrap_or_default();
            Ok(valid_response(
                path.to_path_buf(),
                PortableFileFormat::Msix,
                "Portable MSIX digest binding is valid; trust was not evaluated.",
                summary,
            ))
        }
        Err(error) => Ok(map_digest_error(path, PortableFileFormat::Msix, error)),
    }
}

fn inspect_zip(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let sig = match zip_authenticode::verify_zip_digest_binding(data) {
        Ok(sig) => sig,
        Err(error) => return Ok(map_digest_error(path, PortableFileFormat::Zip, error)),
    };
    let script = zip_authenticode::signature_script_from_parts(&sig.digest, &sig.pkcs7_base64);
    if let Err(error) = verify_script_digest_consistency(script.as_bytes(), "ps1") {
        return Ok(map_digest_error(path, PortableFileFormat::Zip, error));
    }
    let pkcs7 = zip_authenticode::signature_pkcs7_der(&sig)?;
    let summary = summarize_pkcs7_der(&pkcs7).unwrap_or_default();
    Ok(PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path: path.to_path_buf(),
        format: PortableFileFormat::Zip,
        status: PortableSignatureStatus::Valid,
        status_message: "Portable ZIP digest binding is valid; trust was not evaluated."
            .to_string(),
        trust_status: None,
        signature_count: 1,
        signer_index: summary.signer_index,
        signer_certificate_der_base64: summary.signer_certificate_der_base64,
        timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
        embedded_certificate_count: summary.embedded_certificate_count,
        digest_algorithm: summary.digest_algorithm,
        timestamp_kinds: summary.timestamp_kinds,
        timestamp_signing_time: summary.timestamp_signing_time,
        pkcs7_der_base64: summary.pkcs7_der_base64,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    })
}

fn inspect_nuget(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let has_sig = psign_core::nuget::inspect_nupkg_path(path)
        .map(|info| info.signed)
        .unwrap_or(false);
    if !has_sig {
        return Ok(base_response(
            path.to_path_buf(),
            PortableFileFormat::NuGet,
            PortableSignatureStatus::NotSigned,
            "NuGet package does not contain .signature.p7s",
        ));
    }
    // Extract signature and parse CMS
    let sig_bytes = extract_nuget_signature_p7s(data)?;
    if let Err(error) = nuget_verified_signature_content(data, &sig_bytes) {
        return Ok(map_digest_error(path, PortableFileFormat::NuGet, error));
    }
    let summary = summarize_pkcs7_der(&sig_bytes).unwrap_or_default();
    Ok(PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path: path.to_path_buf(),
        format: PortableFileFormat::NuGet,
        status: PortableSignatureStatus::Valid,
        status_message:
            "NuGet package hash matches the signed .signature.p7s content; trust was not evaluated."
                .to_string(),
        trust_status: None,
        signature_count: 1,
        signer_index: summary.signer_index,
        signer_certificate_der_base64: summary.signer_certificate_der_base64,
        timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
        embedded_certificate_count: summary.embedded_certificate_count,
        digest_algorithm: summary.digest_algorithm,
        timestamp_kinds: summary.timestamp_kinds,
        timestamp_signing_time: summary.timestamp_signing_time,
        pkcs7_der_base64: summary.pkcs7_der_base64,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    })
}

fn inspect_vsix_opc(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let has_sig = psign_core::vsix::inspect_vsix_path(path)
        .map(|info| info.has_opc_signature)
        .unwrap_or(false);
    if !has_sig {
        return Ok(base_response(
            path.to_path_buf(),
            PortableFileFormat::Vsix,
            PortableSignatureStatus::NotSigned,
            "VSIX package does not contain an OPC digital signature",
        ));
    }
    match verify_vsix_signature_bytes(data) {
        Ok(sig) => {
            let mut response = base_response(
                path.to_path_buf(),
                PortableFileFormat::Vsix,
                PortableSignatureStatus::Valid,
                "VSIX OPC XMLDSig signature, part digests, and SignatureValue are valid; trust was not evaluated.",
            );
            response.signer_certificate_der_base64 =
                Some(base64::engine::general_purpose::STANDARD.encode(sig.signer_certificate_der));
            if sig.timestamp_token.is_some() {
                response
                    .timestamp_kinds
                    .push("opc_encoded_time".to_string());
            }
            Ok(response)
        }
        Err(standard_error) => {
            // Legacy only: signatures written by psign releases before the OPC layout referenced
            // parts directly and are not verifiable by Visual Studio; keep reporting their part
            // digests so existing packages still inspect.
            let sig_xml = psign_core::vsix::extract_signature_xml_path(path).unwrap_or_default();
            let legacy_ok = !sig_xml.is_empty()
                && psign_core::vsix::verify_legacy_signature_reference_xml(
                    Cursor::new(data),
                    &sig_xml,
                    psign_core::vsix::VsixHashAlgorithm::Sha256,
                )
                .is_ok();
            let mut response = if legacy_ok {
                base_response(
                    path.to_path_buf(),
                    PortableFileFormat::Vsix,
                    PortableSignatureStatus::Valid,
                    "Legacy psign VSIX signature references are valid; the signature is not a standard OPC XMLDSig signature and cannot be trust-verified.",
                )
            } else {
                base_response(
                    path.to_path_buf(),
                    PortableFileFormat::Vsix,
                    PortableSignatureStatus::HashMismatch,
                    format!("VSIX OPC XMLDSig signature is invalid: {standard_error:#}"),
                )
            };
            response
                .diagnostics
                .push(format!("standard_xmldsig=failed: {standard_error:#}"));
            Ok(response)
        }
    }
}

fn inspect_clickonce_manifest(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let text = std::str::from_utf8(data).unwrap_or("");
    let has_sig = text.contains("<Signature") && text.contains("</Signature>");
    if !has_sig {
        return Ok(base_response(
            path.to_path_buf(),
            PortableFileFormat::ClickOnceManifest,
            PortableSignatureStatus::NotSigned,
            "ClickOnce manifest does not contain an XMLDSig Signature element",
        ));
    }
    Ok(base_response(
        path.to_path_buf(),
        PortableFileFormat::ClickOnceManifest,
        PortableSignatureStatus::Valid,
        "ClickOnce manifest contains an XMLDSig Signature; trust was not evaluated.",
    ))
}

fn inspect_appinstaller(path: &Path) -> Result<PortableSignatureResponse> {
    // Check for companion .p7 file
    let companion_path = path.with_extension(
        path.extension()
            .map(|e| format!("{}.p7", e.to_string_lossy()))
            .unwrap_or_else(|| "p7".to_string()),
    );
    if !companion_path.exists() {
        return Ok(base_response(
            path.to_path_buf(),
            PortableFileFormat::AppInstaller,
            PortableSignatureStatus::NotSigned,
            "App Installer descriptor does not have a companion .p7 signature file",
        ));
    }
    let pkcs7_bytes = std::fs::read(&companion_path)
        .with_context(|| format!("read companion {}", companion_path.display()))?;
    let summary = summarize_pkcs7_der(&pkcs7_bytes).unwrap_or_default();
    Ok(PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path: path.to_path_buf(),
        format: PortableFileFormat::AppInstaller,
        status: PortableSignatureStatus::Valid,
        status_message:
            "App Installer companion .p7 signature is present; trust was not evaluated.".to_string(),
        trust_status: None,
        signature_count: 1,
        signer_index: summary.signer_index,
        signer_certificate_der_base64: summary.signer_certificate_der_base64,
        timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
        embedded_certificate_count: summary.embedded_certificate_count,
        digest_algorithm: summary.digest_algorithm,
        timestamp_kinds: summary.timestamp_kinds,
        timestamp_signing_time: summary.timestamp_signing_time,
        pkcs7_der_base64: summary.pkcs7_der_base64,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    })
}

fn extract_nuget_signature_p7s(data: &[u8]) -> Result<Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(data)).context("open NuGet ZIP")?;
    let mut entry = archive
        .by_name(psign_core::nuget::PACKAGE_SIGNATURE_FILE_NAME)
        .context("read .signature.p7s")?;
    let mut p7s = Vec::new();
    entry.read_to_end(&mut p7s)?;
    Ok(p7s)
}

fn inspect_script(path: &Path, data: &[u8]) -> Result<PortableSignatureResponse> {
    let ext = script_extension_for(path);
    match verify_script_digest_consistency(data, &ext) {
        Ok(()) => {
            let report = psign_core::script_digest_report(data, &ext)
                .ok()
                .and_then(|r| summarize_pkcs7_der(&r.pkcs7_der));
            let summary = report.unwrap_or_default();
            Ok(PortableSignatureResponse {
                schema_version: SCHEMA_VERSION,
                path: path.to_path_buf(),
                format: infer_script_response_format(path),
                status: PortableSignatureStatus::Valid,
                status_message: "Portable script digest binding is valid; trust was not evaluated."
                    .to_string(),
                trust_status: None,
                signature_count: 1,
                signer_index: summary.signer_index,
                signer_certificate_der_base64: summary.signer_certificate_der_base64,
                timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
                embedded_certificate_count: summary.embedded_certificate_count,
                digest_algorithm: summary.digest_algorithm,
                timestamp_kinds: summary.timestamp_kinds,
                timestamp_signing_time: summary.timestamp_signing_time,
                pkcs7_der_base64: summary.pkcs7_der_base64,
                diagnostics: Vec::new(),
                artifact_signing: None,
                artifact_signing_verification: None,
            })
        }
        Err(error) => Ok(map_digest_error(
            path,
            infer_script_response_format(path),
            error,
        )),
    }
}

fn infer_script_response_format(path: &Path) -> PortableFileFormat {
    infer_powershell_source_format(path)
}

fn inspect_pkcs7_file(
    path: &Path,
    format: PortableFileFormat,
) -> Result<PortableSignatureResponse> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    if pkcs7::parse_pkcs7_signed_data_der(&data)
        .ok()
        .is_some_and(|sd| sd.signer_infos.0.is_empty())
    {
        let mut response = base_response(
            path.to_path_buf(),
            format,
            PortableSignatureStatus::NotSigned,
            "PKCS#7 SignedData has no SignerInfo.",
        );
        response.pkcs7_der_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&data));
        return Ok(response);
    }
    match inspect_authenticode_pkcs7_der(&data) {
        Ok(report) => {
            let mut summary = summarize_pkcs7_reports(std::iter::once(report));
            summary.pkcs7_der_base64 =
                Some(base64::engine::general_purpose::STANDARD.encode(&data));
            Ok(PortableSignatureResponse {
                schema_version: SCHEMA_VERSION,
                path: path.to_path_buf(),
                format,
                status: PortableSignatureStatus::Valid,
                status_message:
                    "PKCS#7 structure is valid; detached content and trust were not evaluated."
                        .to_string(),
                trust_status: None,
                signature_count: 1,
                signer_index: summary.signer_index,
                signer_certificate_der_base64: summary.signer_certificate_der_base64,
                timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
                embedded_certificate_count: summary.embedded_certificate_count,
                digest_algorithm: summary.digest_algorithm,
                timestamp_kinds: summary.timestamp_kinds,
                timestamp_signing_time: summary.timestamp_signing_time,
                pkcs7_der_base64: summary.pkcs7_der_base64,
                diagnostics: Vec::new(),
                artifact_signing: None,
                artifact_signing_verification: None,
            })
        }
        Err(error) => Ok(map_digest_error(path, format, error)),
    }
}

#[derive(Default)]
struct Pkcs7Summary {
    digest_algorithm: Option<String>,
    timestamp_kinds: Vec<String>,
    timestamp_signing_time: Option<String>,
    pkcs7_der_base64: Option<String>,
    signer_index: Option<usize>,
    signer_certificate_der_base64: Option<String>,
    timestamper_certificate_der_base64: Option<String>,
    embedded_certificate_count: usize,
}

fn summarize_pkcs7_der(pkcs7_der: &[u8]) -> Option<Pkcs7Summary> {
    inspect_authenticode_pkcs7_der(pkcs7_der)
        .ok()
        .map(|report| {
            let mut summary = summarize_pkcs7_reports(std::iter::once(report));
            summary.pkcs7_der_base64 =
                Some(base64::engine::general_purpose::STANDARD.encode(pkcs7_der));
            summary
        })
}

fn summarize_pkcs7_reports(
    reports: impl IntoIterator<Item = psign_core::inspect::InspectPkcs7Report>,
) -> Pkcs7Summary {
    let mut summary = Pkcs7Summary::default();
    for report in reports {
        collect_pkcs7_summary(&report, &mut summary);
    }
    summary
}

fn collect_pkcs7_summary(
    report: &psign_core::inspect::InspectPkcs7Report,
    summary: &mut Pkcs7Summary,
) {
    summary.embedded_certificate_count += report.certificate_count;
    if summary.timestamp_signing_time.is_none() {
        summary.timestamp_signing_time = report.timestamp_signing_time.clone();
    }
    if summary.digest_algorithm.is_none()
        && let Some(digest) = &report.authenticode_digest
    {
        summary.digest_algorithm = Some(digest.digest_algorithm_oid.clone());
    }
    for signer in &report.signers {
        if summary.signer_index.is_none() {
            summary.signer_index = Some(signer.signer_index);
        }
        if summary.signer_certificate_der_base64.is_none() {
            summary.signer_certificate_der_base64 = signer.signer_certificate_der_base64.clone();
        }
        if summary.timestamper_certificate_der_base64.is_none() {
            summary.timestamper_certificate_der_base64 =
                signer.timestamp_signer_certificate_der_base64.clone();
        }
        for hint in &signer.timestamp_hints {
            let kind = hint.kind.to_string();
            if !summary.timestamp_kinds.contains(&kind) {
                summary.timestamp_kinds.push(kind);
            }
        }
    }
    for nested in &report.nested_signatures {
        collect_pkcs7_summary(nested, summary);
    }
}

fn valid_response(
    path: PathBuf,
    format: PortableFileFormat,
    message: impl Into<String>,
    summary: Pkcs7Summary,
) -> PortableSignatureResponse {
    PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path,
        format,
        status: PortableSignatureStatus::Valid,
        status_message: message.into(),
        trust_status: None,
        signature_count: 1,
        signer_index: summary.signer_index,
        signer_certificate_der_base64: summary.signer_certificate_der_base64,
        timestamper_certificate_der_base64: summary.timestamper_certificate_der_base64,
        embedded_certificate_count: summary.embedded_certificate_count,
        digest_algorithm: summary.digest_algorithm,
        timestamp_kinds: summary.timestamp_kinds,
        timestamp_signing_time: summary.timestamp_signing_time,
        pkcs7_der_base64: summary.pkcs7_der_base64,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    }
}

fn base_response(
    path: PathBuf,
    format: PortableFileFormat,
    status: PortableSignatureStatus,
    message: impl Into<String>,
) -> PortableSignatureResponse {
    PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path,
        format,
        status,
        status_message: message.into(),
        trust_status: None,
        signature_count: usize::from(status == PortableSignatureStatus::Valid),
        signer_index: None,
        signer_certificate_der_base64: None,
        timestamper_certificate_der_base64: None,
        embedded_certificate_count: 0,
        digest_algorithm: None,
        timestamp_kinds: Vec::new(),
        timestamp_signing_time: None,
        pkcs7_der_base64: None,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    }
}

fn map_digest_error(
    path: &Path,
    format: PortableFileFormat,
    error: anyhow::Error,
) -> PortableSignatureResponse {
    let message = error.to_string();
    let status = if looks_unsigned(&message) {
        PortableSignatureStatus::NotSigned
    } else if message.to_ascii_lowercase().contains("mismatch") {
        PortableSignatureStatus::HashMismatch
    } else if format == PortableFileFormat::Unknown {
        PortableSignatureStatus::NotSupportedFileFormat
    } else {
        PortableSignatureStatus::Incompatible
    };
    PortableSignatureResponse {
        schema_version: SCHEMA_VERSION,
        path: path.to_path_buf(),
        format,
        status,
        status_message: message,
        trust_status: None,
        signature_count: 0,
        signer_index: None,
        signer_certificate_der_base64: None,
        timestamper_certificate_der_base64: None,
        embedded_certificate_count: 0,
        digest_algorithm: None,
        timestamp_kinds: Vec::new(),
        timestamp_signing_time: None,
        pkcs7_der_base64: None,
        diagnostics: Vec::new(),
        artifact_signing: None,
        artifact_signing_verification: None,
    }
}

fn looks_unsigned(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("not signed")
        || lower.contains("no certificate table")
        || lower.contains("no pkcs#7")
        || lower.contains("no signerinfo")
        || lower.contains("digital signature stream")
        || lower.contains("signature comment not found")
        || lower.contains("appxsignature.p7x")
        || lower.contains("signature block")
}

fn hash_kind_from_portable_digest(
    digest_algorithm: PortableDigestAlgorithm,
) -> pe_digest::PeAuthenticodeHashKind {
    match digest_algorithm {
        PortableDigestAlgorithm::Sha256 => pe_digest::PeAuthenticodeHashKind::Sha256,
        PortableDigestAlgorithm::Sha384 => pe_digest::PeAuthenticodeHashKind::Sha384,
        PortableDigestAlgorithm::Sha512 => pe_digest::PeAuthenticodeHashKind::Sha512,
    }
}

fn stage_msix_family_for_signature(
    package: &[u8],
    ext: &str,
    digest_algorithm: PortableDigestAlgorithm,
) -> Result<Vec<u8>> {
    appx_package::stage_msix_family_for_signature(
        package,
        ext,
        hash_kind_from_portable_digest(digest_algorithm),
    )
}

#[cfg(test)]
fn stage_msix_bundle_for_signature(
    package: &[u8],
    digest_algorithm: PortableDigestAlgorithm,
) -> Result<Vec<u8>> {
    appx_package::stage_msix_family_for_signature(
        package,
        "msixbundle",
        hash_kind_from_portable_digest(digest_algorithm),
    )
}

#[cfg(test)]
fn bundle_manifest_for_stored_children(
    manifest: &[u8],
    children: &[(String, Vec<u8>)],
) -> Result<Vec<u8>> {
    appx_package::bundle_manifest_for_stored_children(manifest, children)
}

fn replace_msix_signature_part(package: &[u8], p7x: &[u8]) -> Result<Vec<u8>> {
    appx_package::replace_msix_signature_part(package, p7x)
}

fn msix_signature_pkcs7_der(package: &[u8]) -> Result<Vec<u8>> {
    let mut archive = ZipArchive::new(Cursor::new(package)).context("open MSIX ZIP")?;
    let mut entry = archive
        .by_name("AppxSignature.p7x")
        .context("read AppxSignature.p7x")?;
    let mut p7x = Vec::new();
    entry.read_to_end(&mut p7x)?;
    let pkcs7 = p7x
        .strip_prefix(b"PKCX")
        .ok_or_else(|| anyhow::anyhow!("AppxSignature.p7x missing PKCX prefix"))?;
    Ok(pkcs7.to_vec())
}

fn der_encode_octet_string(data: &[u8]) -> Result<Vec<u8>> {
    let octet = der::asn1::OctetString::new(data)
        .map_err(|e| anyhow::anyhow!("encode OCTET STRING: {e}"))?;
    octet
        .to_der()
        .map_err(|e| anyhow::anyhow!("encode OCTET STRING DER: {e}"))
}

fn format_powershell_signature_block(pkcs7_der: &[u8], extension: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(pkcs7_der);
    let (begin, line_prefix, line_suffix, end) = match extension.to_ascii_lowercase().as_str() {
        "ps1xml" | "psc1" | "cdxml" => (
            "\r\n<!-- SIG # Begin signature block -->\r\n",
            "<!-- ",
            " -->\r\n",
            "<!-- SIG # End signature block -->\r\n",
        ),
        "mof" => (
            "\r\n/* SIG # Begin signature block */\r\n",
            "/* ",
            " */\r\n",
            "/* SIG # End signature block */\r\n",
        ),
        _ => (
            "\r\n# SIG # Begin signature block\r\n",
            "# ",
            "\r\n",
            "# SIG # End signature block\r\n",
        ),
    };
    let mut block = String::from(begin);
    for chunk in b64.as_bytes().chunks(64) {
        block.push_str(line_prefix);
        block.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        block.push_str(line_suffix);
    }
    block.push_str(end);
    block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_artifact_signing_identity_from_certificate() {
        let pem = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures/artifact-signing/devolutions-signer.pem"),
        )
        .expect("fixture");
        let der = psign_core::anchor::parse_cert_bytes(&pem)
            .expect("parse")
            .to_der()
            .expect("der");
        let response =
            portable_get_artifact_signing_identity(PortableArtifactSigningIdentityRequest {
                certificate_der_base64: base64::engine::general_purpose::STANDARD.encode(der),
            })
            .expect("identity");
        let identity = response.identity.expect("artifact signing identity");
        assert_eq!(
            identity.publisher_id,
            "285218949.549339218.252840042.443064405"
        );
    }

    #[test]
    fn artifact_signing_rejects_generic_anchor_inputs() {
        let mut request = PortableGetSignatureRequest::path_only(PathBuf::from("x.exe"));
        request.artifact_signing = Some(PortableArtifactSigningOptions::default());
        request.trusted_certificate_paths = vec![PathBuf::from("root.cer")];
        let err = trust_options(&request).expect_err("conflict");
        assert!(err.to_string().contains("cannot be combined"), "{err}");
    }

    #[test]
    fn infers_expected_formats() {
        assert_eq!(infer_format(Path::new("tool.exe")), PortableFileFormat::Pe);
        assert_eq!(
            infer_format(Path::new("driver.SYS")),
            PortableFileFormat::Pe
        );
        assert_eq!(
            infer_format(Path::new("package.nupkg")),
            PortableFileFormat::NuGet
        );
        assert_eq!(
            infer_format(Path::new("symbols.snupkg")),
            PortableFileFormat::NuGet
        );
        assert_eq!(
            infer_format(Path::new("extension.vsix")),
            PortableFileFormat::Vsix
        );
        assert_eq!(
            infer_format(Path::new("archive.zip")),
            PortableFileFormat::Zip
        );
        assert_eq!(
            infer_format(Path::new("app.manifest")),
            PortableFileFormat::ClickOnceManifest
        );
        assert_eq!(
            infer_format(Path::new("deploy.application")),
            PortableFileFormat::ClickOnceManifest
        );
        assert_eq!(
            infer_format(Path::new("addin.vsto")),
            PortableFileFormat::ClickOnceManifest
        );
        assert_eq!(
            infer_format(Path::new("installer.appinstaller")),
            PortableFileFormat::AppInstaller
        );
        assert_eq!(
            infer_format(Path::new("install.msi")),
            PortableFileFormat::Msi
        );
        assert_eq!(
            infer_format(Path::new("script.ps1")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_format(Path::new("types.ps1xml")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_format(Path::new("console.psc1")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_format(Path::new("module.cdxml")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_format(Path::new("config.mof")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_format(Path::new("unknown.bin")),
            PortableFileFormat::Unknown
        );
    }

    #[test]
    fn infers_msix_family_formats() {
        assert_eq!(
            infer_format(Path::new("app.msix")),
            PortableFileFormat::Msix
        );
        assert_eq!(
            infer_format(Path::new("app.appx")),
            PortableFileFormat::Msix
        );
        assert_eq!(
            infer_format(Path::new("bundle.msixbundle")),
            PortableFileFormat::Msix
        );
        assert_eq!(
            infer_format(Path::new("bundle.APPXBUNDLE")),
            PortableFileFormat::Msix
        );
        assert_eq!(
            infer_format(Path::new("upload.msixupload")),
            PortableFileFormat::MsixUpload
        );
        assert_eq!(
            infer_format(Path::new("upload.appxupload")),
            PortableFileFormat::MsixUpload
        );
        assert_eq!(
            infer_format(Path::new("enc.emsix")),
            PortableFileFormat::MsixEncrypted
        );
        assert_eq!(
            infer_format(Path::new("enc.eappxbundle")),
            PortableFileFormat::MsixEncrypted
        );
    }

    /// Regression test for the HRESULT 0x80080205 ("The Appx package's block map
    /// is invalid") corruption reported against `--mode portable sign` for flat
    /// `.msix`/`.appx` packages.
    ///
    /// Root cause: `build_flat_msix_block_map` emitted `AppxBlockMap.xml`
    /// `File/@Name` attributes using the physical ZIP entry's forward-slash path
    /// separators (e.g. `Assets/StoreLogo.png`), but native AppX packages (as
    /// produced by `makeappx`/`AppxSip.dll`, and required by the real Windows
    /// AppX package validator) always use backslash separators in the block map
    /// (`Assets\StoreLogo.png`) even though the physical ZIP entry name itself
    /// stays forward-slash. This test signs a real MSIX fixture and then
    /// independently re-parses the produced ZIP container (via a fresh
    /// `ZipArchive` read, not by reusing `msix_digest`'s internal state) to
    /// assert that every `AppxBlockMap.xml` `File/@Name` uses backslash
    /// separators, while the physical ZIP entry names remain forward-slash.
    #[test]
    fn signed_flat_msix_block_map_uses_backslash_separators() {
        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let source = PathBuf::from("../../tests/fixtures/generated-unsigned/msix/sample.msix");

        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-msix-blockmap-sep-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let output = temp_dir.join("sample.signed.msix");

        portable_sign(PortableSignRequest {
            path: source,
            output_path: Some(output.clone()),
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("sign flat MSIX package");

        let signed_bytes = std::fs::read(&output).expect("read signed MSIX package");
        let mut archive =
            ZipArchive::new(std::io::Cursor::new(&signed_bytes)).expect("open signed MSIX zip");

        // Independently collect the physical ZIP entry names: these must stay
        // forward-slash (this is the correct, unaffected convention).
        let mut physical_names = Vec::new();
        for i in 0..archive.len() {
            let entry = archive.by_index(i).expect("read zip entry");
            physical_names.push(entry.name().to_string());
        }
        assert!(
            physical_names.iter().any(|n| n == "Assets/StoreLogo.png"),
            "expected physical zip entry with forward-slash name, got: {physical_names:?}"
        );
        assert!(
            !physical_names.iter().any(|n| n.contains('\\')),
            "physical zip entry names must never contain backslashes, got: {physical_names:?}"
        );

        let block_map_xml = {
            let mut entry = archive
                .by_name("AppxBlockMap.xml")
                .expect("AppxBlockMap.xml entry present");
            let mut buf = String::new();
            std::io::Read::read_to_string(&mut entry, &mut buf).expect("read AppxBlockMap.xml");
            buf
        };

        // Independently extract every `File Name="..."` attribute value using a
        // small ad-hoc parse (deliberately not reusing any block-map-writing
        // helper from this module).
        let mut file_names = Vec::new();
        let marker = "<File Name=\"";
        let mut rest = block_map_xml.as_str();
        while let Some(start) = rest.find(marker) {
            rest = &rest[start + marker.len()..];
            let end = rest.find('"').expect("closing quote for File Name");
            file_names.push(rest[..end].to_string());
            rest = &rest[end..];
        }
        assert!(
            !file_names.is_empty(),
            "expected at least one File entry in AppxBlockMap.xml"
        );

        let logo_entry = file_names
            .iter()
            .find(|n| n.contains("StoreLogo.png"))
            .unwrap_or_else(|| panic!("expected StoreLogo.png entry in {file_names:?}"));
        assert_eq!(
            logo_entry, "Assets\\StoreLogo.png",
            "AppxBlockMap.xml File/@Name must use backslash separators to match \
             native AppX semantics, got: {logo_entry}"
        );
        assert!(
            !file_names.iter().any(|n| n.contains('/')),
            "AppxBlockMap.xml File/@Name values must not contain forward slashes, \
             got: {file_names:?}"
        );

        // Every payload entry present in the physical zip (other than the
        // signature part, which is never listed in the block map) must have a
        // corresponding, backslash-converted entry in the block map.
        for physical in &physical_names {
            if matches!(
                physical.as_str(),
                "AppxSignature.p7x" | "AppxBlockMap.xml" | "[Content_Types].xml"
            ) {
                continue;
            }
            let expected = physical.replace('/', "\\");
            assert!(
                file_names.contains(&expected),
                "physical entry {physical:?} missing from AppxBlockMap.xml (expected \
                 Name={expected:?}); block map entries: {file_names:?}"
            );
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// Independently check the AppxPackaging ZIP layout Windows AppxSip requires
    /// (TRUST_E_BAD_DIGEST otherwise): ZIP64 EOCD + locator + all-sentinel classic EOCD,
    /// and "version made by" 45 with zero external attributes on every CD entry.
    fn assert_appx_zip_layout(zip: &[u8], label: &str) {
        let u16_at = |off: usize| u16::from_le_bytes(zip[off..off + 2].try_into().unwrap());
        let u32_at = |off: usize| u32::from_le_bytes(zip[off..off + 4].try_into().unwrap());
        let u64_at = |off: usize| u64::from_le_bytes(zip[off..off + 8].try_into().unwrap());

        let eocd = zip.len() - 22;
        assert_eq!(u32_at(eocd), 0x0605_4b50, "{label}: classic EOCD at end");
        assert!(
            zip[eocd + 4..eocd + 20].iter().all(|&b| b == 0xFF),
            "{label}: classic EOCD fields must be ZIP64 sentinels"
        );
        let locator = eocd - 20;
        assert_eq!(u32_at(locator), 0x0706_4b50, "{label}: ZIP64 locator");
        assert_eq!(u32_at(locator + 16), 1, "{label}: locator disk count");
        let zip64 = usize::try_from(u64_at(locator + 8)).unwrap();
        assert_eq!(zip64 + 56, locator, "{label}: ZIP64 EOCD precedes locator");
        assert_eq!(u32_at(zip64), 0x0606_4b50, "{label}: ZIP64 EOCD signature");
        assert_eq!(u64_at(zip64 + 4), 44, "{label}: ZIP64 EOCD record size");
        assert_eq!(u16_at(zip64 + 12), 45, "{label}: ZIP64 version made by");
        assert_eq!(u16_at(zip64 + 14), 45, "{label}: ZIP64 version needed");

        let entries = u64_at(zip64 + 32);
        let cd_size = usize::try_from(u64_at(zip64 + 40)).unwrap();
        let cd_offset = usize::try_from(u64_at(zip64 + 48)).unwrap();
        assert_eq!(cd_offset + cd_size, zip64, "{label}: CD ends at ZIP64 EOCD");
        let mut p = cd_offset;
        let mut seen = 0;
        while p < zip64 {
            assert_eq!(u32_at(p), 0x0201_4b50, "{label}: CD entry signature");
            assert_eq!(u16_at(p + 4), 45, "{label}: CD version made by");
            assert_eq!(u32_at(p + 38), 0, "{label}: CD external attributes");
            p += 46
                + usize::from(u16_at(p + 28))
                + usize::from(u16_at(p + 30))
                + usize::from(u16_at(p + 32));
            seen += 1;
        }
        assert_eq!(seen, entries, "{label}: ZIP64 EOCD entry count");
        ZipArchive::new(Cursor::new(zip)).unwrap_or_else(|e| panic!("{label}: reopen ZIP: {e}"));
    }

    #[test]
    fn staged_bundle_manifest_offsets_match_child_payloads() {
        use std::io::Write as _;

        let children = [
            ("x64 & test.msix", b"first child".as_slice()),
            ("arm64-\u{e9}.msix", b"second child".as_slice()),
        ];
        let manifest = concat!(
            r#"<Bundle xmlns="http://schemas.microsoft.com/appx/2013/bundle"><Packages>"#,
            r#"<Package FileName="arm64-&#233;.msix" Offset="9999" Size="1"/>"#,
            r#"<Package FileName="x64 &amp; test.msix" Offset="8888" Size="2"><Resources/></Package>"#,
            "</Packages></Bundle>"
        );
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in children
            .into_iter()
            .chain([("AppxMetadata/AppxBundleManifest.xml", manifest.as_bytes())])
        {
            writer
                .start_file(name, zip::write::FileOptions::default())
                .unwrap();
            writer.write_all(data).unwrap();
        }
        let source = writer.finish().unwrap().into_inner();
        let staged =
            stage_msix_bundle_for_signature(&source, PortableDigestAlgorithm::Sha256).unwrap();
        let signed_layout = replace_msix_signature_part(&staged, b"PKCX replacement").unwrap();
        for package in [&staged, &signed_layout] {
            let mut archive = ZipArchive::new(Cursor::new(package)).unwrap();
            let mut xml = String::new();
            archive
                .by_name("AppxMetadata/AppxBundleManifest.xml")
                .unwrap()
                .read_to_string(&mut xml)
                .unwrap();
            let mut expected_offset = 0u64;
            for ((name, data), (opc_name, escaped_name)) in children.into_iter().zip([
                ("x64%20%26%20test.msix", "x64 &amp; test.msix"),
                ("arm64-%C3%A9.msix", "arm64-&#233;.msix"),
            ]) {
                let mut entry = archive.by_name(opc_name).unwrap();
                expected_offset += 30 + opc_name.len() as u64;
                assert_eq!(entry.data_start(), expected_offset, "{name}");
                assert!(
                    xml.contains(&format!(
                        r#"FileName="{escaped_name}" Offset="{expected_offset}" Size="{}""#,
                        data.len()
                    )),
                    "manifest must locate {name} in the rewritten ZIP: {xml}"
                );
                let mut actual = Vec::new();
                entry.read_to_end(&mut actual).unwrap();
                assert_eq!(actual, data, "{name} bytes must not change");
                expected_offset += data.len() as u64;
            }
        }
        assert!(
            bundle_manifest_for_stored_children(manifest.as_bytes(), &[])
                .unwrap_err()
                .to_string()
                .contains("missing from ZIP"),
            "missing child references must fail before signing"
        );
    }

    #[test]
    fn staged_and_signed_msix_use_appx_zip64_layout() {
        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-msix-zip64-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        for name in [
            "sample.msix",
            "sample.appx",
            "sample.msixbundle",
            "sample.appxbundle",
        ] {
            let source = PathBuf::from("../../tests/fixtures/generated-unsigned/msix").join(name);
            let ext = name.rsplit_once('.').unwrap().1;
            let package = std::fs::read(&source).expect("read fixture");
            let staged =
                stage_msix_family_for_signature(&package, ext, PortableDigestAlgorithm::Sha256)
                    .expect("stage package");
            assert_appx_zip_layout(&staged, &format!("staged {name}"));

            let output = temp_dir.join(name);
            portable_sign(PortableSignRequest {
                path: source,
                output_path: Some(output.clone()),
                pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
                pfx_password: Some("CodeSign123!".to_string()),
                ..default_sign_request()
            })
            .unwrap_or_else(|e| panic!("sign {name}: {e:#}"));
            let signed = std::fs::read(&output).expect("read signed package");
            assert_appx_zip_layout(&signed, &format!("signed {name}"));
            msix_digest::msix_verified_signature(&signed, ext)
                .unwrap_or_else(|e| panic!("verify signed {name}: {e:#}"));
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    /// Publishers that drop makeappx (e.g. pinget's `source2.msix`) hand psign a plain ZIP
    /// of the package layout: deflated by a generic writer, with no `AppxBlockMap.xml` and
    /// possibly no `[Content_Types].xml`. Signing must still produce a complete,
    /// compressed AppxPackaging-layout package.
    #[test]
    fn signs_plain_zip_package_without_makeappx_metadata() {
        use std::io::Write as _;

        let manifest = std::fs::read("../../tests/fixtures/msix-minimal/AppxManifest.xml")
            .expect("manifest fixture");
        let index_db: Vec<u8> = (0..40_000u32)
            .flat_map(|i| format!("package-{i:06}|Contoso.App|1.{}.0\n", i % 97).into_bytes())
            .collect();
        let mut plain = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut plain);
            let deflated =
                zip::write::FileOptions::default().compression_method(CompressionMethod::Deflated);
            for (name, data) in [
                ("AppxManifest.xml", manifest.as_slice()),
                ("Public/index.db", index_db.as_slice()),
                ("Assets/StoreLogo.png", b"\x89PNG not really".as_slice()),
            ] {
                writer.start_file(name, deflated).unwrap();
                writer.write_all(data).unwrap();
            }
            writer.finish().unwrap();
        }

        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-plain-zip-msix-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let source = temp_dir.join("source2.msix");
        std::fs::write(&source, plain.into_inner()).unwrap();
        let output = temp_dir.join("source2.signed.msix");
        portable_sign(PortableSignRequest {
            path: source,
            output_path: Some(output.clone()),
            pfx_path: Some(
                PathBuf::from("../../tests/fixtures/devolutions-authenticode")
                    .join("authenticode-test-cert.pfx"),
            ),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("sign plain ZIP package");

        let signed = std::fs::read(&output).unwrap();
        assert_appx_zip_layout(&signed, "signed plain ZIP");
        msix_digest::msix_verified_signature(&signed, "msix").expect("verify signed package");
        assert!(
            signed.len() < index_db.len() / 4,
            "payload must stay compressed ({} bytes for a {}-byte index)",
            signed.len(),
            index_db.len()
        );

        let mut archive = ZipArchive::new(Cursor::new(&signed)).unwrap();
        let index = archive.by_name("Public/index.db").unwrap();
        assert_eq!(index.compression(), CompressionMethod::Deflated);
        drop(index);
        assert_eq!(
            archive
                .by_name("Assets/StoreLogo.png")
                .unwrap()
                .compression(),
            CompressionMethod::Stored
        );
        let mut read_part = |name: &str| {
            let mut text = String::new();
            archive
                .by_name(name)
                .unwrap()
                .read_to_string(&mut text)
                .unwrap();
            text
        };
        let content_types = read_part("[Content_Types].xml");
        for expected in [
            r#"<Default Extension="db" ContentType="application/octet-stream"/>"#,
            r#"<Default Extension="xml" ContentType="application/vnd.ms-appx.manifest+xml"/>"#,
            r#"<Override PartName="/AppxBlockMap.xml" ContentType="application/vnd.ms-appx.blockmap+xml"/>"#,
            r#"<Override PartName="/AppxSignature.p7x" ContentType="application/vnd.ms-appx.signature"/>"#,
        ] {
            assert!(
                content_types.contains(expected),
                "{expected} in {content_types}"
            );
        }
        let block_map = read_part("AppxBlockMap.xml");
        let index_file = block_map
            .split("<File ")
            .find(|file| file.starts_with(r#"Name="Public\index.db""#))
            .expect("index.db in block map");
        let blocks: Vec<&str> = index_file.split("<Block ").skip(1).collect();
        assert_eq!(
            blocks.len(),
            index_db.len().div_ceil(appx_package::APPX_BLOCK_SIZE)
        );
        assert!(
            blocks.iter().all(|block| block.contains(" Size=\"")),
            "every deflated block lists its compressed Size: {index_file}"
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn appends_script_signature_block_using_source_utf16_encoding() {
        let block = "\r\n# SIG # Begin signature block\r\n";
        let signed_le = append_script_signature_block(vec![0xFF, 0xFE, b'x', 0], block);
        assert_eq!(&signed_le[..4], &[0xFF, 0xFE, b'x', 0]);
        assert_eq!(
            String::from_utf16(
                &signed_le[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|bytes| u16::from_le_bytes(*bytes))
                    .collect::<Vec<_>>()
            )
            .expect("UTF-16LE script"),
            format!("x{block}")
        );

        let signed_be = append_script_signature_block(vec![0xFE, 0xFF, 0, b'x'], block);
        assert_eq!(&signed_be[..4], &[0xFE, 0xFF, 0, b'x']);
        assert_eq!(
            String::from_utf16(
                &signed_be[2..]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|bytes| u16::from_be_bytes(*bytes))
                    .collect::<Vec<_>>()
            )
            .expect("UTF-16BE script"),
            format!("x{block}")
        );
    }

    #[test]
    fn infers_powershell_source_extensions() {
        assert_eq!(
            infer_powershell_source_format(Path::new(".ps1")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_powershell_source_format(Path::new("psm1")),
            PortableFileFormat::PowerShellScript
        );
        assert_eq!(
            infer_powershell_source_format(Path::new("unknown")),
            PortableFileFormat::Unknown
        );
    }

    #[test]
    fn detects_extensionless_pe_from_magic() {
        let pe = std::fs::read("../../tests/fixtures/pe-authenticode-upstream/tiny32.efi")
            .expect("read PE fixture");
        assert_eq!(
            infer_format_from_path_or_data(Path::new("extensionless"), &pe),
            PortableFileFormat::Pe
        );
    }

    #[test]
    fn validates_unsigned_powershell_content_without_temp_file() {
        let request = PortableValidatePowerShellRequest {
            source_path_or_extension: PathBuf::from(".ps1"),
            content_base64: base64::engine::general_purpose::STANDARD
                .encode(b"Write-Output 'unsigned'\n"),
            trusted_certificate_paths: Vec::new(),
            trusted_certificates_der_base64: Vec::new(),
            anchor_directory: None,
            authroot_cab: None,
            as_of: None,
            prefer_timestamp_signing_time: false,
            require_valid_timestamp: false,
            online_aia: false,
            online_ocsp: false,
            revocation_mode: PortableRevocationMode::Off,
        };
        let response = portable_validate_powershell_script(request).expect("validate content");
        assert_eq!(response.status, PortableSignatureStatus::NotSigned);
        assert_eq!(response.format, PortableFileFormat::PowerShellScript);
    }

    #[test]
    fn creates_and_tests_portable_file_catalog_with_relative_paths() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-file-catalog-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(temp_dir.join("sub")).expect("create temp dir");
        std::fs::write(temp_dir.join("a.txt"), b"alpha").expect("write a");
        std::fs::write(temp_dir.join("sub").join("b.txt"), b"bravo").expect("write b");
        let catalog_path = temp_dir.join("catalog.cat");

        let created = portable_new_file_catalog(PortableNewFileCatalogRequest {
            catalog_file_path: catalog_path.clone(),
            paths: vec![temp_dir.clone()],
            catalog_version: 2,
        })
        .expect("create catalog");
        assert_eq!(created.catalog_version, 2);
        assert_eq!(created.hash_algorithm, "SHA256");
        assert_eq!(created.item_count, 2);
        assert!(
            created
                .catalog_items
                .iter()
                .any(|item| item.path == "a.txt")
        );
        assert!(
            created
                .catalog_items
                .iter()
                .any(|item| item.path == "sub/b.txt")
        );

        let tested = portable_test_file_catalog(default_catalog_test_request(
            catalog_path.clone(),
            vec![temp_dir.clone()],
            Vec::new(),
        ))
        .expect("test catalog");
        assert_eq!(tested.status, PortableCatalogValidationStatus::Valid);
        assert_eq!(tested.signature.status, PortableSignatureStatus::NotSigned);
        assert_eq!(tested.path_items.len(), 2);

        std::fs::remove_dir_all(temp_dir).expect("remove temp dir");
    }

    #[test]
    fn file_catalog_reports_tamper_and_supports_skip() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-file-catalog-tamper-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let file_path = temp_dir.join("a.txt");
        std::fs::write(&file_path, b"alpha").expect("write a");
        let catalog_path = temp_dir.join("catalog.cat");
        portable_new_file_catalog(PortableNewFileCatalogRequest {
            catalog_file_path: catalog_path.clone(),
            paths: vec![temp_dir.clone()],
            catalog_version: 2,
        })
        .expect("create catalog");
        std::fs::write(&file_path, b"tampered").expect("tamper a");

        let failed = portable_test_file_catalog(default_catalog_test_request(
            catalog_path.clone(),
            vec![temp_dir.clone()],
            Vec::new(),
        ))
        .expect("test tampered catalog");
        assert_eq!(
            failed.status,
            PortableCatalogValidationStatus::ValidationFailed
        );
        assert!(failed.path_items.iter().any(|item| {
            item.path == "a.txt" && item.status == PortableCatalogItemStatus::HashMismatch
        }));

        let skipped = portable_test_file_catalog(default_catalog_test_request(
            catalog_path.clone(),
            vec![temp_dir.clone()],
            vec!["a.txt".to_string()],
        ))
        .expect("test skipped catalog");
        assert_eq!(skipped.status, PortableCatalogValidationStatus::Valid);
        assert_eq!(skipped.skipped_items, vec!["a.txt".to_string()]);

        std::fs::remove_dir_all(temp_dir).expect("remove temp dir");
    }

    fn default_catalog_test_request(
        catalog_file_path: PathBuf,
        paths: Vec<PathBuf>,
        files_to_skip: Vec<String>,
    ) -> PortableTestFileCatalogRequest {
        PortableTestFileCatalogRequest {
            catalog_file_path,
            paths,
            files_to_skip,
            trusted_certificate_paths: Vec::new(),
            trusted_certificates_der_base64: Vec::new(),
            anchor_directory: None,
            authroot_cab: None,
            as_of: None,
            prefer_timestamp_signing_time: false,
            require_valid_timestamp: false,
            online_aia: false,
            online_ocsp: false,
            revocation_mode: PortableRevocationMode::Off,
        }
    }

    #[test]
    fn validates_signed_powershell_content_with_explicit_trust() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-script-trust-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");
        let script_path = temp_dir.join("trusted.ps1");
        let signed_path = temp_dir.join("trusted.signed.ps1");
        std::fs::write(&script_path, b"Write-Output 'trusted'\r\n").expect("write script");

        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let sign_request = PortableSignRequest {
            path: script_path,
            output_path: Some(signed_path.clone()),
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            chain_certificate_paths: vec![fixture_dir.join("authenticode-test-ca.crt")],
            ..default_sign_request()
        };
        portable_sign(sign_request).expect("sign script");

        let signed = std::fs::read(&signed_path).expect("read signed script");
        let validate_request = PortableValidatePowerShellRequest {
            source_path_or_extension: PathBuf::from(".ps1"),
            content_base64: base64::engine::general_purpose::STANDARD.encode(signed),
            trusted_certificate_paths: vec![fixture_dir.join("authenticode-test-ca.crt")],
            trusted_certificates_der_base64: Vec::new(),
            anchor_directory: None,
            authroot_cab: None,
            as_of: None,
            prefer_timestamp_signing_time: false,
            require_valid_timestamp: false,
            online_aia: false,
            online_ocsp: false,
            revocation_mode: PortableRevocationMode::Off,
        };
        let response =
            portable_validate_powershell_script(validate_request).expect("validate signed script");
        assert_eq!(response.status, PortableSignatureStatus::Valid);
        assert_eq!(response.trust_status, Some(PortableSignatureStatus::Valid));
        assert!(response.signer_certificate_der_base64.is_some());

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn formats_script_signature_marker_family() {
        let ps1_block = format_powershell_signature_block(b"abc", "ps1");
        assert!(ps1_block.contains("# SIG # Begin signature block"));
        assert!(ps1_block.contains("# YWJj"));
        assert!(ps1_block.contains("# SIG # End signature block"));

        let ps1xml_block = format_powershell_signature_block(b"abc", "ps1xml");
        assert!(ps1xml_block.contains("<!-- SIG # Begin signature block -->"));
        assert!(ps1xml_block.contains("<!-- YWJj -->"));
        assert!(ps1xml_block.contains("<!-- SIG # End signature block -->"));

        let mof_block = format_powershell_signature_block(b"abc", "mof");
        assert!(mof_block.contains("/* SIG # Begin signature block */"));
        assert!(mof_block.contains("/* YWJj */"));
        assert!(mof_block.contains("/* SIG # End signature block */"));
    }

    #[test]
    fn reports_unsigned_pe_without_error() {
        let path = PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.efi");
        let response = portable_get_signature(PortableGetSignatureRequest::path_only(path))
            .expect("inspect PE");
        assert_eq!(response.status, PortableSignatureStatus::NotSigned);
    }

    #[test]
    fn reports_signed_pe_as_valid_digest_binding() {
        let path = PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let response = portable_get_signature(PortableGetSignatureRequest::path_only(path))
            .expect("inspect PE");
        assert_eq!(response.status, PortableSignatureStatus::Valid);
        assert!(response.signature_count > 0);
        assert!(response.pkcs7_der_base64.is_some());
    }

    #[test]
    fn pe_sign_replace_vs_append_signature_count() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-pe-append-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let source =
            PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let replaced = temp_dir.join("tiny32.replaced.efi");
        let appended = temp_dir.join("tiny32.appended.efi");
        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");

        portable_sign(PortableSignRequest {
            path: source.clone(),
            output_path: Some(replaced.clone()),
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("replace PE signature");

        portable_sign(PortableSignRequest {
            path: source,
            append_signature: true,
            output_path: Some(appended.clone()),
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("append PE signature");

        let replaced_signature =
            portable_get_signature(PortableGetSignatureRequest::path_only(replaced))
                .expect("inspect replaced PE");
        let appended_signature =
            portable_get_signature(PortableGetSignatureRequest::path_only(appended))
                .expect("inspect appended PE");

        assert_eq!(replaced_signature.signature_count, 1);
        assert_eq!(appended_signature.signature_count, 2);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn pe_sign_aligns_certificate_table_and_hashes_padding_for_every_eof_residue() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-pe-alignment-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let fixture = include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.efi");
        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        for overlay_len in 0..8 {
            let input_path = temp_dir.join(format!("input-{overlay_len}.efi"));
            let output_path = temp_dir.join(format!("signed-{overlay_len}.efi"));
            let mut input = fixture.to_vec();
            input.extend(std::iter::repeat_n(0xa5, overlay_len));
            let original_len = input.len();
            std::fs::write(&input_path, input).expect("write PE input");

            portable_sign(PortableSignRequest {
                path: input_path,
                output_path: Some(output_path.clone()),
                pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
                pfx_password: Some("CodeSign123!".to_string()),
                ..default_sign_request()
            })
            .expect("sign PE");

            let signed = std::fs::read(output_path).expect("read signed PE");
            let cert_offset = pe_certificate_table_offset(&signed);
            assert!(cert_offset.is_multiple_of(8));
            assert!(
                signed[original_len..cert_offset]
                    .iter()
                    .all(|byte| *byte == 0)
            );
            verify_pe_authenticode_digest_consistency_if_signed(&signed)
                .expect("verify PE digest consistency")
                .expect("signed PE");
        }

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    fn pe_certificate_table_offset(pe: &[u8]) -> usize {
        let pe_offset = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
        let optional_header = pe_offset + 24;
        let magic =
            u16::from_le_bytes(pe[optional_header..optional_header + 2].try_into().unwrap());
        let first_data_directory = optional_header
            + match magic {
                0x10b => 96,
                0x20b => 112,
                _ => panic!("unsupported PE optional-header magic {magic:#x}"),
            };
        let security_directory = first_data_directory + 4 * 8;
        u32::from_le_bytes(
            pe[security_directory..security_directory + 4]
                .try_into()
                .unwrap(),
        ) as usize
    }

    #[test]
    fn pe_sign_skip_signed_signs_unsigned_and_skips_valid_pe() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-pe-skip-signed-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let unsigned_source =
            PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.efi");
        let signed_source =
            PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let unsigned = temp_dir.join("tiny32.unsigned.efi");
        let already_signed = temp_dir.join("tiny32.already-signed.efi");
        std::fs::copy(&unsigned_source, &unsigned).expect("copy unsigned PE");
        std::fs::copy(&signed_source, &already_signed).expect("copy signed PE");

        let signed_response = portable_sign(PortableSignRequest {
            path: unsigned.clone(),
            skip_signed: true,
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("sign unsigned PE with skip-signed");
        assert!(!signed_response.skipped);
        assert_eq!(signed_response.signature.signature_count, 1);

        let before = std::fs::read(&already_signed).expect("read already signed PE before skip");
        let skipped_response = portable_sign(PortableSignRequest {
            path: already_signed.clone(),
            skip_signed: true,
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("skip already signed PE");
        let after = std::fs::read(&already_signed).expect("read already signed PE after skip");
        assert!(skipped_response.skipped);
        assert_eq!(before, after);
        assert_eq!(skipped_response.signature.signature_count, 1);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn pe_sign_skip_signed_copies_valid_pe_to_output_path() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-pe-skip-copy-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let signed_source =
            PathBuf::from("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let output = temp_dir.join("tiny32.output.efi");

        let skipped_response = portable_sign(PortableSignRequest {
            path: signed_source.clone(),
            output_path: Some(output.clone()),
            skip_signed: true,
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect("copy skipped PE to output path");

        assert!(skipped_response.skipped);
        assert_eq!(
            std::fs::read(&signed_source).expect("read signed source"),
            std::fs::read(&output).expect("read copied output")
        );
        assert_eq!(skipped_response.signature.signature_count, 1);

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    #[test]
    fn pe_sign_skip_signed_rejects_corrupt_existing_signature() {
        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-pe-skip-corrupt-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&temp_dir).expect("create temp dir");

        let fixture_dir = PathBuf::from("../../tests/fixtures/devolutions-authenticode");
        let target = temp_dir.join("tiny32.corrupt-signed.efi");
        let mut corrupt =
            std::fs::read("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi")
                .expect("read signed PE");
        tamper_hashed_pe_byte(&mut corrupt);
        verify_pe_authenticode_digest_consistency(&corrupt)
            .expect_err("tampered PE should fail digest verification");
        std::fs::write(&target, &corrupt).expect("write corrupt signed PE");

        let err = portable_sign(PortableSignRequest {
            path: target.clone(),
            skip_signed: true,
            pfx_path: Some(fixture_dir.join("authenticode-test-cert.pfx")),
            pfx_password: Some("CodeSign123!".to_string()),
            ..default_sign_request()
        })
        .expect_err("corrupt signed PE should not be skipped");
        let msg = format!("{err:?}");
        assert!(
            msg.contains("check existing PE/WinMD Authenticode signature"),
            "unexpected error: {msg}"
        );
        assert!(msg.contains("mismatch"), "unexpected error: {msg}");
        assert_eq!(
            std::fs::read(&target).expect("read corrupt PE after failed skip"),
            corrupt
        );

        let _ = std::fs::remove_dir_all(temp_dir);
    }

    fn tamper_hashed_pe_byte(bytes: &mut [u8]) {
        let ranges =
            pe_digest::pe_authenticode_digest_file_ranges(bytes).expect("PE digest file ranges");
        let offset = ranges
            .into_iter()
            .rev()
            .find(|range| !range.is_empty())
            .expect("non-empty PE digest range")
            .start;
        bytes[offset] ^= 0x01;
    }

    #[test]
    fn rejects_mixed_azure_key_vault_and_local_material() {
        let request = PortableSignRequest {
            path: PathBuf::from("test.dll"),
            azure_key_vault_url: Some("https://myvault.vault.azure.net".to_string()),
            azure_key_vault_certificate: Some("my-cert".to_string()),
            certificate_path: Some(PathBuf::from("cert.pem")),
            private_key_path: Some(PathBuf::from("key.pem")),
            ..default_sign_request()
        };
        let err = load_signing_material(&request).unwrap_err();
        assert!(
            err.to_string().contains("not both"),
            "expected mutual exclusion error, got: {err}"
        );
    }

    #[test]
    fn rejects_mixed_azure_key_vault_and_artifact_signing() {
        let request = PortableSignRequest {
            path: PathBuf::from("test.dll"),
            azure_key_vault_url: Some("https://myvault.vault.azure.net".to_string()),
            azure_key_vault_certificate: Some("my-cert".to_string()),
            artifact_signing_endpoint: Some("https://signing.example.com".to_string()),
            ..default_sign_request()
        };
        let err = load_signing_material(&request).unwrap_err();
        assert!(
            err.to_string().contains("not both"),
            "expected mutual exclusion error, got: {err}"
        );
    }

    #[test]
    fn rejects_azure_key_vault_without_compiled_feature() {
        let request = PortableSignRequest {
            path: PathBuf::from("test.dll"),
            azure_key_vault_url: Some("https://myvault.vault.azure.net".to_string()),
            azure_key_vault_certificate: Some("my-cert".to_string()),
            ..default_sign_request()
        };
        let err = load_signing_material(&request).unwrap_err();
        // Without the feature compiled, we get either "not compiled" or "not yet available"
        let msg = err.to_string();
        assert!(
            msg.contains("Azure Key Vault"),
            "expected AKV error, got: {msg}"
        );
    }

    #[test]
    fn rejects_artifact_signing_without_compiled_feature() {
        let request = PortableSignRequest {
            path: PathBuf::from("test.dll"),
            artifact_signing_endpoint: Some("https://signing.example.com".to_string()),
            ..default_sign_request()
        };
        let err = load_signing_material(&request).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Artifact Signing"),
            "expected AS error, got: {msg}"
        );
    }

    fn default_sign_request() -> PortableSignRequest {
        PortableSignRequest {
            path: PathBuf::from("test.dll"),
            ..Default::default()
        }
    }

    #[test]
    fn artifact_signing_metadata_parse_load_and_region_endpoint() {
        assert_eq!(
            artifact_signing_endpoint_from_region(" westus "),
            "https://westus.codesigning.azure.net"
        );
        let dir =
            std::env::temp_dir().join(format!("psign-portable-core-meta-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let meta_path = dir.join("metadata.json");
        let json = br#"{"Endpoint":"https://wus2.codesigning.azure.net","CodeSigningAccountName":"acct","CertificateProfileName":"prof","CorrelationId":"cid-1","ExcludeCredentials":["ManagedIdentityCredential"]}"#;
        std::fs::write(&meta_path, json).expect("write metadata");

        let parsed = ArtifactSigningMetadata::parse(json).expect("parse metadata");
        let loaded = ArtifactSigningMetadata::load(&meta_path).expect("load metadata");
        assert_eq!(parsed, loaded);
        assert_eq!(loaded.endpoint, "https://wus2.codesigning.azure.net");
        assert_eq!(loaded.code_signing_account_name, "acct");
        assert_eq!(loaded.certificate_profile_name, "prof");
        assert_eq!(loaded.correlation_id.as_deref(), Some("cid-1"));
        assert_eq!(
            loaded.exclude_credentials,
            Some(vec!["ManagedIdentityCredential".to_string()])
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn portable_sign_file_verified_signs_msix_with_cert_store_and_preserves_target_on_error() {
        use sha1::Digest as _;

        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crates dir")
            .parent()
            .expect("repo root");
        let pfx_bytes = std::fs::read(
            root.join("tests/fixtures/devolutions-authenticode/authenticode-test-cert.pfx"),
        )
        .expect("read test PFX");
        let parsed =
            crate::pkcs12::parse_pfx_identity(&pfx_bytes, "CodeSign123!").expect("parse PFX");
        let thumbprint: String = sha1::Sha1::digest(&parsed.signer_cert_der)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();

        let temp_dir = std::env::temp_dir().join(format!(
            "psign-portable-core-verified-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let store_dir = temp_dir.join("store");
        let my_dir = store_dir.join("CurrentUser").join("MY");
        std::fs::create_dir_all(&my_dir).expect("create cert store");
        std::fs::write(
            my_dir.join(format!("{thumbprint}.der")),
            &parsed.signer_cert_der,
        )
        .expect("write cert");
        std::fs::write(
            my_dir.join(format!("{thumbprint}.key")),
            parsed.private_key_pem.as_bytes(),
        )
        .expect("write key");

        let msix_src = root.join("tests/fixtures/generated-unsigned/msix/sample.msix");
        let msix_target = temp_dir.join("sample.msix");
        std::fs::copy(&msix_src, &msix_target).expect("copy unsigned msix");

        let response = portable_sign_file_verified(PortableSignRequest {
            path: msix_target.clone(),
            cert_sha1: Some(thumbprint.clone()),
            cert_store_dir: Some(store_dir.clone()),
            ..Default::default()
        })
        .expect("verified in-place MSIX signing with cert store");
        assert_eq!(response.output_path, msix_target);
        assert_eq!(response.signature.path, msix_target);
        assert_eq!(response.signature.status, PortableSignatureStatus::Valid);
        assert!(!response.skipped);
        msix_digest::verify_msix_digest_consistency(&msix_target)
            .expect("signed MSIX digest consistency");

        // Second call with skip_signed leaves the signed file intact and marks skipped.
        let before = std::fs::read(&msix_target).expect("read signed msix");
        let skipped = portable_sign_file_verified(PortableSignRequest {
            path: msix_target.clone(),
            skip_signed: true,
            cert_sha1: Some(thumbprint.clone()),
            cert_store_dir: Some(store_dir.clone()),
            ..Default::default()
        })
        .expect("skip already-signed MSIX");
        assert!(skipped.skipped);
        assert_eq!(
            std::fs::read(&msix_target).expect("read after skip"),
            before
        );

        // Failure leaves target untouched and removes temporary sibling files.
        let err = portable_sign_file_verified(PortableSignRequest {
            path: msix_target.clone(),
            cert_sha1: Some("0000000000000000000000000000000000000000".to_string()),
            cert_store_dir: Some(store_dir.clone()),
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            err.to_string().contains("resolve signing certificate"),
            "unexpected error: {err:#}"
        );
        assert_eq!(
            std::fs::read(&msix_target).expect("read after error"),
            before
        );
        let leftovers: Vec<_> = std::fs::read_dir(&temp_dir)
            .expect("read temp dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".psign-"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // Reject mixing cert_sha1 with pfx_path or certificate_path.
        let mixed_pfx = PortableSignRequest {
            path: msix_target.clone(),
            pfx_path: Some(PathBuf::from("a.pfx")),
            cert_sha1: Some(thumbprint.clone()),
            ..Default::default()
        };
        assert!(
            load_signing_material(&mixed_pfx)
                .unwrap_err()
                .to_string()
                .contains("not both")
        );

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn response_file_inline_and_flat_expansion() {
        let dir =
            std::env::temp_dir().join(format!("psign-portable-core-rsp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let rsp = dir.join("sign.rsp");
        std::fs::write(&rsp, "--fd\nSHA256\n\"path with spaces.msix\"\n").expect("write rsp");

        let flat = response_file::read_response_args(&rsp).expect("read response args");
        assert_eq!(flat, vec!["--fd", "SHA256", "path with spaces.msix"]);

        let expanded = response_file::expand_inline_args(&[
            std::ffi::OsString::from(format!("@{}", rsp.display())),
            std::ffi::OsString::from("@@literal"),
        ])
        .expect("expand inline args");
        let strings: Vec<String> = expanded
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strings,
            vec!["--fd", "SHA256", "path with spaces.msix", "@literal"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
