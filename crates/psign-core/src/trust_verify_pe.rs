//! Portable PE Authenticode **trust** verification: picky CMS + explicit anchors.

use crate::anchor::{AnchorStore, cert_der_sha1_hex, cert_der_sha256_hex};
use crate::artifact_signing::{
    ArtifactSigningIdentity, ArtifactSigningPolicy, ArtifactSigningVerifiedSignature,
    artifact_signing_identity_from_certificate, verify_artifact_signing_pkcs7_with_details,
};
use crate::chain::{issuer_chain_excluding_leaf, merge_unique_certs, terminal_root_cert};
use crate::pe_digest::pe_authenticode_digest;
use crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode;
use crate::policy::{AuthenticodeTrustPolicy, OnlineTrustOptions};
use crate::trust_pkcs7::{Pkcs7DigestBinding, verify_pkcs7_trust_with_binding_chain};
use crate::verification_instant::resolve_verification_instant_for_pkcs7_with_trust_info;
use crate::verify_pe::for_each_pe_pkcs7_signed_data;
use anyhow::{Context, Result, anyhow};
use der::Decode;
use der::Encode as _;
use picky::x509::certificate::Cert;
use picky::x509::date::UtcDate;
use picky::x509::pkcs7::authenticode::AuthenticodeSignature;
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Clone, Default)]
pub struct TrustVerifyPeOptions {
    pub anchor_dir: Option<std::path::PathBuf>,
    pub trusted_ca_files: Vec<std::path::PathBuf>,
    /// DER-encoded certificates explicitly trusted as anchors.
    pub trusted_ca_der: Vec<Vec<u8>>,
    pub authroot_cab: Option<std::path::PathBuf>,
    /// When set, require the AuthRoot CAB file to match this SHA-256 (bootstrap integrity).
    pub expect_authroot_cab_sha256: Option<[u8; 32]>,
    /// When set, use this instant for picky **`exact_date`** instead of wall clock / timestamp policy.
    pub verification_instant_override: Option<UtcDate>,
    pub verbose_chain: bool,
    pub online: OnlineTrustOptions,
    pub policy: AuthenticodeTrustPolicy,
    /// Validate as Azure Artifact Signing: pinned Microsoft roots replace the anchors above.
    pub artifact_signing: Option<ArtifactSigningPolicy>,
}

/// Cryptographically verified signer and chain metadata for one signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedSignature {
    /// PE certificate-table entry index; `0` for single-signature formats.
    pub signature_index: usize,
    /// DER-encoded leaf signing certificate.
    #[serde(skip)]
    pub signer_certificate_der: Vec<u8>,
    /// Lowercase hex SHA-256 thumbprint of [`Self::signer_certificate_der`].
    pub signer_sha256_hex: String,
    /// Lowercase hex SHA-1 thumbprint of [`Self::signer_certificate_der`].
    pub signer_sha1_hex: String,
    /// Subject distinguished name of the leaf signing certificate.
    pub signer_subject: String,
    /// Subject distinguished name of the terminal trust anchor, if known.
    pub root_subject: Option<String>,
    /// Lowercase hex SHA-1 thumbprint of the terminal trust anchor, if known.
    pub root_sha1_hex: Option<String>,
    /// Lowercase hex SHA-256 thumbprint of the terminal trust anchor, if known.
    pub root_sha256_hex: Option<String>,
    /// `true` when the verification instant came from a cryptographically verified RFC 3161 timestamp.
    pub timestamped: bool,
    /// Decoded Azure Artifact Signing identity when the signer carries an identity EKU.
    pub artifact_signing: Option<ArtifactSigningIdentity>,
}

#[derive(Debug, Clone)]
pub struct TrustVerifyPeReport {
    pub pkcs7_entries_verified: usize,
    pub anchor_thumbprints: usize,
    /// One entry per verified PKCS#7 when [`TrustVerifyPeOptions::artifact_signing`] is set.
    pub artifact_signing: Vec<ArtifactSigningVerifiedSignature>,
    /// One entry per verified signature across both generic trust and Artifact Signing.
    pub verified_signatures: Vec<VerifiedSignature>,
}

impl TrustVerifyPeReport {
    pub(crate) fn new(anchors: &AnchorStore) -> Self {
        Self {
            pkcs7_entries_verified: 0,
            anchor_thumbprints: anchors.thumbprint_count(),
            artifact_signing: Vec::new(),
            verified_signatures: Vec::new(),
        }
    }
}

pub(crate) fn verified_signature_from_certs(
    signature_index: usize,
    leaf: &Cert,
    root: &Cert,
    timestamped: bool,
) -> Result<VerifiedSignature> {
    let signer_certificate_der = leaf
        .to_der()
        .map_err(|e| anyhow!("encode signer certificate: {e}"))?;
    let root_der = root
        .to_der()
        .map_err(|e| anyhow!("encode root certificate: {e}"))?;
    let artifact_signing = x509_cert::Certificate::from_der(&signer_certificate_der)
        .ok()
        .and_then(|cert| {
            artifact_signing_identity_from_certificate(&cert)
                .ok()
                .flatten()
        });
    Ok(VerifiedSignature {
        signature_index,
        signer_sha256_hex: cert_der_sha256_hex(&signer_certificate_der),
        signer_sha1_hex: cert_der_sha1_hex(&signer_certificate_der),
        signer_certificate_der,
        signer_subject: leaf.subject_name().to_string(),
        root_subject: Some(root.subject_name().to_string()),
        root_sha1_hex: Some(cert_der_sha1_hex(&root_der)),
        root_sha256_hex: Some(cert_der_sha256_hex(&root_der)),
        timestamped,
        artifact_signing,
    })
}

/// Anchors for `opts`: [`load_trust_material`], or the pinned Microsoft roots when
/// [`TrustVerifyPeOptions::artifact_signing`] is set (generic anchor inputs are then ignored).
pub(crate) fn trust_material_for(opts: &TrustVerifyPeOptions) -> Result<(AnchorStore, Vec<Cert>)> {
    if opts.artifact_signing.is_some() {
        return crate::artifact_signing::public_trust_anchors();
    }
    load_trust_material(opts)
}

/// Trust-verify one PKCS#7 whose `digest` already matched the recomputed subject digest, applying
/// either the generic anchor policy or [`TrustVerifyPeOptions::artifact_signing`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_pkcs7_entry(
    pkcs7_der: &[u8],
    pkcs7_index: usize,
    digest: &[u8],
    binding: Pkcs7DigestBinding,
    anchors: &AnchorStore,
    anchor_certs: &[Cert],
    opts: &TrustVerifyPeOptions,
    report: &mut TrustVerifyPeReport,
) -> Result<()> {
    if let Some(policy) = &opts.artifact_signing {
        let (as_sig, summary) = verify_artifact_signing_pkcs7_with_details(
            pkcs7_der,
            pkcs7_index,
            digest,
            binding,
            policy,
            opts,
        )?;
        report.artifact_signing.push(as_sig);
        report.verified_signatures.push(summary);
    } else {
        let (verification_instant, timestamped) =
            resolve_verification_instant_for_pkcs7_with_trust_info(
                pkcs7_der,
                &opts.policy,
                opts.verification_instant_override.as_ref(),
                anchors,
                anchor_certs,
                &opts.online,
                opts.verbose_chain,
            )?;
        let chain = verify_pkcs7_trust_with_binding_chain(
            binding,
            pkcs7_der,
            pkcs7_index,
            digest,
            anchors,
            anchor_certs,
            &opts.policy,
            &opts.online,
            &verification_instant,
            opts.verbose_chain,
        )?;
        report
            .verified_signatures
            .push(verified_signature_from_certs(
                pkcs7_index,
                &chain.leaf,
                &chain.root,
                timestamped,
            )?);
    }
    report.pkcs7_entries_verified += 1;
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Load anchors from **`--anchor-dir`**, optional AuthRoot CAB bytes (certs + CTL thumbs), apply CAB pin.
pub fn load_trust_material(opts: &TrustVerifyPeOptions) -> Result<(AnchorStore, Vec<Cert>)> {
    let (mut anchor_store, mut anchor_certs) = if let Some(dir) = &opts.anchor_dir {
        AnchorStore::load_dir(dir).with_context(|| format!("anchor-dir {}", dir.display()))?
    } else {
        (AnchorStore::empty(), Vec::new())
    };

    if !opts.trusted_ca_files.is_empty() {
        let (_file_store, file_certs) = AnchorStore::load_files(&opts.trusted_ca_files)?;
        anchor_store.merge_thumbprints_only(
            &file_certs
                .iter()
                .map(crate::anchor::cert_sha1_thumbprint)
                .collect::<Result<Vec<_>>>()?,
        );
        anchor_certs.extend(file_certs);
    }

    if !opts.trusted_ca_der.is_empty() {
        for der in &opts.trusted_ca_der {
            x509_cert::Certificate::from_der(der)
                .map_err(|e| anyhow!("parse trusted CA DER: {e}"))?;
            let thumb: [u8; 20] = sha1::Sha1::digest(der).into();
            anchor_store.merge_thumbprints_only(&[thumb]);
            // Some system roots use algorithms picky cannot parse. Their exact thumbprints remain
            // anchors; a chain requiring an unsupported certificate still fails verification.
            if let Ok(cert) = Cert::from_der(der) {
                anchor_certs.push(cert);
            }
        }
    }

    if let Some(cab) = &opts.authroot_cab {
        let cab_bytes = std::fs::read(cab).with_context(|| format!("read {}", cab.display()))?;
        if let Some(expected) = opts.expect_authroot_cab_sha256 {
            let digest = sha2::Sha256::digest(&cab_bytes);
            if digest.as_slice() != expected.as_slice() {
                return Err(anyhow!(
                    "authroot CAB SHA-256 mismatch (pin differs from file {} — {} vs {})",
                    cab.display(),
                    hex_lower(digest.as_slice()),
                    hex_lower(&expected),
                ));
            }
        }
        let (cab_certs, ctl_thumbs) = crate::authroot_cab::ingest_authroot_cab_bytes(&cab_bytes)
            .with_context(|| format!("authroot-cab {}", cab.display()))?;
        anchor_store.merge_cert_thumbprints(&cab_certs)?;
        anchor_store.merge_thumbprints_only(&ctl_thumbs);
        anchor_certs.extend(cab_certs);
    }

    if anchor_store.thumbprint_count() == 0 {
        return Err(anyhow!(
            "no trust anchors configured (use --anchor-dir, --trusted-ca, --additional-trusted-ca, and/or --authroot-cab)"
        ));
    }

    Ok((anchor_store, anchor_certs))
}

pub fn trust_verify_pe_bytes(
    pe_bytes: &[u8],
    opts: &TrustVerifyPeOptions,
) -> Result<TrustVerifyPeReport> {
    crate::pe_embed::pe_validate_attribute_certificate_table_alignment(pe_bytes)?;
    let (anchor_store, anchor_certs) = trust_material_for(opts)?;
    let mut report = TrustVerifyPeReport::new(&anchor_store);

    for_each_pe_pkcs7_signed_data(pe_bytes, |idx, pkcs7_der| {
        verify_one_pkcs7(
            pe_bytes,
            idx,
            pkcs7_der,
            &anchor_store,
            &anchor_certs,
            opts,
            &mut report,
        )
    })?;

    Ok(report)
}

fn verify_one_pkcs7(
    pe_bytes: &[u8],
    pkcs7_index: usize,
    pkcs7_der: &[u8],
    anchors: &AnchorStore,
    anchor_certs: &[Cert],
    opts: &TrustVerifyPeOptions,
    report: &mut TrustVerifyPeReport,
) -> Result<()> {
    let normalized = normalize_pkcs7_der_for_authenticode(pkcs7_der);
    let (kind, embedded_digest) =
        crate::pkcs7::spc_indirect_digest_and_kind(normalized.as_ref())
            .map_err(|e| anyhow!("authenticode-rs PKCS#7 parse (digest probe): {e}"))?;
    let pe_digest = pe_authenticode_digest(pe_bytes, kind)?;
    if pe_digest.as_slice() != embedded_digest.as_slice() {
        return Err(anyhow!(
            "PE digest mismatch before trust checks for PKCS#7 index {pkcs7_index}"
        ));
    }

    verify_pkcs7_entry(
        pkcs7_der,
        pkcs7_index,
        pe_digest.as_slice(),
        Pkcs7DigestBinding::AuthenticodeIndirect,
        anchors,
        anchor_certs,
        opts,
        report,
    )
}

/// Extract the terminal root [`Cert`] from a PKCS#7 **`SignedData`** blob using only certs embedded in that PKCS#7.
///
/// Same chain walk as [`pe_first_pkcs7_terminal_root`], but accepts raw PKCS#7 DER (e.g. extracted CAB/MSI/CMS),
/// including pure ML-DSA and non-picky CMS structures.
pub fn pkcs7_signed_data_der_terminal_root(pkcs7_der: &[u8]) -> Result<Cert> {
    let normalized = normalize_pkcs7_der_for_authenticode(pkcs7_der);
    let slice = normalized.as_ref();
    if !crate::pkcs7::pkcs7_der_has_ml_dsa_signer(slice)
        && let Ok(picky_sig) = AuthenticodeSignature::from_der(slice)
    {
        let embedded = picky_sig.0.decode_certificates();
        let merged = merge_unique_certs(embedded, std::iter::empty())?;
        let leaf = picky_sig
            .signing_certificate(&merged)
            .map_err(|e| anyhow!("resolve signing certificate: {e}"))?;
        let chain_vec = issuer_chain_excluding_leaf(leaf, &merged, None)?;
        let root = terminal_root_cert(leaf, &chain_vec);
        return Ok(root.clone());
    }

    let sd = crate::pkcs7::parse_pkcs7_signed_data_der(slice)
        .map_err(|e| anyhow!("CMS PKCS#7 decode: {e}"))?;
    let si = sd
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| anyhow!("SignedData has no SignerInfo"))?;
    let x509_leaf = crate::pkcs7::signed_data_certificate_for_signer_identifier(&sd, &si.sid)
        .map_err(|e| anyhow!("resolve signing certificate: {e}"))?;
    let leaf_der = x509_leaf
        .to_der()
        .map_err(|e| anyhow!("encode signer certificate: {e}"))?;
    let leaf = Cert::from_der(&leaf_der).map_err(|e| anyhow!("picky signer certificate: {e}"))?;
    let mut embedded = Vec::new();
    if let Some(set) = &sd.certificates {
        for choice in set.0.iter() {
            let cms::cert::CertificateChoices::Certificate(cert) = choice else {
                continue;
            };
            let der = cert
                .to_der()
                .map_err(|e| anyhow!("encode embedded certificate: {e}"))?;
            embedded.push(
                Cert::from_der(&der).map_err(|e| anyhow!("picky embedded certificate: {e}"))?,
            );
        }
    }
    let merged = merge_unique_certs(embedded, std::iter::empty())?;
    let chain_vec = issuer_chain_excluding_leaf(&leaf, &merged, None)?;
    let root = terminal_root_cert(&leaf, &chain_vec);
    Ok(root.clone())
}

/// Extract the terminal root [`Cert`] from the **first** embedded PKCS#7 using only certs in that PKCS#7.
///
/// Useful for building a temporary **`--anchor-dir`** from a signed PE whose root is embedded.
pub fn pe_first_pkcs7_terminal_root(pe_bytes: &[u8]) -> Result<Cert> {
    let mut first_pkcs7: Option<Vec<u8>> = None;
    for_each_pe_pkcs7_signed_data(pe_bytes, |_i, der| {
        if first_pkcs7.is_none() {
            first_pkcs7 = Some(der.to_vec());
        }
        Ok(())
    })?;
    let pkcs7_der = first_pkcs7.ok_or_else(|| anyhow!("no PKCS#7 in PE"))?;
    pkcs7_signed_data_der_terminal_root(&pkcs7_der)
}
