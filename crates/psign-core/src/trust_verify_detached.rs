//! Detached PKCS#7 Authenticode trust (content bytes vs indirect digest).

use crate::pe_digest::PeAuthenticodeHashKind;
use crate::pkcs7::{parse_pkcs7_signed_data_der, signer_info_pkcs9_message_digest_octets};
use crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode;
use crate::trust_pkcs7::Pkcs7DigestBinding;
use crate::trust_verify_pe::{
    TrustVerifyPeOptions, TrustVerifyPeReport, trust_material_for, verify_pkcs7_entry,
};
use anyhow::{Result, anyhow};
use digest::Digest;

fn hash_content_kind(content: &[u8], kind: PeAuthenticodeHashKind) -> Vec<u8> {
    match kind {
        PeAuthenticodeHashKind::Sha1 => sha1::Sha1::digest(content).to_vec(),
        PeAuthenticodeHashKind::Sha256 => sha2::Sha256::digest(content).to_vec(),
        PeAuthenticodeHashKind::Sha384 => sha2::Sha384::digest(content).to_vec(),
        PeAuthenticodeHashKind::Sha512 => sha2::Sha512::digest(content).to_vec(),
    }
}

fn kind_from_digest_oid(oid: &der::asn1::ObjectIdentifier) -> Result<PeAuthenticodeHashKind> {
    match oid.to_string().as_str() {
        "1.3.14.3.2.26" => Ok(PeAuthenticodeHashKind::Sha1),
        "2.16.840.1.101.3.4.2.1" => Ok(PeAuthenticodeHashKind::Sha256),
        "2.16.840.1.101.3.4.2.2" => Ok(PeAuthenticodeHashKind::Sha384),
        "2.16.840.1.101.3.4.2.3" => Ok(PeAuthenticodeHashKind::Sha512),
        other => Err(anyhow!("unsupported digest algorithm OID {other}")),
    }
}

pub fn trust_verify_detached_bytes(
    content: &[u8],
    pkcs7_der: &[u8],
    opts: &TrustVerifyPeOptions,
) -> Result<TrustVerifyPeReport> {
    let (anchors, anchor_certs) = trust_material_for(opts)?;
    let normalized = normalize_pkcs7_der_for_authenticode(pkcs7_der);
    let slice = normalized.as_ref();
    let mut report = TrustVerifyPeReport::new(&anchors);

    match crate::pkcs7::spc_indirect_digest_and_kind(slice) {
        Ok((kind, embedded_digest)) => {
            let computed = hash_content_kind(content, kind);
            if computed.as_slice() != embedded_digest.as_slice() {
                return Err(anyhow!(
                    "detached content digest does not match PKCS#7 indirect digest (algorithm inferred from embedded digest length)"
                ));
            }
            verify_pkcs7_entry(
                slice,
                0,
                computed.as_slice(),
                Pkcs7DigestBinding::AuthenticodeIndirect,
                &anchors,
                &anchor_certs,
                opts,
                &mut report,
            )?;
        }
        Err(authenticode_err) => {
            let sd = parse_pkcs7_signed_data_der(slice).map_err(|cms_err| {
                anyhow!(
                    "detached PKCS#7: {authenticode_err}; CMS detached fallback parse failed: {cms_err}"
                )
            })?;
            let si = sd.signer_infos.0.as_slice().first().ok_or_else(|| {
                anyhow!("detached PKCS#7: CMS detached fallback found no SignerInfo")
            })?;
            let embedded_digest = signer_info_pkcs9_message_digest_octets(si).map_err(|e| {
                anyhow!("detached PKCS#7: CMS detached fallback missing messageDigest: {e}")
            })?;
            let kind = kind_from_digest_oid(&si.digest_alg.oid).map_err(|e| {
                anyhow!("detached PKCS#7: unsupported SignerInfo digestAlgorithm OID: {e}")
            })?;
            if embedded_digest.len() != kind.digest_output_len() {
                return Err(anyhow!(
                    "detached PKCS#7: PKCS#9 messageDigest length {} does not match SignerInfo digestAlgorithm {:?}",
                    embedded_digest.len(),
                    kind
                ));
            }
            let computed = hash_content_kind(content, kind);
            if computed.as_slice() != embedded_digest.as_slice() {
                return Err(anyhow!(
                    "detached content digest does not match PKCS#9 messageDigest (algorithm inferred from embedded digest length)"
                ));
            }
            verify_pkcs7_entry(
                slice,
                0,
                computed.as_slice(),
                Pkcs7DigestBinding::Pkcs9MessageDigest,
                &anchors,
                &anchor_certs,
                opts,
                &mut report,
            )?;
        }
    }

    Ok(report)
}

#[cfg(test)]
mod detached_trust_tests {
    use super::*;
    use crate::parse_verification_date_ymd;
    use crate::pe_first_pkcs7_terminal_root;
    use crate::verify_pe;

    fn tiny32_fixture() -> std::path::PathBuf {
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi")
    }

    #[test]
    fn detached_trust_errors_without_anchors() {
        let pe = std::fs::read(tiny32_fixture()).expect("read tiny32");
        let pkcs7 = verify_pe::pe_first_pkcs7_signed_data_der(&pe).expect("pkcs7");
        let opts = TrustVerifyPeOptions::default();
        let err = trust_verify_detached_bytes(&pe, &pkcs7, &opts).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("no trust anchors"), "unexpected: {msg}");
    }

    #[test]
    fn detached_trust_pe_content_mismatches_embedded_pkcs7_digest() {
        let pe = std::fs::read(tiny32_fixture()).expect("read tiny32");
        let pkcs7 = verify_pe::pe_first_pkcs7_signed_data_der(&pe).expect("pkcs7");
        let root = pe_first_pkcs7_terminal_root(&pe).expect("root");
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("anchor.crt"), root.to_der().expect("der"))
            .expect("write anchor");

        let opts = TrustVerifyPeOptions {
            anchor_dir: Some(dir.path().to_path_buf()),
            verification_instant_override: Some(
                parse_verification_date_ymd("2023-07-01").expect("date"),
            ),
            ..Default::default()
        };

        let err = trust_verify_detached_bytes(&pe, &pkcs7, &opts).unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("detached content digest") || msg.contains("does not match"),
            "unexpected: {msg}"
        );
    }
}
