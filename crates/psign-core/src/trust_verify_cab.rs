//! CAB Authenticode trust (digest + PKCS#7 chain).

use crate::cab_digest::{
    cab_signature_pkcs7_der, compute_cab_authenticode_digest, parse_cab_context,
};
use crate::pe_digest::PeAuthenticodeHashKind;
use crate::trust_pkcs7::Pkcs7DigestBinding;
use crate::trust_verify_pe::{
    TrustVerifyPeOptions, TrustVerifyPeReport, trust_material_for, verify_pkcs7_entry,
};
use anyhow::{Result, anyhow};

pub fn trust_verify_cab_bytes(
    data: &[u8],
    opts: &TrustVerifyPeOptions,
) -> Result<TrustVerifyPeReport> {
    let (anchors, anchor_certs) = trust_material_for(opts)?;
    let ctx = parse_cab_context(data)?;
    let pkcs7 = cab_signature_pkcs7_der(data)?;

    let sd =
        crate::pkcs7::parse_pkcs7_signed_data_der(pkcs7).map_err(|e| anyhow!("CAB PKCS#7: {e}"))?;
    let encap = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("CAB PKCS#7: SignedData missing encapsulated content"))?;
    let indirect = encap
        .decode_as::<crate::pkcs7::SpcIndirectDataContent>()
        .map_err(|e| anyhow!("CAB PKCS#7: SpcIndirectDataContent: {e}"))?;
    let oid_str = indirect.message_digest.digest_algorithm.oid.to_string();
    let kind = match oid_str.as_str() {
        "1.3.14.3.2.26" => PeAuthenticodeHashKind::Sha1,
        "2.16.840.1.101.3.4.2.1" => PeAuthenticodeHashKind::Sha256,
        "2.16.840.1.101.3.4.2.2" => PeAuthenticodeHashKind::Sha384,
        "2.16.840.1.101.3.4.2.3" => PeAuthenticodeHashKind::Sha512,
        other => {
            return Err(anyhow!(
                "CAB PKCS#7: unsupported Authenticode digest algorithm OID {other}"
            ));
        }
    };
    let embedded_digest = indirect.message_digest.digest.as_bytes();
    if embedded_digest.len() != kind.digest_output_len() {
        return Err(anyhow!(
            "CAB PKCS#7: digest length {} does not match algorithm {:?} ({} bytes)",
            embedded_digest.len(),
            kind,
            kind.digest_output_len()
        ));
    }
    let cab_digest = compute_cab_authenticode_digest(data, &ctx, kind)?;
    if cab_digest.as_slice() != embedded_digest {
        return Err(anyhow!(
            "CAB Authenticode digest mismatch before trust checks (Rust SIP vs PKCS#7 indirect digest)"
        ));
    }
    crate::cab_digest::verify_cab_signature_offset_digest(pkcs7, ctx.sigpos, kind)?;

    let mut report = TrustVerifyPeReport::new(&anchors);
    verify_pkcs7_entry(
        pkcs7,
        0,
        cab_digest.as_slice(),
        Pkcs7DigestBinding::AuthenticodeIndirect,
        &anchors,
        &anchor_certs,
        opts,
        &mut report,
    )?;
    Ok(report)
}
