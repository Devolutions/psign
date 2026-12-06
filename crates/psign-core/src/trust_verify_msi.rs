//! Windows Installer Authenticode trust (MSI/MSP digest + PKCS#7 chain).

use crate::msi_digest::{compute_msi_authenticode_digest, msi_digital_signature_pkcs7_der};
use crate::trust_pkcs7::Pkcs7DigestBinding;
use crate::trust_verify_pe::{
    TrustVerifyPeOptions, TrustVerifyPeReport, trust_material_for, verify_pkcs7_entry,
};
use anyhow::{Result, anyhow};

pub fn trust_verify_msi_bytes(
    data: &[u8],
    opts: &TrustVerifyPeOptions,
) -> Result<TrustVerifyPeReport> {
    let (anchors, anchor_certs) = trust_material_for(opts)?;
    let pkcs7 = msi_digital_signature_pkcs7_der(data)?;

    let (kind, embedded_digest) = crate::pkcs7::spc_indirect_digest_and_kind(&pkcs7)
        .map_err(|e| anyhow!("MSI PKCS#7: {e}"))?;
    let msi_digest = compute_msi_authenticode_digest(data, kind)?;
    if msi_digest.as_slice() != embedded_digest.as_slice() {
        return Err(anyhow!(
            "MSI Authenticode digest mismatch before trust checks (Rust SIP vs PKCS#7 indirect digest)"
        ));
    }
    crate::msi_digest::verify_msi_digest_consistency_bytes(data)?;

    let mut report = TrustVerifyPeReport::new(&anchors);
    verify_pkcs7_entry(
        &pkcs7,
        0,
        msi_digest.as_slice(),
        Pkcs7DigestBinding::AuthenticodeIndirect,
        &anchors,
        &anchor_certs,
        opts,
        &mut report,
    )?;
    Ok(report)
}
