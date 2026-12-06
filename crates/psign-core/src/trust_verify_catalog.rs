//! Catalog `.cat` Authenticode trust (CMS digest consistency + PKCS#7 chain).

use crate::catalog_digest;
use crate::trust_pkcs7::Pkcs7DigestBinding;
use crate::trust_verify_pe::{
    TrustVerifyPeOptions, TrustVerifyPeReport, trust_material_for, verify_pkcs7_entry,
};
use anyhow::Result;

pub fn trust_verify_catalog_bytes(
    data: &[u8],
    opts: &TrustVerifyPeOptions,
) -> Result<TrustVerifyPeReport> {
    let normalized = crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode(data);
    let slice = normalized.as_ref();
    catalog_digest::verify_catalog_digest_consistency_bytes(slice)?;

    let (anchors, anchor_certs) = trust_material_for(opts)?;
    let digest = catalog_digest::catalog_econtent_digest(slice)?;

    let mut report = TrustVerifyPeReport::new(&anchors);
    verify_pkcs7_entry(
        slice,
        0,
        digest.as_slice(),
        Pkcs7DigestBinding::Pkcs9MessageDigest,
        &anchors,
        &anchor_certs,
        opts,
        &mut report,
    )?;
    Ok(report)
}
