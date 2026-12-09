//! Simple issuer walk for PKCS#7 embedded + anchor pools (RFC 5280 subset delegated to picky).

use crate::anchor::{AnchorStore, cert_sha1_thumbprint};
use anyhow::{Result, anyhow};
use picky::x509::certificate::Cert;
use std::collections::HashSet;

fn select_issuer_candidate<'a>(current: &Cert, pool: &'a [Cert]) -> Option<&'a Cert> {
    let issuer_dn = current.issuer_name();
    let current_thumb = cert_sha1_thumbprint(current).ok();
    let candidates: Vec<&'a Cert> = pool
        .iter()
        .filter(|c| {
            c.subject_name() == issuer_dn
                && current_thumb
                    .as_ref()
                    .is_none_or(|ct| cert_sha1_thumbprint(c).ok().as_ref() != Some(ct))
        })
        .collect();
    if candidates.len() <= 1 {
        return candidates.into_iter().next();
    }
    // Prefer a candidate whose SubjectKeyIdentifier matches current's AuthorityKeyIdentifier.
    let aki_matched: Vec<&'a Cert> = candidates
        .iter()
        .copied()
        .filter(|c| c.is_parent_of(current).is_ok())
        .collect();
    let shortlist = if aki_matched.is_empty() {
        &candidates
    } else {
        &aki_matched
    };
    if shortlist.len() == 1 {
        return Some(shortlist[0]);
    }
    // Disambiguate same-DN CAs (e.g., RSA + ML-DSA CA rotation) by verifying the signature.
    shortlist
        .iter()
        .copied()
        .find(|c| verify_cert_signature(current, c).is_ok())
        .or_else(|| shortlist.first().copied())
}

/// Follow `leaf.issuer_name` through `pool` until a self-signed certificate is reached.
///
/// Returns certificates **from the leaf's immediate issuer toward the terminal self-signed root**
/// (same order picky [`Cert::verifier`](picky::x509::certificate::Cert::verifier) expects).
///
/// If `anchors` is provided and an intermediate cert's SHA-1 thumbprint is already in the
/// anchor store, chain building terminates at that cert even if its issuer isn't available.
/// This enables "trust at boundary" semantics required for AuthRoot CTL-only verification
/// (where only thumbprints are available, not full root certificate DER).
pub fn issuer_chain_excluding_leaf<'a>(
    leaf: &'a Cert,
    pool: &'a [Cert],
    anchors: Option<&AnchorStore>,
) -> Result<Vec<&'a Cert>> {
    if leaf.subject_name() == leaf.issuer_name() {
        return Ok(Vec::new());
    }

    let mut out: Vec<&'a Cert> = Vec::new();
    let mut visited = HashSet::new();
    if let Ok(thumb) = cert_sha1_thumbprint(leaf) {
        visited.insert(thumb);
    }
    let mut current = leaf;
    let mut steps = 0usize;

    loop {
        let issuer_dn = current.issuer_name();
        let parent = select_issuer_candidate(current, pool);

        let parent = match parent {
            Some(p) => p,
            None => {
                // Check if the last cert we added has its thumbprint in the anchor store.
                // This handles the case where the root cert isn't in the pool but we have
                // enough chain certs to reach a trust boundary.
                if let Some(store) = anchors
                    && let Some(&last) = out.last()
                    && let Ok(thumb) = cert_sha1_thumbprint(last)
                    && store.contains_thumbprint(&thumb)
                {
                    break;
                }
                return Err(anyhow!(
                    "could not resolve issuer certificate for subject {:?}",
                    issuer_dn
                ));
            }
        };

        if let Ok(thumb) = cert_sha1_thumbprint(parent)
            && !visited.insert(thumb)
        {
            return Err(anyhow!("certificate chain too long (possible loop)"));
        }

        out.push(parent);
        steps += 1;
        if steps > 32 {
            return Err(anyhow!("certificate chain too long (possible loop)"));
        }

        if parent.subject_name() == parent.issuer_name() {
            break;
        }

        // Check if the parent we just added is already in the anchor store
        if let Some(store) = anchors
            && let Ok(thumb) = cert_sha1_thumbprint(parent)
            && store.contains_thumbprint(&thumb)
        {
            break;
        }

        current = parent;
    }

    Ok(out)
}

/// Follow `leaf.issuer_name` through `pool`, fetching missing issuers through explicit online
/// options when enabled. Returned certificates are owned so fetched intermediates can live for
/// the duration of the caller's verification step without mutating global state.
///
/// If `anchors` is provided and an intermediate cert's SHA-1 thumbprint is already in the
/// anchor store, chain building terminates at that cert (trust at boundary).
pub fn issuer_chain_excluding_leaf_online(
    leaf: &Cert,
    pool: &mut Vec<Cert>,
    online: &crate::policy::OnlineTrustOptions,
    anchors: Option<&AnchorStore>,
) -> Result<Vec<Cert>> {
    if leaf.subject_name() == leaf.issuer_name() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut visited = HashSet::new();
    if let Ok(thumb) = cert_sha1_thumbprint(leaf) {
        visited.insert(thumb);
    }
    let mut pool_thumbs: HashSet<[u8; 20]> = pool
        .iter()
        .filter_map(|c| cert_sha1_thumbprint(c).ok())
        .collect();
    let mut current = leaf.clone();
    let mut steps = 0usize;

    loop {
        let issuer_dn = current.issuer_name();
        if let Some(parent) = select_issuer_candidate(&current, pool).cloned() {
            if let Ok(thumb) = cert_sha1_thumbprint(&parent)
                && !visited.insert(thumb)
            {
                return Err(anyhow!("certificate chain too long (possible loop)"));
            }
            steps += 1;
            if steps > 32 {
                return Err(anyhow!("certificate chain too long (possible loop)"));
            }
            let done = parent.subject_name() == parent.issuer_name();
            out.push(parent.clone());

            // Check if the parent is already trusted (trust at boundary)
            if let Some(store) = anchors
                && let Ok(thumb) = cert_sha1_thumbprint(&parent)
                && store.contains_thumbprint(&thumb)
            {
                break;
            }

            if done {
                break;
            }
            current = parent;
            continue;
        }

        // Try AIA fetch before declaring failure
        let fetched = crate::online::issuer_candidates_from_aia(&current, online)?;
        let mut added_matching = false;
        for cert in fetched {
            let is_match = cert.subject_name() == issuer_dn;
            let is_new = cert_sha1_thumbprint(&cert)
                .map(|t| pool_thumbs.insert(t))
                .unwrap_or(true);
            if is_new {
                if is_match {
                    added_matching = true;
                }
                pool.push(cert);
            }
        }
        if !added_matching {
            // Check if the last cert we added has its thumbprint in the anchor store
            if let Some(store) = anchors
                && let Some(last) = out.last()
                && let Ok(thumb) = cert_sha1_thumbprint(last)
                && store.contains_thumbprint(&thumb)
            {
                break;
            }
            return Err(anyhow!(
                "could not resolve issuer certificate for subject {:?}",
                issuer_dn
            ));
        }
    }

    Ok(out)
}

/// Build `leaf`'s chain from `pool` plus the anchor certificates (fetching issuers through AIA when
/// enabled), require it to end in `anchors`, apply the revocation policy, and verify every
/// certificate signature and validity period at `instant`. Returns the terminal root.
///
/// For signatures that are not CMS (VSIX XMLDSig), where picky's Authenticode verifier does not
/// apply.
pub fn verify_certificate_chain_to_anchors(
    leaf: &Cert,
    pool: Vec<Cert>,
    anchors: &AnchorStore,
    anchor_certs: &[Cert],
    online: &crate::policy::OnlineTrustOptions,
    instant: &picky::x509::date::UtcDate,
    verbose_chain: bool,
) -> Result<Cert> {
    let mut merged = merge_unique_certs(anchor_certs.to_vec(), pool)?;
    let chain = issuer_chain_excluding_leaf_online(leaf, &mut merged, online, Some(anchors))?;
    let root = terminal_root_cert_owned(leaf, &chain).clone();
    let root_thumb = cert_sha1_thumbprint(&root)?;
    if verbose_chain {
        eprintln!("trust-verify: leaf subject: {}", leaf.subject_name());
        for (i, c) in chain.iter().enumerate() {
            eprintln!("trust-verify:   chain[{i}] subject: {}", c.subject_name());
        }
    }
    if !anchors.contains_thumbprint(&root_thumb) {
        return Err(anyhow!(
            "terminal root certificate is not in the anchor store (SHA-1 thumbprint {:02x}{:02x}…)",
            root_thumb[0],
            root_thumb[1]
        ));
    }
    crate::online::check_revocation_chain(leaf, &chain, online)?;
    if leaf.subject_name() == leaf.issuer_name() && chain.is_empty() {
        verify_self_issued_anchor_at(leaf, instant)
            .map_err(|e| anyhow!("certificate chain verification: {e}"))?;
        return Ok(root);
    }
    let chain_refs: Vec<&Cert> = chain.iter().collect();
    verify_cert_chain_at(leaf, &chain_refs, instant)
        .map_err(|e| anyhow!("certificate chain verification: {e}"))?;
    Ok(root)
}

/// Whether `cert` is signed with pure or composite ML-DSA (its `signatureAlgorithm` is an
/// `id-ml-dsa-*` or RFC 10073 `id-MLDSA*-*` OID), which psign verifies itself instead of picky.
pub fn cert_is_ml_dsa_signed(cert: &Cert) -> bool {
    let oid: String = cert.signature_algorithm().oid().clone().into();
    crate::ml_dsa::MlDsaParameterSet::from_oid_str(&oid).is_some()
        || crate::composite_ml_dsa::CompositeMlDsaAlgorithm::from_oid_str(&oid).is_some()
}

/// Verify `leaf` against its issuer `chain` (leaf's issuer first, root last) at `instant`: validity
/// periods, issuer `cA` basic constraints / path length, issuer name and key-identifier linkage, and
/// every certificate signature.
///
/// Equivalent to picky's `leaf.verifier().chain(chain).exact_date(instant).verify()` — which is used
/// unchanged when no certificate is ML-DSA-signed — with ML-DSA-44/65/87 (RFC 9881) and composite
/// ML-DSA (RFC 10073) certificate signatures verified through [`crate::ml_dsa`] and
/// [`crate::composite_ml_dsa`] since picky has no ML-DSA verifier.
fn check_cert_sig_alg_matches_tbs(cert: &Cert) -> Result<()> {
    use der::Decode as _;
    let cert_der = cert
        .to_der()
        .map_err(|e| anyhow!("encode certificate {}: {e}", cert.subject_name()))?;
    let cert_x509 = x509_cert::Certificate::from_der(&cert_der)
        .map_err(|e| anyhow!("decode certificate {}: {e}", cert.subject_name()))?;
    if cert_x509.signature_algorithm != cert_x509.tbs_certificate.signature {
        return Err(anyhow!(
            "certificate {} signatureAlgorithm does not match tbsCertificate.signature",
            cert.subject_name()
        ));
    }
    Ok(())
}

pub fn verify_cert_chain_at(
    leaf: &Cert,
    chain: &[&Cert],
    instant: &picky::x509::date::UtcDate,
) -> Result<()> {
    check_cert_sig_alg_matches_tbs(leaf)?;
    for cert in chain {
        check_cert_sig_alg_matches_tbs(cert)?;
    }
    let any_ml_dsa =
        cert_is_ml_dsa_signed(leaf) || chain.iter().any(|cert| cert_is_ml_dsa_signed(cert));
    if !any_ml_dsa {
        return leaf
            .verifier()
            .chain(chain.iter().copied())
            .exact_date(instant)
            .verify()
            .map_err(|e| anyhow!("{e}"));
    }

    check_cert_validity_at(leaf, instant)?;
    if chain.is_empty() {
        if leaf.subject_name() == leaf.issuer_name() {
            return verify_cert_signature(leaf, leaf);
        }
        return Err(anyhow!(
            "certificate chain is empty for non-self-issued certificate {}",
            leaf.subject_name()
        ));
    }
    let mut current = leaf;
    // RFC 5280 §6.1.4(l): only non-self-issued intermediate CAs count toward pathLenConstraint.
    let mut non_self_issued_intermediates = 0usize;
    for parent in chain.iter().copied() {
        let constraints = parent
            .basic_constraints()
            .ok()
            .map(|bc| (bc.ca(), bc.pathlen()));
        match constraints.unwrap_or((None, None)) {
            (None | Some(false), _) => {
                return Err(anyhow!(
                    "issuer {} is not a CA (basicConstraints cA not asserted)",
                    parent.subject_name()
                ));
            }
            (_, Some(pathlen)) if usize::from(pathlen) < non_self_issued_intermediates => {
                return Err(anyhow!(
                    "certificate chain exceeds path length constraint {pathlen} of {}",
                    parent.subject_name()
                ));
            }
            _ => {}
        }
        check_ca_key_cert_sign(parent)?;
        check_cert_validity_at(parent, instant)?;
        parent.is_parent_of(current).map_err(|e| anyhow!("{e}"))?;
        verify_cert_signature(current, parent)?;
        if parent.subject_name() != parent.issuer_name() {
            non_self_issued_intermediates += 1;
        }
        current = parent;
    }
    Ok(())
}

fn check_ca_key_cert_sign(parent: &Cert) -> Result<()> {
    const KEY_USAGE_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15");
    use der::Decode as _;
    let der = parent
        .to_der()
        .map_err(|e| anyhow!("encode CA certificate {}: {e}", parent.subject_name()))?;
    let x509 = x509_cert::Certificate::from_der(&der)
        .map_err(|e| anyhow!("decode CA certificate {}: {e}", parent.subject_name()))?;
    let Some(exts) = &x509.tbs_certificate.extensions else {
        return Ok(());
    };
    for ext in exts.iter().filter(|e| e.extn_id == KEY_USAGE_OID) {
        let ku = x509_cert::ext::pkix::KeyUsage::from_der(ext.extn_value.as_bytes())
            .map_err(|e| anyhow!("CA {} keyUsage extension: {e}", parent.subject_name()))?;
        if !ku.0.contains(x509_cert::ext::pkix::KeyUsages::KeyCertSign) {
            return Err(anyhow!(
                "issuer {} keyUsage does not assert keyCertSign",
                parent.subject_name()
            ));
        }
    }
    Ok(())
}

/// Verify a self-issued certificate that is itself the trust anchor: its validity period at `instant`
/// and its self-signature (pure and composite ML-DSA through psign, other algorithms through picky).
pub fn verify_self_issued_anchor_at(
    cert: &Cert,
    instant: &picky::x509::date::UtcDate,
) -> Result<()> {
    check_cert_validity_at(cert, instant)?;
    verify_cert_signature(cert, cert)
}

fn check_cert_validity_at(cert: &Cert, instant: &picky::x509::date::UtcDate) -> Result<()> {
    let not_before = cert.valid_not_before();
    let not_after = cert.valid_not_after();
    if not_before.gt(instant) {
        return Err(anyhow!(
            "certificate {} is not yet valid (notBefore {not_before}, verification time {instant})",
            cert.subject_name()
        ));
    }
    if not_after.lt(instant) {
        return Err(anyhow!(
            "certificate {} expired (notAfter {not_after}, verification time {instant})",
            cert.subject_name()
        ));
    }
    Ok(())
}

/// Verify `cert`'s signature with `issuer`'s public key (pure ML-DSA through [`crate::ml_dsa`],
/// composite ML-DSA through [`crate::composite_ml_dsa`], other algorithms through picky).
pub fn verify_cert_signature(cert: &Cert, issuer: &Cert) -> Result<()> {
    use der::Decode as _;
    let cert_der = cert
        .to_der()
        .map_err(|e| anyhow!("encode certificate {}: {e}", cert.subject_name()))?;
    let parts = crate::ml_dsa::split_signed_structure(&cert_der)?;
    let cert_x509 = x509_cert::Certificate::from_der(&cert_der)
        .map_err(|e| anyhow!("decode certificate {}: {e}", cert.subject_name()))?;
    if cert_x509.signature_algorithm != cert_x509.tbs_certificate.signature {
        return Err(anyhow!(
            "certificate {} signatureAlgorithm does not match tbsCertificate.signature",
            cert.subject_name()
        ));
    }
    if crate::composite_ml_dsa::is_pq_signature_oid(&parts.signature_algorithm.oid) {
        let issuer_der = issuer
            .to_der()
            .map_err(|e| anyhow!("encode issuer certificate {}: {e}", issuer.subject_name()))?;
        let issuer_x509 = x509_cert::Certificate::from_der(&issuer_der)
            .map_err(|e| anyhow!("decode issuer certificate {}: {e}", issuer.subject_name()))?;
        return crate::composite_ml_dsa::verify_pq_with_spki(
            &issuer_x509.tbs_certificate.subject_public_key_info,
            &parts.signature_algorithm,
            parts.tbs,
            parts.signature,
        )
        .map_err(|e| anyhow!("certificate {} signature: {e}", cert.subject_name()));
    }
    let algorithm =
        picky::signature::SignatureAlgorithm::from_algorithm_identifier(cert.signature_algorithm())
            .map_err(|e| {
                anyhow!(
                    "certificate {} signature algorithm: {e}",
                    cert.subject_name()
                )
            })?;
    algorithm
        .verify(issuer.public_key(), parts.tbs, parts.signature)
        .map_err(|e| anyhow!("certificate {} signature: {e}", cert.subject_name()))
}

pub fn terminal_root_cert<'a>(leaf: &'a Cert, chain: &'a [&'a Cert]) -> &'a Cert {
    if leaf.subject_name() == leaf.issuer_name() {
        leaf
    } else {
        chain.last().copied().expect("non-empty issuer chain")
    }
}

pub fn terminal_root_cert_owned<'a>(leaf: &'a Cert, chain: &'a [Cert]) -> &'a Cert {
    if leaf.subject_name() == leaf.issuer_name() {
        leaf
    } else {
        chain.last().expect("non-empty issuer chain")
    }
}

/// Merge certificate bags and drop duplicates by SHA-1 thumbprint (Windows-style cert hash).
pub fn merge_unique_certs(
    primary: Vec<Cert>,
    extra: impl IntoIterator<Item = Cert>,
) -> Result<Vec<Cert>> {
    use crate::anchor::cert_sha1_thumbprint;
    use std::collections::HashSet;

    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for c in primary.into_iter().chain(extra) {
        let thumb = cert_sha1_thumbprint(&c)?;
        if seen.insert(thumb) {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anchor::cert_sha1_thumbprint;
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
        IsCa, KeyPair, KeyUsagePurpose,
    };

    fn synthetic_ca_and_leaf() -> (Cert, Cert) {
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Trust Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = ca_params.self_signed(&ca_key).expect("self-signed ca");

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params = CertificateParams::new(vec!["leaf.trust.test".into()]).expect("san");
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        let leaf = leaf_params
            .signed_by(&leaf_key, &ca, &ca_key)
            .expect("issued leaf");

        let ca_der = ca.der().to_vec();
        let leaf_der = leaf.der().to_vec();

        (
            Cert::from_der(&ca_der).expect("picky ca"),
            Cert::from_der(&leaf_der).expect("picky leaf"),
        )
    }

    #[test]
    fn issuer_chain_single_ca() {
        let (ca, leaf) = synthetic_ca_and_leaf();
        let pool = vec![ca.clone(), leaf.clone()];
        let chain = issuer_chain_excluding_leaf(&leaf, &pool, None).expect("chain");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].subject_name(), ca.subject_name());
    }

    #[test]
    fn non_self_signed_leaf_anchor_does_not_terminate_chain() {
        let (ca, leaf) = synthetic_ca_and_leaf();
        let mut anchors = AnchorStore::empty();
        anchors
            .merge_cert_thumbprints(std::slice::from_ref(&leaf))
            .expect("anchors");

        let pool = vec![ca.clone(), leaf.clone()];
        let chain = issuer_chain_excluding_leaf(&leaf, &pool, Some(&anchors)).expect("chain");
        assert_eq!(chain.len(), 1);
        assert_eq!(chain[0].subject_name(), ca.subject_name());
    }

    #[test]
    fn merge_unique_drops_duplicate_thumbprints() {
        let (_, leaf) = synthetic_ca_and_leaf();
        let thumb = cert_sha1_thumbprint(&leaf).expect("thumb");
        let merged = merge_unique_certs(vec![leaf.clone()], [leaf.clone()]).expect("merge");
        assert_eq!(merged.len(), 1);
        assert_eq!(cert_sha1_thumbprint(&merged[0]).expect("t"), thumb);
    }
}
