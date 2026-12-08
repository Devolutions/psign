//! Explicit online certificate retrieval for portable trust verification.

use crate::policy::{OnlineTrustOptions, RevocationMode};
use anyhow::{Context, Result, anyhow};
use der::{Decode, Encode, SliceReader};
use digest::Digest;
use picky::x509::certificate::Cert;
use picky::x509::date::UtcDate;
use rsa::pkcs1v15::{Signature as RsaPkcs1v15Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use sha2::{Sha256, Sha384, Sha512};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use x509_cert::Certificate;
use x509_cert::time::Time;

const AIA_OID: &str = "1.3.6.1.5.5.7.1.1";
const CRL_DISTRIBUTION_POINTS_OID: &str = "2.5.29.31";
const CA_ISSUERS_OID_DER: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02];
const OCSP_OID_DER: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
const OCSP_BASIC_OID_DER: &[u8] = &[
    0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
];
const SHA1_ALGORITHM_IDENTIFIER_DER: &[u8] = &[
    0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
];
#[cfg(test)]
const SHA256_WITH_RSA_ENCRYPTION_DER: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
/// `1.2.840.113549.1.1` (PKCS #1) OID content octets without the final arc.
const PKCS1_OID_PREFIX: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01];

/// RSASSA-PKCS1-v1_5 digests accepted for CRL and OCSP response signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RsaPkcs1v15Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl RsaPkcs1v15Hash {
    /// Map a DER `AlgorithmIdentifier` to `sha{256,384,512}WithRSAEncryption`.
    ///
    /// RFC 4055 §5 requires NULL parameters but also requires accepting them absent.
    fn from_algorithm_identifier_tlv(tlv: &[u8]) -> Option<Self> {
        let body = expect_tlv(tlv, 0x30).ok()?;
        let mut pos = 0usize;
        let oid = expect_tlv(read_tlv(body, &mut pos).ok()?, 0x06).ok()?;
        if pos != body.len() && body[pos..] != [0x05, 0x00] {
            return None;
        }
        match oid.strip_prefix(PKCS1_OID_PREFIX)? {
            [0x0b] => Some(Self::Sha256),
            [0x0c] => Some(Self::Sha384),
            [0x0d] => Some(Self::Sha512),
            _ => None,
        }
    }
}

/// Signature algorithms accepted for CRL and OCSP response signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OnlineSignatureAlgorithm {
    /// `sha{256,384,512}WithRSAEncryption`.
    RsaPkcs1v15(RsaPkcs1v15Hash),
    /// Pure ML-DSA (RFC 9881), as produced by ML-DSA certification authorities and OCSP responders.
    MlDsa(crate::ml_dsa::MlDsaParameterSet),
    /// Composite ML-DSA (RFC 10073).
    CompositeMlDsa(crate::composite_ml_dsa::CompositeMlDsaAlgorithm),
}

impl OnlineSignatureAlgorithm {
    fn from_algorithm_identifier_tlv(tlv: &[u8]) -> Option<Self> {
        if let Some(hash) = RsaPkcs1v15Hash::from_algorithm_identifier_tlv(tlv) {
            return Some(Self::RsaPkcs1v15(hash));
        }
        let alg = x509_cert::spki::AlgorithmIdentifierOwned::from_der(tlv).ok()?;
        if let Some(composite) = crate::composite_ml_dsa::algorithm_of(&alg).ok().flatten() {
            return Some(Self::CompositeMlDsa(composite));
        }
        crate::ml_dsa::algorithm_parameter_set(&alg)
            .ok()
            .flatten()
            .map(Self::MlDsa)
    }
}

pub fn issuer_candidates_from_aia(cert: &Cert, options: &OnlineTrustOptions) -> Result<Vec<Cert>> {
    if !options.enable_aia && options.aia_url_override.is_none() {
        return Ok(Vec::new());
    }

    let mut urls = Vec::new();
    if let Some(url) = &options.aia_url_override {
        urls.push(url.clone());
    }
    if options.enable_aia {
        urls.extend(aia_ca_issuers_urls(cert)?);
    }

    let mut out = Vec::new();
    for url in urls {
        let bytes = http_get_limited(&url, options)
            .with_context(|| format!("fetch AIA issuer certificate from {url}"))?;
        out.push(parse_cert_bytes(&bytes).with_context(|| format!("parse AIA issuer {url}"))?);
    }
    Ok(out)
}

pub fn aia_ca_issuers_urls(cert: &Cert) -> Result<Vec<String>> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert =
        Certificate::from_der(&der).map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    let Some(exts) = cert.tbs_certificate.extensions else {
        return Ok(Vec::new());
    };

    let mut urls = Vec::new();
    for ext in exts.iter().filter(|e| e.extn_id.to_string() == AIA_OID) {
        urls.extend(parse_aia_ca_issuers(ext.extn_value.as_bytes())?);
    }
    Ok(urls)
}

fn parse_cert_bytes(raw: &[u8]) -> Result<Cert> {
    crate::anchor::parse_cert_bytes(raw)
}

pub fn check_revocation_chain(
    leaf: &Cert,
    chain: &[Cert],
    options: &OnlineTrustOptions,
) -> Result<()> {
    if options.revocation_mode == RevocationMode::Off {
        return Ok(());
    }

    let mut subjects = Vec::with_capacity(chain.len() + 1);
    subjects.push(leaf.clone());
    subjects.extend(chain.iter().cloned());

    for (idx, cert) in subjects.iter().enumerate() {
        let Some(issuer) = subjects.get(idx + 1) else {
            break;
        };
        match check_one_cert_ocsp(cert, issuer, options) {
            Ok(OcspCheckOutcome::Good) => continue,
            Ok(OcspCheckOutcome::NotConfigured) => {}
            Ok(OcspCheckOutcome::Unknown)
                if options.revocation_mode == RevocationMode::BestEffort => {}
            Ok(OcspCheckOutcome::Unknown) => return Err(anyhow!("OCSP status is unknown")),
            Ok(OcspCheckOutcome::Revoked) => return Err(anyhow!("OCSP status is revoked")),
            Err(_) if options.revocation_mode == RevocationMode::BestEffort => {}
            Err(e) => return Err(e),
        }
        match check_one_cert_crl(cert, issuer, options) {
            Ok(()) => {}
            Err(e) if options.revocation_mode == RevocationMode::BestEffort => {
                if e.to_string().contains("revoked") {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OcspCheckOutcome {
    NotConfigured,
    Good,
    Revoked,
    Unknown,
}

fn check_one_cert_ocsp(
    cert: &Cert,
    issuer: &Cert,
    options: &OnlineTrustOptions,
) -> Result<OcspCheckOutcome> {
    if !options.enable_ocsp && options.ocsp_url_override.is_none() {
        return Ok(OcspCheckOutcome::NotConfigured);
    }
    let url = options
        .ocsp_url_override
        .clone()
        .or_else(|| ocsp_urls(cert).ok()?.into_iter().next())
        .ok_or_else(|| {
            anyhow!("OCSP checking requires --ocsp-url-override or a certificate AIA OCSP HTTP URL")
        })?;
    let request = build_ocsp_request_der(cert, issuer)?;
    let response = http_post_limited(
        &url,
        "application/ocsp-request",
        "application/ocsp-response",
        &request,
        options,
    )
    .with_context(|| format!("POST OCSP request to {url}"))?;
    let parsed = parse_ocsp_response_der(&response)
        .with_context(|| format!("parse OCSP response from {url}"))?;
    verify_online_signature(
        parsed.signature_hash,
        &parsed.tbs_response_data_tlv,
        &parsed.signature,
        issuer,
        "OCSP",
    )?;
    let cert_id = build_ocsp_cert_id_der(cert, issuer)?;
    let entry = ocsp_response_for_cert_id(&parsed, &cert_id)?;
    ensure_time_window_fresh(
        "OCSP SingleResponse",
        &entry.this_update,
        Some(&entry.next_update),
    )?;
    Ok(entry.status)
}

fn ocsp_response_for_cert_id<'a>(
    parsed: &'a ParsedOcspResponse,
    cert_id_tlv: &[u8],
) -> Result<&'a ParsedOcspSingleResponse> {
    let mut matched: Option<&'a ParsedOcspSingleResponse> = None;
    for entry in &parsed.responses {
        if entry.cert_id_tlv == cert_id_tlv {
            if matched.is_some() {
                return Err(anyhow!(
                    "OCSP response contains duplicate entries for the requested certificate ID"
                ));
            }
            matched = Some(entry);
        }
    }
    matched.ok_or_else(|| anyhow!("OCSP response does not contain the requested certificate ID"))
}

fn check_crl_issuer_key_usage(issuer: &Cert) -> Result<()> {
    const KEY_USAGE_OID: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.29.15");
    let der = issuer
        .to_der()
        .map_err(|e| anyhow!("CRL issuer certificate DER encode failed: {e}"))?;
    let x509 = Certificate::from_der(&der)
        .map_err(|e| anyhow!("CRL issuer certificate DER parse failed: {e}"))?;
    let Some(exts) = &x509.tbs_certificate.extensions else {
        return Ok(());
    };
    for ext in exts.iter().filter(|e| e.extn_id == KEY_USAGE_OID) {
        let ku = x509_cert::ext::pkix::KeyUsage::from_der(ext.extn_value.as_bytes())
            .map_err(|e| anyhow!("CRL issuer keyUsage extension: {e}"))?;
        if !ku.0.contains(x509_cert::ext::pkix::KeyUsages::CRLSign) {
            return Err(anyhow!(
                "CRL issuer {} keyUsage does not assert cRLSign",
                issuer.subject_name()
            ));
        }
    }
    Ok(())
}

fn check_one_cert_crl(cert: &Cert, issuer: &Cert, options: &OnlineTrustOptions) -> Result<()> {
    let url = options
        .crl_url_override
        .clone()
        .or_else(|| crl_distribution_point_urls(cert).ok()?.into_iter().next())
        .ok_or_else(|| anyhow!("revocation checking requires --crl-url-override or a certificate CRL distribution point HTTP URL"))?;
    let crl_bytes =
        http_get_limited(&url, options).with_context(|| format!("fetch CRL from {url}"))?;
    let crl =
        parse_certificate_list_der(&crl_bytes).with_context(|| format!("parse CRL from {url}"))?;
    let issuer_subject = cert_subject_tlv(issuer)?;
    if crl.issuer_tlv != issuer_subject {
        return Err(anyhow!(
            "CRL issuer does not match certificate issuer for {url}"
        ));
    }
    check_crl_issuer_key_usage(issuer)?;
    verify_crl_signature(&crl, issuer)?;
    ensure_time_window_fresh("CRL", &crl.this_update, Some(&crl.next_update))?;
    let cert_serial = cert_serial_tlv(cert)?;
    if crl
        .revoked_serial_tlvs
        .iter()
        .any(|s| serial_tlv_matches(s, &cert_serial))
    {
        return Err(anyhow!("certificate is revoked by CRL {url}"));
    }
    Ok(())
}

fn cert_subject_tlv(cert: &Cert) -> Result<Vec<u8>> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert =
        Certificate::from_der(&der).map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    cert.tbs_certificate
        .subject
        .to_der()
        .map_err(|e| anyhow!("certificate subject DER encode failed: {e}"))
}

fn serial_tlv_matches(a: &[u8], b: &[u8]) -> bool {
    if a == b {
        return true;
    }
    let (Ok(va), Ok(vb)) = (expect_tlv(a, 0x02), expect_tlv(b, 0x02)) else {
        return false;
    };
    fn strip(v: &[u8]) -> &[u8] {
        if v.first().copied().is_some_and(|b| b & 0x80 != 0) {
            // Negative integer: do not strip leading bytes.
            return v;
        }
        let mut s = v;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    }
    strip(va) == strip(vb)
}

pub fn crl_distribution_point_urls(cert: &Cert) -> Result<Vec<String>> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert =
        Certificate::from_der(&der).map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    let Some(exts) = cert.tbs_certificate.extensions else {
        return Ok(Vec::new());
    };

    let mut urls = Vec::new();
    for ext in exts
        .iter()
        .filter(|e| e.extn_id.to_string() == CRL_DISTRIBUTION_POINTS_OID)
    {
        urls.extend(parse_http_uri_general_names(ext.extn_value.as_bytes())?);
    }
    Ok(urls)
}

pub fn ocsp_urls(cert: &Cert) -> Result<Vec<String>> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert =
        Certificate::from_der(&der).map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    let Some(exts) = cert.tbs_certificate.extensions else {
        return Ok(Vec::new());
    };

    let mut urls = Vec::new();
    for ext in exts.iter().filter(|e| e.extn_id.to_string() == AIA_OID) {
        urls.extend(parse_aia_ocsp(ext.extn_value.as_bytes())?);
    }
    Ok(urls)
}

struct ParsedOcspResponse {
    tbs_response_data_tlv: Vec<u8>,
    signature_hash: OnlineSignatureAlgorithm,
    signature: Vec<u8>,
    responses: Vec<ParsedOcspSingleResponse>,
}

struct ParsedOcspSingleResponse {
    cert_id_tlv: Vec<u8>,
    status: OcspCheckOutcome,
    this_update: UtcDate,
    next_update: UtcDate,
}

fn parse_ocsp_response_der(input: &[u8]) -> Result<ParsedOcspResponse> {
    let outer = expect_tlv(input, 0x30).context("OCSPResponse")?;
    let mut pos = 0usize;
    let status = expect_tlv(read_tlv(outer, &mut pos)?, 0x0a).context("OCSPResponseStatus")?;
    if status != [0] {
        return Err(anyhow!("OCSP responder returned non-success status"));
    }
    let response_bytes = expect_tlv(read_tlv(outer, &mut pos)?, 0xa0).context("responseBytes")?;
    if pos != outer.len() {
        return Err(anyhow!("OCSPResponse has trailing fields"));
    }
    let rb = expect_tlv(response_bytes, 0x30).context("ResponseBytes")?;
    let mut rb_pos = 0usize;
    let response_type = read_tlv(rb, &mut rb_pos).context("ResponseBytes.responseType")?;
    if response_type != OCSP_BASIC_OID_DER {
        return Err(anyhow!("unsupported OCSP response type"));
    }
    let basic_octets = expect_tlv(
        read_tlv(rb, &mut rb_pos).context("ResponseBytes.response")?,
        0x04,
    )
    .context("ResponseBytes.response OCTET STRING")?;
    if rb_pos != rb.len() {
        return Err(anyhow!("ResponseBytes has trailing fields"));
    }
    parse_basic_ocsp_response_der(basic_octets)
}

fn parse_basic_ocsp_response_der(input: &[u8]) -> Result<ParsedOcspResponse> {
    let outer = expect_tlv(input, 0x30).context("BasicOCSPResponse")?;
    let mut pos = 0usize;
    let tbs_response_data_tlv = read_tlv(outer, &mut pos)
        .context("BasicOCSPResponse.tbsResponseData")?
        .to_vec();
    let sig_alg = read_tlv(outer, &mut pos).context("BasicOCSPResponse.signatureAlgorithm")?;
    let signature_hash = OnlineSignatureAlgorithm::from_algorithm_identifier_tlv(sig_alg)
        .ok_or_else(|| anyhow!("unsupported OCSP signature algorithm"))?;
    let signature_body = expect_tlv(
        read_tlv(outer, &mut pos).context("BasicOCSPResponse.signature")?,
        0x03,
    )
    .context("OCSP signature BIT STRING")?;
    if signature_body.first().copied() != Some(0) {
        return Err(anyhow!("OCSP signature BIT STRING has unused bits"));
    }
    if pos < outer.len() {
        let certs_tag = read_tlv(outer, &mut pos).context("BasicOCSPResponse.certs")?;
        let certs_inner = expect_tlv(certs_tag, 0xa0).context("BasicOCSPResponse.certs")?;
        expect_tlv(certs_inner, 0x30).context("BasicOCSPResponse.certs SEQUENCE")?;
        if pos != outer.len() {
            return Err(anyhow!("BasicOCSPResponse has trailing fields"));
        }
    }

    let tbs = expect_tlv(&tbs_response_data_tlv, 0x30).context("ResponseData")?;
    let mut tbs_pos = 0usize;
    if tbs.get(tbs_pos).copied() == Some(0xa0) {
        read_tlv(tbs, &mut tbs_pos).context("ResponseData.version")?;
    }
    let responder_id = read_tlv(tbs, &mut tbs_pos).context("ResponseData.responderID")?;
    if !matches!(responder_id.first().copied(), Some(0xa1 | 0xa2)) {
        return Err(anyhow!(
            "ResponseData.responderID must be byName [1] or byKey [2]"
        ));
    }
    let produced_at = read_tlv(tbs, &mut tbs_pos).context("ResponseData.producedAt")?;
    if produced_at.first().copied() != Some(0x18) {
        return Err(anyhow!("ResponseData.producedAt must be GeneralizedTime"));
    }
    let responses =
        expect_tlv(read_tlv(tbs, &mut tbs_pos)?, 0x30).context("ResponseData.responses")?;
    if tbs_pos < tbs.len() {
        let ext_tlv = read_tlv(tbs, &mut tbs_pos).context("ResponseData.responseExtensions")?;
        expect_tlv(ext_tlv, 0xa1).context("ResponseData.responseExtensions")?;
        if tbs_pos != tbs.len() {
            return Err(anyhow!("ResponseData has trailing fields"));
        }
    }
    let mut responses_pos = 0usize;
    let mut parsed_responses = Vec::new();
    while responses_pos < responses.len() {
        let single =
            expect_tlv(read_tlv(responses, &mut responses_pos)?, 0x30).context("SingleResponse")?;
        let mut single_pos = 0usize;
        let cert_id_tlv = read_tlv(single, &mut single_pos)
            .context("SingleResponse.certID")?
            .to_vec();
        expect_tlv(&cert_id_tlv, 0x30).context("CertID")?;
        let cert_status = read_tlv(single, &mut single_pos).context("SingleResponse.certStatus")?;
        let status = match cert_status.first().copied() {
            Some(0x80) => OcspCheckOutcome::Good,
            Some(0xa1) => OcspCheckOutcome::Revoked,
            Some(0x82) => OcspCheckOutcome::Unknown,
            Some(tag) => return Err(anyhow!("unsupported OCSP CertStatus tag 0x{tag:02x}")),
            None => return Err(anyhow!("missing OCSP CertStatus")),
        };
        let this_update = parse_der_time_tlv(
            read_tlv(single, &mut single_pos).context("SingleResponse.thisUpdate")?,
        )
        .context("SingleResponse.thisUpdate")?;
        let next_update_tlv = read_tlv(single, &mut single_pos)
            .context("SingleResponse.nextUpdate is required for revocation freshness")?;
        if next_update_tlv.first().copied() != Some(0xa0) {
            return Err(anyhow!("SingleResponse.nextUpdate is required"));
        }
        let next_update_inner =
            expect_tlv(next_update_tlv, 0xa0).context("SingleResponse.nextUpdate")?;
        let mut next_pos = 0usize;
        let next_update = parse_der_time_tlv(
            read_tlv(next_update_inner, &mut next_pos).context("nextUpdate time")?,
        )
        .context("SingleResponse.nextUpdate")?;
        if next_pos != next_update_inner.len() {
            return Err(anyhow!("SingleResponse.nextUpdate has trailing fields"));
        }
        if single_pos < single.len() {
            let ext_tlv =
                read_tlv(single, &mut single_pos).context("SingleResponse.singleExtensions")?;
            expect_tlv(ext_tlv, 0xa1).context("SingleResponse.singleExtensions")?;
            if single_pos != single.len() {
                return Err(anyhow!("SingleResponse has trailing fields"));
            }
        }
        parsed_responses.push(ParsedOcspSingleResponse {
            cert_id_tlv,
            status,
            this_update,
            next_update,
        });
    }

    Ok(ParsedOcspResponse {
        tbs_response_data_tlv,
        signature_hash,
        signature: signature_body[1..].to_vec(),
        responses: parsed_responses,
    })
}

struct ParsedCrl {
    tbs_tlv: Vec<u8>,
    issuer_tlv: Vec<u8>,
    signature_hash: OnlineSignatureAlgorithm,
    signature: Vec<u8>,
    this_update: UtcDate,
    next_update: UtcDate,
    revoked_serial_tlvs: Vec<Vec<u8>>,
}

fn parse_certificate_list_der(input: &[u8]) -> Result<ParsedCrl> {
    let outer = expect_tlv(input, 0x30).context("CertificateList")?;
    let mut pos = 0usize;
    let tbs_tlv = read_tlv(outer, &mut pos)
        .context("CertificateList.tbsCertList")?
        .to_vec();
    let signature_algorithm_tlv = read_tlv(outer, &mut pos)
        .context("CertificateList.signatureAlgorithm")?
        .to_vec();
    let signature_tlv = read_tlv(outer, &mut pos).context("CertificateList.signatureValue")?;
    if pos != outer.len() {
        return Err(anyhow!("CertificateList has trailing fields"));
    }
    let signature_hash =
        OnlineSignatureAlgorithm::from_algorithm_identifier_tlv(&signature_algorithm_tlv)
            .ok_or_else(|| anyhow!("unsupported CRL signature algorithm"))?;
    let signature_body = expect_tlv(signature_tlv, 0x03).context("CRL signature BIT STRING")?;
    if signature_body.first().copied() != Some(0) {
        return Err(anyhow!("CRL signature BIT STRING has unused bits"));
    }

    let tbs = expect_tlv(&tbs_tlv, 0x30).context("TBSCertList")?;
    let mut tbs_pos = 0usize;
    if tbs.get(tbs_pos).copied() == Some(0x02) {
        read_tlv(tbs, &mut tbs_pos).context("TBSCertList.version")?;
    }
    let tbs_signature_algorithm_tlv =
        read_tlv(tbs, &mut tbs_pos).context("TBSCertList.signature")?;
    if tbs_signature_algorithm_tlv != signature_algorithm_tlv.as_slice() {
        return Err(anyhow!(
            "CRL signatureAlgorithm does not match TBSCertList.signature"
        ));
    }
    let issuer_tlv = read_tlv(tbs, &mut tbs_pos)
        .context("TBSCertList.issuer")?
        .to_vec();
    let this_update =
        parse_der_time_tlv(read_tlv(tbs, &mut tbs_pos).context("TBSCertList.thisUpdate")?)
            .context("TBSCertList.thisUpdate")?;
    let next_update = if matches!(tbs.get(tbs_pos).copied(), Some(0x17 | 0x18)) {
        parse_der_time_tlv(read_tlv(tbs, &mut tbs_pos).context("TBSCertList.nextUpdate")?)
            .context("TBSCertList.nextUpdate")?
    } else {
        return Err(anyhow!(
            "TBSCertList.nextUpdate is required for revocation freshness"
        ));
    };

    let mut revoked_serial_tlvs = Vec::new();
    if tbs.get(tbs_pos).copied() == Some(0x30) {
        let revoked = expect_tlv(read_tlv(tbs, &mut tbs_pos)?, 0x30)
            .context("TBSCertList.revokedCertificates")?;
        let mut rpos = 0usize;
        while rpos < revoked.len() {
            let entry =
                expect_tlv(read_tlv(revoked, &mut rpos)?, 0x30).context("RevokedCertificate")?;
            let mut epos = 0usize;
            let serial_tlv =
                read_tlv(entry, &mut epos).context("RevokedCertificate.userCertificate")?;
            expect_tlv(serial_tlv, 0x02).context("RevokedCertificate.userCertificate INTEGER")?;
            let revocation_date =
                read_tlv(entry, &mut epos).context("RevokedCertificate.revocationDate")?;
            if !matches!(revocation_date.first().copied(), Some(0x17 | 0x18)) {
                return Err(anyhow!(
                    "RevokedCertificate.revocationDate must be UTCTime or GeneralizedTime"
                ));
            }
            if epos < entry.len() {
                let ext =
                    read_tlv(entry, &mut epos).context("RevokedCertificate.crlEntryExtensions")?;
                expect_tlv(ext, 0x30).context("RevokedCertificate.crlEntryExtensions")?;
                if epos != entry.len() {
                    return Err(anyhow!("RevokedCertificate has trailing fields"));
                }
            }
            revoked_serial_tlvs.push(serial_tlv.to_vec());
        }
    }
    if tbs_pos < tbs.len() {
        let crl_exts = read_tlv(tbs, &mut tbs_pos).context("TBSCertList.crlExtensions")?;
        expect_tlv(crl_exts, 0xa0).context("TBSCertList.crlExtensions")?;
        if tbs_pos != tbs.len() {
            return Err(anyhow!("TBSCertList has trailing fields"));
        }
    }

    Ok(ParsedCrl {
        tbs_tlv,
        issuer_tlv,
        signature_hash,
        signature: signature_body[1..].to_vec(),
        this_update,
        next_update,
        revoked_serial_tlvs,
    })
}

fn verify_crl_signature(crl: &ParsedCrl, issuer: &Cert) -> Result<()> {
    verify_online_signature(
        crl.signature_hash,
        &crl.tbs_tlv,
        &crl.signature,
        issuer,
        "CRL",
    )
}

fn verify_online_signature(
    algorithm: OnlineSignatureAlgorithm,
    signed_tlv: &[u8],
    signature: &[u8],
    issuer: &Cert,
    label: &str,
) -> Result<()> {
    let issuer_der = issuer
        .to_der()
        .map_err(|e| anyhow!("{label} issuer certificate DER encode failed: {e}"))?;
    let issuer = Certificate::from_der(&issuer_der)
        .map_err(|e| anyhow!("{label} issuer certificate DER parse failed: {e}"))?;
    let hash = match algorithm {
        OnlineSignatureAlgorithm::RsaPkcs1v15(hash) => hash,
        OnlineSignatureAlgorithm::MlDsa(set) => {
            return crate::ml_dsa::verify_with_spki(
                &issuer.tbs_certificate.subject_public_key_info,
                &set.algorithm_identifier(),
                signed_tlv,
                signature,
            )
            .map_err(|e| anyhow!("{label} signature verification failed: {e}"));
        }
        OnlineSignatureAlgorithm::CompositeMlDsa(composite) => {
            return crate::composite_ml_dsa::verify_with_spki(
                &issuer.tbs_certificate.subject_public_key_info,
                &composite.algorithm_identifier(),
                signed_tlv,
                signature,
            )
            .map_err(|e| anyhow!("{label} signature verification failed: {e}"));
        }
    };
    let spki_der = issuer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| anyhow!("{label} issuer SPKI DER encode failed: {e}"))?;
    let public_key = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow!("{label} issuer RSA public key parse failed: {e}"))?;
    let signature = RsaPkcs1v15Signature::try_from(signature)
        .map_err(|e| anyhow!("{label} RSA signature parse failed: {e}"))?;
    match hash {
        RsaPkcs1v15Hash::Sha256 => {
            VerifyingKey::<Sha256>::new(public_key).verify(signed_tlv, &signature)
        }
        RsaPkcs1v15Hash::Sha384 => {
            VerifyingKey::<Sha384>::new(public_key).verify(signed_tlv, &signature)
        }
        RsaPkcs1v15Hash::Sha512 => {
            VerifyingKey::<Sha512>::new(public_key).verify(signed_tlv, &signature)
        }
    }
    .map_err(|e| anyhow!("{label} signature verification failed: {e}"))
}

fn cert_serial_tlv(cert: &Cert) -> Result<Vec<u8>> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert =
        Certificate::from_der(&der).map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    cert.tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| anyhow!("certificate serial DER encode failed: {e}"))
}

fn parse_der_time_tlv(tlv: &[u8]) -> Result<UtcDate> {
    let time = Time::decode(&mut SliceReader::new(tlv).map_err(|e| anyhow!("time reader: {e}"))?)
        .map_err(|e| anyhow!("DER time decode failed: {e}"))?;
    let secs = i64::try_from(time.to_unix_duration().as_secs())
        .map_err(|e| anyhow!("DER time conversion failed: {e}"))?;
    let odt = time::OffsetDateTime::from_unix_timestamp(secs)
        .map_err(|e| anyhow!("DER time unix timestamp failed: {e}"))?;
    Ok(UtcDate::from(odt))
}

fn ensure_time_window_fresh(
    label: &str,
    this_update: &UtcDate,
    next_update: Option<&UtcDate>,
) -> Result<()> {
    let now = UtcDate::now();
    if utc_date_key(this_update) > utc_date_key(&now) {
        return Err(anyhow!("{label} thisUpdate is in the future"));
    }
    let Some(next_update) = next_update else {
        return Err(anyhow!(
            "{label} nextUpdate is required for revocation freshness"
        ));
    };
    if utc_date_key(next_update) < utc_date_key(&now) {
        return Err(anyhow!("{label} nextUpdate is stale"));
    }
    Ok(())
}

fn utc_date_key(d: &UtcDate) -> (u16, u8, u8, u8, u8, u8) {
    (
        d.year(),
        d.month(),
        d.day(),
        d.hour(),
        d.minute(),
        d.second(),
    )
}

fn parse_aia_ca_issuers(input: &[u8]) -> Result<Vec<String>> {
    let outer = expect_tlv(input, 0x30).context("AuthorityInfoAccessSyntax")?;
    let mut pos = 0usize;
    let mut urls = Vec::new();
    while pos < outer.len() {
        let ad = expect_tlv(read_tlv(outer, &mut pos)?, 0x30).context("AccessDescription")?;
        let mut ad_pos = 0usize;
        let method = read_tlv(ad, &mut ad_pos).context("AccessDescription.accessMethod")?;
        let location = read_tlv(ad, &mut ad_pos).context("AccessDescription.accessLocation")?;
        if ad_pos != ad.len() {
            return Err(anyhow!("AccessDescription has trailing fields"));
        }
        if method == CA_ISSUERS_OID_DER && location.first().copied() == Some(0x86) {
            let body = expect_tlv(location, 0x86).context("uniformResourceIdentifier")?;
            let uri =
                std::str::from_utf8(body).map_err(|e| anyhow!("AIA URL is not UTF-8: {e}"))?;
            if uri.starts_with("http://") {
                urls.push(uri.to_string());
            }
        }
    }
    Ok(urls)
}

fn parse_aia_ocsp(input: &[u8]) -> Result<Vec<String>> {
    let outer = expect_tlv(input, 0x30).context("AuthorityInfoAccessSyntax")?;
    let mut pos = 0usize;
    let mut urls = Vec::new();
    while pos < outer.len() {
        let ad = expect_tlv(read_tlv(outer, &mut pos)?, 0x30).context("AccessDescription")?;
        let mut ad_pos = 0usize;
        let method = read_tlv(ad, &mut ad_pos).context("AccessDescription.accessMethod")?;
        let location = read_tlv(ad, &mut ad_pos).context("AccessDescription.accessLocation")?;
        if method == OCSP_OID_DER && location.first().copied() == Some(0x86) {
            let body = expect_tlv(location, 0x86).context("uniformResourceIdentifier")?;
            let uri =
                std::str::from_utf8(body).map_err(|e| anyhow!("AIA OCSP URL is not UTF-8: {e}"))?;
            if uri.starts_with("http://") {
                urls.push(uri.to_string());
            }
        }
    }
    Ok(urls)
}

fn build_ocsp_request_der(cert: &Cert, issuer: &Cert) -> Result<Vec<u8>> {
    let cert_id = build_ocsp_cert_id_der(cert, issuer)?;
    let mut request = Vec::new();
    push_der_sequence(&mut request, &cert_id);
    let mut request_list = Vec::new();
    push_der_sequence(&mut request_list, &request);
    let mut tbs_request = Vec::new();
    push_der_sequence(&mut tbs_request, &request_list);
    let mut ocsp_request = Vec::new();
    push_der_sequence(&mut ocsp_request, &tbs_request);
    Ok(ocsp_request)
}

fn build_ocsp_cert_id_der(cert: &Cert, issuer: &Cert) -> Result<Vec<u8>> {
    let cert_der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let cert = Certificate::from_der(&cert_der)
        .map_err(|e| anyhow!("certificate DER parse failed: {e}"))?;
    let issuer_der = issuer
        .to_der()
        .map_err(|e| anyhow!("issuer certificate DER encode failed: {e}"))?;
    let issuer = Certificate::from_der(&issuer_der)
        .map_err(|e| anyhow!("issuer certificate DER parse failed: {e}"))?;
    let issuer_name_der = issuer
        .tbs_certificate
        .subject
        .to_der()
        .map_err(|e| anyhow!("issuer Name DER encode failed: {e}"))?;
    let issuer_key_bytes = issuer
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();

    let mut cert_id_body = Vec::new();
    cert_id_body.extend_from_slice(SHA1_ALGORITHM_IDENTIFIER_DER);
    push_der_tlv(
        &mut cert_id_body,
        0x04,
        &sha1::Sha1::digest(&issuer_name_der),
    );
    push_der_tlv(
        &mut cert_id_body,
        0x04,
        &sha1::Sha1::digest(issuer_key_bytes),
    );
    cert_id_body.extend_from_slice(
        &cert
            .tbs_certificate
            .serial_number
            .to_der()
            .map_err(|e| anyhow!("certificate serial DER encode failed: {e}"))?,
    );
    let mut cert_id = Vec::new();
    push_der_sequence(&mut cert_id, &cert_id_body);
    Ok(cert_id)
}

fn parse_http_uri_general_names(input: &[u8]) -> Result<Vec<String>> {
    let mut urls = Vec::new();
    collect_http_uri_general_names(input, 0, input.len(), &mut urls, 0)?;
    Ok(urls)
}

fn collect_http_uri_general_names(
    input: &[u8],
    start: usize,
    end: usize,
    urls: &mut Vec<String>,
    depth: usize,
) -> Result<()> {
    if depth > 32 {
        return Ok(());
    }
    let mut pos = start;
    while pos < end {
        let tag = input[pos];
        let (body_start, len) = read_len(input, pos + 1)?;
        let tlv_end = body_start
            .checked_add(len)
            .ok_or_else(|| anyhow!("URI length overflow"))?;
        if tlv_end > end {
            return Err(anyhow!("TLV length exceeds input"));
        }
        if tag == 0x86 {
            let uri = std::str::from_utf8(&input[body_start..tlv_end])
                .map_err(|e| anyhow!("URI is not UTF-8: {e}"))?;
            if uri.starts_with("http://") {
                urls.push(uri.to_string());
            }
        } else if (tag & 0x20) != 0 {
            collect_http_uri_general_names(input, body_start, tlv_end, urls, depth + 1)?;
        }
        pos = tlv_end;
    }
    Ok(())
}

pub(crate) fn http_get_limited(url: &str, options: &OnlineTrustOptions) -> Result<Vec<u8>> {
    http_request_limited(url, "GET", None, options, "portable online trust")
}

fn http_post_limited(
    url: &str,
    content_type: &str,
    accept: &str,
    body: &[u8],
    options: &OnlineTrustOptions,
) -> Result<Vec<u8>> {
    http_request_limited(
        url,
        "POST",
        Some((content_type, accept, body)),
        options,
        "portable online trust",
    )
}

fn http_request_limited(
    url: &str,
    method: &str,
    body: Option<(&str, &str, &[u8])>,
    options: &OnlineTrustOptions,
    context: &str,
) -> Result<Vec<u8>> {
    let without_scheme = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("only http:// URLs are supported by {context}"))?;
    let (authority, path) = without_scheme
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .unwrap_or((without_scheme, "/".to_string()));
    let (host, port) = authority
        .rsplit_once(':')
        .and_then(|(h, p)| Some((h, p.parse::<u16>().ok()?)))
        .unwrap_or((authority, 80));
    if host.is_empty() {
        return Err(anyhow!("{context} URL host is empty"));
    }
    if authority
        .bytes()
        .chain(path.bytes())
        .any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(anyhow!(
            "{context} URL contains forbidden control or whitespace characters"
        ));
    }

    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("resolve {host}:{port}"))?
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("resolve {host}:{port}: no addresses returned"));
    }
    let mut last_err = None;
    let mut stream = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, options.timeout) {
            Ok(s) => {
                stream = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = stream.ok_or_else(|| {
        let e = last_err.expect("at least one connect error");
        anyhow!("connect {host}:{port}: {e}")
    })?;
    stream
        .set_read_timeout(Some(options.timeout))
        .with_context(|| format!("set {context} read timeout"))?;
    stream
        .set_write_timeout(Some(options.timeout))
        .with_context(|| format!("set {context} write timeout"))?;
    match body {
        Some((content_type, accept, body)) => {
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nContent-Type: {content_type}\r\nAccept: {accept}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .context("write online HTTP request headers")?;
            stream
                .write_all(body)
                .context("write online HTTP request body")?;
        }
        None => {
            write!(
                stream,
                "{method} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept: application/pkix-cert, application/octet-stream, */*\r\n\r\n"
            )
            .context("write online HTTP request")?;
        }
    }

    let mut response = Vec::new();
    let mut tmp = [0u8; 8192];
    loop {
        let n = stream
            .read(&mut tmp)
            .with_context(|| format!("read {context} HTTP response"))?;
        if n == 0 {
            break;
        }
        response.extend_from_slice(&tmp[..n]);
        if response.len() > options.max_download_bytes + 64 * 1024 {
            return Err(anyhow!(
                "{context} HTTP response exceeds configured size limit"
            ));
        }
    }

    let header_end = find_header_end(&response)
        .ok_or_else(|| anyhow!("{context} HTTP response has no header terminator"))?;
    let headers = std::str::from_utf8(&response[..header_end])
        .with_context(|| format!("{context} HTTP headers are not UTF-8"))?;
    let status = headers
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("{context} HTTP response has no status code"))?;
    if status != 200 {
        return Err(anyhow!("{context} HTTP GET returned status {status}"));
    }
    let is_chunked = headers.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("transfer-encoding")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    let body_start = header_end + 4;
    let body = if is_chunked {
        decode_chunked_http_body(&response[body_start..], options.max_download_bytes)
            .with_context(|| format!("{context} chunked HTTP body"))?
    } else {
        response[body_start..].to_vec()
    };
    if body.len() > options.max_download_bytes {
        return Err(anyhow!("{context} download exceeds configured size limit"));
    }
    Ok(body)
}

fn decode_chunked_http_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let crlf = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("missing chunk-size CRLF"))?;
        let line = std::str::from_utf8(&raw[pos..pos + crlf])
            .map_err(|e| anyhow!("chunk size is not UTF-8: {e}"))?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|e| anyhow!("invalid chunk size {size_hex:?}: {e}"))?;
        pos += crlf + 2;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(anyhow!("chunked download exceeds configured size limit"));
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| anyhow!("chunk size overflow"))?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return Err(anyhow!("truncated chunk data or missing trailing CRLF"));
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
    Ok(out)
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else if len <= 0xffff {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    } else if len <= 0x00ff_ffff {
        out.extend_from_slice(&[0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]);
    } else {
        let len32 = u32::try_from(len).expect("DER length exceeds 32-bit range");
        out.push(0x84);
        out.extend_from_slice(&len32.to_be_bytes());
    }
}

fn push_der_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
    out.push(tag);
    push_der_len(out, body.len());
    out.extend_from_slice(body);
}

fn push_der_sequence(out: &mut Vec<u8>, body: &[u8]) {
    push_der_tlv(out, 0x30, body);
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn expect_tlv(input: &[u8], tag: u8) -> Result<&[u8]> {
    if input.first().copied() != Some(tag) {
        return Err(anyhow!("unexpected tag"));
    }
    let (body_start, len) = read_len(input, 1)?;
    let end = body_start
        .checked_add(len)
        .ok_or_else(|| anyhow!("TLV length overflow"))?;
    if end != input.len() {
        return Err(anyhow!("TLV trailing bytes"));
    }
    Ok(&input[body_start..end])
}

fn read_tlv<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let start = *pos;
    if start >= input.len() {
        return Err(anyhow!("missing TLV tag"));
    }
    *pos += 1;
    let (body_start, len) = read_len(input, *pos)?;
    let end = body_start
        .checked_add(len)
        .ok_or_else(|| anyhow!("TLV length overflow"))?;
    if end > input.len() {
        return Err(anyhow!("TLV length exceeds input"));
    }
    *pos = end;
    Ok(&input[start..end])
}

fn read_len(input: &[u8], mut pos: usize) -> Result<(usize, usize)> {
    let first = *input.get(pos).ok_or_else(|| anyhow!("missing length"))?;
    pos += 1;
    if first < 0x80 {
        return Ok((pos, first as usize));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 3 {
        return Err(anyhow!("unsupported DER length form"));
    }
    let mut len = 0usize;
    for _ in 0..n {
        len = (len << 8) | (*input.get(pos).ok_or_else(|| anyhow!("truncated length"))? as usize);
        pos += 1;
    }
    Ok((pos, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else {
            out.extend_from_slice(&[0x81, len as u8]);
        }
    }

    fn push_tlv(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
        out.push(tag);
        push_len(out, body.len());
        out.extend_from_slice(body);
    }

    #[test]
    fn parses_ca_issuers_uri_from_aia_der() {
        let mut uri = Vec::new();
        push_tlv(&mut uri, 0x86, b"http://127.0.0.1:1/issuer.der");
        let mut access_description = Vec::new();
        access_description.extend_from_slice(CA_ISSUERS_OID_DER);
        access_description.extend_from_slice(&uri);
        let mut ad = Vec::new();
        push_tlv(&mut ad, 0x30, &access_description);
        let mut aia = Vec::new();
        push_tlv(&mut aia, 0x30, &ad);

        let urls = parse_aia_ca_issuers(&aia).expect("parse AIA");
        assert_eq!(urls, vec!["http://127.0.0.1:1/issuer.der"]);
    }

    #[test]
    fn parses_minimal_empty_crl() {
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs.extend_from_slice(SHA256_WITH_RSA_ENCRYPTION_DER);
        tbs.extend_from_slice(&[0x30, 0x00]);
        push_tlv(&mut tbs, 0x17, b"240101000000Z");
        push_tlv(&mut tbs, 0x17, b"250101000000Z");
        let mut tbs_tlv = Vec::new();
        push_tlv(&mut tbs_tlv, 0x30, &tbs);

        let mut sig = vec![0u8];
        sig.extend_from_slice(&[0x11; 8]);
        let mut crl_body = Vec::new();
        crl_body.extend_from_slice(&tbs_tlv);
        crl_body.extend_from_slice(SHA256_WITH_RSA_ENCRYPTION_DER);
        push_tlv(&mut crl_body, 0x03, &sig);
        let mut crl = Vec::new();
        push_tlv(&mut crl, 0x30, &crl_body);

        let parsed = parse_certificate_list_der(&crl).expect("parse CRL");
        assert!(parsed.revoked_serial_tlvs.is_empty());
    }

    fn pkcs1_algorithm_identifier(last_arc: u8, params: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        let mut oid = PKCS1_OID_PREFIX.to_vec();
        oid.push(last_arc);
        push_tlv(&mut body, 0x06, &oid);
        body.extend_from_slice(params);
        let mut out = Vec::new();
        push_tlv(&mut out, 0x30, &body);
        out
    }

    #[test]
    fn maps_rsa_pkcs1v15_signature_algorithms() {
        assert_eq!(
            RsaPkcs1v15Hash::from_algorithm_identifier_tlv(SHA256_WITH_RSA_ENCRYPTION_DER),
            Some(RsaPkcs1v15Hash::Sha256)
        );
        for (arc, hash) in [
            (0x0b, RsaPkcs1v15Hash::Sha256),
            (0x0c, RsaPkcs1v15Hash::Sha384),
            (0x0d, RsaPkcs1v15Hash::Sha512),
        ] {
            let with_null = pkcs1_algorithm_identifier(arc, &[0x05, 0x00]);
            let absent = pkcs1_algorithm_identifier(arc, &[]);
            assert_eq!(
                RsaPkcs1v15Hash::from_algorithm_identifier_tlv(&with_null),
                Some(hash)
            );
            assert_eq!(
                RsaPkcs1v15Hash::from_algorithm_identifier_tlv(&absent),
                Some(hash)
            );
        }
    }

    #[test]
    fn rejects_unsupported_or_malformed_signature_algorithms() {
        // sha1WithRSAEncryption, RSASSA-PSS, and non-NULL parameters.
        for tlv in [
            pkcs1_algorithm_identifier(0x05, &[0x05, 0x00]),
            pkcs1_algorithm_identifier(0x0a, &[0x30, 0x00]),
            pkcs1_algorithm_identifier(0x0c, &[0x04, 0x00]),
        ] {
            assert_eq!(RsaPkcs1v15Hash::from_algorithm_identifier_tlv(&tlv), None);
        }
    }

    #[test]
    fn rejects_crl_with_mismatched_inner_signature_algorithm() {
        let sha384 = pkcs1_algorithm_identifier(0x0c, &[0x05, 0x00]);
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs.extend_from_slice(SHA256_WITH_RSA_ENCRYPTION_DER);
        tbs.extend_from_slice(&[0x30, 0x00]);
        push_tlv(&mut tbs, 0x17, b"240101000000Z");
        push_tlv(&mut tbs, 0x17, b"250101000000Z");
        let mut crl_body = Vec::new();
        push_tlv(&mut crl_body, 0x30, &tbs);
        crl_body.extend_from_slice(&sha384);
        push_tlv(&mut crl_body, 0x03, &[0x00, 0x11]);
        let mut crl = Vec::new();
        push_tlv(&mut crl, 0x30, &crl_body);

        let err = parse_certificate_list_der(&crl)
            .err()
            .expect("mismatch rejected");
        assert!(err.to_string().contains("does not match"), "{err}");
    }

    fn artifact_signing_fixture(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/artifact-signing")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
    }

    #[test]
    fn verifies_real_sha384_rsa_crl_signature() {
        let crl = parse_certificate_list_der(&artifact_signing_fixture(
            "microsoft-public-rsa-timestamping-ca-2020.crl",
        ))
        .expect("parse Microsoft CRL");
        assert_eq!(
            crl.signature_hash,
            OnlineSignatureAlgorithm::RsaPkcs1v15(RsaPkcs1v15Hash::Sha384)
        );
        let issuer = parse_cert_bytes(&artifact_signing_fixture(
            "microsoft-public-rsa-timestamping-ca-2020.pem",
        ))
        .expect("issuer");
        verify_crl_signature(&crl, &issuer).expect("SHA-384 CRL signature");

        let mut tampered = crl;
        let last = tampered.tbs_tlv.len() - 1;
        tampered.tbs_tlv[last] ^= 0x01;
        assert!(verify_crl_signature(&tampered, &issuer).is_err());
    }

    #[test]
    fn ocsp_lookup_uses_status_from_matching_cert_id_only() {
        let d1 = UtcDate::ymd(2024, 1, 1).unwrap();
        let d2 = UtcDate::ymd(2049, 1, 1).unwrap();
        let parsed = ParsedOcspResponse {
            tbs_response_data_tlv: Vec::new(),
            signature_hash: OnlineSignatureAlgorithm::RsaPkcs1v15(RsaPkcs1v15Hash::Sha256),
            signature: Vec::new(),
            responses: vec![
                ParsedOcspSingleResponse {
                    cert_id_tlv: vec![0x30, 0x01, 0x01],
                    status: OcspCheckOutcome::Revoked,
                    this_update: d1.clone(),
                    next_update: d2.clone(),
                },
                ParsedOcspSingleResponse {
                    cert_id_tlv: vec![0x30, 0x01, 0x02],
                    status: OcspCheckOutcome::Good,
                    this_update: d1,
                    next_update: d2,
                },
            ],
        };

        let entry = ocsp_response_for_cert_id(&parsed, &[0x30, 0x01, 0x01]).unwrap();
        assert_eq!(entry.status, OcspCheckOutcome::Revoked);
    }

    #[test]
    fn revocation_freshness_rejects_stale_or_future_windows() {
        let stale_this = UtcDate::ymd(2000, 1, 1).unwrap();
        let stale_next = UtcDate::ymd(2001, 1, 1).unwrap();
        let err = ensure_time_window_fresh("test", &stale_this, Some(&stale_next)).unwrap_err();
        assert!(err.to_string().contains("stale"));

        let now = UtcDate::now();
        let future_this =
            UtcDate::ymd(now.year() + 1, now.month(), now.day()).expect("future date");
        let future_next =
            UtcDate::ymd(now.year() + 2, now.month(), now.day()).expect("future next date");
        let err = ensure_time_window_fresh("test", &future_this, Some(&future_next)).unwrap_err();
        assert!(err.to_string().contains("future"));
    }

    #[test]
    fn parses_http_uri_general_names_from_crl_dp_shape() {
        let mut uri = Vec::new();
        push_tlv(&mut uri, 0x86, b"http://127.0.0.1:1/crl.der");
        let mut full_name = Vec::new();
        push_tlv(&mut full_name, 0xa0, &uri);
        let mut dp_name = Vec::new();
        push_tlv(&mut dp_name, 0xa0, &full_name);
        let mut dp = Vec::new();
        push_tlv(&mut dp, 0x30, &dp_name);
        let mut ext = Vec::new();
        push_tlv(&mut ext, 0x30, &dp);

        let urls = parse_http_uri_general_names(&ext).expect("parse CDP URLs");
        assert_eq!(urls, vec!["http://127.0.0.1:1/crl.der"]);
    }

    /// RFC 10073 Appendix E composite vector: (issuer certificate, raw private key `seed || tradSK`).
    fn composite_vector(tc_id: &str) -> (Vec<u8>, Vec<u8>) {
        use base64::Engine as _;
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/composite-ml-dsa/rfc10073-test-vectors.json");
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&p).expect("read composite vectors")).unwrap();
        let test = json["tests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["tcId"] == tc_id)
            .unwrap_or_else(|| panic!("vector {tc_id}"));
        let b64 = |name: &str| {
            base64::engine::general_purpose::STANDARD
                .decode(test[name].as_str().unwrap())
                .unwrap()
        };
        (b64("x5c"), b64("sk"))
    }

    /// Sign with `id-MLDSA44-ECDSA-P256-SHA256` from its raw RFC 10073 private key (ML-DSA with the label
    /// as context, ECDSA P-256 over `M'`), with an empty application context as for CRL and OCSP.
    fn composite_mldsa44_p256_sign(sk: &[u8], message: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let alg = crate::composite_ml_dsa::CompositeMlDsaAlgorithm::MlDsa44EcdsaP256Sha256;
        let m_prime = crate::composite_ml_dsa::message_representative(alg, message, &[]).unwrap();
        let seed: [u8; 32] = sk[..32].try_into().unwrap();
        let ml_dsa_key =
            ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from(seed));
        let ml_dsa_sig = ml_dsa_key
            .expanded_key()
            .sign_deterministic(&m_prime, alg.label().as_bytes())
            .unwrap()
            .encode()
            .to_vec();
        // ECPrivateKey { version 1, privateKey OCTET STRING (32), [0] curve }.
        let ec = &sk[32..];
        assert_eq!(&ec[2..7], &[0x02, 0x01, 0x01, 0x04, 0x20]);
        let ec_key = p256::ecdsa::SigningKey::from_slice(&ec[7..39]).unwrap();
        let ec_sig: p256::ecdsa::Signature = ec_key.sign(&m_prime);
        [ml_dsa_sig, ec_sig.to_der().as_bytes().to_vec()].concat()
    }

    fn push_tlv_long(out: &mut Vec<u8>, tag: u8, body: &[u8]) {
        out.push(tag);
        match body.len() {
            len @ 0..=0x7f => out.push(len as u8),
            len @ 0x80..=0xff => out.extend_from_slice(&[0x81, len as u8]),
            len => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(body);
    }

    fn composite_signed_crl(algorithm_tlv: &[u8], sk: &[u8]) -> Vec<u8> {
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]);
        tbs.extend_from_slice(algorithm_tlv);
        tbs.extend_from_slice(&[0x30, 0x00]);
        push_tlv(&mut tbs, 0x17, b"240101000000Z");
        push_tlv(&mut tbs, 0x17, b"250101000000Z");
        let mut tbs_tlv = Vec::new();
        push_tlv(&mut tbs_tlv, 0x30, &tbs);
        let mut bits = vec![0u8];
        bits.extend_from_slice(&composite_mldsa44_p256_sign(sk, &tbs_tlv));
        let mut body = tbs_tlv;
        body.extend_from_slice(algorithm_tlv);
        push_tlv_long(&mut body, 0x03, &bits);
        let mut crl = Vec::new();
        push_tlv_long(&mut crl, 0x30, &body);
        crl
    }

    #[test]
    fn verifies_composite_ml_dsa_crl_and_ocsp_signatures() {
        let alg = crate::composite_ml_dsa::CompositeMlDsaAlgorithm::MlDsa44EcdsaP256Sha256;
        let (issuer_der, sk) = composite_vector("id-MLDSA44-ECDSA-P256-SHA256");
        let issuer = parse_cert_bytes(&issuer_der).expect("composite issuer certificate");
        let algorithm_tlv = alg.algorithm_identifier().to_der().unwrap();

        let crl_der = composite_signed_crl(&algorithm_tlv, &sk);
        let parse = || parse_certificate_list_der(&crl_der).expect("parse composite CRL");
        let crl = parse();
        assert_eq!(
            crl.signature_hash,
            OnlineSignatureAlgorithm::CompositeMlDsa(alg)
        );
        verify_crl_signature(&crl, &issuer).expect("composite CRL signature");

        // Tampered TBSCertList and tampered ECDSA component.
        let mut tampered = parse();
        let last = tampered.tbs_tlv.len() - 1;
        tampered.tbs_tlv[last] ^= 0x01;
        assert!(verify_crl_signature(&tampered, &issuer).is_err());
        let mut tampered = parse();
        let last = tampered.signature.len() - 3;
        tampered.signature[last] ^= 0x01;
        assert!(verify_crl_signature(&tampered, &issuer).is_err());

        // An issuer with another composite key does not verify it.
        let (other_der, _) = composite_vector("id-MLDSA65-ECDSA-P256-SHA512");
        let other = parse_cert_bytes(&other_der).expect("other composite issuer");
        let err = verify_crl_signature(&crl, &other).unwrap_err();
        assert!(
            err.to_string()
                .contains("CRL signature verification failed"),
            "{err:#}"
        );

        // Composite AlgorithmIdentifier parameters must be absent.
        let mut with_null = algorithm_tlv.clone();
        with_null[1] += 2;
        with_null.extend_from_slice(&[0x05, 0x00]);
        assert_eq!(
            OnlineSignatureAlgorithm::from_algorithm_identifier_tlv(&with_null),
            None
        );
        let err = parse_certificate_list_der(&composite_signed_crl(&with_null, &sk))
            .err()
            .expect("composite parameters rejected");
        assert!(
            err.to_string()
                .contains("unsupported CRL signature algorithm"),
            "{err:#}"
        );

        // OCSP responses go through the same signature check over the DER ResponseData.
        let response_data = b"\x30\x03\x02\x01\x00";
        let signature = composite_mldsa44_p256_sign(&sk, response_data);
        verify_online_signature(
            OnlineSignatureAlgorithm::CompositeMlDsa(alg),
            response_data,
            &signature,
            &issuer,
            "OCSP",
        )
        .expect("composite OCSP signature");
        let err = verify_online_signature(
            OnlineSignatureAlgorithm::CompositeMlDsa(alg),
            b"\x30\x03\x02\x01\x01",
            &signature,
            &issuer,
            "OCSP",
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("OCSP signature verification failed"),
            "{err:#}"
        );
    }
}
