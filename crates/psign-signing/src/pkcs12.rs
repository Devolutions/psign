//! PKCS#12 (`.pfx` / `.p12`) signer identity and certificate-chain extraction.

use std::collections::HashSet;

use anyhow::{Context, Result, anyhow, bail};
use picky::key::PrivateKey;
use picky::pkcs12::{
    Pfx, Pkcs12AttributeKind, Pkcs12CryptoContext, Pkcs12ParsingParams, SafeBag, SafeBagKind,
    SafeContentsKind,
};
use picky::x509::Cert as PickyCert;

/// Parsed signer identity and accompanying certificate chain extracted from a PKCS#12 (`.pfx`) archive.
#[derive(Clone)]
pub struct ParsedPfxIdentity {
    pub signer_cert_der: Vec<u8>,
    pub private_key_pem: String,
    pub chain_certs_der: Vec<Vec<u8>>,
}

impl std::fmt::Debug for ParsedPfxIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedPfxIdentity")
            .field("signer_cert_der_len", &self.signer_cert_der.len())
            .field("private_key_pem", &"<redacted>")
            .field("chain_certs_count", &self.chain_certs_der.len())
            .finish()
    }
}

#[derive(Debug, Clone)]
struct PfxCertEntry {
    der: Vec<u8>,
    local_key_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
struct PfxKeyEntry {
    pem: String,
    key: PfxKey,
    local_key_id: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
enum PfxKey {
    Picky(Box<PrivateKey>),
    /// ML-DSA keys are not modeled by picky; they are recovered from the raw key bags.
    MlDsa(Box<crate::ml_dsa_key::MlDsaPrivateKey>),
    /// Composite ML-DSA keys (RFC 10073), also recovered from the raw key bags.
    CompositeMlDsa(Box<crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey>),
}

impl PfxKey {
    fn matches_cert(&self, cert_der: &[u8]) -> bool {
        use der::Decode as _;
        match self {
            Self::Picky(key) => key_matches_cert(cert_der, key).is_ok(),
            Self::MlDsa(key) => x509_cert::Certificate::from_der(cert_der)
                .map(|cert| key.matches_certificate(&cert))
                .unwrap_or(false),
            Self::CompositeMlDsa(key) => x509_cert::Certificate::from_der(cert_der)
                .map(|cert| key.matches_certificate(&cert))
                .unwrap_or(false),
        }
    }

    fn is_raw_bag_key(&self) -> bool {
        matches!(self, Self::MlDsa(_) | Self::CompositeMlDsa(_))
    }
}

/// Parse a PKCS#12 (`.pfx`) archive into its matched signer certificate, PKCS#8 PEM private key,
/// and any additional issuer/root certificates bundled in the PFX.
///
/// # Errors
///
/// Returns an error if the PFX cannot be decrypted or parsed, or if no certificate matches an
/// included private key.
pub fn parse_pfx_identity(bytes: &[u8], password: &str) -> Result<ParsedPfxIdentity> {
    let crypto_context = Pkcs12CryptoContext::new_with_password(password)?;
    let parsing_params = Pkcs12ParsingParams::default();
    let (pfx, used_lenient_fallback, strict_error) =
        match Pfx::from_der(bytes, &crypto_context, &parsing_params) {
            Ok(pfx) => (pfx, false, None),
            Err(strict_error) => {
                // picky rejects key bags it cannot model (pure and composite ML-DSA). Re-parse keeping
                // such bags raw and recover the keys from them in a single pass; report the original
                // error if none are present, or propagate any decryption/parse error directly.
                let lenient = Pkcs12ParsingParams {
                    skip_soft_parsing_errors: true,
                    ..Pkcs12ParsingParams::default()
                };
                match Pfx::from_der(bytes, &crypto_context, &lenient) {
                    Ok(pfx) => (pfx, true, Some(strict_error)),
                    Err(_) => return Err(strict_error.into()),
                }
            }
        };
    let mut certs = Vec::new();
    let mut keys = Vec::new();
    for safe_contents in pfx.safe_contents() {
        collect_pfx_bags(safe_contents.kind(), password, &mut certs, &mut keys)?;
    }
    if used_lenient_fallback && !keys.iter().any(|k| k.key.is_raw_bag_key()) {
        return Err(strict_error
            .expect("strict error present on lenient fallback")
            .into());
    }
    if certs.is_empty() {
        bail!("PFX did not contain an X.509 certificate");
    }
    if keys.is_empty() {
        bail!("PFX did not contain a private key");
    }

    let matched = find_matching_pfx_pair(&certs, &keys).ok_or_else(|| {
        anyhow!("PFX did not contain a certificate matching an included private key")
    })?;
    let signer_cert_der = certs[matched.0].der.clone();
    let private_key_pem = keys[matched.1].pem.clone();

    let mut seen = HashSet::with_capacity(certs.len());
    seen.insert(signer_cert_der.clone());
    let mut chain_certs_der = Vec::new();
    for entry in certs {
        if seen.insert(entry.der.clone()) {
            chain_certs_der.push(entry.der);
        }
    }

    Ok(ParsedPfxIdentity {
        signer_cert_der,
        private_key_pem,
        chain_certs_der,
    })
}

fn find_matching_pfx_pair(certs: &[PfxCertEntry], keys: &[PfxKeyEntry]) -> Option<(usize, usize)> {
    // Prefer an explicit PKCS#12 localKeyId match that also satisfies public-key equality.
    for (ci, cert) in certs.iter().enumerate() {
        let Some(cert_id) = cert.local_key_id.as_deref() else {
            continue;
        };
        for (ki, key) in keys.iter().enumerate() {
            if key.local_key_id.as_deref() == Some(cert_id) && key.key.matches_cert(&cert.der) {
                return Some((ci, ki));
            }
        }
    }
    for (ci, cert) in certs.iter().enumerate() {
        for (ki, key) in keys.iter().enumerate() {
            if key.key.matches_cert(&cert.der) {
                return Some((ci, ki));
            }
        }
    }
    None
}

const MAX_SAFE_BAG_DEPTH: usize = 16;

/// Recover a pure or composite ML-DSA key from a raw ASN.1 `SafeBag` (`keyBag` or
/// `pkcs8ShroudedKeyBag`).
fn ml_dsa_key_from_raw_asn1_bag(
    bag: &picky_asn1_x509::pkcs12::SafeBag,
    password: &str,
) -> Result<Option<PfxKey>> {
    use picky_asn1_x509::pkcs12::SafeBagKind as SafeBagKindAsn1;
    let pkcs8 = match &bag.kind {
        SafeBagKindAsn1::Key(raw) => zeroize::Zeroizing::new(raw.0.clone()),
        SafeBagKindAsn1::EncryptedKey(encrypted) => {
            let der =
                picky_asn1_der::to_vec(encrypted).context("re-encode PKCS#12 shrouded key bag")?;
            crate::pkcs8_pbe::decrypt_encrypted_private_key_info(&der, password)
                .context("decrypt PKCS#12 shrouded key bag")?
        }
        _ => return Ok(None),
    };
    if crate::ml_dsa_key::MlDsaPrivateKey::is_ml_dsa_pkcs8_der(&pkcs8) {
        return crate::ml_dsa_key::MlDsaPrivateKey::from_pkcs8_der(&pkcs8)
            .map(|key| Some(PfxKey::MlDsa(Box::new(key))));
    }
    if crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey::is_composite_pkcs8_der(&pkcs8) {
        return crate::composite_ml_dsa_key::CompositeMlDsaPrivateKey::from_pkcs8_der(&pkcs8)
            .map(|key| Some(PfxKey::CompositeMlDsa(Box::new(key))));
    }
    Ok(None)
}

fn collect_raw_asn1_safe_bag(
    bag: &picky_asn1_x509::pkcs12::SafeBag,
    password: &str,
    certs: &mut Vec<PfxCertEntry>,
    keys: &mut Vec<PfxKeyEntry>,
    depth: usize,
) -> Result<()> {
    use picky_asn1_x509::pkcs12::{
        CertificateBag as CertBagAsn1, Pkcs12Attribute as AttrAsn1, SafeBagKind as SafeBagKindAsn1,
    };
    if depth > MAX_SAFE_BAG_DEPTH {
        bail!("PKCS#12 SafeContents nesting depth exceeds limit");
    }
    let local_key_id = bag.attributes.as_deref().and_then(|attrs| {
        attrs.iter().find_map(|attr| match attr {
            AttrAsn1::LocalKeyId(id) => Some(id.0.clone()),
            _ => None,
        })
    });
    match &bag.kind {
        SafeBagKindAsn1::SafeContents(nested) => {
            for child in &nested.0 {
                collect_raw_asn1_safe_bag(child, password, certs, keys, depth + 1)?;
            }
        }
        SafeBagKindAsn1::Certificate(CertBagAsn1::X509(der)) => {
            certs.push(PfxCertEntry {
                der: der.0.clone(),
                local_key_id,
            });
        }
        SafeBagKindAsn1::Key(_) | SafeBagKindAsn1::EncryptedKey(_) => {
            if let Some(key) = ml_dsa_key_from_raw_asn1_bag(bag, password)? {
                let pem = match &key {
                    PfxKey::MlDsa(key) => key.to_pkcs8_pem()?.to_string(),
                    PfxKey::CompositeMlDsa(key) => key.to_pkcs8_pem()?.to_string(),
                    PfxKey::Picky(_) => unreachable!("raw bags hold ML-DSA keys"),
                };
                keys.push(PfxKeyEntry {
                    pem,
                    key,
                    local_key_id,
                });
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_pfx_bags(
    kind: &SafeContentsKind,
    password: &str,
    certs: &mut Vec<PfxCertEntry>,
    keys: &mut Vec<PfxKeyEntry>,
) -> Result<()> {
    match kind {
        SafeContentsKind::SafeBags(bags)
        | SafeContentsKind::EncryptedSafeBags {
            safe_bags: bags, ..
        } => {
            for bag in bags {
                collect_safe_bag(bag, password, certs, keys, 0)?;
            }
        }
        SafeContentsKind::Unknown => {}
    }
    Ok(())
}

fn collect_safe_bag(
    bag: &SafeBag,
    password: &str,
    certs: &mut Vec<PfxCertEntry>,
    keys: &mut Vec<PfxKeyEntry>,
    depth: usize,
) -> Result<()> {
    if depth > MAX_SAFE_BAG_DEPTH {
        bail!("PKCS#12 SafeContents nesting depth exceeds limit");
    }
    let local_key_id = bag.attributes().iter().find_map(|attr| match attr.kind() {
        Pkcs12AttributeKind::LocalKeyId(id) => Some(id.clone()),
        _ => None,
    });
    match bag.kind() {
        SafeBagKind::PrivateKey(key) | SafeBagKind::EncryptedPrivateKey { key, .. } => {
            let mut pem = key
                .to_pem_str()
                .context("encode PFX private key as PKCS#8 PEM")?;
            pem.push('\n');
            keys.push(PfxKeyEntry {
                pem,
                key: PfxKey::Picky(Box::new(key.clone())),
                local_key_id,
            });
        }
        SafeBagKind::Certificate(cert) => {
            let der = cert.to_der().context("encode PFX certificate as DER")?;
            certs.push(PfxCertEntry { der, local_key_id });
        }
        SafeBagKind::Nested(bags) => {
            for nested in bags {
                collect_safe_bag(nested, password, certs, keys, depth + 1)?;
            }
        }
        SafeBagKind::Unknown => {
            collect_raw_asn1_safe_bag(bag.inner(), password, certs, keys, depth)?;
        }
        SafeBagKind::Secret(_) => {}
    }
    Ok(())
}

pub(crate) fn key_matches_cert(cert_der: &[u8], key: &PrivateKey) -> Result<()> {
    let cert = PickyCert::from_der(cert_der).context("parse certificate for key matching")?;
    let key_public = key
        .to_public_key()
        .context("derive public key from private key")?;
    if cert.public_key() != &key_public {
        bail!("private key does not match certificate public key");
    }
    Ok(())
}
