//! ML-DSA private keys for portable signing (FIPS 204 pure mode, ML-DSA-44/65/87).
//!
//! PKCS#8 `PrivateKeyInfo` carries the `id-ml-dsa-*` algorithm (parameters absent) and the RFC 9881
//! `ML-DSA-PrivateKey` CHOICE inside `privateKey`:
//!
//! ```text
//! ML-DSA-PrivateKey ::= CHOICE {
//!   seed        [0] IMPLICIT OCTET STRING (SIZE (32)),
//!   expandedKey OCTET STRING (SIZE (2560 | 4032 | 4896)),
//!   both        SEQUENCE { seed OCTET STRING (SIZE (32)), expandedKey OCTET STRING } }
//! ```
//!
//! All three forms are accepted (plus the bare 32-byte seed / bare expanded key written by early
//! implementations); keys are written back in the compact `seed` form when the seed is known.
//! Signatures use the FIPS 204 **deterministic** variant with an empty context string, so a given
//! key and message always produce the same signature (the same choice the RustCrypto `Signer`
//! implementation makes, and what lets the Rust and C# implementations be compared byte-for-byte).

use anyhow::{Context as _, Result, anyhow, bail};
use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{Decode as _, Encode as _, Reader as _, SliceReader, TagNumber};
use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, SigningKey};
use psign_core::ml_dsa::MlDsaParameterSet;
use rsa::pkcs8::PrivateKeyInfo;
use x509_cert::Certificate;
use x509_cert::spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

enum ExpandedKey {
    MlDsa44(Box<ExpandedSigningKey<MlDsa44>>),
    MlDsa65(Box<ExpandedSigningKey<MlDsa65>>),
    MlDsa87(Box<ExpandedSigningKey<MlDsa87>>),
}

/// An ML-DSA private key (seed and/or expanded form) bound to its parameter set.
pub struct MlDsaPrivateKey {
    set: MlDsaParameterSet,
    seed: Option<Zeroizing<[u8; 32]>>,
    key: ExpandedKey,
    public_key: Vec<u8>,
}

impl Clone for MlDsaPrivateKey {
    fn clone(&self) -> Self {
        match &self.seed {
            Some(seed) => Self::from_seed(self.set, seed),
            None => Self::from_expanded_bytes(self.set, &self.expanded_key_bytes())
                .expect("re-decode a previously validated ML-DSA expanded key"),
        }
    }
}

impl std::fmt::Debug for MlDsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaPrivateKey")
            .field("parameter_set", &self.set)
            .field("has_seed", &self.seed.is_some())
            .finish_non_exhaustive()
    }
}

fn expanded_from_seed<P: MlDsaParams>(seed: &[u8; 32]) -> Box<ExpandedSigningKey<P>> {
    let seed = Seed::from(*seed);
    Box::new(SigningKey::<P>::from_seed(&seed).expanded_key().clone())
}

#[allow(deprecated)] // `from_expanded` is the only decoder for the RFC 9881 `expandedKey` form.
fn expanded_from_bytes<P: MlDsaParams>(bytes: &[u8]) -> Result<Box<ExpandedSigningKey<P>>> {
    let encoded = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(bytes).map_err(|_| {
        anyhow!(
            "ML-DSA expanded private key has invalid length {}",
            bytes.len()
        )
    })?;
    // `from_expanded` does not validate its input and may panic on malformed coefficients.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        Box::new(ExpandedSigningKey::<P>::from_expanded(&encoded))
    }))
    .map_err(|_| anyhow!("ML-DSA expanded private key is malformed"))
}

#[allow(deprecated)] // `to_expanded` is the only encoder for the RFC 9881 `expandedKey` form.
fn expanded_to_bytes<P: MlDsaParams>(key: &ExpandedSigningKey<P>) -> Vec<u8> {
    key.to_expanded().to_vec()
}

fn sign_typed<P: MlDsaParams>(key: &ExpandedSigningKey<P>, message: &[u8]) -> Result<Vec<u8>> {
    key.sign_deterministic(message, &[])
        .map(|sig| sig.encode().to_vec())
        .map_err(|e| anyhow!("ML-DSA sign: {e}"))
}

impl ExpandedKey {
    fn from_seed(set: MlDsaParameterSet, seed: &[u8; 32]) -> Self {
        match set {
            MlDsaParameterSet::MlDsa44 => Self::MlDsa44(expanded_from_seed(seed)),
            MlDsaParameterSet::MlDsa65 => Self::MlDsa65(expanded_from_seed(seed)),
            MlDsaParameterSet::MlDsa87 => Self::MlDsa87(expanded_from_seed(seed)),
        }
    }

    fn from_bytes(set: MlDsaParameterSet, bytes: &[u8]) -> Result<Self> {
        Ok(match set {
            MlDsaParameterSet::MlDsa44 => Self::MlDsa44(expanded_from_bytes(bytes)?),
            MlDsaParameterSet::MlDsa65 => Self::MlDsa65(expanded_from_bytes(bytes)?),
            MlDsaParameterSet::MlDsa87 => Self::MlDsa87(expanded_from_bytes(bytes)?),
        })
    }

    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(k) => k.verifying_key().encode().to_vec(),
            Self::MlDsa65(k) => k.verifying_key().encode().to_vec(),
            Self::MlDsa87(k) => k.verifying_key().encode().to_vec(),
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::MlDsa44(k) => expanded_to_bytes(k),
            Self::MlDsa65(k) => expanded_to_bytes(k),
            Self::MlDsa87(k) => expanded_to_bytes(k),
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa44(k) => sign_typed(k, message),
            Self::MlDsa65(k) => sign_typed(k, message),
            Self::MlDsa87(k) => sign_typed(k, message),
        }
    }
}

impl MlDsaPrivateKey {
    /// Derive a key from a 32-byte FIPS 204 seed (`ξ`).
    pub fn from_seed(set: MlDsaParameterSet, seed: &[u8; 32]) -> Self {
        let key = ExpandedKey::from_seed(set, seed);
        let public_key = key.public_key();
        Self {
            set,
            seed: Some(Zeroizing::new(*seed)),
            key,
            public_key,
        }
    }

    /// Generate a fresh key from the operating-system RNG.
    pub fn generate(set: MlDsaParameterSet) -> Self {
        use rand::RngCore as _;
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(seed.as_mut());
        Self::from_seed(set, &seed)
    }

    /// Decode an expanded (`skEncode`) private key. The key is checked for internal consistency by
    /// signing and verifying a probe message, since the expanded form is not self-validating.
    pub fn from_expanded_bytes(set: MlDsaParameterSet, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != set.expanded_private_key_len() {
            bail!(
                "{} expanded private key must be {} bytes (got {})",
                set.name(),
                set.expanded_private_key_len(),
                bytes.len()
            );
        }
        let key = ExpandedKey::from_bytes(set, bytes)?;
        let public_key = key.public_key();
        let out = Self {
            set,
            seed: None,
            key,
            public_key,
        };
        let probe = b"psign ML-DSA expanded key consistency probe";
        let signature = out.sign(probe)?;
        psign_core::ml_dsa::verify(set, &out.public_key, probe, &signature)
            .context("ML-DSA expanded private key is internally inconsistent")?;
        Ok(out)
    }

    /// Whether DER `PrivateKeyInfo` bytes carry an `id-ml-dsa-*` algorithm.
    pub fn is_ml_dsa_pkcs8_der(der_bytes: &[u8]) -> bool {
        PrivateKeyInfo::try_from(der_bytes)
            .ok()
            .and_then(|info| MlDsaParameterSet::from_oid(&info.algorithm.oid))
            .is_some()
    }

    /// Parse PEM (`PRIVATE KEY`) or DER PKCS#8 bytes, returning `Ok(None)` when they hold a key of
    /// another algorithm (so callers can fall back to RSA parsing).
    pub fn from_pem_or_der(bytes: &[u8]) -> Result<Option<Self>> {
        let der = if let Ok(text) = std::str::from_utf8(bytes)
            && text.contains("-----BEGIN")
        {
            match pem_private_key_der(text)? {
                Some(der) => der,
                None => return Ok(None),
            }
        } else {
            Zeroizing::new(bytes.to_vec())
        };
        if !Self::is_ml_dsa_pkcs8_der(&der) {
            return Ok(None);
        }
        Self::from_pkcs8_der(&der).map(Some)
    }

    /// Parse PEM `-----BEGIN PRIVATE KEY-----` PKCS#8.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self> {
        let der = pem_private_key_der(pem)?
            .ok_or_else(|| anyhow!("private key PEM label must be PRIVATE KEY"))?;
        Self::from_pkcs8_der(&der)
    }

    /// Parse DER PKCS#8 `PrivateKeyInfo` / `OneAsymmetricKey` carrying an ML-DSA key.
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self> {
        let info = PrivateKeyInfo::try_from(der_bytes)
            .map_err(|e| anyhow!("decode PKCS#8 PrivateKeyInfo: {e}"))?;
        let set = MlDsaParameterSet::from_oid(&info.algorithm.oid).ok_or_else(|| {
            anyhow!(
                "PKCS#8 private key algorithm {} is not ML-DSA",
                info.algorithm.oid
            )
        })?;
        if info.algorithm.parameters.is_some() {
            bail!(
                "{} PKCS#8 AlgorithmIdentifier parameters must be absent",
                set.name()
            );
        }
        let key = Self::from_private_key_octets(set, info.private_key)?;
        if let Some(public_key) = info.public_key
            && public_key != key.public_key.as_slice()
        {
            bail!(
                "{} PKCS#8 publicKey does not match the private key",
                set.name()
            );
        }
        Ok(key)
    }

    fn from_private_key_octets(set: MlDsaParameterSet, octets: &[u8]) -> Result<Self> {
        let expanded_len = set.expanded_private_key_len();
        // Pre-RFC 9881 bare seed: checked first because a random seed may begin with any byte,
        // including the 0x04 / 0x30 tags of the RFC 9881 CHOICE alternatives.
        if octets.len() == 32 {
            let seed: [u8; 32] = octets.try_into().expect("checked length");
            return Ok(Self::from_seed(set, &seed));
        }
        match octets.first().copied() {
            // seed [0] IMPLICIT OCTET STRING
            Some(0x80) if octets.len() == 34 && octets[1] == 32 => {
                let seed: [u8; 32] = octets[2..].try_into().expect("checked length");
                return Ok(Self::from_seed(set, &seed));
            }
            // expandedKey OCTET STRING
            Some(0x04) if octets.len() != expanded_len => {
                let inner = OctetStringRef::from_der(octets)
                    .map_err(|e| anyhow!("{} expandedKey OCTET STRING: {e}", set.name()))?;
                return Self::from_expanded_bytes(set, inner.as_bytes());
            }
            // both SEQUENCE { seed, expandedKey }
            Some(0x30) if octets.len() != expanded_len => {
                let mut reader = SliceReader::new(octets)
                    .map_err(|e| anyhow!("{} private key: {e}", set.name()))?;
                let (seed, expanded) = reader
                    .sequence(|seq| {
                        let seed = OctetStringRef::decode(seq)?;
                        let expanded = OctetStringRef::decode(seq)?;
                        Ok((seed.as_bytes(), expanded.as_bytes()))
                    })
                    .map_err(|e| anyhow!("{} private key SEQUENCE: {e}", set.name()))?;
                reader
                    .finish(())
                    .map_err(|e| anyhow!("{} private key trailing data: {e}", set.name()))?;
                let seed: [u8; 32] = seed
                    .try_into()
                    .map_err(|_| anyhow!("{} private key seed must be 32 bytes", set.name()))?;
                let key = Self::from_seed(set, &seed);
                if key.expanded_key_bytes().as_slice() != expanded {
                    bail!(
                        "{} private key expandedKey does not match its seed",
                        set.name()
                    );
                }
                return Ok(key);
            }
            _ => {}
        }
        // Pre-RFC 9881 bare expanded key.
        if octets.len() == expanded_len {
            return Self::from_expanded_bytes(set, octets);
        }
        bail!(
            "unsupported {} private key encoding ({} bytes)",
            set.name(),
            octets.len()
        )
    }

    /// Parameter set.
    pub fn parameter_set(&self) -> MlDsaParameterSet {
        self.set
    }

    /// The 32-byte seed, when known.
    pub fn seed(&self) -> Option<&[u8; 32]> {
        self.seed.as_deref()
    }

    /// Encoded public key (`pkEncode`).
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Encoded expanded private key (`skEncode`).
    pub fn expanded_key_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.to_bytes())
    }

    /// `SubjectPublicKeyInfo` for the public key.
    pub fn subject_public_key_info(&self) -> Result<SubjectPublicKeyInfoOwned> {
        self.set.subject_public_key_info(&self.public_key)
    }

    /// Pure ML-DSA signature (deterministic variant, empty context) over `message`.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.key.sign(message)
    }

    /// Whether `cert`'s subject public key is this key's public key.
    pub fn matches_certificate(&self, cert: &Certificate) -> bool {
        let spki = &cert.tbs_certificate.subject_public_key_info;
        psign_core::ml_dsa::spki_public_key(spki)
            .map(|(set, key)| set == self.set && key == self.public_key.as_slice())
            .unwrap_or(false)
    }

    /// Fail unless `cert` carries this key's public key.
    pub fn ensure_matches_certificate(&self, cert: &Certificate) -> Result<()> {
        if self.matches_certificate(cert) {
            Ok(())
        } else {
            bail!(
                "{} private key does not match certificate public key",
                self.set.name()
            )
        }
    }

    /// RFC 9881 `ML-DSA-PrivateKey` octets: `seed` when known, otherwise `expandedKey`.
    fn private_key_octets(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::new());
        match &self.seed {
            Some(seed) => {
                let tagged = der::asn1::ContextSpecific {
                    tag_number: TagNumber::N0,
                    tag_mode: der::TagMode::Implicit,
                    value: OctetStringRef::new(seed.as_slice())
                        .map_err(|e| anyhow!("ML-DSA seed OCTET STRING: {e}"))?,
                };
                tagged
                    .encode_to_vec(&mut out)
                    .map_err(|e| anyhow!("encode ML-DSA seed: {e}"))?;
            }
            None => {
                let expanded = self.expanded_key_bytes();
                OctetStringRef::new(&expanded)
                    .map_err(|e| anyhow!("ML-DSA expandedKey OCTET STRING: {e}"))?
                    .encode_to_vec(&mut out)
                    .map_err(|e| anyhow!("encode ML-DSA expandedKey: {e}"))?;
            }
        }
        Ok(out)
    }

    /// DER PKCS#8 `PrivateKeyInfo` (v1, no public key, no attributes).
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        let octets = self.private_key_octets()?;
        let info = PrivateKeyInfo::new(
            AlgorithmIdentifierRef {
                oid: self.set.oid(),
                parameters: None,
            },
            &octets,
        );
        info.to_der()
            .map(Zeroizing::new)
            .map_err(|e| anyhow!("encode ML-DSA PKCS#8: {e}"))
    }

    /// PEM PKCS#8 (`-----BEGIN PRIVATE KEY-----`, 64-column base64, trailing newline).
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        let der = self.to_pkcs8_der()?;
        Ok(Zeroizing::new(pem_encode("PRIVATE KEY", &der)))
    }
}

/// `id-ml-dsa-*` OID of DER PKCS#8 bytes, if any.
pub fn pkcs8_ml_dsa_oid(der_bytes: &[u8]) -> Option<ObjectIdentifier> {
    PrivateKeyInfo::try_from(der_bytes)
        .ok()
        .map(|info| info.algorithm.oid)
        .filter(psign_core::ml_dsa::is_ml_dsa_oid)
}

fn pem_private_key_der(text: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    use base64::Engine as _;
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let Some(start) = text.find(BEGIN) else {
        return Ok(None);
    };
    let body = &text[start + BEGIN.len()..];
    let end = body
        .find(END)
        .ok_or_else(|| anyhow!("PRIVATE KEY PEM block is not terminated"))?;
    let b64: String = body[..end].chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| anyhow!("decode PRIVATE KEY PEM base64: {e}"))?;
    Ok(Some(Zeroizing::new(der)))
}

pub(crate) fn pem_encode(label: &str, der_bytes: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der_bytes);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Tag;

    #[test]
    fn pkcs8_round_trips_all_forms() {
        for set in MlDsaParameterSet::ALL {
            let key = MlDsaPrivateKey::from_seed(set, &[3u8; 32]);
            assert_eq!(key.public_key().len(), set.public_key_len());

            let der = key.to_pkcs8_der().unwrap();
            assert!(MlDsaPrivateKey::is_ml_dsa_pkcs8_der(&der));
            let parsed = MlDsaPrivateKey::from_pkcs8_der(&der).unwrap();
            assert_eq!(parsed.seed(), Some(&[3u8; 32]));
            assert_eq!(parsed.public_key(), key.public_key());

            let pem = key.to_pkcs8_pem().unwrap();
            let from_pem = MlDsaPrivateKey::from_pem_or_der(pem.as_bytes())
                .unwrap()
                .expect("ML-DSA key");
            assert_eq!(from_pem.public_key(), key.public_key());

            // expandedKey-only form.
            let expanded = key.expanded_key_bytes();
            assert_eq!(expanded.len(), set.expanded_private_key_len());
            let expanded_only = MlDsaPrivateKey::from_expanded_bytes(set, &expanded).unwrap();
            assert!(expanded_only.seed().is_none());
            assert_eq!(expanded_only.public_key(), key.public_key());
            let der = expanded_only.to_pkcs8_der().unwrap();
            let reparsed = MlDsaPrivateKey::from_pkcs8_der(&der).unwrap();
            assert_eq!(reparsed.public_key(), key.public_key());

            // both form.
            let mut body = Vec::new();
            OctetStringRef::new(&[3u8; 32])
                .unwrap()
                .encode_to_vec(&mut body)
                .unwrap();
            OctetStringRef::new(&expanded)
                .unwrap()
                .encode_to_vec(&mut body)
                .unwrap();
            let mut both = Vec::new();
            der::Header::new(Tag::Sequence, body.len())
                .unwrap()
                .encode_to_vec(&mut both)
                .unwrap();
            both.extend_from_slice(&body);
            let from_both = MlDsaPrivateKey::from_private_key_octets(set, &both).unwrap();
            assert_eq!(from_both.seed(), Some(&[3u8; 32]));

            // Deterministic signing and verification.
            let sig = key.sign(b"message").unwrap();
            assert_eq!(sig, key.sign(b"message").unwrap());
            assert_eq!(sig, expanded_only.sign(b"message").unwrap());
            psign_core::ml_dsa::verify(set, key.public_key(), b"message", &sig).unwrap();
        }
    }

    #[test]
    fn bare_seed_may_start_with_choice_tag_bytes() {
        for first in [0x04u8, 0x30, 0x80] {
            let mut seed = [0xaau8; 32];
            seed[0] = first;
            for set in MlDsaParameterSet::ALL {
                let key = MlDsaPrivateKey::from_private_key_octets(set, &seed)
                    .unwrap_or_else(|e| panic!("seed starting with {first:#04x}: {e:#}"));
                assert_eq!(key.seed(), Some(&seed));
                assert_eq!(
                    key.public_key(),
                    MlDsaPrivateKey::from_seed(set, &seed).public_key()
                );
            }
        }
    }

    #[test]
    fn rejects_inconsistent_and_foreign_keys() {
        let set = MlDsaParameterSet::MlDsa44;
        let key = MlDsaPrivateKey::from_seed(set, &[9u8; 32]);
        let mut expanded = key.expanded_key_bytes().to_vec();
        // Corrupt `tr` (bytes 64..128): signatures no longer verify under the derived public key.
        expanded[70] ^= 0xff;
        assert!(MlDsaPrivateKey::from_expanded_bytes(set, &expanded).is_err());
        assert!(MlDsaPrivateKey::from_expanded_bytes(set, &expanded[..100]).is_err());

        let rsa_pkcs8 = {
            use rsa::pkcs8::EncodePrivateKey as _;
            rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
                .unwrap()
                .to_pkcs8_der()
                .unwrap()
        };
        assert!(
            MlDsaPrivateKey::from_pem_or_der(rsa_pkcs8.as_bytes())
                .unwrap()
                .is_none()
        );
    }
}
