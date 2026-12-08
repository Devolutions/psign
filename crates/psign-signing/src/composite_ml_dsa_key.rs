//! Composite ML-DSA private keys (RFC 10073) for portable signing.
//!
//! A composite private key is the raw concatenation `mldsaSeed || tradSK`:
//!
//! - `mldsaSeed` is the 32-byte FIPS 204 seed of the ML-DSA component;
//! - `tradSK` is a DER `RSAPrivateKey` (two-prime, version 0) for RSA components, or a DER
//!   `ECPrivateKey` (RFC 5915, version 1, `parameters` set to the named curve, no `publicKey`) for
//!   ECDSA components.
//!
//! PKCS#8 `OneAsymmetricKey` carries the composite OID with absent parameters and those raw bytes
//! in `privateKey`. The optional PKCS#8 `publicKey` must equal the composite public key.
//!
//! Signing follows RFC 10073 §3.2 with the CMS / X.509 empty application context: the ML-DSA
//! component uses the deterministic variant with the composite `Label` as its context, ECDSA uses
//! RFC 6979 deterministic nonces, PKCS#1 v1.5 is deterministic, and RSASSA-PSS uses a random salt.

use anyhow::{Context as _, Result, anyhow, bail};
use der::asn1::{BitStringRef, ObjectIdentifier, OctetStringRef};
use der::{Decode as _, Encode as _, Reader as _, SliceReader};
use psign_core::composite_ml_dsa::{
    CompositeEcdsaCurve, CompositeMlDsaAlgorithm, CompositeRsaHash, CompositeTraditional,
};
use rsa::RsaPrivateKey;
use rsa::pkcs8::PrivateKeyInfo;
use x509_cert::Certificate;
use x509_cert::spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned};
use zeroize::Zeroizing;

use crate::ml_dsa_key::MlDsaPrivateKey;

#[derive(Clone)]
enum TraditionalPrivateKey {
    Rsa(Box<RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
    P521(p521::ecdsa::SigningKey),
}

/// `ECPrivateKey` (RFC 5915).
#[derive(der::Sequence)]
struct EcPrivateKeyDer<'a> {
    version: u8,
    private_key: OctetStringRef<'a>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    parameters: Option<ObjectIdentifier>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    public_key: Option<BitStringRef<'a>>,
}

/// A composite ML-DSA private key bound to its algorithm.
#[derive(Clone)]
pub struct CompositeMlDsaPrivateKey {
    algorithm: CompositeMlDsaAlgorithm,
    ml_dsa: MlDsaPrivateKey,
    traditional: TraditionalPrivateKey,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for CompositeMlDsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeMlDsaPrivateKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

fn random_ec_scalar_bytes(len: usize, top_byte_mask: u8) -> Zeroizing<Vec<u8>> {
    use rand::RngCore as _;
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes[0] &= top_byte_mask;
    bytes
}

impl TraditionalPrivateKey {
    fn generate(composite: CompositeMlDsaAlgorithm) -> Result<Self> {
        match composite.traditional() {
            CompositeTraditional::RsaPss { modulus_bits, .. }
            | CompositeTraditional::RsaPkcs1v15 { modulus_bits, .. } => {
                RsaPrivateKey::new(&mut rand::rngs::OsRng, modulus_bits)
                    .with_context(|| format!("generate {} RSA component", composite.name()))
                    .map(|key| Self::Rsa(Box::new(key)))
            }
            CompositeTraditional::Ecdsa(curve) => {
                // Rejection-sample a scalar in [1, n).
                let mask = if curve == CompositeEcdsaCurve::P521 {
                    0x01
                } else {
                    0xff
                };
                for _ in 0..64 {
                    let bytes = random_ec_scalar_bytes(curve.field_len(), mask);
                    if let Ok(key) = Self::ec_from_scalar(composite, curve, &bytes) {
                        return Ok(key);
                    }
                }
                bail!(
                    "generate {} ECDSA component: no valid scalar",
                    composite.name()
                )
            }
            CompositeTraditional::Ed25519 | CompositeTraditional::Ed448 => {
                composite.ensure_supported()?;
                unreachable!("unsupported traditional component")
            }
        }
    }

    fn ec_from_scalar(
        composite: CompositeMlDsaAlgorithm,
        curve: CompositeEcdsaCurve,
        scalar: &[u8],
    ) -> Result<Self> {
        if scalar.len() != curve.field_len() {
            bail!(
                "{} ECDSA private key must be {} bytes (got {})",
                composite.name(),
                curve.field_len(),
                scalar.len()
            );
        }
        let invalid = |_| anyhow!("{} ECDSA private key is out of range", composite.name());
        match curve {
            CompositeEcdsaCurve::P256 => p256::ecdsa::SigningKey::from_slice(scalar)
                .map(Self::P256)
                .map_err(invalid),
            CompositeEcdsaCurve::P384 => p384::ecdsa::SigningKey::from_slice(scalar)
                .map(Self::P384)
                .map_err(invalid),
            CompositeEcdsaCurve::P521 => p521::ecdsa::SigningKey::from_slice(scalar)
                .map(Self::P521)
                .map_err(invalid),
            _ => Err(anyhow!("{} is not supported", composite.name())),
        }
    }

    fn from_der(composite: CompositeMlDsaAlgorithm, der_bytes: &[u8]) -> Result<Self> {
        use rsa::pkcs1::{DecodeRsaPrivateKey as _, EncodeRsaPrivateKey as _};
        use rsa::traits::{PrivateKeyParts as _, PublicKeyParts as _};

        match composite.traditional() {
            CompositeTraditional::RsaPss { modulus_bits, .. }
            | CompositeTraditional::RsaPkcs1v15 { modulus_bits, .. } => {
                let key = RsaPrivateKey::from_pkcs1_der(der_bytes).map_err(|_| {
                    anyhow!(
                        "{} RSAPrivateKey is not a valid two-prime DER RSA private key",
                        composite.name()
                    )
                })?;
                if key.primes().len() != 2 {
                    bail!(
                        "{} RSAPrivateKey must have exactly two primes",
                        composite.name()
                    );
                }
                if key.n().bits() != modulus_bits {
                    bail!(
                        "{} requires a {modulus_bits}-bit RSA modulus (got {} bits)",
                        composite.name(),
                        key.n().bits()
                    );
                }
                // `from_pkcs1_der` validates n, e, d and the primes but recomputes the CRT values
                // instead of reading them: re-encoding must give back the input, so inconsistent
                // exponent1 / exponent2 / coefficient are rejected too.
                let canonical = key
                    .to_pkcs1_der()
                    .map_err(|e| anyhow!("encode {} RSAPrivateKey: {e}", composite.name()))?;
                if canonical.as_bytes() != der_bytes {
                    bail!(
                        "{} RSAPrivateKey CRT parameters do not match the key",
                        composite.name()
                    );
                }
                Ok(Self::Rsa(Box::new(key)))
            }
            CompositeTraditional::Ecdsa(curve) => {
                let parsed = EcPrivateKeyDer::from_der(der_bytes)
                    .map_err(|e| anyhow!("{} ECPrivateKey: {e}", composite.name()))?;
                if parsed.version != 1 {
                    bail!("{} ECPrivateKey version must be 1", composite.name());
                }
                if let Some(curve_oid) = parsed.parameters
                    && curve_oid != curve.oid()
                {
                    bail!(
                        "{} ECPrivateKey curve {curve_oid} does not match the algorithm",
                        composite.name()
                    );
                }
                if parsed.public_key.is_some() {
                    bail!(
                        "{} ECPrivateKey must not carry a publicKey (RFC 10073 §4.2)",
                        composite.name()
                    );
                }
                Self::ec_from_scalar(composite, curve, parsed.private_key.as_bytes())
            }
            CompositeTraditional::Ed25519 | CompositeTraditional::Ed448 => {
                composite.ensure_supported()?;
                unreachable!("unsupported traditional component")
            }
        }
    }

    fn to_der(&self, composite: CompositeMlDsaAlgorithm) -> Result<Zeroizing<Vec<u8>>> {
        use rsa::pkcs1::EncodeRsaPrivateKey as _;

        let ec = |scalar: &[u8], curve: CompositeEcdsaCurve| -> Result<Zeroizing<Vec<u8>>> {
            let encoded = EcPrivateKeyDer {
                version: 1,
                private_key: OctetStringRef::new(scalar)
                    .map_err(|e| anyhow!("ECPrivateKey privateKey: {e}"))?,
                parameters: Some(curve.oid()),
                public_key: None,
            };
            encoded
                .to_der()
                .map(Zeroizing::new)
                .map_err(|e| anyhow!("encode {} ECPrivateKey: {e}", composite.name()))
        };
        match self {
            Self::Rsa(key) => key
                .to_pkcs1_der()
                .map(|doc| Zeroizing::new(doc.as_bytes().to_vec()))
                .map_err(|e| anyhow!("encode {} RSAPrivateKey: {e}", composite.name())),
            Self::P256(key) => ec(
                &Zeroizing::new(key.to_bytes().to_vec()),
                CompositeEcdsaCurve::P256,
            ),
            Self::P384(key) => ec(
                &Zeroizing::new(key.to_bytes().to_vec()),
                CompositeEcdsaCurve::P384,
            ),
            Self::P521(key) => ec(
                &Zeroizing::new(key.to_bytes().to_vec()),
                CompositeEcdsaCurve::P521,
            ),
        }
    }

    fn public_key(&self) -> Result<Vec<u8>> {
        use rsa::pkcs1::EncodeRsaPublicKey as _;
        match self {
            Self::Rsa(key) => key
                .to_public_key()
                .to_pkcs1_der()
                .map(|doc| doc.as_bytes().to_vec())
                .map_err(|e| anyhow!("encode RSAPublicKey: {e}")),
            Self::P256(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
            Self::P384(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
            Self::P521(key) => Ok(key.verifying_key().to_sec1_point(false).as_bytes().to_vec()),
        }
    }

    fn sign(&self, composite: CompositeMlDsaAlgorithm, m_prime: &[u8]) -> Result<Vec<u8>> {
        use p256::ecdsa::signature::Signer as _;
        use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _};

        match (self, composite.traditional()) {
            (Self::Rsa(key), CompositeTraditional::RsaPss { hash, .. }) => Ok(match hash {
                CompositeRsaHash::Sha256 => {
                    rsa::pss::SigningKey::<sha2::Sha256>::new((**key).clone())
                        .sign_with_rng(&mut rand::rngs::OsRng, m_prime)
                        .to_vec()
                }
                CompositeRsaHash::Sha384 => {
                    rsa::pss::SigningKey::<sha2::Sha384>::new((**key).clone())
                        .sign_with_rng(&mut rand::rngs::OsRng, m_prime)
                        .to_vec()
                }
            }),
            (Self::Rsa(key), CompositeTraditional::RsaPkcs1v15 { hash, .. }) => Ok(match hash {
                CompositeRsaHash::Sha256 => {
                    rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new((**key).clone())
                        .sign(m_prime)
                        .to_vec()
                }
                CompositeRsaHash::Sha384 => {
                    rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new((**key).clone())
                        .sign(m_prime)
                        .to_vec()
                }
            }),
            (Self::P256(key), _) => {
                let sig: p256::ecdsa::Signature = key.sign(m_prime);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            (Self::P384(key), _) => {
                let sig: p384::ecdsa::Signature = key.sign(m_prime);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            (Self::P521(key), _) => {
                let sig: p521::ecdsa::Signature = key.sign(m_prime);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            _ => bail!("private key does not match {}", composite.name()),
        }
    }
}

impl CompositeMlDsaPrivateKey {
    fn from_parts(
        algorithm: CompositeMlDsaAlgorithm,
        ml_dsa: MlDsaPrivateKey,
        traditional: TraditionalPrivateKey,
    ) -> Result<Self> {
        let mut public_key = ml_dsa.public_key().to_vec();
        public_key.extend_from_slice(&traditional.public_key()?);
        // Validates the traditional public key encoding and size.
        psign_core::composite_ml_dsa::CompositePublicKey::parse(algorithm, &public_key)?;
        Ok(Self {
            algorithm,
            ml_dsa,
            traditional,
            public_key,
        })
    }

    /// Generate a fresh key from the operating-system RNG (RSA components use exponent 65537).
    ///
    /// # Errors
    ///
    /// Returns an error when `algorithm` is not supported or key generation fails.
    pub fn generate(algorithm: CompositeMlDsaAlgorithm) -> Result<Self> {
        algorithm.ensure_supported()?;
        let ml_dsa = MlDsaPrivateKey::generate(algorithm.ml_dsa_parameter_set());
        let traditional = TraditionalPrivateKey::generate(algorithm)?;
        Self::from_parts(algorithm, ml_dsa, traditional)
    }

    /// Decode the raw composite private key `mldsaSeed || tradSK` (RFC 10073 §4.2).
    ///
    /// # Errors
    ///
    /// Returns an error when the algorithm is unsupported or either component is malformed.
    pub fn from_private_key_bytes(
        algorithm: CompositeMlDsaAlgorithm,
        bytes: &[u8],
    ) -> Result<Self> {
        algorithm.ensure_supported()?;
        if bytes.len() <= 32 {
            bail!(
                "{} private key is too short ({} bytes)",
                algorithm.name(),
                bytes.len()
            );
        }
        let (seed, trad) = bytes.split_at(32);
        let mut seed_array = Zeroizing::new([0u8; 32]);
        seed_array.copy_from_slice(seed);
        let ml_dsa = MlDsaPrivateKey::from_seed(algorithm.ml_dsa_parameter_set(), &seed_array);
        let traditional = TraditionalPrivateKey::from_der(algorithm, trad)?;
        Self::from_parts(algorithm, ml_dsa, traditional)
    }

    /// Whether DER `PrivateKeyInfo` bytes declare a composite ML-DSA algorithm OID (even if a later
    /// field is malformed, so callers route them to [`Self::from_pkcs8_der`]).
    #[must_use]
    pub fn is_composite_pkcs8_der(der_bytes: &[u8]) -> bool {
        pkcs8_algorithm_oid(der_bytes)
            .and_then(|oid| CompositeMlDsaAlgorithm::from_oid(&oid))
            .is_some()
    }

    /// Parse PEM (`PRIVATE KEY`) or DER PKCS#8 bytes, returning `Ok(None)` when they hold a key of
    /// another algorithm.
    ///
    /// # Errors
    ///
    /// Returns an error when the bytes declare a composite key that cannot be decoded.
    pub fn from_pem_or_der(bytes: &[u8]) -> Result<Option<Self>> {
        let der = if let Ok(text) = std::str::from_utf8(bytes)
            && text.contains("-----BEGIN")
        {
            match crate::ml_dsa_key::pem_private_key_der(text)? {
                Some(der) => der,
                None => return Ok(None),
            }
        } else {
            Zeroizing::new(bytes.to_vec())
        };
        if !Self::is_composite_pkcs8_der(&der) {
            return Ok(None);
        }
        Self::from_pkcs8_der(&der).map(Some)
    }

    /// Parse DER PKCS#8 `PrivateKeyInfo` / `OneAsymmetricKey` carrying a composite key.
    ///
    /// # Errors
    ///
    /// Returns an error when the structure, algorithm or key material is invalid.
    pub fn from_pkcs8_der(der_bytes: &[u8]) -> Result<Self> {
        let info = PrivateKeyInfo::try_from(der_bytes)
            .map_err(|e| anyhow!("decode PKCS#8 PrivateKeyInfo: {e}"))?;
        let algorithm =
            CompositeMlDsaAlgorithm::from_oid(&info.algorithm.oid).ok_or_else(|| {
                anyhow!(
                    "PKCS#8 private key algorithm {} is not composite ML-DSA",
                    info.algorithm.oid
                )
            })?;
        if info.algorithm.parameters.is_some() {
            bail!(
                "{} PKCS#8 AlgorithmIdentifier parameters must be absent",
                algorithm.name()
            );
        }
        let key = Self::from_private_key_bytes(algorithm, info.private_key)?;
        if let Some(public_key) = info.public_key
            && public_key != key.public_key.as_slice()
        {
            bail!(
                "{} PKCS#8 publicKey does not match the private key",
                algorithm.name()
            );
        }
        Ok(key)
    }

    /// Composite algorithm.
    #[must_use]
    pub fn algorithm(&self) -> CompositeMlDsaAlgorithm {
        self.algorithm
    }

    /// Serialized composite public key `mldsaPK || tradPK`.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Raw composite private key `mldsaSeed || tradSK`.
    ///
    /// # Errors
    ///
    /// Returns an error if the traditional component cannot be encoded.
    pub fn private_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        let seed = self
            .ml_dsa
            .seed()
            .ok_or_else(|| anyhow!("composite ML-DSA component has no seed"))?;
        let trad = self.traditional.to_der(self.algorithm)?;
        let mut out = Zeroizing::new(Vec::with_capacity(32 + trad.len()));
        out.extend_from_slice(seed);
        out.extend_from_slice(&trad);
        Ok(out)
    }

    /// `SubjectPublicKeyInfo` for the public key.
    ///
    /// # Errors
    ///
    /// Returns an error if encoding fails.
    pub fn subject_public_key_info(&self) -> Result<SubjectPublicKeyInfoOwned> {
        self.algorithm.subject_public_key_info(&self.public_key)
    }

    /// Composite signature over `message` with the empty application context (X.509 and CMS).
    ///
    /// # Errors
    ///
    /// Returns an error if either component fails to sign.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_with_context(message, &[])
    }

    /// Composite signature `mldsaSig || tradSig` over `message` with application context `ctx`.
    ///
    /// # Errors
    ///
    /// Returns an error if `ctx` is longer than 255 bytes or a component fails to sign.
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        let m_prime =
            psign_core::composite_ml_dsa::message_representative(self.algorithm, message, ctx)?;
        let mut signature = self
            .ml_dsa
            .sign_with_context(&m_prime, self.algorithm.label().as_bytes())?;
        signature.extend_from_slice(&self.traditional.sign(self.algorithm, &m_prime)?);
        Ok(signature)
    }

    /// Whether `cert`'s subject public key is this key's public key.
    #[must_use]
    pub fn matches_certificate(&self, cert: &Certificate) -> bool {
        psign_core::composite_ml_dsa::spki_public_key(&cert.tbs_certificate.subject_public_key_info)
            .map(|(alg, key)| alg == self.algorithm && key == self.public_key.as_slice())
            .unwrap_or(false)
    }

    /// Fail unless `cert` carries this key's public key.
    ///
    /// # Errors
    ///
    /// Returns an error when the certificate key differs.
    pub fn ensure_matches_certificate(&self, cert: &Certificate) -> Result<()> {
        if self.matches_certificate(cert) {
            Ok(())
        } else {
            bail!(
                "{} private key does not match certificate public key",
                self.algorithm.name()
            )
        }
    }

    /// DER PKCS#8 `PrivateKeyInfo` (v1, no public key, no attributes).
    ///
    /// # Errors
    ///
    /// Returns an error if encoding fails.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>> {
        let octets = self.private_key_bytes()?;
        PrivateKeyInfo::new(
            AlgorithmIdentifierRef {
                oid: self.algorithm.oid(),
                parameters: None,
            },
            &octets,
        )
        .to_der()
        .map(Zeroizing::new)
        .map_err(|e| anyhow!("encode composite ML-DSA PKCS#8: {e}"))
    }

    /// PEM PKCS#8 (`-----BEGIN PRIVATE KEY-----`).
    ///
    /// # Errors
    ///
    /// Returns an error if encoding fails.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        let der = self.to_pkcs8_der()?;
        Ok(Zeroizing::new(crate::ml_dsa_key::pem_encode(
            "PRIVATE KEY",
            &der,
        )))
    }
}

/// `privateKeyAlgorithm` OID of DER PKCS#8 bytes, read without decoding the rest.
fn pkcs8_algorithm_oid(der_bytes: &[u8]) -> Option<ObjectIdentifier> {
    fn peek(der_bytes: &[u8]) -> der::Result<ObjectIdentifier> {
        let mut outer = SliceReader::new(der_bytes)?;
        let outer_hdr = der::Header::decode(&mut outer)?;
        if outer_hdr.tag != der::Tag::Sequence {
            return Err(outer_hdr.tag.unexpected_error(Some(der::Tag::Sequence)));
        }
        let mut seq = SliceReader::new(outer.read_slice(outer_hdr.length)?)?;
        let _version = seq.tlv_bytes()?;
        let alg_hdr = der::Header::decode(&mut seq)?;
        if alg_hdr.tag != der::Tag::Sequence {
            return Err(alg_hdr.tag.unexpected_error(Some(der::Tag::Sequence)));
        }
        let mut alg = SliceReader::new(seq.read_slice(alg_hdr.length)?)?;
        ObjectIdentifier::decode(&mut alg)
    }
    peek(der_bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_algorithms() -> impl Iterator<Item = CompositeMlDsaAlgorithm> {
        // RSA key generation is slow in debug builds; cover one RSA size of each padding.
        CompositeMlDsaAlgorithm::SUPPORTED
            .into_iter()
            .filter(|alg| {
                !matches!(
                    alg.traditional(),
                    CompositeTraditional::RsaPss { modulus_bits, .. }
                        | CompositeTraditional::RsaPkcs1v15 { modulus_bits, .. }
                        if modulus_bits > 2048
                )
            })
    }

    #[test]
    fn sign_verify_and_pkcs8_round_trip() {
        for alg in fast_algorithms() {
            let key = CompositeMlDsaPrivateKey::generate(alg).unwrap();
            let msg = b"psign composite ML-DSA";
            let sig = key.sign(msg).unwrap();
            psign_core::composite_ml_dsa::verify(alg, key.public_key(), msg, &sig, &[]).unwrap();
            assert!(
                psign_core::composite_ml_dsa::verify(alg, key.public_key(), b"other", &sig, &[])
                    .is_err()
            );
            let ctx_sig = key.sign_with_context(msg, b"ctx").unwrap();
            psign_core::composite_ml_dsa::verify(alg, key.public_key(), msg, &ctx_sig, b"ctx")
                .unwrap();
            assert!(
                psign_core::composite_ml_dsa::verify(alg, key.public_key(), msg, &ctx_sig, &[])
                    .is_err()
            );

            // Tampering with either component fails.
            let mut bad = sig.clone();
            bad[5] ^= 1;
            assert!(
                psign_core::composite_ml_dsa::verify(alg, key.public_key(), msg, &bad, &[])
                    .is_err()
            );
            let mut bad = sig.clone();
            let last = bad.len() - 3;
            bad[last] ^= 1;
            assert!(
                psign_core::composite_ml_dsa::verify(alg, key.public_key(), msg, &bad, &[])
                    .is_err()
            );

            let der = key.to_pkcs8_der().unwrap();
            assert!(CompositeMlDsaPrivateKey::is_composite_pkcs8_der(&der));
            let reloaded = CompositeMlDsaPrivateKey::from_pkcs8_der(&der).unwrap();
            assert_eq!(reloaded.public_key(), key.public_key());
            assert_eq!(
                reloaded.private_key_bytes().unwrap().as_slice(),
                key.private_key_bytes().unwrap().as_slice()
            );
            let pem = key.to_pkcs8_pem().unwrap();
            let from_pem = CompositeMlDsaPrivateKey::from_pem_or_der(pem.as_bytes())
                .unwrap()
                .expect("composite PEM");
            assert_eq!(from_pem.public_key(), key.public_key());
        }
    }

    #[test]
    fn ecdsa_and_pkcs1_signatures_are_deterministic() {
        for alg in [
            CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512,
            CompositeMlDsaAlgorithm::MlDsa44Rsa2048Pkcs15Sha256,
        ] {
            let key = CompositeMlDsaPrivateKey::generate(alg).unwrap();
            assert_eq!(key.sign(b"m").unwrap(), key.sign(b"m").unwrap());
        }
    }

    #[test]
    fn rejects_unsupported_and_mismatched_keys() {
        assert!(
            CompositeMlDsaPrivateKey::generate(CompositeMlDsaAlgorithm::MlDsa65Ed25519Sha512)
                .is_err()
        );
        let p256 =
            CompositeMlDsaPrivateKey::generate(CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512)
                .unwrap();
        let bytes = p256.private_key_bytes().unwrap();
        // The same bytes under a P-384 algorithm have the wrong curve.
        assert!(
            CompositeMlDsaPrivateKey::from_private_key_bytes(
                CompositeMlDsaAlgorithm::MlDsa65EcdsaP384Sha512,
                &bytes
            )
            .is_err()
        );
        // An ECPrivateKey that carries publicKey is rejected.
        let parsed = EcPrivateKeyDer::from_der(&bytes[32..]).unwrap();
        let point = p256.public_key()[1952..].to_vec();
        let with_pub = EcPrivateKeyDer {
            version: 1,
            private_key: parsed.private_key,
            parameters: parsed.parameters,
            public_key: Some(BitStringRef::from_bytes(&point).unwrap()),
        }
        .to_der()
        .unwrap();
        let mut sk = bytes[..32].to_vec();
        sk.extend_from_slice(&with_pub);
        let err = CompositeMlDsaPrivateKey::from_private_key_bytes(
            CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512,
            &sk,
        )
        .unwrap_err();
        assert!(err.to_string().contains("publicKey"), "{err:#}");
    }

    #[test]
    fn rejects_inconsistent_rsa_private_keys() {
        let alg = CompositeMlDsaAlgorithm::MlDsa44Rsa2048Pkcs15Sha256;
        let key = CompositeMlDsaPrivateKey::generate(alg).unwrap();
        let bytes = key.private_key_bytes().unwrap();
        let rsa_der = &bytes[32..];
        let tampered = |edit: &dyn Fn(&mut rsa::pkcs1::RsaPrivateKey<'_>)| {
            let mut parsed = rsa::pkcs1::RsaPrivateKey::from_der(rsa_der).unwrap();
            edit(&mut parsed);
            let mut sk = bytes[..32].to_vec();
            sk.extend_from_slice(&parsed.to_der().unwrap());
            CompositeMlDsaPrivateKey::from_private_key_bytes(alg, &sk)
                .expect_err("tampered RSAPrivateKey must be rejected")
                .to_string()
        };

        // d no longer inverts e modulo p-1 and q-1.
        let err = tampered(&|k| k.private_exponent = k.public_exponent);
        assert_eq!(
            err,
            "MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey is not a valid two-prime DER RSA private key"
        );
        // BER (a non-minimal length) is not DER.
        assert_eq!(rsa_der[1], 0x82);
        let mut sk = bytes[..32].to_vec();
        sk.extend_from_slice(&[0x30, 0x83, 0x00]);
        sk.extend_from_slice(&rsa_der[2..]);
        let err = CompositeMlDsaPrivateKey::from_private_key_bytes(alg, &sk)
            .expect_err("BER RSAPrivateKey must be rejected")
            .to_string();
        assert_eq!(
            err,
            "MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey is not a valid two-prime DER RSA private key"
        );
        // The CRT exponents are swapped, so the stored dP / dQ do not match d.
        let err = tampered(&|k| std::mem::swap(&mut k.exponent1, &mut k.exponent2));
        assert_eq!(
            err,
            "MLDSA44-RSA2048-PKCS15-SHA256 RSAPrivateKey CRT parameters do not match the key"
        );
    }

    #[test]
    fn ec_private_keys_without_parameters_re_encode_with_the_curve() {
        let alg = CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512;
        let key = CompositeMlDsaPrivateKey::generate(alg).unwrap();
        let bytes = key.private_key_bytes().unwrap();
        let parsed = EcPrivateKeyDer::from_der(&bytes[32..]).unwrap();
        let bare = EcPrivateKeyDer {
            parameters: None,
            ..parsed
        }
        .to_der()
        .unwrap();
        let mut sk = bytes[..32].to_vec();
        sk.extend_from_slice(&bare);
        let reloaded = CompositeMlDsaPrivateKey::from_private_key_bytes(alg, &sk).unwrap();
        assert_eq!(
            reloaded.private_key_bytes().unwrap().as_slice(),
            bytes.as_slice()
        );
    }
}
