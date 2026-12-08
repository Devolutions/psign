//! Composite ML-DSA (RFC 10073) signature verification for X.509 certificates, CRLs, OCSP
//! responses, and CMS / Authenticode `SignerInfo` values (RFC 10082).
//!
//! A composite signature pairs a pure ML-DSA component (FIPS 204) with a traditional signature over
//! the same message representative
//!
//! ```text
//! M' = Prefix || Label || len(ctx) || ctx || PH(M)
//! ```
//!
//! The ML-DSA component signs `M'` with the algorithm's `Label` as its FIPS 204 context string. The
//! traditional component signs `M'` with its own hash. Both must verify. Keys and signatures are the
//! plain concatenations `mldsaPK || tradPK` and `mldsaSig || tradSig`. All algorithm identifiers
//! carry **absent** parameters.
//!
//! psign implements the composites whose traditional component is RSA (RSASSA-PSS or PKCS#1 v1.5) or
//! ECDSA over a NIST curve (P-256, P-384, P-521). This covers the RFC 10073 §10.4 recommendations
//! `id-MLDSA65-ECDSA-P256-SHA512`, `id-MLDSA65-RSA3072-PSS-SHA512`, `id-MLDSA44-ECDSA-P256-SHA256`
//! and `id-MLDSA87-ECDSA-P384-SHA512`. The Ed25519, Ed448 and Brainpool composites are recognized
//! by OID but rejected as unsupported.

use anyhow::{Result, anyhow};
use der::Encode as _;
use der::asn1::ObjectIdentifier;
use sha2::Digest as _;
use x509_cert::Certificate;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

use crate::ml_dsa::MlDsaParameterSet;

/// `Prefix` of the composite message representative: ASCII `CompositeAlgorithmSignatures2025`.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// Largest application context string (`ctx`) a composite signature accepts.
pub const MAX_CONTEXT_LEN: usize = 255;

/// `id-sha256`.
pub const DIGEST_OID_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// `id-sha512`.
pub const DIGEST_OID_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
/// `id-shake256`.
pub const DIGEST_OID_SHAKE256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.12");

/// Pre-hash function `PH` applied to the message before building `M'`.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompositePreHash {
    /// SHA-256 (32-byte output).
    Sha256,
    /// SHA-512 (64-byte output).
    Sha512,
    /// SHAKE256 with a 64-byte output.
    Shake256,
}

impl CompositePreHash {
    /// Display name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha512 => "SHA-512",
            Self::Shake256 => "SHAKE256",
        }
    }

    /// Output length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 | Self::Shake256 => 64,
        }
    }

    /// Digest OID that RFC 10082 requires for `SignerInfo.digestAlgorithm`.
    pub fn digest_oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => DIGEST_OID_SHA256,
            Self::Sha512 => DIGEST_OID_SHA512,
            Self::Shake256 => DIGEST_OID_SHAKE256,
        }
    }

    fn digest(self, message: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Sha256 => Ok(sha2::Sha256::digest(message).to_vec()),
            Self::Sha512 => Ok(sha2::Sha512::digest(message).to_vec()),
            Self::Shake256 => Err(anyhow!("SHAKE256 pre-hash is not supported")),
        }
    }
}

/// Hash used inside an RSA traditional component.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompositeRsaHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
}

/// ECDSA curve of a traditional component (its hash follows the curve: SHA-256 for 256-bit curves,
/// SHA-384 for 384-bit curves, SHA-512 for P-521).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompositeEcdsaCurve {
    /// NIST P-256 (`secp256r1`) with `ecdsa-with-SHA256`.
    P256,
    /// NIST P-384 (`secp384r1`) with `ecdsa-with-SHA384`.
    P384,
    /// NIST P-521 (`secp521r1`) with `ecdsa-with-SHA512`.
    P521,
    /// `brainpoolP256r1` with `ecdsa-with-SHA256` (not supported by psign).
    BrainpoolP256r1,
    /// `brainpoolP384r1` with `ecdsa-with-SHA384` (not supported by psign).
    BrainpoolP384r1,
}

impl CompositeEcdsaCurve {
    /// Field element / scalar size in bytes.
    pub fn field_len(self) -> usize {
        match self {
            Self::P256 | Self::BrainpoolP256r1 => 32,
            Self::P384 | Self::BrainpoolP384r1 => 48,
            Self::P521 => 66,
        }
    }

    /// Named-curve OID (`ECParameters.namedCurve`).
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::P256 => ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7"),
            Self::P384 => ObjectIdentifier::new_unwrap("1.3.132.0.34"),
            Self::P521 => ObjectIdentifier::new_unwrap("1.3.132.0.35"),
            Self::BrainpoolP256r1 => ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7"),
            Self::BrainpoolP384r1 => ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11"),
        }
    }

    /// Uncompressed SEC1 point size (`0x04 || X || Y`).
    pub fn public_key_len(self) -> usize {
        1 + 2 * self.field_len()
    }
}

/// Traditional component of a composite algorithm.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompositeTraditional {
    /// RSASSA-PSS with MGF1 over the same hash and a salt as long as the hash output.
    RsaPss {
        /// Exact modulus size.
        modulus_bits: usize,
        /// Message and MGF1 hash.
        hash: CompositeRsaHash,
    },
    /// RSASSA-PKCS1-v1_5.
    RsaPkcs1v15 {
        /// Exact modulus size.
        modulus_bits: usize,
        /// Message hash.
        hash: CompositeRsaHash,
    },
    /// ECDSA with a DER `Ecdsa-Sig-Value` signature.
    Ecdsa(CompositeEcdsaCurve),
    /// Ed25519 (not supported by psign).
    Ed25519,
    /// Ed448 (not supported by psign).
    Ed448,
}

impl CompositeTraditional {
    /// Whether psign implements this traditional algorithm.
    pub fn is_supported(self) -> bool {
        match self {
            Self::RsaPss { .. } | Self::RsaPkcs1v15 { .. } => true,
            Self::Ecdsa(curve) => matches!(
                curve,
                CompositeEcdsaCurve::P256 | CompositeEcdsaCurve::P384 | CompositeEcdsaCurve::P521
            ),
            Self::Ed25519 | Self::Ed448 => false,
        }
    }
}

/// Composite ML-DSA algorithms of RFC 10073 (OIDs `1.3.6.1.5.5.7.6.37` to `.54`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum CompositeMlDsaAlgorithm {
    /// `id-MLDSA44-RSA2048-PSS-SHA256`.
    MlDsa44Rsa2048PssSha256,
    /// `id-MLDSA44-RSA2048-PKCS15-SHA256`.
    MlDsa44Rsa2048Pkcs15Sha256,
    /// `id-MLDSA44-Ed25519-SHA512` (not supported by psign).
    MlDsa44Ed25519Sha512,
    /// `id-MLDSA44-ECDSA-P256-SHA256`.
    MlDsa44EcdsaP256Sha256,
    /// `id-MLDSA65-RSA3072-PSS-SHA512`.
    MlDsa65Rsa3072PssSha512,
    /// `id-MLDSA65-RSA3072-PKCS15-SHA512`.
    MlDsa65Rsa3072Pkcs15Sha512,
    /// `id-MLDSA65-RSA4096-PSS-SHA512`.
    MlDsa65Rsa4096PssSha512,
    /// `id-MLDSA65-RSA4096-PKCS15-SHA512`.
    MlDsa65Rsa4096Pkcs15Sha512,
    /// `id-MLDSA65-ECDSA-P256-SHA512`.
    MlDsa65EcdsaP256Sha512,
    /// `id-MLDSA65-ECDSA-P384-SHA512`.
    MlDsa65EcdsaP384Sha512,
    /// `id-MLDSA65-ECDSA-brainpoolP256r1-SHA512` (not supported by psign).
    MlDsa65EcdsaBrainpoolP256r1Sha512,
    /// `id-MLDSA65-Ed25519-SHA512` (not supported by psign).
    MlDsa65Ed25519Sha512,
    /// `id-MLDSA87-ECDSA-P384-SHA512`.
    MlDsa87EcdsaP384Sha512,
    /// `id-MLDSA87-ECDSA-brainpoolP384r1-SHA512` (not supported by psign).
    MlDsa87EcdsaBrainpoolP384r1Sha512,
    /// `id-MLDSA87-Ed448-SHAKE256` (not supported by psign).
    MlDsa87Ed448Shake256,
    /// `id-MLDSA87-RSA3072-PSS-SHA512`.
    MlDsa87Rsa3072PssSha512,
    /// `id-MLDSA87-RSA4096-PSS-SHA512`.
    MlDsa87Rsa4096PssSha512,
    /// `id-MLDSA87-ECDSA-P521-SHA512`.
    MlDsa87EcdsaP521Sha512,
}

struct Spec {
    oid: ObjectIdentifier,
    name: &'static str,
    cli_name: &'static str,
    label: &'static str,
    ml_dsa: MlDsaParameterSet,
    traditional: CompositeTraditional,
    prehash: CompositePreHash,
}

const fn rsa_pss(modulus_bits: usize, hash: CompositeRsaHash) -> CompositeTraditional {
    CompositeTraditional::RsaPss { modulus_bits, hash }
}

const fn rsa_pkcs1(modulus_bits: usize, hash: CompositeRsaHash) -> CompositeTraditional {
    CompositeTraditional::RsaPkcs1v15 { modulus_bits, hash }
}

macro_rules! spec {
    ($arc:literal, $name:literal, $cli:literal, $label:literal, $ml:ident, $trad:expr, $ph:ident) => {
        Spec {
            oid: ObjectIdentifier::new_unwrap(concat!("1.3.6.1.5.5.7.6.", $arc)),
            name: $name,
            cli_name: $cli,
            label: $label,
            ml_dsa: MlDsaParameterSet::$ml,
            traditional: $trad,
            prehash: CompositePreHash::$ph,
        }
    };
}

use CompositeEcdsaCurve as Curve;
use CompositeRsaHash as RsaHash;

// Order matches `CompositeMlDsaAlgorithm::ALL`.
static SPECS: [Spec; 18] = [
    spec!(
        "37",
        "MLDSA44-RSA2048-PSS-SHA256",
        "mldsa44-rsa2048-pss-sha256",
        "COMPSIG-MLDSA44-RSA2048-PSS-SHA256",
        MlDsa44,
        rsa_pss(2048, RsaHash::Sha256),
        Sha256
    ),
    spec!(
        "38",
        "MLDSA44-RSA2048-PKCS15-SHA256",
        "mldsa44-rsa2048-pkcs15-sha256",
        "COMPSIG-MLDSA44-RSA2048-PKCS15-SHA256",
        MlDsa44,
        rsa_pkcs1(2048, RsaHash::Sha256),
        Sha256
    ),
    spec!(
        "39",
        "MLDSA44-Ed25519-SHA512",
        "mldsa44-ed25519-sha512",
        "COMPSIG-MLDSA44-Ed25519-SHA512",
        MlDsa44,
        CompositeTraditional::Ed25519,
        Sha512
    ),
    spec!(
        "40",
        "MLDSA44-ECDSA-P256-SHA256",
        "mldsa44-ecdsa-p256-sha256",
        "COMPSIG-MLDSA44-ECDSA-P256-SHA256",
        MlDsa44,
        CompositeTraditional::Ecdsa(Curve::P256),
        Sha256
    ),
    spec!(
        "41",
        "MLDSA65-RSA3072-PSS-SHA512",
        "mldsa65-rsa3072-pss-sha512",
        "COMPSIG-MLDSA65-RSA3072-PSS-SHA512",
        MlDsa65,
        rsa_pss(3072, RsaHash::Sha256),
        Sha512
    ),
    spec!(
        "42",
        "MLDSA65-RSA3072-PKCS15-SHA512",
        "mldsa65-rsa3072-pkcs15-sha512",
        "COMPSIG-MLDSA65-RSA3072-PKCS15-SHA512",
        MlDsa65,
        rsa_pkcs1(3072, RsaHash::Sha256),
        Sha512
    ),
    spec!(
        "43",
        "MLDSA65-RSA4096-PSS-SHA512",
        "mldsa65-rsa4096-pss-sha512",
        "COMPSIG-MLDSA65-RSA4096-PSS-SHA512",
        MlDsa65,
        rsa_pss(4096, RsaHash::Sha384),
        Sha512
    ),
    spec!(
        "44",
        "MLDSA65-RSA4096-PKCS15-SHA512",
        "mldsa65-rsa4096-pkcs15-sha512",
        "COMPSIG-MLDSA65-RSA4096-PKCS15-SHA512",
        MlDsa65,
        rsa_pkcs1(4096, RsaHash::Sha384),
        Sha512
    ),
    spec!(
        "45",
        "MLDSA65-ECDSA-P256-SHA512",
        "mldsa65-ecdsa-p256-sha512",
        "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        MlDsa65,
        CompositeTraditional::Ecdsa(Curve::P256),
        Sha512
    ),
    spec!(
        "46",
        "MLDSA65-ECDSA-P384-SHA512",
        "mldsa65-ecdsa-p384-sha512",
        "COMPSIG-MLDSA65-ECDSA-P384-SHA512",
        MlDsa65,
        CompositeTraditional::Ecdsa(Curve::P384),
        Sha512
    ),
    spec!(
        "47",
        "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
        "mldsa65-ecdsa-brainpoolp256r1-sha512",
        "COMPSIG-MLDSA65-ECDSA-BP256-SHA512",
        MlDsa65,
        CompositeTraditional::Ecdsa(Curve::BrainpoolP256r1),
        Sha512
    ),
    spec!(
        "48",
        "MLDSA65-Ed25519-SHA512",
        "mldsa65-ed25519-sha512",
        "COMPSIG-MLDSA65-Ed25519-SHA512",
        MlDsa65,
        CompositeTraditional::Ed25519,
        Sha512
    ),
    spec!(
        "49",
        "MLDSA87-ECDSA-P384-SHA512",
        "mldsa87-ecdsa-p384-sha512",
        "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
        MlDsa87,
        CompositeTraditional::Ecdsa(Curve::P384),
        Sha512
    ),
    spec!(
        "50",
        "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
        "mldsa87-ecdsa-brainpoolp384r1-sha512",
        "COMPSIG-MLDSA87-ECDSA-BP384-SHA512",
        MlDsa87,
        CompositeTraditional::Ecdsa(Curve::BrainpoolP384r1),
        Sha512
    ),
    spec!(
        "51",
        "MLDSA87-Ed448-SHAKE256",
        "mldsa87-ed448-shake256",
        "COMPSIG-MLDSA87-Ed448-SHAKE256",
        MlDsa87,
        CompositeTraditional::Ed448,
        Shake256
    ),
    spec!(
        "52",
        "MLDSA87-RSA3072-PSS-SHA512",
        "mldsa87-rsa3072-pss-sha512",
        "COMPSIG-MLDSA87-RSA3072-PSS-SHA512",
        MlDsa87,
        rsa_pss(3072, RsaHash::Sha256),
        Sha512
    ),
    spec!(
        "53",
        "MLDSA87-RSA4096-PSS-SHA512",
        "mldsa87-rsa4096-pss-sha512",
        "COMPSIG-MLDSA87-RSA4096-PSS-SHA512",
        MlDsa87,
        rsa_pss(4096, RsaHash::Sha384),
        Sha512
    ),
    spec!(
        "54",
        "MLDSA87-ECDSA-P521-SHA512",
        "mldsa87-ecdsa-p521-sha512",
        "COMPSIG-MLDSA87-ECDSA-P521-SHA512",
        MlDsa87,
        CompositeTraditional::Ecdsa(Curve::P521),
        Sha512
    ),
];

impl CompositeMlDsaAlgorithm {
    /// Every RFC 10073 composite algorithm, in OID order.
    pub const ALL: [Self; 18] = [
        Self::MlDsa44Rsa2048PssSha256,
        Self::MlDsa44Rsa2048Pkcs15Sha256,
        Self::MlDsa44Ed25519Sha512,
        Self::MlDsa44EcdsaP256Sha256,
        Self::MlDsa65Rsa3072PssSha512,
        Self::MlDsa65Rsa3072Pkcs15Sha512,
        Self::MlDsa65Rsa4096PssSha512,
        Self::MlDsa65Rsa4096Pkcs15Sha512,
        Self::MlDsa65EcdsaP256Sha512,
        Self::MlDsa65EcdsaP384Sha512,
        Self::MlDsa65EcdsaBrainpoolP256r1Sha512,
        Self::MlDsa65Ed25519Sha512,
        Self::MlDsa87EcdsaP384Sha512,
        Self::MlDsa87EcdsaBrainpoolP384r1Sha512,
        Self::MlDsa87Ed448Shake256,
        Self::MlDsa87Rsa3072PssSha512,
        Self::MlDsa87Rsa4096PssSha512,
        Self::MlDsa87EcdsaP521Sha512,
    ];

    /// The algorithms psign signs and verifies (RSA and NIST-curve ECDSA components), in OID order.
    pub const SUPPORTED: [Self; 13] = [
        Self::MlDsa44Rsa2048PssSha256,
        Self::MlDsa44Rsa2048Pkcs15Sha256,
        Self::MlDsa44EcdsaP256Sha256,
        Self::MlDsa65Rsa3072PssSha512,
        Self::MlDsa65Rsa3072Pkcs15Sha512,
        Self::MlDsa65Rsa4096PssSha512,
        Self::MlDsa65Rsa4096Pkcs15Sha512,
        Self::MlDsa65EcdsaP256Sha512,
        Self::MlDsa65EcdsaP384Sha512,
        Self::MlDsa87EcdsaP384Sha512,
        Self::MlDsa87Rsa3072PssSha512,
        Self::MlDsa87Rsa4096PssSha512,
        Self::MlDsa87EcdsaP521Sha512,
    ];

    fn spec(self) -> &'static Spec {
        let index = Self::ALL
            .iter()
            .position(|alg| *alg == self)
            .expect("every algorithm is listed in ALL");
        &SPECS[index]
    }

    /// Map an `AlgorithmIdentifier.algorithm` OID to a composite algorithm.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|alg| alg.oid() == *oid)
    }

    /// Map a dotted-decimal OID string to a composite algorithm.
    pub fn from_oid_str(oid: &str) -> Option<Self> {
        let oid = oid.trim();
        Self::ALL
            .into_iter()
            .find(|alg| alg.oid().to_string() == oid)
    }

    /// Parse a user-facing name such as `id-MLDSA65-ECDSA-P256-SHA512`, `MLDSA65-ECDSA-P256-SHA512`,
    /// `mldsa65-ecdsa-p256-sha512` or `ML-DSA-65-ECDSA-P256-SHA512` (case-insensitive; `-`, `_`
    /// and spaces are ignored), or a dotted OID.
    pub fn from_name(name: &str) -> Option<Self> {
        fn normalize(value: &str) -> String {
            value
                .chars()
                .filter(|c| !matches!(c, '-' | '_' | ' ' | ':'))
                .collect::<String>()
                .to_ascii_lowercase()
        }
        let trimmed = name.trim();
        if let Some(alg) = Self::from_oid_str(trimmed) {
            return Some(alg);
        }
        let normalized = normalize(trimmed);
        let normalized = normalized.strip_prefix("id").unwrap_or(&normalized);
        Self::ALL
            .into_iter()
            .find(|alg| normalize(alg.name()) == normalized)
    }

    /// `id-MLDSA*-*` OID, used for both `SubjectPublicKeyInfo.algorithm` and signature algorithms.
    pub fn oid(self) -> ObjectIdentifier {
        self.spec().oid
    }

    /// Display name without the `id-` prefix, for example `MLDSA65-ECDSA-P256-SHA512`.
    pub fn name(self) -> &'static str {
        self.spec().name
    }

    /// Lower-case CLI spelling, for example `mldsa65-ecdsa-p256-sha512`.
    pub fn cli_name(self) -> &'static str {
        self.spec().cli_name
    }

    /// ASCII `Label` (domain separator), for example `COMPSIG-MLDSA65-ECDSA-P256-SHA512`.
    pub fn label(self) -> &'static str {
        self.spec().label
    }

    /// ML-DSA component parameter set.
    pub fn ml_dsa_parameter_set(self) -> MlDsaParameterSet {
        self.spec().ml_dsa
    }

    /// Traditional component.
    pub fn traditional(self) -> CompositeTraditional {
        self.spec().traditional
    }

    /// Pre-hash function `PH`; also the required CMS `SignerInfo.digestAlgorithm` (RFC 10082).
    pub fn prehash(self) -> CompositePreHash {
        self.spec().prehash
    }

    /// Whether psign signs and verifies this algorithm.
    pub fn is_supported(self) -> bool {
        self.traditional().is_supported()
    }

    /// Error unless psign implements this algorithm.
    pub fn ensure_supported(self) -> Result<()> {
        if self.is_supported() {
            Ok(())
        } else {
            Err(anyhow!(
                "composite algorithm {} is not supported by psign (Ed25519, Ed448 and Brainpool components are not implemented)",
                self.name()
            ))
        }
    }

    /// `AlgorithmIdentifier` with absent parameters.
    pub fn algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    /// `SubjectPublicKeyInfo` for a serialized composite public key; the key is parsed and
    /// validated first.
    pub fn subject_public_key_info(self, public_key: &[u8]) -> Result<SubjectPublicKeyInfoOwned> {
        CompositePublicKey::parse(self, public_key)?;
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: self.algorithm_identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(public_key)
                .map_err(|e| anyhow!("composite subjectPublicKey BIT STRING: {e}"))?,
        })
    }
}

impl std::fmt::Display for CompositeMlDsaAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Composite algorithm of an `AlgorithmIdentifier`; errors when parameters are present (RFC 10073
/// requires them to be absent).
pub fn algorithm_of(alg: &AlgorithmIdentifierOwned) -> Result<Option<CompositeMlDsaAlgorithm>> {
    let Some(composite) = CompositeMlDsaAlgorithm::from_oid(&alg.oid) else {
        return Ok(None);
    };
    if alg.parameters.is_some() {
        return Err(anyhow!(
            "{} AlgorithmIdentifier parameters must be absent",
            composite.name()
        ));
    }
    Ok(Some(composite))
}

/// Whether `oid` is one of the composite ML-DSA OIDs.
pub fn is_composite_oid(oid: &ObjectIdentifier) -> bool {
    CompositeMlDsaAlgorithm::from_oid(oid).is_some()
}

/// Composite algorithm of a `SubjectPublicKeyInfo`, if it carries a composite key.
pub fn spki_algorithm(spki: &SubjectPublicKeyInfoOwned) -> Option<CompositeMlDsaAlgorithm> {
    CompositeMlDsaAlgorithm::from_oid(&spki.algorithm.oid)
}

/// Composite algorithm of a certificate's subject public key, if any.
pub fn certificate_algorithm(cert: &Certificate) -> Option<CompositeMlDsaAlgorithm> {
    spki_algorithm(&cert.tbs_certificate.subject_public_key_info)
}

/// Extract `(algorithm, serialized composite public key)` from a composite `SubjectPublicKeyInfo`.
pub fn spki_public_key(
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<(CompositeMlDsaAlgorithm, &[u8])> {
    let composite = algorithm_of(&spki.algorithm)?.ok_or_else(|| {
        anyhow!(
            "SubjectPublicKeyInfo algorithm {} is not composite ML-DSA",
            spki.algorithm.oid
        )
    })?;
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("{} subjectPublicKey has unused bits", composite.name()))?;
    Ok((composite, key))
}

/// Message representative `M' = Prefix || Label || len(ctx) || ctx || PH(M)` (RFC 10073 §3.2).
pub fn message_representative(
    composite: CompositeMlDsaAlgorithm,
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(anyhow!(
            "composite signature context must be at most {MAX_CONTEXT_LEN} bytes (got {})",
            ctx.len()
        ));
    }
    let digest = composite.prehash().digest(message)?;
    let label = composite.label().as_bytes();
    let mut out = Vec::with_capacity(COMPOSITE_PREFIX.len() + label.len() + 1 + ctx.len() + 64);
    out.extend_from_slice(COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.push(u8::try_from(ctx.len()).expect("context length checked above"));
    out.extend_from_slice(ctx);
    out.extend_from_slice(&digest);
    Ok(out)
}

#[derive(Clone, Debug)]
enum TraditionalPublicKey {
    Rsa(rsa::RsaPublicKey),
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(p521::ecdsa::VerifyingKey),
}

/// A parsed and validated composite public key (`mldsaPK || tradPK`).
#[derive(Clone, Debug)]
pub struct CompositePublicKey {
    algorithm: CompositeMlDsaAlgorithm,
    ml_dsa: Vec<u8>,
    traditional: TraditionalPublicKey,
}

impl CompositePublicKey {
    /// Split and validate a serialized composite public key: the ML-DSA key has its fixed size, an
    /// RSA key is a DER `RSAPublicKey` with the exact modulus size, and an ECDSA key is an
    /// uncompressed point on the algorithm's curve.
    pub fn parse(composite: CompositeMlDsaAlgorithm, public_key: &[u8]) -> Result<Self> {
        composite.ensure_supported()?;
        let ml_len = composite.ml_dsa_parameter_set().public_key_len();
        if public_key.len() <= ml_len {
            return Err(anyhow!(
                "{} public key is too short ({} bytes)",
                composite.name(),
                public_key.len()
            ));
        }
        let (ml_dsa, trad) = public_key.split_at(ml_len);
        let traditional = parse_traditional_public_key(composite, trad)?;
        Ok(Self {
            algorithm: composite,
            ml_dsa: ml_dsa.to_vec(),
            traditional,
        })
    }

    /// Composite algorithm.
    pub fn algorithm(&self) -> CompositeMlDsaAlgorithm {
        self.algorithm
    }

    /// Encoded ML-DSA component public key.
    pub fn ml_dsa_public_key(&self) -> &[u8] {
        &self.ml_dsa
    }

    /// Verify a composite signature (`mldsaSig || tradSig`) over `message` with application
    /// context `ctx` (empty in X.509 and CMS). Both components must verify.
    pub fn verify(&self, message: &[u8], signature: &[u8], ctx: &[u8]) -> Result<()> {
        let composite = self.algorithm;
        let set = composite.ml_dsa_parameter_set();
        let m_prime = message_representative(composite, message, ctx)?;
        if signature.len() <= set.signature_len() {
            return Err(anyhow!(
                "{} signature is too short ({} bytes)",
                composite.name(),
                signature.len()
            ));
        }
        let (ml_sig, trad_sig) = signature.split_at(set.signature_len());
        crate::ml_dsa::verify_with_context(
            set,
            &self.ml_dsa,
            &m_prime,
            ml_sig,
            composite.label().as_bytes(),
        )
        .map_err(|e| anyhow!("{} ML-DSA component: {e}", composite.name()))?;
        verify_traditional(composite, &self.traditional, &m_prime, trad_sig)
            .map_err(|e| anyhow!("{} traditional component: {e}", composite.name()))
    }
}

fn parse_traditional_public_key(
    composite: CompositeMlDsaAlgorithm,
    trad: &[u8],
) -> Result<TraditionalPublicKey> {
    use rsa::pkcs1::{DecodeRsaPublicKey as _, EncodeRsaPublicKey as _};
    use rsa::traits::PublicKeyParts as _;

    match composite.traditional() {
        CompositeTraditional::RsaPss { modulus_bits, .. }
        | CompositeTraditional::RsaPkcs1v15 { modulus_bits, .. } => {
            let key = rsa::RsaPublicKey::from_pkcs1_der(trad)
                .map_err(|e| anyhow!("{} RSAPublicKey: {e}", composite.name()))?;
            let reencoded = key
                .to_pkcs1_der()
                .map_err(|e| anyhow!("{} RSAPublicKey: {e}", composite.name()))?;
            if reencoded.as_bytes() != trad {
                return Err(anyhow!(
                    "{} RSAPublicKey is not canonical DER",
                    composite.name()
                ));
            }
            if key.n().bits() != modulus_bits {
                return Err(anyhow!(
                    "{} requires a {modulus_bits}-bit RSA modulus (got {} bits)",
                    composite.name(),
                    key.n().bits()
                ));
            }
            Ok(TraditionalPublicKey::Rsa(key))
        }
        CompositeTraditional::Ecdsa(curve) => {
            if trad.len() != curve.public_key_len() || trad.first() != Some(&0x04) {
                return Err(anyhow!(
                    "{} ECDSA public key must be an uncompressed {}-byte point",
                    composite.name(),
                    curve.public_key_len()
                ));
            }
            let invalid = |_| anyhow!("{} ECDSA public key is not on the curve", composite.name());
            match curve {
                CompositeEcdsaCurve::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(trad)
                    .map(TraditionalPublicKey::P256)
                    .map_err(invalid),
                CompositeEcdsaCurve::P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(trad)
                    .map(TraditionalPublicKey::P384)
                    .map_err(invalid),
                CompositeEcdsaCurve::P521 => p521::ecdsa::VerifyingKey::from_sec1_bytes(trad)
                    .map(TraditionalPublicKey::P521)
                    .map_err(invalid),
                _ => Err(anyhow!("{} is not supported", composite.name())),
            }
        }
        CompositeTraditional::Ed25519 | CompositeTraditional::Ed448 => {
            Err(anyhow!("{} is not supported", composite.name()))
        }
    }
}

fn verify_traditional(
    composite: CompositeMlDsaAlgorithm,
    key: &TraditionalPublicKey,
    m_prime: &[u8],
    signature: &[u8],
) -> Result<()> {
    use p256::ecdsa::signature::Verifier as _;
    use rsa::signature::Verifier as _;
    use rsa::traits::PublicKeyParts as _;

    match (composite.traditional(), key) {
        (CompositeTraditional::RsaPss { hash, .. }, TraditionalPublicKey::Rsa(pk))
        | (CompositeTraditional::RsaPkcs1v15 { hash, .. }, TraditionalPublicKey::Rsa(pk)) => {
            if signature.len() != pk.size() {
                return Err(anyhow!(
                    "RSA signature must be {} bytes (got {})",
                    pk.size(),
                    signature.len()
                ));
            }
            let pss = matches!(composite.traditional(), CompositeTraditional::RsaPss { .. });
            let result = if pss {
                let sig = rsa::pss::Signature::try_from(signature)
                    .map_err(|e| anyhow!("RSASSA-PSS signature: {e}"))?;
                match hash {
                    CompositeRsaHash::Sha256 => {
                        rsa::pss::VerifyingKey::<sha2::Sha256>::new(pk.clone())
                            .verify(m_prime, &sig)
                    }
                    CompositeRsaHash::Sha384 => {
                        rsa::pss::VerifyingKey::<sha2::Sha384>::new(pk.clone())
                            .verify(m_prime, &sig)
                    }
                }
            } else {
                let sig = rsa::pkcs1v15::Signature::try_from(signature)
                    .map_err(|e| anyhow!("RSASSA-PKCS1-v1_5 signature: {e}"))?;
                match hash {
                    CompositeRsaHash::Sha256 => {
                        rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk.clone())
                            .verify(m_prime, &sig)
                    }
                    CompositeRsaHash::Sha384 => {
                        rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(pk.clone())
                            .verify(m_prime, &sig)
                    }
                }
            };
            result.map_err(|_| anyhow!("RSA signature verification failed"))
        }
        (CompositeTraditional::Ecdsa(_), TraditionalPublicKey::P256(vk)) => {
            let sig = p256::ecdsa::Signature::from_der(signature)
                .map_err(|_| anyhow!("ECDSA signature is not a DER Ecdsa-Sig-Value"))?;
            vk.verify(m_prime, &sig)
                .map_err(|_| anyhow!("ECDSA signature verification failed"))
        }
        (CompositeTraditional::Ecdsa(_), TraditionalPublicKey::P384(vk)) => {
            let sig = p384::ecdsa::Signature::from_der(signature)
                .map_err(|_| anyhow!("ECDSA signature is not a DER Ecdsa-Sig-Value"))?;
            vk.verify(m_prime, &sig)
                .map_err(|_| anyhow!("ECDSA signature verification failed"))
        }
        (CompositeTraditional::Ecdsa(_), TraditionalPublicKey::P521(vk)) => {
            let sig = p521::ecdsa::Signature::from_der(signature)
                .map_err(|_| anyhow!("ECDSA signature is not a DER Ecdsa-Sig-Value"))?;
            vk.verify(m_prime, &sig)
                .map_err(|_| anyhow!("ECDSA signature verification failed"))
        }
        _ => Err(anyhow!("public key does not match {}", composite.name())),
    }
}

/// Verify a composite signature over `message` with application context `ctx`.
pub fn verify(
    composite: CompositeMlDsaAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> Result<()> {
    CompositePublicKey::parse(composite, public_key)?.verify(message, signature, ctx)
}

/// Verify a composite signature over `message` (empty context, as in X.509 and CMS) with the key in
/// `spki`. `signature_algorithm` must name the same composite algorithm as the key, with absent
/// parameters.
pub fn verify_with_spki(
    spki: &SubjectPublicKeyInfoOwned,
    signature_algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let (key_alg, public_key) = spki_public_key(spki)?;
    let sig_alg = algorithm_of(signature_algorithm)?.ok_or_else(|| {
        anyhow!(
            "signature algorithm {} is not composite ML-DSA",
            signature_algorithm.oid
        )
    })?;
    if key_alg != sig_alg {
        return Err(anyhow!(
            "signature algorithm {} does not match {} public key",
            sig_alg.name(),
            key_alg.name()
        ));
    }
    verify(key_alg, public_key, message, signature, &[])
}

/// DER encoding of a composite `SubjectPublicKeyInfo`.
pub fn subject_public_key_info_der(
    composite: CompositeMlDsaAlgorithm,
    public_key: &[u8],
) -> Result<Vec<u8>> {
    composite
        .subject_public_key_info(public_key)?
        .to_der()
        .map_err(|e| anyhow!("encode composite SubjectPublicKeyInfo: {e}"))
}

/// Whether `oid` names a post-quantum signature algorithm that psign verifies itself (pure or
/// composite ML-DSA) rather than through picky.
pub fn is_pq_signature_oid(oid: &ObjectIdentifier) -> bool {
    crate::ml_dsa::is_ml_dsa_oid(oid) || is_composite_oid(oid)
}

/// Verify a pure or composite ML-DSA signature over `message` with the key in `spki` (empty context).
pub fn verify_pq_with_spki(
    spki: &SubjectPublicKeyInfoOwned,
    signature_algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    if is_composite_oid(&signature_algorithm.oid) || spki_algorithm(spki).is_some() {
        verify_with_spki(spki, signature_algorithm, message, signature)
    } else {
        crate::ml_dsa::verify_with_spki(spki, signature_algorithm, message, signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_round_trips() {
        assert_eq!(CompositeMlDsaAlgorithm::ALL.len(), SPECS.len());
        for (index, alg) in CompositeMlDsaAlgorithm::ALL.into_iter().enumerate() {
            assert_eq!(
                alg.oid().to_string(),
                format!("1.3.6.1.5.5.7.6.{}", 37 + index)
            );
            assert_eq!(CompositeMlDsaAlgorithm::from_oid(&alg.oid()), Some(alg));
            assert_eq!(CompositeMlDsaAlgorithm::from_name(alg.name()), Some(alg));
            assert_eq!(
                CompositeMlDsaAlgorithm::from_name(&format!("id-{}", alg.name())),
                Some(alg)
            );
            assert_eq!(
                CompositeMlDsaAlgorithm::from_name(alg.cli_name()),
                Some(alg)
            );
            assert!(alg.label().starts_with("COMPSIG-"));
            assert_eq!(alg.cli_name(), alg.name().to_ascii_lowercase());
            assert_eq!(
                alg.is_supported(),
                CompositeMlDsaAlgorithm::SUPPORTED.contains(&alg)
            );
        }
        assert_eq!(
            CompositeMlDsaAlgorithm::from_name("ML-DSA-65-ECDSA-P256-SHA512"),
            Some(CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512)
        );
        assert_eq!(
            CompositeMlDsaAlgorithm::from_name("1.3.6.1.5.5.7.6.45"),
            Some(CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512)
        );
        assert_eq!(CompositeMlDsaAlgorithm::from_name("ml-dsa-65"), None);
    }

    #[test]
    fn message_representative_matches_rfc10073_appendix_d() {
        // RFC 10073 Appendix D: id-MLDSA65-ECDSA-P256-SHA512, M = 00 01 .. 09, empty ctx.
        let message: Vec<u8> = (0u8..10).collect();
        let m_prime = message_representative(
            CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512,
            &message,
            &[],
        )
        .unwrap();
        let expected = concat!(
            "436f6d706f73697465416c676f726974686d5369676e61747572657332303235",
            "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
            "00",
            "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f",
            "202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533",
        );
        let hex: String = m_prime.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
        assert!(
            message_representative(
                CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512,
                &message,
                &[0u8; 256]
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_algorithms_are_rejected() {
        for alg in CompositeMlDsaAlgorithm::ALL {
            if !alg.is_supported() {
                let err = CompositePublicKey::parse(alg, &[0u8; 4096]).unwrap_err();
                assert!(err.to_string().contains("not supported"), "{err:#}");
            }
        }
    }

    #[test]
    fn parameters_must_be_absent() {
        let alg = AlgorithmIdentifierOwned {
            oid: CompositeMlDsaAlgorithm::MlDsa65EcdsaP256Sha512.oid(),
            parameters: Some(der::Any::from(der::asn1::AnyRef::NULL)),
        };
        assert!(algorithm_of(&alg).is_err());
    }
}
