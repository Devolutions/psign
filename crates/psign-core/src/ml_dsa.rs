//! ML-DSA (FIPS 204) signature verification for X.509 certificates, CRLs, OCSP responses, and CMS /
//! Authenticode `SignerInfo` values.
//!
//! Scope matches Active Directory Certificate Services (Windows Server 2025, KB5087539): the three
//! **pure** ML-DSA parameter sets **ML-DSA-44**, **ML-DSA-65**, and **ML-DSA-87**. Pre-hash
//! (HashML-DSA) is not part of that profile and is rejected; composite ML-DSA (RFC 10073) lives in
//! [`crate::composite_ml_dsa`].
//!
//! Encodings follow RFC 9881 (X.509: `id-ml-dsa-*` OIDs with **absent** parameters and the raw
//! FIPS 204 `pkEncode` output in `subjectPublicKey`) and RFC 9882 (CMS: `SignerInfo.signatureAlgorithm`
//! is the `id-ml-dsa-*` OID, the signature is computed in pure mode with an **empty context string**
//! over the DER `SignedAttributes` when present, and `digestAlgorithm` names the hash used for the
//! PKCS#9 `messageDigest` attribute).

use anyhow::{Result, anyhow};
use der::Encode as _;
use der::asn1::ObjectIdentifier;
use ml_dsa::{
    EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey,
};
use x509_cert::Certificate;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

/// `id-ml-dsa-44` (NIST CSOR `sigAlgs` arc, RFC 9881).
pub const ID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
/// `id-ml-dsa-65` (NIST CSOR `sigAlgs` arc, RFC 9881).
pub const ID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
/// `id-ml-dsa-87` (NIST CSOR `sigAlgs` arc, RFC 9881).
pub const ID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// Pure ML-DSA parameter sets (FIPS 204 §4, Table 1) supported by AD CS for code signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum MlDsaParameterSet {
    /// ML-DSA-44 (NIST security category 2).
    MlDsa44,
    /// ML-DSA-65 (NIST security category 3).
    MlDsa65,
    /// ML-DSA-87 (NIST security category 5).
    MlDsa87,
}

impl MlDsaParameterSet {
    /// Every supported parameter set, weakest first.
    pub const ALL: [Self; 3] = [Self::MlDsa44, Self::MlDsa65, Self::MlDsa87];

    /// Map an `AlgorithmIdentifier.algorithm` OID to a parameter set.
    pub fn from_oid(oid: &ObjectIdentifier) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.oid() == *oid)
    }

    /// Map a dotted-decimal OID string to a parameter set.
    pub fn from_oid_str(oid: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|set| set.oid().to_string() == oid.trim())
    }

    /// Parse a user-facing name: `ML-DSA-65`, `mldsa65`, `ML-DSA:65` (AD CS template spelling),
    /// `ml_dsa_65`, or the bare level `65` (case-insensitive).
    pub fn from_name(name: &str) -> Option<Self> {
        let normalized: String = name
            .trim()
            .chars()
            .filter(|c| !matches!(c, '-' | '_' | ':' | ' '))
            .collect::<String>()
            .to_ascii_lowercase();
        match normalized.as_str() {
            "mldsa44" | "44" => Some(Self::MlDsa44),
            "mldsa65" | "65" => Some(Self::MlDsa65),
            "mldsa87" | "87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// The `id-ml-dsa-*` OID used for both `SubjectPublicKeyInfo.algorithm` and signature algorithms.
    pub fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlDsa44 => ID_ML_DSA_44,
            Self::MlDsa65 => ID_ML_DSA_65,
            Self::MlDsa87 => ID_ML_DSA_87,
        }
    }

    /// Display name (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// NIST post-quantum security category.
    pub fn security_category(self) -> u8 {
        match self {
            Self::MlDsa44 => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 5,
        }
    }

    /// Encoded public key size in bytes (`pkEncode`).
    pub fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Encoded expanded private key size in bytes (`skEncode`).
    pub fn expanded_private_key_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2560,
            Self::MlDsa65 => 4032,
            Self::MlDsa87 => 4896,
        }
    }

    /// Encoded signature size in bytes (`sigEncode`).
    pub fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }

    /// `AlgorithmIdentifier` with absent parameters (RFC 9881 §2).
    pub fn algorithm_identifier(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: self.oid(),
            parameters: None,
        }
    }

    /// `SubjectPublicKeyInfo` for an encoded public key of this parameter set.
    pub fn subject_public_key_info(self, public_key: &[u8]) -> Result<SubjectPublicKeyInfoOwned> {
        if public_key.len() != self.public_key_len() {
            return Err(anyhow!(
                "{} public key must be {} bytes (got {})",
                self.name(),
                self.public_key_len(),
                public_key.len()
            ));
        }
        Ok(SubjectPublicKeyInfoOwned {
            algorithm: self.algorithm_identifier(),
            subject_public_key: der::asn1::BitString::from_bytes(public_key)
                .map_err(|e| anyhow!("ML-DSA subjectPublicKey BIT STRING: {e}"))?,
        })
    }
}

impl std::fmt::Display for MlDsaParameterSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Parameter set of an ML-DSA `AlgorithmIdentifier`; errors when parameters are present (RFC 9881
/// requires them to be absent).
pub fn algorithm_parameter_set(
    alg: &AlgorithmIdentifierOwned,
) -> Result<Option<MlDsaParameterSet>> {
    let Some(set) = MlDsaParameterSet::from_oid(&alg.oid) else {
        return Ok(None);
    };
    if alg.parameters.is_some() {
        return Err(anyhow!(
            "{} AlgorithmIdentifier parameters must be absent",
            set.name()
        ));
    }
    Ok(Some(set))
}

/// Whether `oid` is one of the pure ML-DSA OIDs.
pub fn is_ml_dsa_oid(oid: &ObjectIdentifier) -> bool {
    MlDsaParameterSet::from_oid(oid).is_some()
}

/// ML-DSA parameter set of a `SubjectPublicKeyInfo`, if it carries an ML-DSA key.
pub fn spki_parameter_set(spki: &SubjectPublicKeyInfoOwned) -> Option<MlDsaParameterSet> {
    MlDsaParameterSet::from_oid(&spki.algorithm.oid)
}

/// ML-DSA parameter set of a certificate's subject public key, if any.
pub fn certificate_parameter_set(cert: &Certificate) -> Option<MlDsaParameterSet> {
    spki_parameter_set(&cert.tbs_certificate.subject_public_key_info)
}

/// Extract `(parameter set, encoded public key)` from an ML-DSA `SubjectPublicKeyInfo`.
pub fn spki_public_key(spki: &SubjectPublicKeyInfoOwned) -> Result<(MlDsaParameterSet, &[u8])> {
    let set = algorithm_parameter_set(&spki.algorithm)?.ok_or_else(|| {
        anyhow!(
            "SubjectPublicKeyInfo algorithm {} is not ML-DSA",
            spki.algorithm.oid
        )
    })?;
    let key = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| anyhow!("{} subjectPublicKey has unused bits", set.name()))?;
    if key.len() != set.public_key_len() {
        return Err(anyhow!(
            "{} public key must be {} bytes (got {})",
            set.name(),
            set.public_key_len(),
            key.len()
        ));
    }
    Ok((set, key))
}

/// Verify a pure ML-DSA signature (empty context string) over `message`.
pub fn verify(
    set: MlDsaParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_with_context(set, public_key, message, signature, &[])
}

/// Verify a pure ML-DSA signature over `message` with the FIPS 204 context string `ctx` (at most
/// 255 bytes). Composite ML-DSA (RFC 10073) uses the composite `Label` as the context.
pub fn verify_with_context(
    set: MlDsaParameterSet,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> Result<()> {
    if ctx.len() > 255 {
        return Err(anyhow!(
            "{} context must be at most 255 bytes (got {})",
            set.name(),
            ctx.len()
        ));
    }
    let ok = match set {
        MlDsaParameterSet::MlDsa44 => verify_typed::<MlDsa44>(public_key, message, signature, ctx),
        MlDsaParameterSet::MlDsa65 => verify_typed::<MlDsa65>(public_key, message, signature, ctx),
        MlDsaParameterSet::MlDsa87 => verify_typed::<MlDsa87>(public_key, message, signature, ctx),
    }
    .map_err(|e| anyhow!("{}: {e}", set.name()))?;
    if ok {
        Ok(())
    } else {
        Err(anyhow!("{} signature verification failed", set.name()))
    }
}

fn verify_typed<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    ctx: &[u8],
) -> Result<bool, String> {
    let encoded = EncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| format!("public key has invalid length {}", public_key.len()))?;
    let vk = VerifyingKey::<P>::decode(&encoded);
    let Ok(sig) = Signature::<P>::try_from(signature) else {
        // Wrong length or malformed hint encoding: not a valid signature.
        return Ok(false);
    };
    Ok(vk.verify_with_context(message, ctx, &sig))
}

/// Verify a pure ML-DSA signature over `message` with the key in `spki`.
///
/// `signature_algorithm` is the algorithm identifier that accompanies the signature (certificate
/// `signatureAlgorithm`, CMS `SignerInfo.signatureAlgorithm`, …); it must name the same parameter set
/// as the key.
pub fn verify_with_spki(
    spki: &SubjectPublicKeyInfoOwned,
    signature_algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let (key_set, public_key) = spki_public_key(spki)?;
    let sig_set = algorithm_parameter_set(signature_algorithm)?.ok_or_else(|| {
        anyhow!(
            "signature algorithm {} is not ML-DSA",
            signature_algorithm.oid
        )
    })?;
    if key_set != sig_set {
        return Err(anyhow!(
            "signature algorithm {} does not match {} public key",
            sig_set.name(),
            key_set.name()
        ));
    }
    verify(key_set, public_key, message, signature)
}

/// [`verify_with_spki`] with a DER `SubjectPublicKeyInfo`.
pub fn verify_with_spki_der(
    spki_der: &[u8],
    signature_algorithm: &AlgorithmIdentifierOwned,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    use der::Decode as _;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|e| anyhow!("decode SubjectPublicKeyInfo: {e}"))?;
    verify_with_spki(&spki, signature_algorithm, message, signature)
}

/// Raw pieces of a signed three-element X.509 structure (`Certificate` or `CertificateList`):
/// the exact to-be-signed TLV octets, the decoded signature algorithm, and the signature bits.
pub struct SignedStructureParts<'a> {
    /// Original DER of the first element (`tbsCertificate`, `tbsCertList`).
    pub tbs: &'a [u8],
    /// `signatureAlgorithm`.
    pub signature_algorithm: AlgorithmIdentifierOwned,
    /// `signature` BIT STRING payload (no unused bits).
    pub signature: &'a [u8],
}

/// Split `SEQUENCE { tbs, AlgorithmIdentifier, BIT STRING }` without re-encoding the TBS part.
/// Trailing elements inside or after the outer `SEQUENCE` are rejected.
pub fn split_signed_structure(der_bytes: &[u8]) -> Result<SignedStructureParts<'_>> {
    use der::{Decode as _, Header, Reader as _, SliceReader, Tag};

    let mut outer = SliceReader::new(der_bytes).map_err(|e| anyhow!("signed structure: {e}"))?;
    let header = Header::decode(&mut outer).map_err(|e| anyhow!("signed structure header: {e}"))?;
    if header.tag != Tag::Sequence {
        return Err(anyhow!("signed structure is not a SEQUENCE"));
    }
    let body = outer
        .read_slice(header.length)
        .map_err(|e| anyhow!("signed structure body: {e}"))?;
    let mut inner = SliceReader::new(body).map_err(|e| anyhow!("signed structure body: {e}"))?;
    let tbs = inner
        .tlv_bytes()
        .map_err(|e| anyhow!("signed structure TBS element: {e}"))?;
    if tbs.first().copied() != Some(0x30) {
        return Err(anyhow!("signed structure TBS element is not a SEQUENCE"));
    }
    let signature_algorithm = AlgorithmIdentifierOwned::decode(&mut inner)
        .map_err(|e| anyhow!("signed structure signatureAlgorithm: {e}"))?;
    let bits = der::asn1::BitStringRef::decode(&mut inner)
        .map_err(|e| anyhow!("signed structure signature BIT STRING: {e}"))?;
    let signature = bits
        .as_bytes()
        .ok_or_else(|| anyhow!("signature BIT STRING has unused bits"))?;
    if !inner.is_finished() || !outer.is_finished() {
        return Err(anyhow!("signed structure has trailing data"));
    }
    Ok(SignedStructureParts {
        tbs,
        signature_algorithm,
        signature,
    })
}

/// Whether a DER certificate is signed with ML-DSA (its `signatureAlgorithm` is an ML-DSA OID).
pub fn certificate_der_is_ml_dsa_signed(cert_der: &[u8]) -> bool {
    split_signed_structure(cert_der)
        .map(|parts| is_ml_dsa_oid(&parts.signature_algorithm.oid))
        .unwrap_or(false)
}

/// Verify an ML-DSA-signed X.509 structure (`Certificate`, `CertificateList`, …) given in DER with the
/// issuer's `SubjectPublicKeyInfo`.
pub fn verify_signed_structure(
    signed_der: &[u8],
    issuer_spki: &SubjectPublicKeyInfoOwned,
) -> Result<()> {
    let parts = split_signed_structure(signed_der)?;
    verify_with_spki(
        issuer_spki,
        &parts.signature_algorithm,
        parts.tbs,
        parts.signature,
    )
}

/// DER encoding of an ML-DSA `SubjectPublicKeyInfo`.
pub fn subject_public_key_info_der(set: MlDsaParameterSet, public_key: &[u8]) -> Result<Vec<u8>> {
    set.subject_public_key_info(public_key)?
        .to_der()
        .map_err(|e| anyhow!("encode ML-DSA SubjectPublicKeyInfo: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{Keypair as _, Signer as _};

    fn keypair<P: MlDsaParams>(seed: u8) -> (Vec<u8>, ml_dsa::SigningKey<P>) {
        let sk = ml_dsa::SigningKey::<P>::from_seed(&[seed; 32].into());
        let pk = sk.verifying_key().encode().to_vec();
        (pk, sk)
    }

    #[test]
    fn parameter_set_metadata_round_trips() {
        for set in MlDsaParameterSet::ALL {
            assert_eq!(MlDsaParameterSet::from_oid(&set.oid()), Some(set));
            assert_eq!(
                MlDsaParameterSet::from_oid_str(&set.oid().to_string()),
                Some(set)
            );
            assert_eq!(MlDsaParameterSet::from_name(set.name()), Some(set));
            assert!(set.algorithm_identifier().parameters.is_none());
        }
        assert_eq!(
            MlDsaParameterSet::from_name("ML-DSA:65"),
            Some(MlDsaParameterSet::MlDsa65)
        );
        assert_eq!(
            MlDsaParameterSet::from_name("mldsa87"),
            Some(MlDsaParameterSet::MlDsa87)
        );
        assert_eq!(MlDsaParameterSet::from_name("ML-DSA-99"), None);
    }

    #[test]
    fn verifies_pure_signatures_for_every_parameter_set() {
        fn check<P: MlDsaParams>(set: MlDsaParameterSet) {
            let (pk, sk) = keypair::<P>(7);
            assert_eq!(pk.len(), set.public_key_len());
            let msg = b"psign ML-DSA verify";
            let sig = sk.sign(msg).encode().to_vec();
            assert_eq!(sig.len(), set.signature_len());
            verify(set, &pk, msg, &sig).expect("valid signature");
            assert!(verify(set, &pk, b"other", &sig).is_err());
            let mut bad = sig.clone();
            bad[10] ^= 1;
            assert!(verify(set, &pk, msg, &bad).is_err());
            assert!(verify(set, &pk, msg, &sig[..sig.len() - 1]).is_err());
            let spki = set.subject_public_key_info(&pk).unwrap();
            verify_with_spki(&spki, &set.algorithm_identifier(), msg, &sig).unwrap();
        }
        check::<MlDsa44>(MlDsaParameterSet::MlDsa44);
        check::<MlDsa65>(MlDsaParameterSet::MlDsa65);
        check::<MlDsa87>(MlDsaParameterSet::MlDsa87);
    }

    #[test]
    fn rejects_mismatched_parameter_sets_and_parameters() {
        let (pk, sk) = keypair::<MlDsa44>(1);
        let sig = sk.sign(b"m").encode().to_vec();
        let spki = MlDsaParameterSet::MlDsa44
            .subject_public_key_info(&pk)
            .unwrap();
        assert!(
            verify_with_spki(
                &spki,
                &MlDsaParameterSet::MlDsa65.algorithm_identifier(),
                b"m",
                &sig
            )
            .is_err()
        );
        let with_params = AlgorithmIdentifierOwned {
            oid: ID_ML_DSA_44,
            parameters: Some(der::Any::from(der::asn1::AnyRef::NULL)),
        };
        assert!(verify_with_spki(&spki, &with_params, b"m", &sig).is_err());
    }

    #[test]
    fn split_signed_structure_rejects_trailing_data() {
        // SEQUENCE { tbs SEQUENCE {}, AlgorithmIdentifier { id-ml-dsa-44 }, BIT STRING aa bb }
        let alg = [
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11,
        ];
        let bits = [0x03, 0x03, 0x00, 0xaa, 0xbb];
        let signed = |inner_extra: &[u8]| {
            let mut body = vec![0x30, 0x00];
            body.extend_from_slice(&alg);
            body.extend_from_slice(&bits);
            body.extend_from_slice(inner_extra);
            let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
            out.extend_from_slice(&body);
            out
        };

        let good = signed(&[]);
        let parts = split_signed_structure(&good).expect("well-formed signed structure");
        assert_eq!(parts.tbs, &[0x30, 0x00]);
        assert_eq!(parts.signature_algorithm.oid, ID_ML_DSA_44);
        assert_eq!(parts.signature, &[0xaa, 0xbb]);

        // An extra element inside the outer SEQUENCE.
        let err = split_signed_structure(&signed(&[0x05, 0x00]))
            .err()
            .expect("inner trailing data");
        assert!(err.to_string().contains("trailing data"), "{err:#}");
        // Bytes after the outer SEQUENCE.
        let mut after = good.clone();
        after.push(0x00);
        let err = split_signed_structure(&after)
            .err()
            .expect("outer trailing data");
        assert!(err.to_string().contains("trailing data"), "{err:#}");
    }
}
