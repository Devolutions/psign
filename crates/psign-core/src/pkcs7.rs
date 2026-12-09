//! PKCS#7 `SignedData` production for a standalone Rust signer (Tier 1a completion).
//!
//! Today, signing remains OS-delegated (`SignerSignEx3` / `mssign32` in `psign`). A future path may use
//! Windows `CryptMsgOpenToEncode` or the `cms` crate to assemble `SPC_INDIRECT_DATA` and embed `WIN_CERTIFICATE` entries.
//!
//! Format-specific **subject digests** feeding `SpcIndirectData` live elsewhere: [`crate::pe_digest`] (PE image hash),
//! [`crate::cab_digest`] (MSCF CAB layout), [`crate::msi_digest`] (OLE compound), [`crate::msix_digest`] (APPX AX\* blob under OID **`1.3.6.1.4.1.311.2.1.30`**), etc. Encoding those payloads into PKCS#7 is the missing producer piece; [`crate::pe_embed`] can append **`WIN_CERTIFICATE`** rows once PKCS#7 DER exists.
//!
//! **Milestone:** The **`authenticode`** crate publishes ASN.1 structs (`SpcIndirectDataContent`, `DigestInfo`, …) with `der` **Decode**/**Encode**.
//! [`parse_pe_pkcs7_spc_indirect_data_at`] / [`parse_pe_pkcs7_spc_indirect_data`] and [`spc_indirect_data_replace_message_digest`] support **Linux-side digest substitution** before a future **`SignedData`** signer assembles countersignatures / PKCS#9 attributes. [`cms_digest_encapsulated_econtent_bytes`] and [`signer_info_pkcs9_message_digest_octets`] pin **RFC 5652 §5.4** **`eContent`** hashing to PKCS#9 **`messageDigest`** on fixtures (RustCrypto **`cms` SignerInfoBuilder** semantics). [`signer_info_signed_attributes_sequence_der`] yields the **`SET OF Attribute`** octets for §5.4 authenticated-attribute signing; [`signed_attributes_replace_pkcs9_message_digest`] refreshes PKCS#9 **`messageDigest`** after **`encapContentInfo`** changes (**`encryptedDigest`** still requires re-sign). [`signer_info_sha256_digest_over_signed_attrs`] and [`signed_data_rsa_sha256_signer_prehash_digest`] **SHA-256**-hash **of** that **`SET`** (staging digest before PKCS#1 **DigestInfo** / **KV `RS256`** validation). [`signer_info_clone_with_signed_attrs`] / [`signer_info_clone_with_signature_octets`] patch **`SignerInfo`** after remote signing; [`signed_data_replace_signer_info_at`] / [`signed_data_replace_first_signer_info`] splice it back into **`SignedData.signerInfos`**. **`WIN_CERTIFICATE`** embedding remains [`crate::pe_embed`].

use anyhow::{Context as _, Result, anyhow};
pub use authenticode::SpcIndirectDataContent;
use authenticode::{DigestInfo, SpcAttributeTypeAndOptionalValue};
use base64::Engine as _;
use cms::builder::{SignedDataBuilder, SignerInfoBuilder};
use cms::cert::CertificateChoices;
use cms::cert::IssuerAndSerialNumber;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignatureValue, SignedAttributes, SignedData,
    SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{Any, AnyRef, ObjectIdentifier, OctetString, OctetStringRef, SetOfVec, UtcTime};
use der::{Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged as _};
use digest::Digest as _;
use rsa::RsaPrivateKey;
use sha2::{Sha256, Sha384, Sha512};
use x509_cert::Certificate;
use x509_cert::attr::Attribute;
use x509_cert::ext::pkix::{BasicConstraints, SubjectKeyIdentifier};
use x509_cert::spki::AlgorithmIdentifierOwned;

/// CMS **`signedData`** content type OID (`id-signedData`).
const ID_SIGNED_DATA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
/// Authenticode PE image-data OID (`SPC_PE_IMAGE_DATA_OBJID`).
const SPC_PE_IMAGE_DATA_OBJID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.15");
/// CAB Authenticode data OID observed in Windows CAB signatures (`SPC_LINK_OBJID`).
const SPC_CAB_LINK_OBJID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.28");
/// Windows Installer Authenticode data OID observed in MSI signatures (`SPC_SIGINFO_OBJID`).
const SPC_MSI_SIGINFO_OBJID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.30");
/// Stable minimal `SpcPeImageData` body used by Windows SignTool for PE Authenticode.
///
/// This is the DER **value** of the `SEQUENCE`:
/// `BIT STRING ''`, followed by an obsolete `SpcLink` placeholder (`<<<Obsolete>>>`).
const SPC_PE_IMAGE_DATA_VALUE: &[u8] = &[
    0x03, 0x01, 0x00, 0xa0, 0x20, 0xa2, 0x1e, 0x80, 0x1c, 0x00, 0x3c, 0x00, 0x3c, 0x00, 0x3c, 0x00,
    0x4f, 0x00, 0x62, 0x00, 0x73, 0x00, 0x6f, 0x00, 0x6c, 0x00, 0x65, 0x00, 0x74, 0x00, 0x65, 0x00,
    0x3e, 0x00, 0x3e, 0x00, 0x3e,
];
/// `SpcSerializedObject.classId` of the CAB `SpcLink` moniker written by Windows CAB SIP signing.
const SPC_CAB_SERIALIZED_OBJECT_CLASS_ID: [u8; 16] = [
    0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
];
/// Attribute inside the CAB `SpcLink` serialized object whose value is the signing-digest hash of
/// the little-endian `u32` signature offset (`cbCabinet` / reserve `sigpos`). Windows CAB SIP
/// verification rejects a signature whose value does not match the file (`TRUST_E_BAD_DIGEST`).
pub const SPC_CAB_SIGNATURE_OFFSET_DIGEST_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.5.1");
/// Stable MSI `SpcSigInfo` value DER observed in Windows MSI/MSP Authenticode signatures.
const SPC_MSI_SIGINFO_VALUE_DER: &[u8] = &[
    0x30, 0x24, 0x02, 0x01, 0x02, 0x04, 0x10, 0xf1, 0x10, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
    0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
];
/// Stable PowerShell `SpcSigInfo` value DER observed in `signtool sign` script signatures.
const SPC_SCRIPT_SIGINFO_VALUE_DER: &[u8] = &[
    0x30, 0x26, 0x02, 0x03, 0x01, 0x00, 0x00, 0x04, 0x10, 0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08,
    0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02,
    0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00,
];

/// `rsaEncryption` SubjectPublicKeyInfo algorithm OID.
const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SHA256_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
/// **`SignerInfo.digestAlgorithm`** / **`DigestInfo.digestAlgorithm`** SHA-1 OID.
const DIGEST_OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
/// SHA-256 OID (**`id-sha256`**).
const DIGEST_OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
/// SHA-384 OID (**`id-sha384`**).
const DIGEST_OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
/// SHA-512 OID (**`id-sha512`**).
const DIGEST_OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

/// PKCS#9 **`messageDigest`** authenticated-attribute type OID.
pub const PKCS9_MESSAGE_DIGEST_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
/// PKCS#9 **`contentType`** authenticated-attribute type OID.
pub const PKCS9_CONTENT_TYPE_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
/// Microsoft Authenticode statement-type authenticated-attribute OID.
pub const SPC_STATEMENT_TYPE_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.11");
/// Microsoft Authenticode program-information authenticated-attribute OID.
pub const SPC_SP_OPUS_INFO_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.12");
/// Microsoft individual-code-signing purpose carried by `SpcStatementType`.
pub const SPC_INDIVIDUAL_CODE_SIGNING_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.2.1.21");
/// PKCS#9 **`signingTime`** authenticated-attribute type OID.
pub const PKCS9_SIGNING_TIME_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
/// Microsoft Authenticode RFC3161 timestamp-token unsigned attribute.
pub const MS_RFC3161_TIMESTAMP_TOKEN_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.3.3.1");
/// CMS/PKCS#9 RFC3161 timestamp-token unsigned attribute (`id-aa-timeStampToken`).
pub const PKCS9_RFC3161_TIMESTAMP_TOKEN_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
/// CAdES commitment-type-indication signed attribute (`id-smime-aa-ets-commitmentType`).
pub const PKCS9_COMMITMENT_TYPE_INDICATION_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.16");
/// ESS signing-certificate-v2 signed attribute (`id-aa-signingCertificateV2`).
pub const PKCS9_SIGNING_CERTIFICATE_V2_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
/// NuGet author signature commitment type (`id-smime-cti-ets-proofOfOrigin`).
pub const COMMITMENT_TYPE_IDENTIFIER_PROOF_OF_ORIGIN_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.6.1");

/// CMS **`data`** content type OID (`id-data`).
pub const PKCS7_ID_DATA_OID: &str = "1.2.840.113549.1.7.1";

/// CMS **`signedData`** content type OID (string form).
pub const PKCS7_ID_SIGNED_DATA_OID: &str = "1.2.840.113549.1.7.2";

/// Signed-attribute profile for generic CMS `SignedData` signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pkcs7SignedAttributeProfile {
    /// RFC 5652 minimum attributes generated by RustCrypto CMS: `contentType` and `messageDigest`.
    Basic,
    /// NuGet author package signature attributes needed for NuGet tooling to classify the primary
    /// package signature as a publisher/author signature.
    NuGetAuthor,
    /// NuGet author attributes that are stable across split prehash/from-signature CLI steps.
    ///
    /// One-shot signing should prefer [`Self::NuGetAuthor`]. Split signing cannot safely include a
    /// fresh `signingTime` unless the exact signed attributes are persisted between steps.
    NuGetAuthorWithoutSigningTime,
}

impl Pkcs7SignedAttributeProfile {
    pub fn requires_signer_certificate(self) -> bool {
        matches!(
            self,
            Self::NuGetAuthor | Self::NuGetAuthorWithoutSigningTime
        )
    }
}

/// Whether CMS `SignedData.encapContentInfo` embeds the signed content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pkcs7ContentMode {
    /// Include the encoded `eContent` in `SignedData`.
    Attached,
    /// Omit `eContent` while signing the same bytes.
    Detached,
}

impl Pkcs7ContentMode {
    fn embeds_content(self) -> bool {
        matches!(self, Self::Attached)
    }
}

/// Digest algorithms supported by the portable Authenticode CMS producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticodeSigningDigest {
    /// SHA-256 (`id-sha256`) with RSA PKCS#1 v1.5 `sha256WithRSAEncryption`.
    Sha256,
    /// SHA-384 (`id-sha384`) with RSA PKCS#1 v1.5 `sha384WithRSAEncryption`.
    Sha384,
    /// SHA-512 (`id-sha512`) with RSA PKCS#1 v1.5 `sha512WithRSAEncryption`.
    Sha512,
}

impl AuthenticodeSigningDigest {
    /// Matching PE image digest kind.
    pub fn pe_hash_kind(self) -> crate::pe_digest::PeAuthenticodeHashKind {
        match self {
            Self::Sha256 => crate::pe_digest::PeAuthenticodeHashKind::Sha256,
            Self::Sha384 => crate::pe_digest::PeAuthenticodeHashKind::Sha384,
            Self::Sha512 => crate::pe_digest::PeAuthenticodeHashKind::Sha512,
        }
    }

    fn digest_algorithm(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: match self {
                Self::Sha256 => DIGEST_OID_SHA256,
                Self::Sha384 => DIGEST_OID_SHA384,
                Self::Sha512 => DIGEST_OID_SHA512,
            },
            parameters: None,
        }
    }

    fn authenticode_digest_algorithm(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            parameters: Some(Any::from(AnyRef::NULL)),
            ..self.digest_algorithm()
        }
    }

    fn rsa_digest_signature_algorithm(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: match self {
                Self::Sha256 => ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
                Self::Sha384 => ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12"),
                Self::Sha512 => ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13"),
            },
            parameters: Some(Any::from(AnyRef::NULL)),
        }
    }

    fn authenticode_rsa_signature_algorithm(self) -> AlgorithmIdentifierOwned {
        AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: Some(Any::from(AnyRef::NULL)),
        }
    }

    fn digest_bytes(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha384 => Sha384::digest(bytes).to_vec(),
            Self::Sha512 => Sha512::digest(bytes).to_vec(),
        }
    }
}

/// Build the Authenticode `SpcIndirectDataContent` for a PE image digest.
pub fn pe_spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    pe_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    spc_indirect_data(
        digest_algorithm,
        pe_digest,
        SPC_PE_IMAGE_DATA_OBJID,
        Any::new(Tag::Sequence, SPC_PE_IMAGE_DATA_VALUE)
            .map_err(|e| anyhow!("SPC_PE_IMAGE_DATA Any: {e}"))?,
        "PE",
    )
}

/// Build the Authenticode `SpcIndirectDataContent` for a CAB file digest.
///
/// `signature_offset` is the CAB reserve `sigpos` (equal to the signed `cbCabinet`); its
/// little-endian `u32` encoding is hashed with `digest_algorithm` into the `SpcLink` serialized
/// object exactly as Windows CAB SIP signing does.
pub fn cab_spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    cab_digest: &[u8],
    signature_offset: u32,
) -> Result<SpcIndirectDataContent> {
    let link = cab_spc_link_value_der(digest_algorithm, signature_offset);
    spc_indirect_data(
        digest_algorithm,
        cab_digest,
        SPC_CAB_LINK_OBJID,
        Any::from_der(&link).map_err(|e| anyhow!("SPC_CAB_LINK Any: {e}"))?,
        "CAB",
    )
}

/// Build the CAB `SpcIndirectDataContent` for an unsigned or signed CAB image (any existing
/// signature is ignored, as it is replaced when signing).
pub fn cab_authenticode_spc_indirect_data(
    cab: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<SpcIndirectDataContent> {
    let cab_digest = crate::cab_digest::cab_authenticode_digest_for_signing(
        cab,
        digest_algorithm.pe_hash_kind(),
    )?;
    let signature_offset = crate::cab_digest::cab_signature_offset_for_signing(cab)?;
    cab_spc_indirect_data(digest_algorithm, &cab_digest, signature_offset)
}

fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    der_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

/// `SpcLink ::= [1] SpcSerializedObject` value for CAB signatures.
fn cab_spc_link_value_der(
    digest_algorithm: AuthenticodeSigningDigest,
    signature_offset: u32,
) -> Vec<u8> {
    let offset_digest = digest_algorithm.digest_bytes(&signature_offset.to_le_bytes());
    let oid = SPC_CAB_SIGNATURE_OFFSET_DIGEST_OID.as_bytes();
    let mut attribute = der_tlv(0x06, oid);
    attribute.extend(der_tlv(0x31, &der_tlv(0x04, &offset_digest)));
    let serialized = der_tlv(0x31, &der_tlv(0x30, &attribute));
    let mut object = der_tlv(0x04, &SPC_CAB_SERIALIZED_OBJECT_CLASS_ID);
    object.extend(der_tlv(0x04, &serialized));
    der_tlv(0xa1, &object)
}

fn der_read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| anyhow!("truncated DER"))?;
    let (&first, rest) = rest.split_first().ok_or_else(|| anyhow!("truncated DER"))?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return Err(anyhow!("unsupported DER length"));
        }
        let len = rest[..n]
            .iter()
            .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
        (len, &rest[n..])
    };
    if rest.len() < len {
        return Err(anyhow!("truncated DER value"));
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

/// The signature-offset digest carried in a CAB `SpcLink` serialized object, if present.
///
/// Returns `Ok(None)` when the `SpcLink` is not a serialized object with
/// [`SPC_CAB_SIGNATURE_OFFSET_DIGEST_OID`] (for example the legacy `<<<Obsolete>>>` file link).
pub fn cab_spc_link_signature_offset_digest(
    indirect: &SpcIndirectDataContent,
) -> Result<Option<Vec<u8>>> {
    if indirect.data.value_type != SPC_CAB_LINK_OBJID {
        return Ok(None);
    }
    let link = indirect
        .data
        .value
        .to_der()
        .map_err(|e| anyhow!("encode CAB SpcLink: {e}"))?;
    let (tag, object, _) = der_read_tlv(&link)?;
    if tag != 0xa1 {
        return Ok(None);
    }
    let (tag, class_id, rest) = der_read_tlv(object)?;
    if tag != 0x04 || class_id != SPC_CAB_SERIALIZED_OBJECT_CLASS_ID {
        return Ok(None);
    }
    let (tag, serialized, _) = der_read_tlv(rest)?;
    if tag != 0x04 {
        return Err(anyhow!(
            "CAB SpcSerializedObject serializedData is not an OCTET STRING"
        ));
    }
    let (tag, mut attributes, _) = der_read_tlv(serialized)?;
    if tag != 0x31 {
        return Err(anyhow!("CAB SpcSerializedObject attributes are not a SET"));
    }
    while !attributes.is_empty() {
        let (tag, attribute, rest) = der_read_tlv(attributes)?;
        attributes = rest;
        if tag != 0x30 {
            continue;
        }
        let (tag, oid, values) = der_read_tlv(attribute)?;
        if tag != 0x06 || oid != SPC_CAB_SIGNATURE_OFFSET_DIGEST_OID.as_bytes() {
            continue;
        }
        let (tag, values, _) = der_read_tlv(values)?;
        if tag != 0x31 {
            return Err(anyhow!(
                "CAB signature-offset digest attribute values are not a SET"
            ));
        }
        let (tag, digest, _) = der_read_tlv(values)?;
        if tag != 0x04 {
            return Err(anyhow!(
                "CAB signature-offset digest is not an OCTET STRING"
            ));
        }
        return Ok(Some(digest.to_vec()));
    }
    Ok(None)
}

/// Build the Authenticode `SpcIndirectDataContent` for an MSI/MSP OLE package digest.
pub fn msi_spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    msi_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    spc_indirect_data(
        digest_algorithm,
        msi_digest,
        SPC_MSI_SIGINFO_OBJID,
        Any::from_der(SPC_MSI_SIGINFO_VALUE_DER)
            .map_err(|e| anyhow!("SPC_MSI_SIGINFO Any: {e}"))?,
        "MSI",
    )
}

/// Build the Authenticode `SpcIndirectDataContent` for a PowerShell-class script digest.
pub fn script_spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    script_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    spc_indirect_data(
        digest_algorithm,
        script_digest,
        SPC_MSI_SIGINFO_OBJID,
        Any::from_der(SPC_SCRIPT_SIGINFO_VALUE_DER)
            .map_err(|e| anyhow!("SPC_SCRIPT_SIGINFO Any: {e}"))?,
        "script",
    )
}

/// `EsdSip.dll` SIP GUID `{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}` in `SpcSigInfo` octet order.
const ESD_SIP_GUID: [u8; 16] = [
    0xc5, 0x53, 0x30, 0x9f, 0x9d, 0x43, 0xf7, 0x4b, 0x8a, 0x77, 0x04, 0xf0, 0x45, 0x0a, 0x1d, 0x9f,
];

/// `SpcSigInfo ::= SEQUENCE { dwSipVersion INTEGER, gSIPGuid OCTET STRING, five reserved INTEGER 0 }`.
fn spc_sig_info_value_der(sip_version: u32, sip_guid: &[u8; 16]) -> Vec<u8> {
    let version = sip_version.to_be_bytes();
    let skip = version.iter().take_while(|b| **b == 0).count().min(3);
    let mut version = version[skip..].to_vec();
    if version[0] & 0x80 != 0 {
        version.insert(0, 0);
    }
    let mut content = der_tlv(0x02, &version);
    content.extend(der_tlv(0x04, sip_guid));
    for _ in 0..5 {
        content.extend(der_tlv(0x02, &[0]));
    }
    der_tlv(0x30, &content)
}

/// Build the Authenticode `SpcIndirectDataContent` for a WSH (`.vbs`/`.js`/`.wsf`) script digest
/// (`SpcSigInfo` version 1 with the `wshext.dll` SIP GUID of the script language).
pub fn wsh_spc_indirect_data(
    kind: crate::wsh_script::WshKind,
    digest_algorithm: AuthenticodeSigningDigest,
    script_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    let value = spc_sig_info_value_der(1, &kind.sip_guid());
    spc_indirect_data(
        digest_algorithm,
        script_digest,
        SPC_MSI_SIGINFO_OBJID,
        Any::from_der(&value).map_err(|e| anyhow!("WSH SpcSigInfo Any: {e}"))?,
        "WSH script",
    )
}

/// Build the WSH `SpcIndirectDataContent` for a script prepared with
/// [`crate::wsh_script::prepare_wsh_for_signing`].
pub fn wsh_authenticode_spc_indirect_data(
    prepared: &crate::wsh_script::PreparedWshScript,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<SpcIndirectDataContent> {
    let digest = digest_algorithm.digest_bytes(&prepared.digest_payload());
    wsh_spc_indirect_data(prepared.kind(), digest_algorithm, &digest)
}

/// Build the Authenticode `SpcIndirectDataContent` for a WIM/ESD image digest (`SpcSigInfo`
/// version `0x10000` with the `EsdSip.dll` SIP GUID).
pub fn wim_spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    image_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    let value = spc_sig_info_value_der(0x0001_0000, &ESD_SIP_GUID);
    spc_indirect_data(
        digest_algorithm,
        image_digest,
        SPC_MSI_SIGINFO_OBJID,
        Any::from_der(&value).map_err(|e| anyhow!("WIM SpcSigInfo Any: {e}"))?,
        "WIM/ESD",
    )
}

fn spc_indirect_data(
    digest_algorithm: AuthenticodeSigningDigest,
    subject_digest: &[u8],
    value_type: ObjectIdentifier,
    value: Any,
    label: &str,
) -> Result<SpcIndirectDataContent> {
    let expected = digest_algorithm.pe_hash_kind().digest_output_len();
    if subject_digest.len() != expected {
        return Err(anyhow!(
            "{label} digest length {} does not match {:?} ({expected} octets)",
            subject_digest.len(),
            digest_algorithm
        ));
    }
    let digest = OctetString::new(subject_digest.to_vec())
        .map_err(|e| anyhow!("SpcIndirectData digest OCTET STRING: {e}"))?;
    Ok(SpcIndirectDataContent {
        data: SpcAttributeTypeAndOptionalValue { value_type, value },
        message_digest: DigestInfo {
            digest_algorithm: digest_algorithm.authenticode_digest_algorithm(),
            digest,
        },
    })
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for a CAB Authenticode signature using an RSA private key.
pub fn create_cab_authenticode_pkcs7_der_rsa(
    cab_image: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    let indirect = cab_authenticode_spc_indirect_data(cab_image, digest_algorithm)?;
    create_authenticode_pkcs7_der_rsa(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for a prepared MSI/MSP Authenticode signature using
/// an RSA private key.
///
/// Obtain `msi_image` with [`crate::msi_digest::prepare_msi_for_authenticode_signing`] and embed
/// this signature into that same staged image.
pub fn create_msi_authenticode_pkcs7_der_rsa(
    msi_image: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    let msi_digest = crate::msi_digest::compute_prepared_msi_authenticode_digest(
        msi_image,
        digest_algorithm.pe_hash_kind(),
    )?;
    let indirect = msi_spc_indirect_data(digest_algorithm, &msi_digest)?;
    create_authenticode_pkcs7_der_rsa(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for a cleartext MSIX / APPX package.
///
/// `package_with_signature_part` must already contain the final `[Content_Types].xml`
/// declaration and an `AppxSignature.p7x` placeholder. The signature part bytes are
/// excluded from the APPX digest blob by the MSIX SIP hash routine.
pub fn create_msix_authenticode_pkcs7_der_rsa(
    package_with_signature_part: &[u8],
    extension: &str,
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    let indirect =
        msix_spc_indirect_data(package_with_signature_part, extension, digest_algorithm)?;
    create_authenticode_pkcs7_der_rsa(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Build the Authenticode `SpcIndirectDataContent` for a cleartext MSIX / APPX package.
pub fn msix_spc_indirect_data(
    package_with_signature_part: &[u8],
    extension: &str,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<SpcIndirectDataContent> {
    let (kind, appx_blob) =
        crate::msix_digest::msix_authenticode_digest_blob(package_with_signature_part, extension)?;
    if kind != digest_algorithm.pe_hash_kind() {
        return Err(anyhow!(
            "MSIX AppxBlockMap HashMethod {:?} does not match requested signing digest {:?}",
            kind,
            digest_algorithm
        ));
    }
    Ok(SpcIndirectDataContent {
        data: SpcAttributeTypeAndOptionalValue {
            value_type: SPC_MSI_SIGINFO_OBJID,
            value: Any::from_der(SPC_MSI_SIGINFO_VALUE_DER)
                .map_err(|e| anyhow!("SPC_MSIX_SIGINFO Any: {e}"))?,
        },
        message_digest: DigestInfo {
            digest_algorithm: digest_algorithm.authenticode_digest_algorithm(),
            digest: OctetString::new(appx_blob)
                .map_err(|e| anyhow!("APPX SpcIndirectData digest OCTET STRING: {e}"))?,
        },
    })
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for a PE Authenticode signature using an RSA private key.
///
/// This is the portable CMS producer used before format-specific embedding (for PE, `pe_embed` wraps the
/// returned DER in a `WIN_CERTIFICATE`). It intentionally supports the modern RSA/SHA-2 subset first.
/// Call [`crate::pe_embed::pe_prepare_for_authenticode_signing`] on an unsigned image before passing
/// it here so the digest includes any padding required to align the attribute certificate table.
pub fn create_pe_authenticode_pkcs7_der_rsa(
    pe_image: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    let pe_digest =
        crate::pe_digest::pe_authenticode_digest(pe_image, digest_algorithm.pe_hash_kind())?;
    let indirect = pe_spc_indirect_data(digest_algorithm, &pe_digest)?;
    create_authenticode_pkcs7_der_rsa(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for a PowerShell-class Authenticode script.
pub fn create_script_authenticode_pkcs7_der_rsa(
    script: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    let indirect = script_authenticode_spc_indirect_data(script, digest_algorithm)?;
    create_authenticode_pkcs7_der_rsa(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Build the Authenticode `SpcIndirectDataContent` for a PowerShell-class script.
pub fn script_authenticode_spc_indirect_data(
    script: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<SpcIndirectDataContent> {
    let mut units = crate::ps_script::file_utf16_units(script);
    if script.starts_with(&[0xff, 0xfe]) {
        units.insert(0, 0xfeff_u16);
    }
    let script_digest = crate::ps_script::hash_payload(
        digest_algorithm.pe_hash_kind(),
        &crate::ps_script::utf16le_bytes(&units),
    )?;
    script_spc_indirect_data(digest_algorithm, &script_digest)
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for an Authenticode `SpcIndirectDataContent`.
pub fn create_authenticode_pkcs7_der_rsa(
    indirect: SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    match digest_algorithm {
        AuthenticodeSigningDigest::Sha256 => {
            create_authenticode_pkcs7_der_rsa_for_digest::<Sha256, rsa::pkcs1v15::Signature>(
                indirect,
                digest_algorithm,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
        AuthenticodeSigningDigest::Sha384 => {
            create_authenticode_pkcs7_der_rsa_for_digest::<Sha384, rsa::pkcs1v15::Signature>(
                indirect,
                digest_algorithm,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
        AuthenticodeSigningDigest::Sha512 => {
            create_authenticode_pkcs7_der_rsa_for_digest::<Sha512, rsa::pkcs1v15::Signature>(
                indirect,
                digest_algorithm,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
    }
}

/// Return the digest that a remote RSA PKCS#1 v1.5 signer must sign for this Authenticode payload.
///
/// The returned bytes are the SHA-2 digest of DER `SignedAttributes` (`SET OF Attribute`) per RFC 5652 §5.4.
/// Pass the corresponding raw signature to [`create_authenticode_pkcs7_der_with_rsa_signature`].
pub fn authenticode_remote_rsa_signed_attrs_digest(
    indirect: &SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<Vec<u8>> {
    let attrs = authenticode_signed_attrs(indirect, digest_algorithm)?;
    let der = signed_attributes_der(&attrs)?;
    Ok(digest_algorithm.digest_bytes(&der))
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER from externally produced RSA PKCS#1 v1.5 signature bytes.
///
/// This supports remote signers such as Key Vault or Trusted Signing once the caller has signed
/// [`authenticode_remote_rsa_signed_attrs_digest`] with the matching RSA/SHA-2 algorithm.
pub fn create_authenticode_pkcs7_der_with_rsa_signature(
    indirect: SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    encrypted_digest: &[u8],
) -> Result<Vec<u8>> {
    create_authenticode_pkcs7_der_with_signature(
        indirect,
        digest_algorithm,
        signer_cert,
        chain_certs,
        encrypted_digest,
        digest_algorithm.authenticode_rsa_signature_algorithm(),
    )
}

/// DER `SignedAttributes` (`SET OF Attribute`) that an Authenticode signer signs for `indirect`.
///
/// RSA signers sign a digest of these octets ([`authenticode_remote_rsa_signed_attrs_digest`]);
/// pure ML-DSA signers (RFC 9882) and composite ML-DSA signers (RFC 10082) sign the octets themselves
/// with an empty context string.
pub fn authenticode_signed_attrs_der(
    indirect: &SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<Vec<u8>> {
    let attrs = authenticode_signed_attrs(indirect, digest_algorithm)?;
    signed_attributes_der(&attrs)
}

fn validate_composite_ml_dsa_cms_builder_inputs(
    signer_cert: &Certificate,
    signature: &[u8],
    signature_algorithm: &AlgorithmIdentifierOwned,
    digest_oid: ObjectIdentifier,
) -> Result<bool> {
    let Some(sig_alg) = crate::composite_ml_dsa::algorithm_of(signature_algorithm)? else {
        if let Some(cert_alg) = crate::composite_ml_dsa::certificate_algorithm(signer_cert) {
            return Err(anyhow!(
                "signer certificate carries a composite {} key but CMS signatureAlgorithm is {}",
                cert_alg.name(),
                signature_algorithm.oid
            ));
        }
        return Ok(false);
    };
    sig_alg.ensure_supported()?;
    let (cert_alg, _) = crate::composite_ml_dsa::spki_public_key(
        &signer_cert.tbs_certificate.subject_public_key_info,
    )
    .map_err(|e| anyhow!("CMS composite ML-DSA signer certificate: {e}"))?;
    if cert_alg != sig_alg {
        return Err(anyhow!(
            "CMS signatureAlgorithm {} does not match signer certificate {} key",
            sig_alg.name(),
            cert_alg.name()
        ));
    }
    if digest_oid != sig_alg.prehash().digest_oid() {
        return Err(anyhow!(
            "{} requires {} as the CMS digestAlgorithm (RFC 10082); got {digest_oid}",
            sig_alg.name(),
            sig_alg.prehash().name()
        ));
    }
    if signature.len() <= sig_alg.ml_dsa_parameter_set().signature_len() {
        return Err(anyhow!(
            "{} CMS signature is too short ({} bytes)",
            sig_alg.name(),
            signature.len()
        ));
    }
    Ok(true)
}

fn validate_ml_dsa_cms_builder_inputs(
    signer_cert: &Certificate,
    signature: &[u8],
    signature_algorithm: &AlgorithmIdentifierOwned,
    digest_oid: ObjectIdentifier,
) -> Result<()> {
    if validate_composite_ml_dsa_cms_builder_inputs(
        signer_cert,
        signature,
        signature_algorithm,
        digest_oid,
    )? {
        return Ok(());
    }
    let Some(sig_set) = crate::ml_dsa::algorithm_parameter_set(signature_algorithm)? else {
        if let Some(cert_set) = crate::ml_dsa::certificate_parameter_set(signer_cert) {
            return Err(anyhow!(
                "signer certificate carries a {} key but CMS signatureAlgorithm is {}",
                cert_set.name(),
                signature_algorithm.oid
            ));
        }
        return Ok(());
    };
    let (cert_set, _) =
        crate::ml_dsa::spki_public_key(&signer_cert.tbs_certificate.subject_public_key_info)
            .map_err(|e| anyhow!("CMS ML-DSA signer certificate: {e}"))?;
    if cert_set != sig_set {
        return Err(anyhow!(
            "CMS signatureAlgorithm {} does not match signer certificate {} key",
            sig_set.name(),
            cert_set.name()
        ));
    }
    if signature.len() != sig_set.signature_len() {
        return Err(anyhow!(
            "{} CMS signature must be {} bytes (got {})",
            sig_set.name(),
            sig_set.signature_len(),
            signature.len()
        ));
    }
    Ok(())
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for Authenticode from an externally produced
/// signature over [`authenticode_signed_attrs_der`] and the matching `SignerInfo.signatureAlgorithm`
/// (for example [`crate::ml_dsa::MlDsaParameterSet::algorithm_identifier`]).
pub fn create_authenticode_pkcs7_der_with_signature(
    indirect: SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    signature: &[u8],
    signature_algorithm: AlgorithmIdentifierOwned,
) -> Result<Vec<u8>> {
    validate_ml_dsa_cms_builder_inputs(
        &signer_cert,
        signature,
        &signature_algorithm,
        digest_algorithm.authenticode_digest_algorithm().oid,
    )?;
    let encrypted_digest = signature;
    let attrs = authenticode_signed_attrs(&indirect, digest_algorithm)?;
    let signer_id = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: signer_cert.tbs_certificate.issuer.clone(),
        serial_number: signer_cert.tbs_certificate.serial_number.clone(),
    });
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: signer_id,
        digest_alg: digest_algorithm.authenticode_digest_algorithm(),
        signed_attrs: Some(attrs),
        signature_algorithm,
        signature: SignatureValue::new(encrypted_digest.to_vec())
            .map_err(|e| anyhow!("SignerInfo.signature OCTET STRING: {e}"))?,
        unsigned_attrs: None,
    };
    let indirect_der = encode_spc_indirect_data_der(&indirect)?;
    let mut rd = SliceReader::new(indirect_der.as_slice())
        .map_err(|e| anyhow!("indirect DER reader: {e}"))?;
    let econtent = Any::decode(&mut rd).map_err(|e| anyhow!("SpcIndirectData as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after SpcIndirectDataContent DER: {e}"))?;
    let digest_algorithms =
        SetOfVec::try_from(vec![digest_algorithm.authenticode_digest_algorithm()])
            .map_err(|e| anyhow!("DigestAlgorithmIdentifiers SET: {e}"))?;
    let chain_certs = dedup_chain_certs(&signer_cert, chain_certs)?;
    let mut certs = Vec::with_capacity(chain_certs.len() + 1);
    certs.push(CertificateChoices::Certificate(signer_cert));
    certs.extend(chain_certs.into_iter().map(CertificateChoices::Certificate));
    let certificates = Some(CertificateSet(
        SetOfVec::try_from(certs).map_err(|e| anyhow!("CertificateSet SET: {e}"))?,
    ));
    let signer_infos = SignerInfos(
        SetOfVec::try_from(vec![signer_info]).map_err(|e| anyhow!("SignerInfos SET: {e}"))?,
    );
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: authenticode::SPC_INDIRECT_DATA_OBJID,
            econtent: Some(econtent),
        },
        certificates,
        crls: None,
        signer_infos,
    };
    encode_pkcs7_content_info_signed_data_der(&sd)
}

/// Return the digest a remote RSA signer must sign for a generic CMS `SignedData` document.
///
/// The returned bytes are the SHA-2 digest of DER `SignedAttributes` (`SET OF Attribute`) per
/// RFC 5652 §5.4. Pass the raw RSA PKCS#1 v1.5 signature over this digest to
/// [`create_pkcs7_signed_data_der_with_rsa_signature`].
pub fn pkcs7_remote_rsa_signed_attrs_digest(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<Vec<u8>> {
    pkcs7_remote_rsa_signed_attrs_digest_with_profile(
        econtent_type,
        econtent_der,
        digest_algorithm,
        Pkcs7SignedAttributeProfile::Basic,
        None,
    )
}

/// Return the digest a remote RSA signer must sign for a generic CMS `SignedData` profile.
pub fn pkcs7_remote_rsa_signed_attrs_digest_with_profile(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    profile: Pkcs7SignedAttributeProfile,
    signer_cert: Option<&Certificate>,
) -> Result<Vec<u8>> {
    let attrs = pkcs7_signed_attrs(
        econtent_type,
        econtent_der,
        digest_algorithm,
        profile,
        signer_cert,
    )?;
    pkcs7_signed_attrs_digest(&attrs, digest_algorithm)
}

/// Return the digest a remote RSA signer must sign for already-built CMS signed attributes.
pub fn pkcs7_signed_attrs_digest(
    attrs: &SignedAttributes,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<Vec<u8>> {
    let der = signed_attributes_der(attrs)?;
    Ok(digest_algorithm.digest_bytes(&der))
}

/// DER `SignedAttributes` (`SET OF Attribute`) — the message a pure ML-DSA signer signs (RFC 9882).
pub fn pkcs7_signed_attrs_der(attrs: &SignedAttributes) -> Result<Vec<u8>> {
    signed_attributes_der(attrs)
}

/// Create generic PKCS#7 `ContentInfo(SignedData)` DER from externally produced RSA signature bytes.
///
/// `econtent_der` must be one complete DER TLV for the value whose digest appears in PKCS#9
/// `messageDigest`. Set `detached` to omit the encapsulated content from the resulting CMS while
/// still signing the supplied `econtent_der`; this matches NuGet/App Installer companion flows.
pub fn create_pkcs7_signed_data_der_with_rsa_signature(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    encrypted_digest: &[u8],
    content_mode: Pkcs7ContentMode,
) -> Result<Vec<u8>> {
    let attrs = pkcs7_signed_attrs(
        econtent_type,
        econtent_der,
        digest_algorithm,
        Pkcs7SignedAttributeProfile::Basic,
        None,
    )?;
    create_pkcs7_signed_data_der_with_signed_attrs_and_rsa_signature(Pkcs7SignedDataDerInput {
        econtent_type,
        econtent_der,
        digest_algorithm,
        signer_cert,
        chain_certs,
        encrypted_digest,
        content_mode,
        signed_attrs: attrs,
    })
}

/// Create generic PKCS#7 `ContentInfo(SignedData)` DER from externally produced RSA signature bytes
/// and caller-supplied signed attributes. The caller must ensure `encrypted_digest` signs the DER
/// encoding of `signed_attrs`.
pub struct Pkcs7SignedDataDerInput<'a> {
    pub econtent_type: ObjectIdentifier,
    pub econtent_der: &'a [u8],
    pub digest_algorithm: AuthenticodeSigningDigest,
    pub signer_cert: Certificate,
    pub chain_certs: Vec<Certificate>,
    pub encrypted_digest: &'a [u8],
    pub content_mode: Pkcs7ContentMode,
    pub signed_attrs: SignedAttributes,
}

pub fn create_pkcs7_signed_data_der_with_signed_attrs_and_rsa_signature(
    input: Pkcs7SignedDataDerInput<'_>,
) -> Result<Vec<u8>> {
    let signature_algorithm = input.digest_algorithm.rsa_digest_signature_algorithm();
    create_pkcs7_signed_data_der_with_signed_attrs_and_signature(input, signature_algorithm)
}

/// Create generic PKCS#7 `ContentInfo(SignedData)` DER from an externally produced signature over
/// the DER `signed_attrs` (see [`pkcs7_signed_attrs`]) and the matching `SignerInfo.signatureAlgorithm`.
///
/// For ML-DSA (RFC 9882) `input.encrypted_digest` holds the pure ML-DSA signature of the DER
/// `SignedAttributes` and `signature_algorithm` is the `id-ml-dsa-*` identifier with absent parameters.
/// Composite ML-DSA (RFC 10082) works the same way with an `id-MLDSA*-*` identifier, and
/// `input.digest_algorithm` must be the composite pre-hash.
pub fn create_pkcs7_signed_data_der_with_signed_attrs_and_signature(
    input: Pkcs7SignedDataDerInput<'_>,
    signature_algorithm: AlgorithmIdentifierOwned,
) -> Result<Vec<u8>> {
    validate_ml_dsa_cms_builder_inputs(
        &input.signer_cert,
        input.encrypted_digest,
        &signature_algorithm,
        input.digest_algorithm.digest_algorithm().oid,
    )?;
    let signer_id = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: input.signer_cert.tbs_certificate.issuer.clone(),
        serial_number: input.signer_cert.tbs_certificate.serial_number.clone(),
    });
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid: signer_id,
        digest_alg: input.digest_algorithm.digest_algorithm(),
        signed_attrs: Some(input.signed_attrs),
        signature_algorithm,
        signature: SignatureValue::new(input.encrypted_digest.to_vec())
            .map_err(|e| anyhow!("SignerInfo.signature OCTET STRING: {e}"))?,
        unsigned_attrs: None,
    };
    let mut rd = SliceReader::new(input.econtent_der)
        .map_err(|e| anyhow!("encapsulated content DER reader: {e}"))?;
    let econtent =
        Any::decode(&mut rd).map_err(|e| anyhow!("encapsulated content as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after encapsulated content DER: {e}"))?;
    let digest_algorithms = SetOfVec::try_from(vec![input.digest_algorithm.digest_algorithm()])
        .map_err(|e| anyhow!("DigestAlgorithmIdentifiers SET: {e}"))?;
    let chain_certs = dedup_chain_certs(&input.signer_cert, input.chain_certs)?;
    let mut certs = Vec::with_capacity(chain_certs.len() + 1);
    certs.push(CertificateChoices::Certificate(input.signer_cert));
    certs.extend(chain_certs.into_iter().map(CertificateChoices::Certificate));
    let certificates = Some(CertificateSet(
        SetOfVec::try_from(certs).map_err(|e| anyhow!("CertificateSet SET: {e}"))?,
    ));
    let signer_infos = SignerInfos(
        SetOfVec::try_from(vec![signer_info]).map_err(|e| anyhow!("SignerInfos SET: {e}"))?,
    );
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: input.econtent_type,
            econtent: input.content_mode.embeds_content().then_some(econtent),
        },
        certificates,
        crls: None,
        signer_infos,
    };
    encode_pkcs7_content_info_signed_data_der(&sd)
}

/// Create unsigned PKCS#7 `ContentInfo(SignedData)` DER for an arbitrary attached content type.
///
/// Windows file catalogs created for later signing are CMS `SignedData` documents that can carry
/// Microsoft CTL content before any `SignerInfo` has been added.
pub fn create_pkcs7_unsigned_signed_data_der(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AlgorithmIdentifierOwned,
) -> Result<Vec<u8>> {
    let mut rd = SliceReader::new(econtent_der)
        .map_err(|e| anyhow!("encapsulated content DER reader: {e}"))?;
    let econtent =
        Any::decode(&mut rd).map_err(|e| anyhow!("encapsulated content as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after encapsulated content DER: {e}"))?;
    let digest_algorithms = SetOfVec::try_from(vec![digest_algorithm])
        .map_err(|e| anyhow!("DigestAlgorithmIdentifiers SET: {e}"))?;
    let sd = SignedData {
        version: CmsVersion::V1,
        digest_algorithms,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type,
            econtent: Some(econtent),
        },
        certificates: None,
        crls: None,
        signer_infos: SignerInfos(SetOfVec::new()),
    };
    encode_pkcs7_content_info_signed_data_der(&sd)
}

/// Attach a raw RFC3161 `timeStampToken` `ContentInfo` as a Microsoft Authenticode unsigned attribute.
pub fn signed_data_add_rfc3161_timestamp_token(
    sd: &SignedData,
    signer_index: usize,
    timestamp_token_der: &[u8],
) -> Result<SignedData> {
    signed_data_add_rfc3161_timestamp_token_with_oid(
        sd,
        signer_index,
        timestamp_token_der,
        MS_RFC3161_TIMESTAMP_TOKEN_OID,
    )
}

/// Attach a raw RFC3161 `timeStampToken` `ContentInfo` as a CMS/PKCS#9 unsigned attribute.
pub fn signed_data_add_pkcs9_rfc3161_timestamp_token(
    sd: &SignedData,
    signer_index: usize,
    timestamp_token_der: &[u8],
) -> Result<SignedData> {
    signed_data_add_rfc3161_timestamp_token_with_oid(
        sd,
        signer_index,
        timestamp_token_der,
        PKCS9_RFC3161_TIMESTAMP_TOKEN_OID,
    )
}

/// Attach a raw RFC3161 `timeStampToken` `ContentInfo` as an unsigned attribute with the supplied OID.
pub fn signed_data_add_rfc3161_timestamp_token_with_oid(
    sd: &SignedData,
    signer_index: usize,
    timestamp_token_der: &[u8],
    timestamp_attr_oid: ObjectIdentifier,
) -> Result<SignedData> {
    let signers = sd.signer_infos.0.as_slice();
    let si = signers.get(signer_index).ok_or_else(|| {
        anyhow!(
            "SignerInfo index {} out of range (len {})",
            signer_index,
            signers.len()
        )
    })?;
    let token_der = crate::pkcs7_wire::pkcs7_outer_sequence_prefix(timestamp_token_der)
        .unwrap_or(timestamp_token_der);
    let mut rd =
        SliceReader::new(token_der).map_err(|e| anyhow!("timestamp token DER reader: {e}"))?;
    let token_any =
        Any::decode(&mut rd).map_err(|e| anyhow!("timestamp token ContentInfo: {e}"))?;
    if token_any.tag() != Tag::Sequence {
        return Err(anyhow!(
            "timestamp token ContentInfo must be an ASN.1 SEQUENCE"
        ));
    }
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after timestamp token ContentInfo: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(token_any)
        .map_err(|e| anyhow!("timestamp AttributeValue SET: {e}"))?;
    let timestamp_attr = Attribute {
        oid: timestamp_attr_oid,
        values,
    };
    let mut attrs: Vec<Attribute> = si
        .unsigned_attrs
        .as_ref()
        .map(|attrs| attrs.iter().cloned().collect())
        .unwrap_or_default();
    attrs.retain(|attr| attr.oid != timestamp_attr_oid);
    attrs.push(timestamp_attr);
    let mut stamped = si.clone();
    stamped.unsigned_attrs = Some(
        SetOfVec::try_from(attrs)
            .map_err(|e| anyhow!("UnsignedAttributes SET canonicalization: {e}"))?,
    );
    signed_data_replace_signer_info_at(sd, signer_index, stamped)
}

fn create_authenticode_pkcs7_der_rsa_for_digest<D, Sig>(
    indirect: SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>>
where
    D: digest::Digest + rsa::pkcs8::AssociatedOid + rsa::pkcs1v15::RsaSignatureAssociatedOid,
    rsa::pkcs1v15::SigningKey<D>: rsa::signature::Keypair
        + rsa::signature::Signer<Sig>
        + x509_cert::spki::DynSignatureAlgorithmIdentifier,
    Sig: x509_cert::spki::SignatureBitStringEncoding,
{
    let indirect_der = encode_spc_indirect_data_der(&indirect)?;
    create_pkcs7_signed_data_der_rsa_for_digest::<D, Sig>(
        authenticode::SPC_INDIRECT_DATA_OBJID,
        &indirect_der,
        digest_algorithm,
        CmsSigningProfile::Authenticode,
        signer_cert,
        chain_certs,
        private_key,
    )
}

/// Create PKCS#7 `ContentInfo(SignedData)` DER for an arbitrary encapsulated content type using an RSA private key.
///
/// This is shared by Authenticode `SpcIndirectDataContent` producers and Microsoft CTL/catalog
/// authoring. `econtent_der` must be one complete DER TLV for the value placed inside
/// `EncapsulatedContentInfo.eContent`.
pub fn create_pkcs7_signed_data_der_rsa(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>> {
    match digest_algorithm {
        AuthenticodeSigningDigest::Sha256 => {
            create_pkcs7_signed_data_der_rsa_for_digest::<Sha256, rsa::pkcs1v15::Signature>(
                econtent_type,
                econtent_der,
                digest_algorithm,
                CmsSigningProfile::Generic,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
        AuthenticodeSigningDigest::Sha384 => {
            create_pkcs7_signed_data_der_rsa_for_digest::<Sha384, rsa::pkcs1v15::Signature>(
                econtent_type,
                econtent_der,
                digest_algorithm,
                CmsSigningProfile::Generic,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
        AuthenticodeSigningDigest::Sha512 => {
            create_pkcs7_signed_data_der_rsa_for_digest::<Sha512, rsa::pkcs1v15::Signature>(
                econtent_type,
                econtent_der,
                digest_algorithm,
                CmsSigningProfile::Generic,
                signer_cert,
                chain_certs,
                private_key,
            )
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CmsSigningProfile {
    Generic,
    Authenticode,
}

fn create_pkcs7_signed_data_der_rsa_for_digest<D, Sig>(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    profile: CmsSigningProfile,
    signer_cert: Certificate,
    chain_certs: Vec<Certificate>,
    private_key: RsaPrivateKey,
) -> Result<Vec<u8>>
where
    D: digest::Digest + rsa::pkcs8::AssociatedOid + rsa::pkcs1v15::RsaSignatureAssociatedOid,
    rsa::pkcs1v15::SigningKey<D>: rsa::signature::Keypair
        + rsa::signature::Signer<Sig>
        + x509_cert::spki::DynSignatureAlgorithmIdentifier,
    Sig: x509_cert::spki::SignatureBitStringEncoding,
{
    let signer = rsa::pkcs1v15::SigningKey::<D>::new(private_key);
    let digest_alg = match profile {
        CmsSigningProfile::Generic => digest_algorithm.digest_algorithm(),
        CmsSigningProfile::Authenticode => digest_algorithm.authenticode_digest_algorithm(),
    };
    let mut rd = SliceReader::new(econtent_der)
        .map_err(|e| anyhow!("encapsulated content DER reader: {e}"))?;
    let econtent =
        Any::decode(&mut rd).map_err(|e| anyhow!("encapsulated content as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after encapsulated content DER: {e}"))?;
    let content = EncapsulatedContentInfo {
        econtent_type,
        econtent: Some(econtent),
    };
    let signer_id = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: signer_cert.tbs_certificate.issuer.clone(),
        serial_number: signer_cert.tbs_certificate.serial_number.clone(),
    });
    let mut signer_info =
        SignerInfoBuilder::new(&signer, signer_id, digest_alg.clone(), &content, None)
            .map_err(|e| anyhow!("build CMS SignerInfo: {e}"))?;
    if profile == CmsSigningProfile::Authenticode {
        signer_info
            .add_signed_attribute(spc_sp_opus_info_attribute()?)
            .map_err(|e| anyhow!("add Authenticode SpcSpOpusInfo attribute: {e}"))?
            .add_signed_attribute(spc_statement_type_attribute()?)
            .map_err(|e| anyhow!("add Authenticode SpcStatementType attribute: {e}"))?;
    }
    let chain_certs = dedup_chain_certs(&signer_cert, chain_certs)?;
    let mut builder = SignedDataBuilder::new(&content);
    builder
        .add_digest_algorithm(digest_alg)
        .map_err(|e| anyhow!("add CMS digest algorithm: {e}"))?
        .add_certificate(CertificateChoices::Certificate(signer_cert))
        .map_err(|e| anyhow!("add CMS signer certificate: {e}"))?;
    for cert in chain_certs {
        builder
            .add_certificate(CertificateChoices::Certificate(cert))
            .map_err(|e| anyhow!("add CMS chain certificate: {e}"))?;
    }
    let pkcs7 = builder
        .add_signer_info::<rsa::pkcs1v15::SigningKey<D>, Sig>(signer_info)
        .map_err(|e| anyhow!("sign CMS signed attributes: {e}"))?
        .build()
        .map_err(|e| anyhow!("build CMS SignedData: {e}"))?
        .to_der()
        .map_err(|e| anyhow!("encode CMS PKCS#7 ContentInfo: {e}"))?;
    let mut sd = parse_pkcs7_signed_data_der(&pkcs7)?;
    // Microsoft Authenticode/catalog PKCS#7 profiles use SignedData.version v1 even though
    // RFC 5652 would normally select v3 for non-id-data encapsulated content. The existing
    // parser and Windows fixtures expect this value; it is outside the signed attribute digest.
    sd.version = CmsVersion::V1;
    if profile == CmsSigningProfile::Authenticode {
        let mut signer_info = sd.signer_infos.0.as_slice()[0].clone();
        signer_info.signature_algorithm = digest_algorithm.authenticode_rsa_signature_algorithm();
        sd.signer_infos = SignerInfos(
            SetOfVec::try_from(vec![signer_info])
                .map_err(|e| anyhow!("Authenticode SignerInfos SET: {e}"))?,
        );
    }
    encode_pkcs7_content_info_signed_data_der(&sd)
}

fn dedup_chain_certs(
    signer_cert: &Certificate,
    chain_certs: Vec<Certificate>,
) -> Result<Vec<Certificate>> {
    let mut seen = std::collections::HashSet::with_capacity(chain_certs.len() + 1);
    seen.insert(
        signer_cert
            .to_der()
            .map_err(|e| anyhow!("encode signer certificate DER: {e}"))?,
    );
    let mut unique = Vec::with_capacity(chain_certs.len());
    for cert in chain_certs {
        let der = cert
            .to_der()
            .map_err(|e| anyhow!("encode chain certificate DER: {e}"))?;
        if seen.insert(der) {
            unique.push(cert);
        }
    }
    Ok(unique)
}

/// Encode **`SignedData`** as a PKCS#7 **`ContentInfo`** (**`contentType`** = **`id-signedData`**, RFC 5652).
///
/// This is a **building block** for portable Authenticode: mutating **`SignedData`** (e.g. new **`SignerInfo`**
/// with remote signature octets) then calling this function yields DER for **`pe_embed`**. Re-encoding an
/// unmodified structure is tested for **decode → encode → decode** stability on fixtures; **byte-for-byte**
/// equality with a given **`signtool.exe`** / **`CryptMsgOpenToEncode`** output is **not** guaranteed.
pub fn encode_pkcs7_content_info_signed_data_der(sd: &SignedData) -> Result<Vec<u8>> {
    let sd_der = sd.to_der().map_err(|e| anyhow!("encode SignedData: {e}"))?;
    let mut rd =
        SliceReader::new(sd_der.as_slice()).map_err(|e| anyhow!("SignedData DER reader: {e}"))?;
    let content = Any::decode(&mut rd).map_err(|e| anyhow!("SignedData as CMS Any: {e}"))?;
    let ci = ContentInfo {
        content_type: ID_SIGNED_DATA_OID,
        content,
    };
    ci.to_der().map_err(|e| anyhow!("encode ContentInfo: {e}"))
}

/// Decode **`SignedData`** from PKCS#7 DER (**outer `ContentInfo`** with **`contentType`** **`id-signedData`**).
///
/// Accepts the same blob layout as embedded PE **`WIN_CERT_TYPE_PKCS_SIGNED_DATA`** rows (after optional
/// [`crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode`] trimming).
pub fn parse_pkcs7_signed_data_der(pkcs7_der: &[u8]) -> Result<SignedData> {
    let normalized = crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode(pkcs7_der);
    let bytes = normalized.as_ref();
    let mut r = SliceReader::new(bytes).map_err(|_| anyhow!("empty PKCS#7"))?;
    let ci = ContentInfo::decode(&mut r).map_err(|e| anyhow!("PKCS#7 ContentInfo decode: {e}"))?;
    if ci.content_type != ID_SIGNED_DATA_OID {
        return Err(anyhow!(
            "PKCS#7 root content type is not SignedData (got {})",
            ci.content_type
        ));
    }
    ci.content
        .decode_as::<SignedData>()
        .map_err(|e| anyhow!("SignedData: {e}"))
}

/// **id-ce-subjectKeyIdentifier** (RFC 5280).
const SUBJECT_KEY_IDENTIFIER_EXT_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
/// **id-ce-basicConstraints** (RFC 5280).
const BASIC_CONSTRAINTS_EXT_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
/// **id-ce-extKeyUsage** (RFC 5280).
const EXTENDED_KEY_USAGE_EXT_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
/// **id-kp-codeSigning** (RFC 5280).
const CODE_SIGNING_EKU_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");

/// Locate the embedded **`Certificate`** matching **`SignerInfo.sid`** (**`IssuerAndSerialNumber`** or **`SubjectKeyIdentifier`**).
pub fn signed_data_certificate_for_signer_identifier<'a>(
    sd: &'a SignedData,
    sid: &SignerIdentifier,
) -> Result<&'a Certificate> {
    let set = sd
        .certificates
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData has no certificates"))?;
    let mut matched: Option<&'a Certificate> = None;
    for choice in set.0.iter() {
        let CertificateChoices::Certificate(cert) = choice else {
            continue;
        };
        let is_match = match sid {
            SignerIdentifier::IssuerAndSerialNumber(ias) => {
                cert.tbs_certificate.issuer == ias.issuer
                    && cert.tbs_certificate.serial_number == ias.serial_number
            }
            SignerIdentifier::SubjectKeyIdentifier(ski) => {
                let want = ski.0.as_bytes();
                cert.tbs_certificate
                    .extensions
                    .as_ref()
                    .is_some_and(|exts| {
                        exts.iter()
                            .filter(|e| e.extn_id == SUBJECT_KEY_IDENTIFIER_EXT_OID)
                            .any(|ext| {
                                SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes())
                                    .is_ok_and(|got| got.0.as_bytes() == want)
                            })
                    })
            }
        };
        if is_match {
            if let Some(prev) = matched {
                if prev != cert {
                    return Err(anyhow!(
                        "multiple distinct embedded certificates match SignerIdentifier"
                    ));
                }
            } else {
                matched = Some(cert);
            }
        }
    }
    matched.ok_or_else(|| anyhow!("no embedded certificate matches SignerIdentifier"))
}

fn same_certificate_identity(a: &Certificate, b: &Certificate) -> bool {
    a.tbs_certificate.issuer == b.tbs_certificate.issuer
        && a.tbs_certificate.serial_number == b.tbs_certificate.serial_number
}

// Certificate-bag signer selection uses issuer topology first. Treat optional extension parse
// failures as "not asserted" so nonstandard CA/EKU values don't reject otherwise unambiguous bags.
fn x509_cert_is_ca(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return false;
    };
    for ext in exts
        .iter()
        .filter(|e| e.extn_id == BASIC_CONSTRAINTS_EXT_OID)
    {
        if let Ok(basic) = BasicConstraints::from_der(ext.extn_value.as_bytes())
            && basic.ca
        {
            return true;
        }
    }
    false
}

fn x509_cert_has_code_signing_eku(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return false;
    };
    for ext in exts
        .iter()
        .filter(|e| e.extn_id == EXTENDED_KEY_USAGE_EXT_OID)
    {
        if matches!(
            crate::trust_pkcs7::extended_key_usage_contains(
                ext.extn_value.as_bytes(),
                CODE_SIGNING_EKU_OID,
            ),
            Ok(true)
        ) {
            return true;
        }
    }
    false
}

fn cert_issues_another_cert(candidate: &Certificate, certs: &[Certificate]) -> bool {
    certs.iter().any(|other| {
        !same_certificate_identity(candidate, other)
            && other.tbs_certificate.issuer == candidate.tbs_certificate.subject
    })
}

fn only_candidate(candidates: Vec<&Certificate>) -> Option<Certificate> {
    if candidates.len() == 1 {
        Some(candidates[0].clone())
    } else {
        None
    }
}

fn select_certificate_bag_signer(certs: &[Certificate]) -> Result<Certificate> {
    if certs.is_empty() {
        return Err(anyhow!("SignedData has no X.509 certificates"));
    }
    if certs.len() == 1 {
        return Ok(certs[0].clone());
    }

    let leaf_candidates = certs
        .iter()
        .filter(|cert| !cert_issues_another_cert(cert, certs))
        .collect::<Vec<_>>();
    let mut code_signing_leaf_candidates = Vec::new();
    for cert in &leaf_candidates {
        if x509_cert_has_code_signing_eku(cert) {
            code_signing_leaf_candidates.push(*cert);
        }
    }
    if let Some(cert) = only_candidate(code_signing_leaf_candidates) {
        return Ok(cert);
    }
    if let Some(cert) = only_candidate(leaf_candidates) {
        return Ok(cert);
    }

    let mut non_ca_code_signing_candidates = Vec::new();
    for cert in certs {
        if !x509_cert_is_ca(cert) && x509_cert_has_code_signing_eku(cert) {
            non_ca_code_signing_candidates.push(cert);
        }
    }
    if let Some(cert) = only_candidate(non_ca_code_signing_candidates) {
        return Ok(cert);
    }

    Err(anyhow!(
        "PKCS#7 certificate bag has no SignerInfo and signer certificate is ambiguous"
    ))
}

fn signer_and_chain_from_certificate_bag(
    certs: Vec<Certificate>,
) -> Result<(Certificate, Vec<Certificate>)> {
    let signer = select_certificate_bag_signer(&certs)?;
    let chain = certs
        .into_iter()
        .filter(|cert| !same_certificate_identity(cert, &signer))
        .collect();
    Ok((signer, chain))
}

/// Decode PKCS#7 DER and return the primary signer certificate plus any additional certificates.
///
/// The primary signer is resolved from the first **`SignerInfo.sid`** rather than by certificate-set order.
pub fn parse_pkcs7_signer_and_chain_certificates(
    pkcs7_der: &[u8],
) -> Result<(Certificate, Vec<Certificate>)> {
    let sd = parse_pkcs7_signed_data_der(pkcs7_der)?;
    let certs = sd
        .certificates
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData has no certificates"))?
        .0
        .iter()
        .filter_map(|choice| match choice {
            CertificateChoices::Certificate(cert) => Some(cert.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if let Some(signer_info) = sd.signer_infos.0.as_slice().first() {
        let signer = signed_data_certificate_for_signer_identifier(&sd, &signer_info.sid)
            .context("resolve signer certificate from SignedData")?
            .clone();
        let chain = certs
            .into_iter()
            .filter(|cert| {
                cert.tbs_certificate.issuer != signer.tbs_certificate.issuer
                    || cert.tbs_certificate.serial_number != signer.tbs_certificate.serial_number
            })
            .collect();
        return Ok((signer, chain));
    }
    signer_and_chain_from_certificate_bag(certs)
}

const ARTIFACT_SIGNING_CERTIFICATE_MAX_BASE64_DEPTH: usize = 4;

/// Decode Azure Artifact Signing `signingCertificate` bytes into the signer certificate and chain.
///
/// The service may return a PEM/DER certificate, a PKCS#7 certificate bag, or base64 text wrapping
/// either representation.
pub fn parse_artifact_signing_certificates(
    bytes: &[u8],
) -> Result<(Certificate, Vec<Certificate>)> {
    parse_artifact_signing_certificates_inner(bytes, 0)
}

fn parse_artifact_signing_certificates_inner(
    bytes: &[u8],
    base64_depth: usize,
) -> Result<(Certificate, Vec<Certificate>)> {
    if let Ok(text) = std::str::from_utf8(bytes)
        && text.contains("-----BEGIN CERTIFICATE-----")
    {
        let mut certs = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            rest = &rest[start..];
            let Some(end) = rest.find("-----END CERTIFICATE-----") else {
                return Err(anyhow!(
                    "unterminated PEM certificate in Artifact Signing signingCertificate"
                ));
            };
            let end = end + "-----END CERTIFICATE-----".len();
            certs.push(
                crate::rdp::parse_certificate(&rest.as_bytes()[..end])
                    .context("parse Artifact Signing PEM certificate")?,
            );
            rest = &rest[end..];
        }
        return signer_and_chain_from_certificate_bag(certs)
            .context("select signer from Artifact Signing PEM signingCertificate");
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if !compact.is_empty()
            && compact
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(compact.as_bytes())
                .context("decode nested base64 Artifact Signing signingCertificate")?;
            if base64_depth >= ARTIFACT_SIGNING_CERTIFICATE_MAX_BASE64_DEPTH {
                return Err(anyhow!(
                    "Artifact Signing signingCertificate has too many nested base64 layers"
                ));
            }
            return parse_artifact_signing_certificates_inner(&decoded, base64_depth + 1);
        }
    }

    let der_err = match crate::rdp::parse_certificate(bytes) {
        Ok(cert) => return Ok((cert, Vec::new())),
        Err(err) => err.context("parse Artifact Signing DER signing certificate"),
    };
    let pkcs7_err = match parse_pkcs7_signer_and_chain_certificates(bytes) {
        Ok(certs) => return Ok(certs),
        Err(err) => err.context("parse Artifact Signing PKCS#7 signingCertificate bundle"),
    };
    Err(anyhow!("{der_err:#}; {pkcs7_err:#}"))
}

/// PKCS#9 **`messageDigest`** match + **RSA PKCS#1 v1.5** verify over authenticated **`signedAttrs`**
/// (**SHA-256** digest algorithm only), using the embedded signer certificate’s public key.
///
/// Used when **`picky`** rejects **`SpcIndirectData`** variants it does not model (e.g. CAB **`SpcCabinetData`**)
/// while the portable stack has already validated the Authenticode subject digest against the same PKCS#7.
/// Decode `SpcIndirectDataContent` from DER PKCS#7 `SignedData`, resolve its
/// [`crate::pe_digest::PeAuthenticodeHashKind`] from `messageDigest.digestAlgorithm.oid` (not by
/// byte length alone), and verify that `messageDigest.digest` matches that algorithm's output size.
pub(crate) fn spc_indirect_digest_and_kind(
    pkcs7_der: &[u8],
) -> Result<(crate::pe_digest::PeAuthenticodeHashKind, Vec<u8>)> {
    let sd = parse_pkcs7_signed_data_der(pkcs7_der)?;
    let encap = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
    let indirect = encap
        .decode_as::<SpcIndirectDataContent>()
        .map_err(|e| anyhow!("SpcIndirectDataContent: {e}"))?;
    ensure_digest_algorithm_params_absent_or_null(&indirect.message_digest.digest_algorithm)?;
    let oid = indirect.message_digest.digest_algorithm.oid;
    let kind = if oid == DIGEST_OID_SHA1 {
        crate::pe_digest::PeAuthenticodeHashKind::Sha1
    } else if oid == DIGEST_OID_SHA256 {
        crate::pe_digest::PeAuthenticodeHashKind::Sha256
    } else if oid == DIGEST_OID_SHA384 {
        crate::pe_digest::PeAuthenticodeHashKind::Sha384
    } else if oid == DIGEST_OID_SHA512 {
        crate::pe_digest::PeAuthenticodeHashKind::Sha512
    } else {
        return Err(anyhow!(
            "unsupported Authenticode digest algorithm OID {oid}"
        ));
    };
    let digest = indirect.message_digest.digest.as_bytes();
    if digest.len() != kind.digest_output_len() {
        return Err(anyhow!(
            "Authenticode digest length {} does not match algorithm {:?} ({} bytes)",
            digest.len(),
            kind,
            kind.digest_output_len()
        ));
    }
    Ok((kind, digest.to_vec()))
}

/// Raw **`messageDigest.digest`** octets from **`SignedData.encapContentInfo.eContent`** decoded as **`SpcIndirectDataContent`**.
pub fn signed_data_spc_indirect_message_digest_octets(sd: &SignedData) -> Result<Vec<u8>> {
    let encap_any = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
    let indirect = encap_any
        .decode_as::<SpcIndirectDataContent>()
        .map_err(|e| anyhow!("SpcIndirectDataContent: {e}"))?;
    Ok(indirect.message_digest.digest.as_bytes().to_vec())
}

/// Match **`expected_subject_digest`** against **`SpcIndirectData.messageDigest`**, then verify **RSA PKCS#1 v1.5**
/// over authenticated **`signedAttrs`** (**SHA-256** **`SignerInfo.digestAlgorithm`** only).
///
/// **Note:** PKCS#9 **`messageDigest`** signed attributes are not always identical to the encapsulated
/// **`SpcIndirectData`** digest on every Authenticode variant (observed on CAB fixtures); picky’s
/// **`require_basic_authenticode_validation`** is tied to the indirect object, so this helper does the same.
pub fn verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature(
    sd: &SignedData,
    signer_index: usize,
    expected_subject_digest: &[u8],
) -> Result<()> {
    let indirect = signed_data_checked_spc_indirect_message_digest(sd, signer_index)?;
    if indirect.as_slice() != expected_subject_digest {
        return Err(anyhow!(
            "SpcIndirectData messageDigest does not match expected subject digest"
        ));
    }
    let encap_any = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
    let econtent_digest = Sha256::digest(encap_any.value());
    verify_signed_data_pkcs9_message_digest_and_rsa_sha256_pkcs1v15_signature(
        sd,
        signer_index,
        econtent_digest.as_slice(),
    )
}

/// Match PKCS#9 **`messageDigest`** against `expected_content_digest`, then verify **RSA PKCS#1 v1.5**
/// over authenticated **`signedAttrs`** (**SHA-256** **`SignerInfo.digestAlgorithm`** only).
pub fn verify_signed_data_pkcs9_message_digest_and_rsa_sha256_pkcs1v15_signature(
    sd: &SignedData,
    signer_index: usize,
    expected_content_digest: &[u8],
) -> Result<()> {
    let si = sd
        .signer_infos
        .0
        .as_slice()
        .get(signer_index)
        .ok_or_else(|| {
            anyhow!(
                "SignerInfo index {signer_index} out of range (len {})",
                sd.signer_infos.0.len()
            )
        })?;
    verify_signer_info_content_type_attribute(sd, si)?;
    let md = signer_info_pkcs9_message_digest_octets(si)?;
    if md.as_slice() != expected_content_digest {
        return Err(anyhow!(
            "PKCS#9 messageDigest does not match expected content digest"
        ));
    }
    verify_signed_data_rsa_sha256_pkcs1v15_signature(sd, signer_index)
}

fn ensure_digest_algorithm_listed(sd: &SignedData, si: &SignerInfo) -> Result<()> {
    if !sd
        .digest_algorithms
        .iter()
        .any(|alg| alg.oid == si.digest_alg.oid)
    {
        return Err(anyhow!(
            "SignedData digestAlgorithms does not contain SignerInfo digestAlgorithm {}",
            si.digest_alg.oid
        ));
    }
    Ok(())
}

fn ensure_digest_algorithm_params_absent_or_null(alg: &AlgorithmIdentifierOwned) -> Result<()> {
    if let Some(params) = &alg.parameters
        && *params != Any::null()
    {
        return Err(anyhow!(
            "digestAlgorithm {} parameters must be NULL or absent",
            alg.oid
        ));
    }
    Ok(())
}

fn ensure_rsa_signature_algorithm_matches_digest(si: &SignerInfo) -> Result<()> {
    let allowed = match si.digest_alg.oid {
        oid if oid == DIGEST_OID_SHA256 => SHA256_WITH_RSA_OID,
        oid if oid == DIGEST_OID_SHA384 => SHA384_WITH_RSA_OID,
        oid if oid == DIGEST_OID_SHA512 => SHA512_WITH_RSA_OID,
        oid => {
            return Err(anyhow!("unsupported RSA SignerInfo digestAlgorithm {oid}"));
        }
    };
    if si.signature_algorithm.oid != RSA_ENCRYPTION_OID && si.signature_algorithm.oid != allowed {
        return Err(anyhow!(
            "RSA SignerInfo signatureAlgorithm {} does not match digestAlgorithm {}",
            si.signature_algorithm.oid,
            si.digest_alg.oid
        ));
    }
    Ok(())
}

fn verify_signed_data_rsa_sha256_pkcs1v15_signature(
    sd: &SignedData,
    signer_index: usize,
) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::hazmat::PrehashVerifier;
    use sha2::Sha256;

    let si = sd
        .signer_infos
        .0
        .as_slice()
        .get(signer_index)
        .ok_or_else(|| {
            anyhow!(
                "SignerInfo index {signer_index} out of range (len {})",
                sd.signer_infos.0.len()
            )
        })?;
    if si.digest_alg.oid != DIGEST_OID_SHA256 {
        return Err(anyhow!(
            "CMS fallback trust requires SignerInfo digestAlgorithm SHA-256 (got {})",
            si.digest_alg.oid
        ));
    }
    ensure_digest_algorithm_params_absent_or_null(&si.digest_alg)?;
    ensure_digest_algorithm_listed(sd, si)?;
    ensure_rsa_signature_algorithm_matches_digest(si)?;
    let cert = signed_data_certificate_for_signer_identifier(sd, &si.sid)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if spki.algorithm.oid != RSA_ENCRYPTION_OID {
        return Err(anyhow!(
            "CMS fallback trust requires RSA public key (got algorithm OID {})",
            spki.algorithm.oid
        ));
    }
    let spki_der = spki
        .to_der()
        .map_err(|e| anyhow!("encode SubjectPublicKeyInfo: {e}"))?;
    let pk = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow!("RSA public key from certificate: {e}"))?;
    let prehash = signer_info_sha256_digest_over_signed_attrs(si)?;
    let vk = VerifyingKey::<Sha256>::new(pk);
    let sig = Signature::try_from(si.signature.as_bytes())
        .map_err(|e| anyhow!("SignerInfo.signature PKCS#1 v1.5 octets: {e}"))?;
    vk.verify_prehash(&prehash, &sig)
        .map_err(|e| anyhow!("RSA PKCS#1 v1.5 verify over signedAttrs (SHA-256): {e}"))?;
    Ok(())
}

/// Signature family of a CMS **`SignerInfo`** signer key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CmsSignerKeyKind {
    /// RSA (`rsaEncryption`) signer certificate.
    Rsa,
    /// Pure ML-DSA signer certificate (RFC 9882).
    MlDsa(crate::ml_dsa::MlDsaParameterSet),
    /// Composite ML-DSA signer certificate (RFC 10082).
    CompositeMlDsa(crate::composite_ml_dsa::CompositeMlDsaAlgorithm),
    /// Anything else (ECDSA, EdDSA, …) — left to picky.
    Other,
}

impl CmsSignerKeyKind {
    /// Whether the signer is pure or composite ML-DSA (verified by psign rather than picky).
    pub fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa(_) | Self::CompositeMlDsa(_))
    }
}

/// Classify the signer of **`SignerInfo`** at **`signer_index`** by its `signatureAlgorithm` and
/// certificate public key (a pure or composite ML-DSA `signatureAlgorithm` alone selects that kind).
pub fn signed_data_signer_key_kind(
    sd: &SignedData,
    signer_index: usize,
) -> Result<CmsSignerKeyKind> {
    let si = signer_info_at(sd, signer_index)?;
    if let Some(set) = crate::ml_dsa::MlDsaParameterSet::from_oid(&si.signature_algorithm.oid) {
        return Ok(CmsSignerKeyKind::MlDsa(set));
    }
    if let Some(composite) =
        crate::composite_ml_dsa::CompositeMlDsaAlgorithm::from_oid(&si.signature_algorithm.oid)
    {
        return Ok(CmsSignerKeyKind::CompositeMlDsa(composite));
    }
    let cert = signed_data_certificate_for_signer_identifier(sd, &si.sid)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if let Some(set) = crate::ml_dsa::spki_parameter_set(spki) {
        return Ok(CmsSignerKeyKind::MlDsa(set));
    }
    if let Some(composite) = crate::composite_ml_dsa::spki_algorithm(spki) {
        return Ok(CmsSignerKeyKind::CompositeMlDsa(composite));
    }
    if spki.algorithm.oid == RSA_ENCRYPTION_OID {
        return Ok(CmsSignerKeyKind::Rsa);
    }
    Ok(CmsSignerKeyKind::Other)
}

/// Whether the DER PKCS#7 / CMS `ContentInfo(SignedData)` has a pure or composite ML-DSA primary
/// signer (which psign verifies itself; picky has no ML-DSA verifier).
///
/// Returns `false` (rather than an error) when the blob cannot be decoded with the `cms` crate.
pub fn pkcs7_der_has_ml_dsa_signer(pkcs7_der: &[u8]) -> bool {
    parse_pkcs7_signed_data_der(pkcs7_der)
        .and_then(|sd| signed_data_signer_key_kind(&sd, 0))
        .map(CmsSignerKeyKind::is_ml_dsa)
        .unwrap_or(false)
}

fn signer_info_at(sd: &SignedData, signer_index: usize) -> Result<&SignerInfo> {
    sd.signer_infos
        .0
        .as_slice()
        .get(signer_index)
        .ok_or_else(|| {
            anyhow!(
                "SignerInfo index {signer_index} out of range (len {})",
                sd.signer_infos.0.len()
            )
        })
}

/// Match **`expected_subject_digest`** against **`SpcIndirectData.messageDigest`**, check PKCS#9
/// **`messageDigest`** against the encapsulated content hashed with **`SignerInfo.digestAlgorithm`**, then
/// verify the **`SignerInfo`** signature with the signer certificate key.
///
/// RSA signers with SHA-256 keep the rules of
/// [`verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature`]; RSA signers
/// with SHA-384/512, pure ML-DSA-44/65/87 signers (RFC 9882) and composite ML-DSA signers (RFC 10082)
/// hash the encapsulated content with **`SignerInfo.digestAlgorithm`** (SHA-256/384/512).
pub fn verify_signed_data_authenticode_indirect_digest_and_signature(
    sd: &SignedData,
    signer_index: usize,
    expected_subject_digest: &[u8],
) -> Result<()> {
    let kind = signed_data_signer_key_kind(sd, signer_index)?;
    if kind.is_ml_dsa() || rsa_signer_uses_sha384_or_sha512(sd, signer_index, kind)? {
        let indirect = signed_data_checked_spc_indirect_message_digest(sd, signer_index)?;
        if indirect.as_slice() != expected_subject_digest {
            return Err(anyhow!(
                "SpcIndirectData messageDigest does not match expected subject digest"
            ));
        }
        let si = signer_info_at(sd, signer_index)?;
        let encap_any = sd
            .encap_content_info
            .econtent
            .as_ref()
            .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
        let econtent_digest =
            cms_digest_encapsulated_econtent_bytes(&si.digest_alg.oid, encap_any)?;
        verify_signed_data_pkcs9_message_digest_and_signature(sd, signer_index, &econtent_digest)
    } else {
        verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature(
            sd,
            signer_index,
            expected_subject_digest,
        )
    }
}

/// Match PKCS#9 **`messageDigest`** against `expected_content_digest`, then verify the **`SignerInfo`**
/// signature (RSA PKCS#1 v1.5 with SHA-256/384/512, or pure or composite ML-DSA).
pub fn verify_signed_data_pkcs9_message_digest_and_signature(
    sd: &SignedData,
    signer_index: usize,
    expected_content_digest: &[u8],
) -> Result<()> {
    let kind = signed_data_signer_key_kind(sd, signer_index)?;
    verify_signer_info_content_type_attribute(sd, signer_info_at(sd, signer_index)?)?;
    match kind {
        CmsSignerKeyKind::MlDsa(_) | CmsSignerKeyKind::CompositeMlDsa(_) => {
            let si = signer_info_at(sd, signer_index)?;
            let md = signer_info_pkcs9_message_digest_octets(si)?;
            if md.as_slice() != expected_content_digest {
                return Err(anyhow!(
                    "PKCS#9 messageDigest does not match expected content digest"
                ));
            }
            verify_signed_data_ml_dsa_signature(sd, signer_index)
        }
        CmsSignerKeyKind::Rsa if rsa_signer_uses_sha384_or_sha512(sd, signer_index, kind)? => {
            let si = signer_info_at(sd, signer_index)?;
            let md = signer_info_pkcs9_message_digest_octets(si)?;
            if md.as_slice() != expected_content_digest {
                return Err(anyhow!(
                    "PKCS#9 messageDigest does not match expected content digest"
                ));
            }
            verify_signed_data_rsa_sha384_or_sha512_pkcs1v15_signature(sd, signer_index)
        }
        _ => verify_signed_data_pkcs9_message_digest_and_rsa_sha256_pkcs1v15_signature(
            sd,
            signer_index,
            expected_content_digest,
        ),
    }
}

fn rsa_signer_uses_sha384_or_sha512(
    sd: &SignedData,
    signer_index: usize,
    kind: CmsSignerKeyKind,
) -> Result<bool> {
    if kind != CmsSignerKeyKind::Rsa {
        return Ok(false);
    }
    let oid = signer_info_at(sd, signer_index)?.digest_alg.oid;
    Ok(oid == DIGEST_OID_SHA384 || oid == DIGEST_OID_SHA512)
}

/// RSA PKCS#1 v1.5 over authenticated **`signedAttrs`** with a SHA-384 or SHA-512
/// **`SignerInfo.digestAlgorithm`** (what `signtool /fd sha384|sha512` and psign produce).
fn verify_signed_data_rsa_sha384_or_sha512_pkcs1v15_signature(
    sd: &SignedData,
    signer_index: usize,
) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::hazmat::PrehashVerifier;

    let si = signer_info_at(sd, signer_index)?;
    ensure_digest_algorithm_params_absent_or_null(&si.digest_alg)?;
    ensure_digest_algorithm_listed(sd, si)?;
    ensure_rsa_signature_algorithm_matches_digest(si)?;
    let cert = signed_data_certificate_for_signer_identifier(sd, &si.sid)?;
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| anyhow!("encode SubjectPublicKeyInfo: {e}"))?;
    let pk = rsa::RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow!("RSA public key from certificate: {e}"))?;
    let attrs = signer_info_signed_attributes_sequence_der(si)?;
    let sig = Signature::try_from(si.signature.as_bytes())
        .map_err(|e| anyhow!("SignerInfo.signature PKCS#1 v1.5 octets: {e}"))?;
    if si.digest_alg.oid == DIGEST_OID_SHA384 {
        VerifyingKey::<Sha384>::new(pk)
            .verify_prehash(&Sha384::digest(&attrs), &sig)
            .map_err(|e| anyhow!("RSA PKCS#1 v1.5 verify over signedAttrs (SHA-384): {e}"))
    } else {
        VerifyingKey::<Sha512>::new(pk)
            .verify_prehash(&Sha512::digest(&attrs), &sig)
            .map_err(|e| anyhow!("RSA PKCS#1 v1.5 verify over signedAttrs (SHA-512): {e}"))
    }
}

/// Verify a pure ML-DSA (RFC 9882) or composite ML-DSA (RFC 10082) **`SignerInfo.signature`**: the
/// message is the DER **`SignedAttributes`** when present (always the case for Authenticode),
/// otherwise the encapsulated content octets. **`SignerInfo.digestAlgorithm`** must be SHA-256,
/// SHA-384, or SHA-512 for pure ML-DSA, and the composite pre-hash for composite ML-DSA.
pub fn verify_signed_data_ml_dsa_signature(sd: &SignedData, signer_index: usize) -> Result<()> {
    let si = signer_info_at(sd, signer_index)?;
    let composite =
        crate::composite_ml_dsa::CompositeMlDsaAlgorithm::from_oid(&si.signature_algorithm.oid);
    if let Some(composite) = composite {
        composite.ensure_supported()?;
        if si.digest_alg.oid != composite.prehash().digest_oid() {
            return Err(anyhow!(
                "{} SignerInfo digestAlgorithm must be {} (RFC 10082); got {}",
                composite.name(),
                composite.prehash().name(),
                si.digest_alg.oid
            ));
        }
    }
    let expected_version = match si.sid {
        SignerIdentifier::IssuerAndSerialNumber(_) => CmsVersion::V1,
        SignerIdentifier::SubjectKeyIdentifier(_) => CmsVersion::V3,
    };
    if si.version != expected_version {
        return Err(anyhow!(
            "ML-DSA SignerInfo version {:?} does not match SignerIdentifier (expected {:?})",
            si.version,
            expected_version
        ));
    }
    let digest_oid = si.digest_alg.oid;
    let expected_digest_len = if digest_oid == DIGEST_OID_SHA256 {
        32usize
    } else if digest_oid == DIGEST_OID_SHA384 {
        48usize
    } else if digest_oid == DIGEST_OID_SHA512 {
        64usize
    } else {
        return Err(anyhow!(
            "ML-DSA SignerInfo digestAlgorithm must be SHA-256, SHA-384, or SHA-512 (got {digest_oid})"
        ));
    };
    ensure_digest_algorithm_params_absent_or_null(&si.digest_alg)?;
    ensure_digest_algorithm_listed(sd, si)?;
    verify_signer_info_content_type_attribute(sd, si)?;
    let cert = signed_data_certificate_for_signer_identifier(sd, &si.sid)?;
    let message = match &si.signed_attrs {
        Some(_) => {
            let md = signer_info_pkcs9_message_digest_octets(si)?;
            if md.len() != expected_digest_len {
                return Err(anyhow!(
                    "ML-DSA SignerInfo messageDigest length {} does not match digestAlgorithm {} ({expected_digest_len} bytes)",
                    md.len(),
                    digest_oid
                ));
            }
            signer_info_signed_attributes_sequence_der(si)?
        }
        None if sd.encap_content_info.econtent_type.to_string() != PKCS7_ID_DATA_OID => {
            return Err(anyhow!(
                "ML-DSA SignerInfo without signedAttrs is only allowed for id-data content (got {})",
                sd.encap_content_info.econtent_type
            ));
        }
        None => {
            let any = sd.encap_content_info.econtent.as_ref().ok_or_else(|| {
                anyhow!("ML-DSA SignerInfo without signedAttrs requires encapsulated content")
            })?;
            if any.tag() != Tag::OctetString {
                return Err(anyhow!(
                    "ML-DSA SignerInfo without signedAttrs requires OCTET STRING id-data eContent"
                ));
            }
            any.value().to_vec()
        }
    };
    crate::composite_ml_dsa::verify_pq_with_spki(
        &cert.tbs_certificate.subject_public_key_info,
        &si.signature_algorithm,
        &message,
        si.signature.as_bytes(),
    )
    .map_err(|e| anyhow!("ML-DSA verify over signedAttrs: {e}"))
}

/// Decode **`SpcIndirectDataContent`** from the **`pkcs7_index`**-th embedded **`WIN_CERT_TYPE_PKCS_SIGNED_DATA`** PKCS#7 (**`0`** = first), certificate-table order.
///
/// Fails if there is no certificate table, no PKCS#7 row at **`pkcs7_index`**, or CMS parsing does not yield encapsulated Authenticode content.
pub fn parse_pe_pkcs7_spc_indirect_data_at(
    pe_image: &[u8],
    pkcs7_index: usize,
) -> Result<SpcIndirectDataContent> {
    let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_image, pkcs7_index)?;
    let sd = parse_pkcs7_signed_data_der(&pkcs7)?;
    let encap_any = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
    encap_any
        .decode_as::<SpcIndirectDataContent>()
        .map_err(|e| anyhow!("SpcIndirectDataContent: {e}"))
}

/// Decode **`SpcIndirectDataContent`** from the **first** embedded PKCS#7 (same as **`pkcs7_index`** **`0`**).
///
/// See [`parse_pe_pkcs7_spc_indirect_data_at`] for multi-signed PEs.
pub fn parse_pe_pkcs7_spc_indirect_data(pe_image: &[u8]) -> Result<SpcIndirectDataContent> {
    parse_pe_pkcs7_spc_indirect_data_at(pe_image, 0)
}

/// Clone **`template.data`** (including **`SpcPeImageData`** bits) and replace **`messageDigest.digest`** with **`new_digest`**.
///
/// **`digest_algorithm`** is copied from the template; **`new_digest`** must match the template digest **octet length**
/// (Authenticode PE uses 20 / 32 / 48 / 64 bytes for SHA-1 / SHA-256 / SHA-384 / SHA-512).
pub fn spc_indirect_data_replace_message_digest(
    template: &SpcIndirectDataContent,
    new_digest: &[u8],
) -> Result<SpcIndirectDataContent> {
    let old_len = template.message_digest.digest.as_bytes().len();
    if new_digest.len() != old_len {
        return Err(anyhow!(
            "digest length {} does not match template Authenticode digest field ({old_len} octets)",
            new_digest.len(),
        ));
    }
    let digest =
        OctetString::new(new_digest.to_vec()).map_err(|e| anyhow!("digest OCTET STRING: {e}"))?;
    Ok(SpcIndirectDataContent {
        data: template.data.clone(),
        message_digest: DigestInfo {
            digest_algorithm: template.message_digest.digest_algorithm.clone(),
            digest,
        },
    })
}

/// DER-encode **`SpcIndirectDataContent`** (what CMS **`eContent`** carries for **`SPC_INDIRECT_DATA_OBJID`**).
pub fn encode_spc_indirect_data_der(indirect: &SpcIndirectDataContent) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    indirect
        .encode_to_vec(&mut out)
        .map_err(|e| anyhow!("encode SpcIndirectDataContent: {e}"))?;
    Ok(out)
}

/// Digest **`SignedData.encapContentInfo.eContent`** octets using **`digest_alg_oid`** (**`SignerInfo.digestAlgorithm.oid`**).
///
/// Matches RustCrypto **`cms`** **`SignerInfoBuilder`** (**RFC 5652** §5.4): hash only **`eContent` [`Any::value`]**
/// (no outer tag/length).
pub fn cms_digest_encapsulated_econtent_bytes(
    digest_alg_oid: &ObjectIdentifier,
    econtent: &Any,
) -> Result<Vec<u8>> {
    let payload = econtent.value();
    if digest_alg_oid == &DIGEST_OID_SHA256 {
        return Ok(sha2::Sha256::digest(payload).to_vec());
    }
    if digest_alg_oid == &DIGEST_OID_SHA1 {
        return Ok(sha1::Sha1::digest(payload).to_vec());
    }
    if digest_alg_oid == &DIGEST_OID_SHA384 {
        return Ok(sha2::Sha384::digest(payload).to_vec());
    }
    if digest_alg_oid == &DIGEST_OID_SHA512 {
        return Ok(sha2::Sha512::digest(payload).to_vec());
    }
    Err(anyhow!(
        "unsupported digest OID for CMS encap hash: {}",
        digest_alg_oid
    ))
}

/// Same as [`cms_digest_encapsulated_econtent_bytes`] using the **first** **`SignerInfo`** digest algorithm.
///
/// Fails when there is no **`SignerInfo`** or **`encapContentInfo.eContent`**.
pub fn cms_digest_encapsulated_econtent_bytes_from_signed_data(sd: &SignedData) -> Result<Vec<u8>> {
    let si = sd
        .signer_infos
        .0
        .as_slice()
        .first()
        .ok_or_else(|| anyhow!("SignedData has no SignerInfo"))?;
    let encap = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapContentInfo eContent"))?;
    cms_digest_encapsulated_econtent_bytes(&si.digest_alg.oid, encap)
}

/// PKCS#9 **`messageDigest`** value (**raw digest octets**) from **`SignerInfo`** authenticated attributes.
pub fn signer_info_pkcs9_message_digest_octets(si: &SignerInfo) -> Result<Vec<u8>> {
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or_else(|| anyhow!("SignerInfo has no authenticated attributes"))?;
    let mut found = None;
    for attr in attrs.iter() {
        if attr.oid == PKCS9_MESSAGE_DIGEST_OID {
            if found.is_some() {
                return Err(anyhow!(
                    "SignerInfo has more than one PKCS#9 messageDigest attribute"
                ));
            }
            if attr.values.len() != 1 {
                return Err(anyhow!(
                    "PKCS#9 messageDigest attribute must have exactly one value (got {})",
                    attr.values.len()
                ));
            }
            let any = attr
                .values
                .get(0)
                .ok_or_else(|| anyhow!("messageDigest attribute has empty SET"))?;
            let oct = any
                .decode_as::<OctetString>()
                .map_err(|e| anyhow!("messageDigest attribute OCTET STRING: {e}"))?;
            found = Some(oct.as_bytes().to_vec());
        }
    }
    found.ok_or_else(|| anyhow!("PKCS#9 messageDigest attribute not found"))
}

/// RFC 5652 §11.1: when **`signedAttrs`** are present they must carry exactly one single-valued PKCS#9
/// **`contentType`** attribute equal to **`encapContentInfo.eContentType`**.
pub fn verify_signer_info_content_type_attribute(sd: &SignedData, si: &SignerInfo) -> Result<()> {
    let Some(attrs) = si.signed_attrs.as_ref() else {
        return Ok(());
    };
    let mut content_type = None;
    for attr in attrs.iter() {
        if attr.oid == PKCS9_CONTENT_TYPE_OID {
            if content_type.is_some() {
                return Err(anyhow!(
                    "SignerInfo has more than one PKCS#9 contentType attribute"
                ));
            }
            if attr.values.len() != 1 {
                return Err(anyhow!(
                    "PKCS#9 contentType attribute must have exactly one value (got {})",
                    attr.values.len()
                ));
            }
            let any = attr
                .values
                .get(0)
                .ok_or_else(|| anyhow!("contentType attribute has empty SET"))?;
            content_type = Some(
                any.decode_as::<ObjectIdentifier>()
                    .map_err(|e| anyhow!("contentType attribute OBJECT IDENTIFIER: {e}"))?,
            );
        }
    }
    let content_type =
        content_type.ok_or_else(|| anyhow!("PKCS#9 contentType attribute not found"))?;
    if content_type != sd.encap_content_info.econtent_type {
        return Err(anyhow!(
            "PKCS#9 contentType {content_type} does not match eContentType {}",
            sd.encap_content_info.econtent_type
        ));
    }
    Ok(())
}

/// **`SpcIndirectData.messageDigest.digest`** for **`SignerInfo`** at **`signer_index`**, after checking that
/// **`eContentType`** is **`SPC_INDIRECT_DATA_OBJID`** and that the indirect digest algorithm matches
/// **`SignerInfo.digestAlgorithm`**.
fn signed_data_checked_spc_indirect_message_digest(
    sd: &SignedData,
    signer_index: usize,
) -> Result<Vec<u8>> {
    if sd.encap_content_info.econtent_type != authenticode::SPC_INDIRECT_DATA_OBJID {
        return Err(anyhow!(
            "Authenticode eContentType must be SpcIndirectDataContent {} (got {})",
            authenticode::SPC_INDIRECT_DATA_OBJID,
            sd.encap_content_info.econtent_type
        ));
    }
    let encap_any = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("SignedData missing encapsulated content"))?;
    let indirect = encap_any
        .decode_as::<SpcIndirectDataContent>()
        .map_err(|e| anyhow!("SpcIndirectDataContent: {e}"))?;
    let si = signer_info_at(sd, signer_index)?;
    ensure_digest_algorithm_params_absent_or_null(&indirect.message_digest.digest_algorithm)?;
    if indirect.message_digest.digest_algorithm.oid != si.digest_alg.oid {
        return Err(anyhow!(
            "SpcIndirectData digest algorithm {} does not match SignerInfo digestAlgorithm {}",
            indirect.message_digest.digest_algorithm.oid,
            si.digest_alg.oid
        ));
    }
    Ok(indirect.message_digest.digest.as_bytes().to_vec())
}

/// DER **`SET OF Attribute`** for **`SignerInfo.signedAttrs`** (**inner value only** — **no** **`[0]` IMPLICIT** wrapper).
///
/// **RFC 5652** §5.4: when authenticated attributes are present, signature generation digests this **`SET`**
/// (with PKCS#1 / ECDSA rules layered on top), not the outer **`SignerInfo`** tagging. Exporting these octets
/// supports portable pipelines that must match **`CryptMsgOpenToEncode`** / **`cms::SignerInfoBuilder`** behavior
/// before submitting a digest to **KV `keys/sign`** or Artifact **`:sign`**.
pub fn signer_info_signed_attributes_sequence_der(si: &SignerInfo) -> Result<Vec<u8>> {
    let attrs = si
        .signed_attrs
        .as_ref()
        .ok_or_else(|| anyhow!("SignerInfo has no authenticated attributes"))?;
    let mut out = Vec::new();
    attrs
        .encode_to_vec(&mut out)
        .map_err(|e| anyhow!("encode authenticated attributes SET OF Attribute: {e}"))?;
    Ok(out)
}

/// SHA-256 (**32 octets**) over **[`signer_info_signed_attributes_sequence_der`]**.
///
/// This is the **raw prehash** Azure Key Vault **`keys/sign`** expects in the JSON **`value`** field for **`RS256`**
/// (base64 of these **32** octets; the service applies PKCS#1 v1.5 **DigestInfo** and returns **`encryptedDigest`**-sized
/// signature octets for [`signer_info_clone_with_signature_octets`]). The same prehash verifies with
/// **`rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::verify_prehash`** against an embedded end-entity **RSA** certificate
/// on the **tiny32** / **tiny64** fixtures (**`rsa_pkcs1v15_signed_attrs_verify`** tests). **`SignerSignEx3`** / **`CryptMsg`**
/// use the same §5.4 **SET** digest for RSA PKCS#1 v1.5 **SHA-256** Authenticode; **ECDSA** paths use different rules.
pub fn signer_info_sha256_digest_over_signed_attrs(si: &SignerInfo) -> Result<Vec<u8>> {
    let der = signer_info_signed_attributes_sequence_der(si)?;
    Ok(sha2::Sha256::digest(&der).to_vec())
}

/// Raw **SHA-256** (**32** octets) for **`SignerInfo`** at **`signer_index`** in **`sd.signer_infos`** — same contract as [`signer_info_sha256_digest_over_signed_attrs`].
///
/// Requires **`SignerInfo.digestAlgorithm`** **SHA-256** (**`id-sha256`**) and authenticated **`signedAttrs`**. Use **`signer_index`** **`0`** for the primary Authenticode signer when **`SignedData`** carries multiple **`SignerInfo`** rows.
pub fn signed_data_rsa_sha256_signer_prehash_digest(
    sd: &SignedData,
    signer_index: usize,
) -> Result<Vec<u8>> {
    const SHA256_DIGEST_OID_STR: &str = "2.16.840.1.101.3.4.2.1";
    let signers = sd.signer_infos.0.as_slice();
    let si = signers.get(signer_index).ok_or_else(|| {
        anyhow!(
            "SignerInfo index {} out of range (len {})",
            signer_index,
            signers.len()
        )
    })?;
    if si.digest_alg.oid.to_string() != SHA256_DIGEST_OID_STR {
        anyhow::bail!(
            "SignerInfo.digestAlgorithm must be SHA-256 ({SHA256_DIGEST_OID_STR}) for RS256 prehash; got {}",
            si.digest_alg.oid
        );
    }
    signer_info_sha256_digest_over_signed_attrs(si).with_context(|| {
        format!(
            "authenticated-attribute SET hash (SignerInfo index {signer_index}) — need signedAttrs"
        )
    })
}

/// Clone **`si`** and set **`signedAttrs`** (**replace** authenticated-attribute **`SET`** wholesale).
pub fn signer_info_clone_with_signed_attrs(
    si: &SignerInfo,
    signed_attrs: SignedAttributes,
) -> SignerInfo {
    let mut out = si.clone();
    out.signed_attrs = Some(signed_attrs);
    out
}

/// Clone **`si`** and replace **`encryptedDigest`** (**`signature`** **`OCTET STRING`**) with **`encrypted_digest`** octets from **`KV keys/sign`**, Artifact **`:sign`**, or local PKCS#1 / ECDSA output.
pub fn signer_info_clone_with_signature_octets(
    si: &SignerInfo,
    encrypted_digest: &[u8],
) -> Result<SignerInfo> {
    let mut out = si.clone();
    out.signature = SignatureValue::new(encrypted_digest.to_vec())
        .map_err(|e| anyhow!("SignerInfo.signature OCTET STRING: {e}"))?;
    Ok(out)
}

fn pkcs9_message_digest_attribute(new_digest: &[u8]) -> Result<Attribute> {
    let md_der = OctetStringRef::new(new_digest)
        .map_err(|e| anyhow!("messageDigest OCTET STRING ref: {e}"))?;
    let val = Any::new(Tag::OctetString, md_der.as_bytes())
        .map_err(|e| anyhow!("PKCS#9 messageDigest AttributeValue ANY: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(val)
        .map_err(|e| anyhow!("SET OF AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: PKCS9_MESSAGE_DIGEST_OID,
        values,
    })
}

fn pkcs9_content_type_attribute(content_type: ObjectIdentifier) -> Result<Attribute> {
    let oid_der = content_type
        .to_der()
        .map_err(|e| anyhow!("contentType OID DER: {e}"))?;
    let mut rd = SliceReader::new(oid_der.as_slice())
        .map_err(|e| anyhow!("contentType OID DER reader: {e}"))?;
    let val = Any::decode(&mut rd).map_err(|e| anyhow!("contentType AttributeValue ANY: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after contentType OID DER: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(val)
        .map_err(|e| anyhow!("SET OF AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: PKCS9_CONTENT_TYPE_OID,
        values,
    })
}

fn spc_sp_opus_info_attribute() -> Result<Attribute> {
    let mut values = SetOfVec::new();
    values
        .insert(
            Any::new(Tag::Sequence, Vec::new())
                .map_err(|e| anyhow!("SpcSpOpusInfo AttributeValue ANY: {e}"))?,
        )
        .map_err(|e| anyhow!("SET OF SpcSpOpusInfo AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: SPC_SP_OPUS_INFO_OID,
        values,
    })
}

fn spc_statement_type_attribute() -> Result<Attribute> {
    let individual_code_signing = SPC_INDIVIDUAL_CODE_SIGNING_OID
        .to_der()
        .map_err(|e| anyhow!("individual-code-signing OID DER: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(
            Any::new(Tag::Sequence, individual_code_signing)
                .map_err(|e| anyhow!("SpcStatementType AttributeValue ANY: {e}"))?,
        )
        .map_err(|e| anyhow!("SET OF SpcStatementType AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: SPC_STATEMENT_TYPE_OID,
        values,
    })
}

fn pkcs9_signing_time_attribute() -> Result<Attribute> {
    let signing_time_der = UtcTime::from_system_time(std::time::SystemTime::now())
        .map_err(|e| anyhow!("signingTime UTC time: {e}"))?
        .to_der()
        .map_err(|e| anyhow!("signingTime DER: {e}"))?;
    let mut rd = SliceReader::new(signing_time_der.as_slice())
        .map_err(|e| anyhow!("signingTime DER reader: {e}"))?;
    let val = Any::decode(&mut rd).map_err(|e| anyhow!("signingTime AttributeValue ANY: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after signingTime DER: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(val)
        .map_err(|e| anyhow!("SET OF AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: PKCS9_SIGNING_TIME_OID,
        values,
    })
}

fn commitment_type_indication_attribute(commitment_type: ObjectIdentifier) -> Result<Attribute> {
    let commitment_type_der = commitment_type
        .to_der()
        .map_err(|e| anyhow!("commitmentTypeId OID DER: {e}"))?;
    let val = Any::new(Tag::Sequence, commitment_type_der)
        .map_err(|e| anyhow!("commitmentTypeIndication AttributeValue ANY: {e}"))?;
    let mut values = SetOfVec::new();
    values
        .insert(val)
        .map_err(|e| anyhow!("SET OF AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: PKCS9_COMMITMENT_TYPE_INDICATION_OID,
        values,
    })
}

fn der_any(tag: Tag, content: Vec<u8>, context: &str) -> Result<Any> {
    Any::new(tag, content).map_err(|e| anyhow!("{context} ANY: {e}"))
}

fn der_sequence(content: Vec<u8>, context: &str) -> Result<Vec<u8>> {
    der_any(Tag::Sequence, content, context)?
        .to_der()
        .map_err(|e| anyhow!("{context} DER: {e}"))
}

fn signing_certificate_v2_attribute(signer_cert: &Certificate) -> Result<Attribute> {
    let signer_cert_der = signer_cert
        .to_der()
        .map_err(|e| anyhow!("signer certificate DER for signingCertificateV2: {e}"))?;
    let cert_hash = Sha256::digest(&signer_cert_der);

    let hash_algorithm = AuthenticodeSigningDigest::Sha256
        .digest_algorithm()
        .to_der()
        .map_err(|e| anyhow!("signingCertificateV2 hashAlgorithm DER: {e}"))?;
    let cert_hash = OctetString::new(cert_hash.to_vec())
        .map_err(|e| anyhow!("signingCertificateV2 certHash OCTET STRING: {e}"))?
        .to_der()
        .map_err(|e| anyhow!("signingCertificateV2 certHash DER: {e}"))?;

    let issuer = signer_cert
        .tbs_certificate
        .issuer
        .to_der()
        .map_err(|e| anyhow!("signingCertificateV2 issuer Name DER: {e}"))?;
    let directory_name = der_any(
        Tag::ContextSpecific {
            constructed: true,
            number: TagNumber::N4,
        },
        issuer,
        "signingCertificateV2 directoryName",
    )?
    .to_der()
    .map_err(|e| anyhow!("signingCertificateV2 directoryName DER: {e}"))?;
    let general_names = der_sequence(directory_name, "signingCertificateV2 GeneralNames")?;
    let serial_number = signer_cert
        .tbs_certificate
        .serial_number
        .to_der()
        .map_err(|e| anyhow!("signingCertificateV2 serialNumber DER: {e}"))?;
    let issuer_serial = der_sequence(
        [general_names, serial_number].concat(),
        "signingCertificateV2 IssuerSerial",
    )?;
    let ess_cert_id_v2 = der_sequence(
        [hash_algorithm, cert_hash, issuer_serial].concat(),
        "signingCertificateV2 ESSCertIDv2",
    )?;
    let certs = der_sequence(ess_cert_id_v2, "signingCertificateV2 certs")?;
    let val = der_any(Tag::Sequence, certs, "signingCertificateV2 AttributeValue")?;

    let mut values = SetOfVec::new();
    values
        .insert(val)
        .map_err(|e| anyhow!("SET OF AttributeValue insert: {e}"))?;
    Ok(Attribute {
        oid: PKCS9_SIGNING_CERTIFICATE_V2_OID,
        values,
    })
}

fn signed_attributes_der(attrs: &SignedAttributes) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    attrs
        .encode_to_vec(&mut out)
        .map_err(|e| anyhow!("encode authenticated attributes SET OF Attribute: {e}"))?;
    Ok(out)
}

fn authenticode_signed_attrs(
    indirect: &SpcIndirectDataContent,
    digest_algorithm: AuthenticodeSigningDigest,
) -> Result<SignedAttributes> {
    let indirect_der = encode_spc_indirect_data_der(indirect)?;
    let mut rd = SliceReader::new(indirect_der.as_slice())
        .map_err(|e| anyhow!("indirect DER reader: {e}"))?;
    let econtent = Any::decode(&mut rd).map_err(|e| anyhow!("SpcIndirectData as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after SpcIndirectDataContent DER: {e}"))?;
    let econtent_digest = cms_digest_encapsulated_econtent_bytes(
        &digest_algorithm.digest_algorithm().oid,
        &econtent,
    )?;
    SetOfVec::try_from(vec![
        spc_sp_opus_info_attribute()?,
        pkcs9_content_type_attribute(authenticode::SPC_INDIRECT_DATA_OBJID)?,
        spc_statement_type_attribute()?,
        pkcs9_message_digest_attribute(&econtent_digest)?,
    ])
    .map_err(|e| anyhow!("SignedAttributes SET OF Attribute canonicalization: {e}"))
}

/// Build the CMS signed attributes for a generic PKCS#7 signature.
pub fn pkcs7_signed_attrs(
    econtent_type: ObjectIdentifier,
    econtent_der: &[u8],
    digest_algorithm: AuthenticodeSigningDigest,
    profile: Pkcs7SignedAttributeProfile,
    signer_cert: Option<&Certificate>,
) -> Result<SignedAttributes> {
    let mut rd = SliceReader::new(econtent_der)
        .map_err(|e| anyhow!("encapsulated content DER reader: {e}"))?;
    let econtent =
        Any::decode(&mut rd).map_err(|e| anyhow!("encapsulated content as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after encapsulated content DER: {e}"))?;
    let econtent_digest = cms_digest_encapsulated_econtent_bytes(
        &digest_algorithm.digest_algorithm().oid,
        &econtent,
    )?;
    let mut attrs = vec![
        pkcs9_content_type_attribute(econtent_type)?,
        pkcs9_message_digest_attribute(&econtent_digest)?,
    ];
    if profile.requires_signer_certificate() {
        let signer_cert = signer_cert.ok_or_else(|| {
            anyhow!("NuGet author signed attributes require the signer certificate")
        })?;
        if profile == Pkcs7SignedAttributeProfile::NuGetAuthor {
            attrs.push(pkcs9_signing_time_attribute()?);
        }
        attrs.push(commitment_type_indication_attribute(
            COMMITMENT_TYPE_IDENTIFIER_PROOF_OF_ORIGIN_OID,
        )?);
        attrs.push(signing_certificate_v2_attribute(signer_cert)?);
    }
    SetOfVec::try_from(attrs)
        .map_err(|e| anyhow!("SignedAttributes SET OF Attribute canonicalization: {e}"))
}

/// Clone authenticated **`SET OF Attribute`** and replace PKCS#9 **`messageDigest`** (**[`PKCS9_MESSAGE_DIGEST_OID`]**) with **`new_message_digest`**.
///
/// **`SET`** element ordering is re-canonicalized via **`SetOfVec::try_from`** (DER ordering). Encoding matches RustCrypto **`cms`** **`create_message_digest_attribute`** (**`builder`** feature; **RFC 5652** §11.2).
///
/// **`SignerInfo.encryptedDigest`** remains invalid until the key signs the updated authenticated-attribute **`SET`** (**RFC 5652** §5.4).
pub fn signed_attributes_replace_pkcs9_message_digest(
    attrs: &SignedAttributes,
    new_message_digest: &[u8],
) -> Result<SignedAttributes> {
    let mut found = false;
    let mut out = Vec::with_capacity(attrs.len());
    for attr in attrs.iter() {
        if attr.oid == PKCS9_MESSAGE_DIGEST_OID {
            found = true;
            out.push(pkcs9_message_digest_attribute(new_message_digest)?);
        } else {
            out.push(attr.clone());
        }
    }
    if !found {
        return Err(anyhow!(
            "authenticated attributes contain no PKCS#9 messageDigest ({})",
            PKCS9_MESSAGE_DIGEST_OID
        ));
    }
    SetOfVec::try_from(out)
        .map_err(|e| anyhow!("SignedAttributes SET OF Attribute canonicalization: {e}"))
}

/// Replace **`SignedData.encapContentInfo.eContent`** with **`indirect`** while keeping **`digestAlgorithms`**, **`certificates`**, **`crls`**, and **`signerInfos`** unchanged.
///
/// **`template`** must already use **`eContentType`** **`authenticode::SPC_INDIRECT_DATA_OBJID`** (Authenticode **`SpcIndirectDataContent`**).
///
/// **Cryptographic note:** Swapping the indirect payload **invalidates** the existing **`SignerInfo`** signature (PKCS#9 **`messageDigest`** / **`contentType`** attrs no longer match **`encryptedDigest`**). **`cms_digest_encapsulated_econtent_bytes_from_signed_data`** then disagrees with **`signer_info_pkcs9_message_digest_octets`** until authenticated attributes are rebuilt (**[`signed_attributes_replace_pkcs9_message_digest`]**) — regression **`replace_encap_only_leaves_pkcs9_message_digest_stale_vs_fresh_econtent_hash`**. Use for **tests**, **`verify-pe`** negative cases, or pipelines that also rebuild **`SignerInfo`** and signature octets (remote signing).
pub fn signed_data_replace_encapsulated_spc_indirect(
    template: &SignedData,
    indirect: &SpcIndirectDataContent,
) -> Result<SignedData> {
    if template.encap_content_info.econtent_type != authenticode::SPC_INDIRECT_DATA_OBJID {
        return Err(anyhow!(
            "SignedData encap content type is not SPC_INDIRECT_DATA (got {})",
            template.encap_content_info.econtent_type
        ));
    }
    let der = encode_spc_indirect_data_der(indirect)?;
    let mut rd =
        SliceReader::new(der.as_slice()).map_err(|e| anyhow!("indirect DER reader: {e}"))?;
    let econtent = Any::decode(&mut rd).map_err(|e| anyhow!("SpcIndirectData as CMS Any: {e}"))?;
    rd.finish(())
        .map_err(|e| anyhow!("trailing octets after SpcIndirectDataContent DER: {e}"))?;
    let mut out = template.clone();
    out.encap_content_info.econtent = Some(econtent);
    Ok(out)
}

/// Replace the **`SignerInfo`** at **`index`** in **`SignedData.signer_infos`** (**RFC 5652** **`SignerInfos`** **`SET`**).
///
/// The signer list is re-canonicalized via **`SetOfVec::try_from`** (DER **`SET OF`** ordering). Typical callers build **`signer_info`** with
/// [`signer_info_clone_with_signed_attrs`] / [`signer_info_clone_with_signature_octets`] after refreshing PKCS#9 attributes and obtaining **`encryptedDigest`** from a remote signer.
pub fn signed_data_replace_signer_info_at(
    sd: &SignedData,
    index: usize,
    signer_info: SignerInfo,
) -> Result<SignedData> {
    let signers = sd.signer_infos.0.as_slice();
    if index >= signers.len() {
        return Err(anyhow!(
            "SignerInfo index {} out of range (len {})",
            index,
            signers.len()
        ));
    }
    let mut vec: Vec<SignerInfo> = signers.to_vec();
    vec[index] = signer_info;
    let signer_infos = SignerInfos(
        SetOfVec::try_from(vec).map_err(|e| anyhow!("SignerInfos SET canonicalization: {e}"))?,
    );
    let mut out = sd.clone();
    out.signer_infos = signer_infos;
    Ok(out)
}

/// Replace the first **`SignerInfo`** (Authenticode primary signature slot).
pub fn signed_data_replace_first_signer_info(
    sd: &SignedData,
    signer_info: SignerInfo,
) -> Result<SignedData> {
    signed_data_replace_signer_info_at(sd, 0, signer_info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use authenticode::SpcIndirectDataContent;
    use cms::signed_data::SignedAttributes;
    use der::Decode;

    #[test]
    fn cab_spc_link_carries_signature_offset_digest() {
        // Vector from a native signtool /fd sha384 CAB whose signature starts at offset 131.
        let indirect =
            cab_spc_indirect_data(AuthenticodeSigningDigest::Sha384, &[0x11; 48], 131).unwrap();
        let offset_digest = cab_spc_link_signature_offset_digest(&indirect)
            .unwrap()
            .expect("CAB SpcLink offset digest");
        assert_eq!(offset_digest, Sha384::digest(131u32.to_le_bytes()).to_vec());
        assert_eq!(&offset_digest[..4], &[0xED, 0x29, 0x0F, 0xF7]);

        let pe = pe_spc_indirect_data(AuthenticodeSigningDigest::Sha256, &[0; 32]).unwrap();
        assert_eq!(cab_spc_link_signature_offset_digest(&pe).unwrap(), None);
    }

    fn tiny32_signed_data() -> SignedData {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData")
    }

    /// Replace the only SignerInfo with `edit(signer_info)`.
    fn with_signer_info(sd: &SignedData, edit: impl FnOnce(&mut SignerInfo)) -> SignedData {
        let mut si = sd.signer_infos.0.as_slice()[0].clone();
        edit(&mut si);
        let mut out = sd.clone();
        out.signer_infos = SignerInfos(SetOfVec::try_from(vec![si]).unwrap());
        out
    }

    /// Replace the signed attributes of the only SignerInfo with `edit(attributes)`.
    fn with_signed_attrs(sd: &SignedData, edit: impl FnOnce(&mut Vec<Attribute>)) -> SignedData {
        with_signer_info(sd, |si| {
            let mut attrs: Vec<Attribute> =
                si.signed_attrs.as_ref().unwrap().iter().cloned().collect();
            edit(&mut attrs);
            si.signed_attrs = Some(SetOfVec::try_from(attrs).unwrap());
        })
    }

    fn attr_values(values: Vec<Any>) -> SetOfVec<Any> {
        SetOfVec::try_from(values).unwrap()
    }

    fn first_signer(sd: &SignedData) -> &SignerInfo {
        sd.signer_infos.0.as_slice().first().unwrap()
    }

    #[test]
    fn content_type_attribute_must_be_single_and_match_econtent_type() {
        let sd = tiny32_signed_data();
        verify_signer_info_content_type_attribute(&sd, first_signer(&sd)).expect("fixture");

        let missing = with_signed_attrs(&sd, |attrs| {
            attrs.retain(|a| a.oid != PKCS9_CONTENT_TYPE_OID)
        });
        let err = verify_signer_info_content_type_attribute(&missing, first_signer(&missing))
            .unwrap_err();
        assert!(
            err.to_string().contains("contentType attribute not found"),
            "{err:#}"
        );

        let id_data = ObjectIdentifier::new_unwrap(PKCS7_ID_DATA_OID);
        let wrong = with_signed_attrs(&sd, |attrs| {
            for a in attrs.iter_mut().filter(|a| a.oid == PKCS9_CONTENT_TYPE_OID) {
                a.values = attr_values(vec![Any::encode_from(&id_data).unwrap()]);
            }
        });
        let err =
            verify_signer_info_content_type_attribute(&wrong, first_signer(&wrong)).unwrap_err();
        assert!(
            err.to_string().contains("does not match eContentType"),
            "{err:#}"
        );
        // The full Authenticode verifier rejects it before the signature check.
        let err =
            verify_signed_data_pkcs9_message_digest_and_signature(&wrong, 0, &[0; 32]).unwrap_err();
        assert!(
            err.to_string().contains("does not match eContentType"),
            "{err:#}"
        );

        let multi_valued = with_signed_attrs(&sd, |attrs| {
            for a in attrs.iter_mut().filter(|a| a.oid == PKCS9_CONTENT_TYPE_OID) {
                a.values = attr_values(vec![
                    Any::encode_from(&authenticode::SPC_INDIRECT_DATA_OBJID).unwrap(),
                    Any::encode_from(&id_data).unwrap(),
                ]);
            }
        });
        let err =
            verify_signer_info_content_type_attribute(&multi_valued, first_signer(&multi_valued))
                .unwrap_err();
        assert!(err.to_string().contains("exactly one value"), "{err:#}");

        let duplicated = with_signed_attrs(&sd, |attrs| {
            attrs.push(Attribute {
                oid: PKCS9_CONTENT_TYPE_OID,
                values: attr_values(vec![Any::encode_from(&id_data).unwrap()]),
            })
        });
        let err = verify_signer_info_content_type_attribute(&duplicated, first_signer(&duplicated))
            .unwrap_err();
        assert!(err.to_string().contains("more than one"), "{err:#}");
    }

    #[test]
    fn message_digest_attribute_must_be_single_and_single_valued() {
        let sd = tiny32_signed_data();
        signer_info_pkcs9_message_digest_octets(first_signer(&sd)).expect("fixture");

        let octets = |b: u8| Any::encode_from(&OctetString::new(vec![b; 32]).unwrap()).unwrap();
        let multi_valued = with_signed_attrs(&sd, |attrs| {
            for a in attrs
                .iter_mut()
                .filter(|a| a.oid == PKCS9_MESSAGE_DIGEST_OID)
            {
                a.values = attr_values(vec![octets(1), octets(2)]);
            }
        });
        let err = signer_info_pkcs9_message_digest_octets(first_signer(&multi_valued)).unwrap_err();
        assert!(err.to_string().contains("exactly one value"), "{err:#}");

        let duplicated = with_signed_attrs(&sd, |attrs| {
            attrs.push(Attribute {
                oid: PKCS9_MESSAGE_DIGEST_OID,
                values: attr_values(vec![octets(3)]),
            })
        });
        let err = signer_info_pkcs9_message_digest_octets(first_signer(&duplicated)).unwrap_err();
        assert!(err.to_string().contains("more than one"), "{err:#}");
    }

    #[test]
    fn authenticode_indirect_digest_algorithm_and_content_type_are_bound() {
        let sd = tiny32_signed_data();
        let digest = signed_data_checked_spc_indirect_message_digest(&sd, 0).expect("fixture");
        verify_signed_data_authenticode_indirect_digest_and_signature(&sd, 0, &digest)
            .expect("fixture verifies");

        let mismatched = with_signer_info(&sd, |si| si.digest_alg.oid = DIGEST_OID_SHA384);
        let err = signed_data_checked_spc_indirect_message_digest(&mismatched, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("does not match SignerInfo digestAlgorithm"),
            "{err:#}"
        );
        assert!(
            verify_signed_data_authenticode_indirect_digest_and_signature(&mismatched, 0, &digest)
                .is_err()
        );

        let mut not_indirect = sd.clone();
        not_indirect.encap_content_info.econtent_type =
            ObjectIdentifier::new_unwrap(PKCS7_ID_DATA_OID);
        let err = signed_data_checked_spc_indirect_message_digest(&not_indirect, 0).unwrap_err();
        assert!(
            err.to_string().contains("must be SpcIndirectDataContent"),
            "{err:#}"
        );
    }

    #[test]
    fn signer_without_signed_attrs_is_only_allowed_for_id_data() {
        let sd = tiny32_signed_data();
        let no_attrs = with_signer_info(&sd, |si| si.signed_attrs = None);
        let err = verify_signed_data_ml_dsa_signature(&no_attrs, 0).unwrap_err();
        assert!(
            err.to_string().contains("only allowed for id-data content"),
            "{err:#}"
        );
    }

    #[test]
    fn signed_data_oid_matches_rfc_display_form() {
        assert!(PKCS7_ID_SIGNED_DATA_OID.ends_with(".7.2"));
        assert!(PKCS7_ID_DATA_OID.ends_with(".7.1"));
    }

    #[test]
    fn authenticode_signed_attrs_include_windows_code_signing_profile() {
        let indirect = msi_spc_indirect_data(AuthenticodeSigningDigest::Sha256, &[0; 32])
            .expect("MSI indirect data");
        let attrs = authenticode_signed_attrs(&indirect, AuthenticodeSigningDigest::Sha256)
            .expect("Authenticode signed attributes");
        let oids = attrs
            .iter()
            .map(|attribute| attribute.oid)
            .collect::<Vec<_>>();

        assert!(oids.contains(&PKCS9_CONTENT_TYPE_OID));
        assert!(oids.contains(&PKCS9_MESSAGE_DIGEST_OID));
        assert!(oids.contains(&SPC_SP_OPUS_INFO_OID));
        assert!(oids.contains(&SPC_STATEMENT_TYPE_OID));
    }

    fn assert_cms_encap_digest_matches_pkcs9(pe_bytes: &[u8]) {
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
        let computed =
            cms_digest_encapsulated_econtent_bytes_from_signed_data(&sd).expect("encap digest");
        let embedded = signer_info_pkcs9_message_digest_octets(si).expect("pkcs9 md");
        assert_eq!(
            computed, embedded,
            "CMS eContent hash must match PKCS#9 messageDigest attribute"
        );
    }

    #[test]
    fn cms_encap_digest_matches_pkcs9_message_digest_on_tiny32_fixture() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        assert_cms_encap_digest_matches_pkcs9(pe_bytes);
    }

    #[test]
    fn cms_encap_digest_matches_pkcs9_message_digest_on_tiny64_fixture() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny64.signed.efi");
        assert_cms_encap_digest_matches_pkcs9(pe_bytes);
    }

    #[test]
    fn signer_info_signed_attrs_sequence_der_round_trips_on_tiny_fixtures() {
        for pe_bytes in [
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi")
                .as_slice(),
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny64.signed.efi")
                .as_slice(),
        ] {
            let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
            let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
            let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
            let der = signer_info_signed_attributes_sequence_der(si).expect("attrs DER");
            assert_eq!(
                der.first().copied(),
                Some(der::Tag::Set.into()),
                "authenticated attributes encode as ASN.1 SET"
            );
            let mut rd = SliceReader::new(der.as_slice()).expect("reader");
            let back = SignedAttributes::decode(&mut rd).expect("decode SignedAttributes");
            rd.finish(())
                .expect("no trailing bytes after SET OF Attribute");
            assert_eq!(
                si.signed_attrs.as_ref().expect("signed_attrs"),
                &back,
                "SET OF Attribute DER round-trip"
            );
        }
    }

    #[test]
    fn replace_pkcs9_message_digest_realigns_with_encap_hash_after_indirect_swap() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("indirect");
        let mut flipped_digest = indirect.message_digest.digest.as_bytes().to_vec();
        flipped_digest[0] ^= 0xff;
        let flipped =
            spc_indirect_data_replace_message_digest(&indirect, &flipped_digest).expect("flip");
        let sd_new =
            signed_data_replace_encapsulated_spc_indirect(&sd, &flipped).expect("replace encap");
        let fresh =
            cms_digest_encapsulated_econtent_bytes_from_signed_data(&sd_new).expect("encap digest");

        let si = sd_new
            .signer_infos
            .0
            .as_slice()
            .first()
            .expect("SignerInfo");
        let h_before =
            signer_info_sha256_digest_over_signed_attrs(si).expect("sha256 over signedAttrs");
        let attrs = si.signed_attrs.as_ref().expect("signed_attrs");
        let fixed_attrs = signed_attributes_replace_pkcs9_message_digest(attrs, &fresh)
            .expect("replace pkcs9 md");

        let mut si_fixed = si.clone();
        si_fixed.signed_attrs = Some(fixed_attrs);
        assert_eq!(
            signer_info_pkcs9_message_digest_octets(&si_fixed).expect("pkcs9"),
            fresh,
            "PKCS#9 messageDigest must match fresh CMS eContent hash after attr rewrite"
        );
        let h_after =
            signer_info_sha256_digest_over_signed_attrs(&si_fixed).expect("sha256 after pkcs9 fix");
        assert_ne!(
            h_before, h_after,
            "authenticated-attribute SET hash must change when PKCS#9 messageDigest is refreshed"
        );
    }

    #[test]
    fn signer_info_sha256_over_signed_attrs_stable_when_pkcs9_replaced_with_same_octets() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
        let md = signer_info_pkcs9_message_digest_octets(si).expect("pkcs9 md");
        let h0 = signer_info_sha256_digest_over_signed_attrs(si).expect("h0");
        let rebuilt = signed_attributes_replace_pkcs9_message_digest(
            si.signed_attrs.as_ref().expect("signed_attrs"),
            &md,
        )
        .expect("noop pkcs9 rebuild");
        let mut si2 = si.clone();
        si2.signed_attrs = Some(rebuilt);
        let h1 = signer_info_sha256_digest_over_signed_attrs(&si2).expect("h1");
        assert_eq!(
            h0, h1,
            "replacing PKCS#9 digest with identical octets must preserve SET hash"
        );
    }

    #[test]
    fn signer_info_clone_with_signed_attrs_and_signature_are_identity_on_fixture() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
        let attrs = si.signed_attrs.clone().expect("signed_attrs");
        let si_attrs = signer_info_clone_with_signed_attrs(si, attrs);
        assert_eq!(*si, si_attrs);
        let sig = si.signature.as_bytes();
        let si_sig = signer_info_clone_with_signature_octets(si, sig).expect("signature clone");
        assert_eq!(*si, si_sig);
    }

    #[test]
    fn signed_data_replace_first_signer_info_identity_round_trips_pkcs7() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si0 = sd
            .signer_infos
            .0
            .as_slice()
            .first()
            .expect("SignerInfo")
            .clone();
        let sd2 = signed_data_replace_first_signer_info(&sd, si0).expect("splice");
        assert_eq!(sd, sd2);
        let out = encode_pkcs7_content_info_signed_data_der(&sd2).expect("encode");
        let sd3 = parse_pkcs7_signed_data_der(&out).expect("re-parse");
        assert_eq!(sd, sd3);
    }

    #[test]
    fn signed_data_replace_signer_info_at_errors_when_index_out_of_range() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si0 = sd
            .signer_infos
            .0
            .as_slice()
            .first()
            .expect("SignerInfo")
            .clone();
        assert!(signed_data_replace_signer_info_at(&sd, 1, si0.clone()).is_err());
    }

    #[test]
    fn signed_data_rsa_sha256_signer_prehash_digest_matches_direct_signer_call_on_tiny32() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
        let direct = signer_info_sha256_digest_over_signed_attrs(si).expect("direct");
        let via_sd = signed_data_rsa_sha256_signer_prehash_digest(&sd, 0).expect("helper");
        assert_eq!(direct, via_sd);
    }

    #[test]
    fn signed_data_rsa_sha256_signer_prehash_digest_errors_when_signer_index_out_of_range() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        assert!(signed_data_rsa_sha256_signer_prehash_digest(&sd, 1).is_err());
    }

    // Encap-only swap: PKCS#9 messageDigest in SignerInfo stays stale until attrs + signature rebuild.
    #[test]
    fn replace_encap_only_leaves_pkcs9_message_digest_stale_vs_fresh_econtent_hash() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("indirect");
        let mut flipped_digest = indirect.message_digest.digest.as_bytes().to_vec();
        flipped_digest[0] ^= 0xff;
        let flipped =
            spc_indirect_data_replace_message_digest(&indirect, &flipped_digest).expect("flip");
        let sd_new =
            signed_data_replace_encapsulated_spc_indirect(&sd, &flipped).expect("replace encap");

        let si = sd_new
            .signer_infos
            .0
            .as_slice()
            .first()
            .expect("SignerInfo");
        let fresh_encap_digest =
            cms_digest_encapsulated_econtent_bytes_from_signed_data(&sd_new).expect("encap hash");
        let stale_pkcs9 = signer_info_pkcs9_message_digest_octets(si).expect("pkcs9");
        assert_ne!(
            fresh_encap_digest, stale_pkcs9,
            "SignerInfo still carries old PKCS#9 messageDigest after encap-only swap"
        );
    }

    fn assert_spc_round_trip_and_digest_matches_sip(pe_bytes: &[u8]) {
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("parse indirect");

        let re_encoded = encode_spc_indirect_data_der(&indirect).expect("encode");
        let again = SpcIndirectDataContent::from_der(re_encoded.as_slice()).expect("re-decode");
        assert_eq!(indirect, again);

        let digest = crate::pe_digest::pe_authenticode_digest(
            pe_bytes,
            crate::pe_digest::PeAuthenticodeHashKind::Sha256,
        )
        .expect("PE digest");
        assert_eq!(
            indirect.message_digest.digest.as_bytes(),
            digest.as_slice(),
            "embedded DigestInfo must match Rust SIP PE digest"
        );
    }

    #[test]
    fn spc_indirect_data_der_round_trips_from_upstream_tiny32_signed_efi() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        assert_spc_round_trip_and_digest_matches_sip(pe_bytes);
    }

    #[test]
    fn spc_indirect_data_der_round_trips_from_upstream_tiny64_signed_efi() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny64.signed.efi");
        assert_spc_round_trip_and_digest_matches_sip(pe_bytes);
    }

    #[test]
    fn parse_pe_pkcs7_spc_indirect_at_index_zero_matches_helper() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let a = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("parse");
        let b = parse_pe_pkcs7_spc_indirect_data_at(pe_bytes, 0).expect("parse at 0");
        assert_eq!(a, b);
    }

    #[test]
    fn parse_pe_pkcs7_spc_indirect_at_index_one_errors_on_single_signed_fixture() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        assert!(parse_pe_pkcs7_spc_indirect_data_at(pe_bytes, 1).is_err());
    }

    #[test]
    fn signed_data_to_der_round_trips() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let der = sd.to_der().expect("to_der");
        let again = SignedData::from_der(der.as_slice()).expect("from_der");
        assert_eq!(sd, again);
    }

    #[test]
    fn content_info_encode_decode_round_trip_on_tiny32_pkcs7() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let normalized = crate::pkcs7_wire::normalize_pkcs7_der_for_authenticode(&pkcs7);
        let bytes = normalized.as_ref();
        let mut r = SliceReader::new(bytes).expect("reader");
        let ci = ContentInfo::decode(&mut r).expect("ContentInfo");
        let sd = ci
            .content
            .decode_as::<SignedData>()
            .expect("inner SignedData");
        let out = encode_pkcs7_content_info_signed_data_der(&sd).expect("encode");
        let mut r2 = SliceReader::new(out.as_slice()).expect("reader2");
        let ci2 = ContentInfo::decode(&mut r2).expect("ContentInfo2");
        let sd2 = ci2.content.decode_as::<SignedData>().expect("SignedData2");
        assert_eq!(sd, sd2);
    }

    #[test]
    fn signed_data_replace_encap_round_trips_identical_indirect_through_pkcs7() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("indirect");
        let sd2 =
            signed_data_replace_encapsulated_spc_indirect(&sd, &indirect).expect("replace encap");
        assert_eq!(sd, sd2);
        let out = encode_pkcs7_content_info_signed_data_der(&sd2).expect("encode outer");
        let sd3 = parse_pkcs7_signed_data_der(&out).expect("re-parse");
        assert_eq!(sd, sd3);
    }

    #[test]
    fn signed_data_replace_encap_preserves_flipped_digest_through_pkcs7_reencode() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
        let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("indirect");
        let mut flipped_digest = indirect.message_digest.digest.as_bytes().to_vec();
        flipped_digest[0] ^= 0xff;
        let flipped =
            spc_indirect_data_replace_message_digest(&indirect, &flipped_digest).expect("flip");
        let sd_m = signed_data_replace_encapsulated_spc_indirect(&sd, &flipped).expect("mut encap");
        let pkcs7_out = encode_pkcs7_content_info_signed_data_der(&sd_m).expect("encode");
        let sd_r = parse_pkcs7_signed_data_der(&pkcs7_out).expect("parse mutated");
        let encap = sd_r.encap_content_info.econtent.as_ref().expect("econtent");
        let got = encap
            .decode_as::<SpcIndirectDataContent>()
            .expect("indirect decode");
        assert_eq!(got, flipped);
    }

    #[test]
    fn replace_message_digest_preserves_pe_image_blob_and_round_trips() {
        let pe_bytes =
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi");
        let indirect = parse_pe_pkcs7_spc_indirect_data(pe_bytes).expect("parse");
        let digest = crate::pe_digest::pe_authenticode_digest(
            pe_bytes,
            crate::pe_digest::PeAuthenticodeHashKind::Sha256,
        )
        .expect("sip digest");

        let replaced = spc_indirect_data_replace_message_digest(&indirect, digest.as_slice())
            .expect("replace");
        assert_eq!(replaced, indirect);

        let wrong_len = vec![0u8; 31];
        assert!(spc_indirect_data_replace_message_digest(&indirect, &wrong_len).is_err());

        let mut flipped = digest.clone();
        flipped[0] ^= 0xff;
        let patched = spc_indirect_data_replace_message_digest(&indirect, &flipped).expect("patch");
        assert_ne!(patched, indirect);
        assert_eq!(patched.message_digest.digest.as_bytes(), flipped.as_slice());
        assert_eq!(patched.data, indirect.data);
        encode_spc_indirect_data_der(&patched).expect("encode patched");
    }

    #[test]
    fn parse_artifact_signing_certificates_accepts_pkcs7_bundle() {
        let pkcs7_der = crate::verify_pe::pe_nth_pkcs7_signed_data_der(
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"),
            0,
        )
        .expect("pkcs7");
        let expected =
            parse_pkcs7_signer_and_chain_certificates(&pkcs7_der).expect("expected signer");
        let actual = parse_artifact_signing_certificates(&pkcs7_der).expect("actual signer");

        assert_eq!(
            actual.0.tbs_certificate.subject,
            expected.0.tbs_certificate.subject
        );
        assert_eq!(
            actual.0.tbs_certificate.serial_number,
            expected.0.tbs_certificate.serial_number
        );
        assert_eq!(actual.1.len(), expected.1.len());
    }

    #[test]
    fn parse_artifact_signing_certificates_accepts_base64_wrapped_pkcs7_bundle() {
        let pkcs7_der = crate::verify_pe::pe_nth_pkcs7_signed_data_der(
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"),
            0,
        )
        .expect("pkcs7");
        let wrapped = base64::engine::general_purpose::STANDARD.encode(&pkcs7_der);
        let expected =
            parse_pkcs7_signer_and_chain_certificates(&pkcs7_der).expect("expected signer");
        let actual =
            parse_artifact_signing_certificates(wrapped.as_bytes()).expect("actual signer");

        assert_eq!(
            actual.0.tbs_certificate.subject,
            expected.0.tbs_certificate.subject
        );
        assert_eq!(
            actual.0.tbs_certificate.serial_number,
            expected.0.tbs_certificate.serial_number
        );
        assert_eq!(actual.1.len(), expected.1.len());
    }

    #[test]
    fn parse_artifact_signing_certificates_accepts_nested_base64_wrapped_pkcs7_bundle() {
        let pkcs7_der = crate::verify_pe::pe_nth_pkcs7_signed_data_der(
            include_bytes!("../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"),
            0,
        )
        .expect("pkcs7");
        let wrapped_once = base64::engine::general_purpose::STANDARD.encode(&pkcs7_der);
        let wrapped_twice = base64::engine::general_purpose::STANDARD.encode(wrapped_once);
        let expected =
            parse_pkcs7_signer_and_chain_certificates(&pkcs7_der).expect("expected signer");
        let actual =
            parse_artifact_signing_certificates(wrapped_twice.as_bytes()).expect("actual signer");

        assert_eq!(
            actual.0.tbs_certificate.subject,
            expected.0.tbs_certificate.subject
        );
        assert_eq!(
            actual.0.tbs_certificate.serial_number,
            expected.0.tbs_certificate.serial_number
        );
        assert_eq!(actual.1.len(), expected.1.len());
    }

    fn fixture_pkcs7_signer_cert(pe_bytes: &[u8]) -> Certificate {
        let pkcs7_der =
            crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("fixture pkcs7");
        parse_pkcs7_signer_and_chain_certificates(&pkcs7_der)
            .expect("fixture signer")
            .0
    }

    fn cert_to_pem(cert: &Certificate) -> String {
        use base64::Engine as _;

        let b64 = base64::engine::general_purpose::STANDARD
            .encode(cert.to_der().expect("fixture certificate DER").as_slice());
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem
    }

    #[test]
    fn parse_artifact_signing_certificates_accepts_der_certificate() {
        let signer = fixture_pkcs7_signer_cert(include_bytes!(
            "../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"
        ));
        let der = signer.to_der().expect("signer DER");

        let (actual, chain) =
            parse_artifact_signing_certificates(&der).expect("DER signer certificate");

        assert!(same_certificate_identity(&actual, &signer));
        assert!(chain.is_empty());
    }

    #[test]
    fn parse_artifact_signing_certificates_selects_pem_leaf_when_chain_is_ca_first() {
        let ca = Certificate::from_der(include_bytes!(
            "../../../tests/fixtures/devolutions-authenticode/authenticode-test-ca.crt"
        ))
        .expect("CA cert");
        let signer = fixture_pkcs7_signer_cert(include_bytes!(
            "../../../tests/fixtures/generated-signed/pe/tiny32-pe-alias.dll"
        ));
        let pem = [cert_to_pem(&ca), cert_to_pem(&signer)].concat();

        let (actual, chain) =
            parse_artifact_signing_certificates(pem.as_bytes()).expect("PEM chain");

        assert!(same_certificate_identity(&actual, &signer));
        assert_eq!(chain.len(), 1);
        assert!(same_certificate_identity(&chain[0], &ca));
    }

    #[test]
    fn parse_artifact_signing_certificates_rejects_ambiguous_pem_leaf_bag() {
        let signer_a = fixture_pkcs7_signer_cert(include_bytes!(
            "../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"
        ));
        let signer_b = fixture_pkcs7_signer_cert(include_bytes!(
            "../../../tests/fixtures/pe-authenticode-upstream/tiny64.signed.efi"
        ));
        let pem = [cert_to_pem(&signer_a), cert_to_pem(&signer_b)].concat();

        let err = parse_artifact_signing_certificates(pem.as_bytes()).unwrap_err();

        assert!(format!("{err:#}").contains("ambiguous"));
    }

    /// PKCS#1 v1.5 **RS256** prehash parity: [`super::signer_info_sha256_digest_over_signed_attrs`] matches
    /// **`SignerInfo.signature`** when verified with the embedded **RSA** signer certificate (same contract as Azure KV **`keys/sign`** digest input).
    mod rsa_pkcs1v15_signed_attrs_verify {
        use super::CertificateChoices;
        use super::SignerInfos;
        use super::encode_pkcs7_content_info_signed_data_der;
        use super::parse_pkcs7_signed_data_der;
        use super::parse_pkcs7_signer_and_chain_certificates;
        use super::signed_data_certificate_for_signer_identifier;
        use super::signed_data_spc_indirect_message_digest_octets;
        use super::verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature;
        use crate::verify_pe::pe_nth_pkcs7_signed_data_der;
        use der::Decode;
        use der::asn1::ObjectIdentifier;
        use der::asn1::SetOfVec;

        const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");

        fn assert_rs256_prehash_verifies_on_fixture(pe_bytes: &[u8]) {
            let pkcs7 = pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
            let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
            let si = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
            assert_eq!(
                si.digest_alg.oid, SHA256_OID,
                "fixture must use SHA-256 SignerInfo digest for RS256 prehash test"
            );
            let indirect = signed_data_spc_indirect_message_digest_octets(&sd).expect("indirect");
            verify_signed_data_authenticode_indirect_digest_and_rsa_sha256_pkcs1v15_signature(
                &sd,
                0,
                indirect.as_slice(),
            )
            .expect("RS256-style prehash verifies against embedded CMS signature");
        }

        #[test]
        fn tiny32_embedded_signer_rs256_prehash_verifies() {
            assert_rs256_prehash_verifies_on_fixture(include_bytes!(
                "../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"
            ));
        }

        #[test]
        fn tiny64_embedded_signer_rs256_prehash_verifies() {
            assert_rs256_prehash_verifies_on_fixture(include_bytes!(
                "../../../tests/fixtures/pe-authenticode-upstream/tiny64.signed.efi"
            ));
        }

        #[test]
        fn parse_pkcs7_signer_and_chain_certificates_finds_primary_signer_from_bundle() {
            let pe_bytes = include_bytes!(
                "../../../tests/fixtures/pe-authenticode-upstream/tiny32.signed.efi"
            );
            let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
            let sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
            let signer_info = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
            let expected = signed_data_certificate_for_signer_identifier(&sd, &signer_info.sid)
                .expect("signer cert");

            let (signer, chain) =
                parse_pkcs7_signer_and_chain_certificates(&pkcs7).expect("signer and chain");

            assert_eq!(
                signer.tbs_certificate.subject,
                expected.tbs_certificate.subject
            );
            assert_eq!(
                signer.tbs_certificate.serial_number,
                expected.tbs_certificate.serial_number
            );
            assert!(
                chain.iter().all(|cert| {
                    cert.tbs_certificate.issuer != signer.tbs_certificate.issuer
                        || cert.tbs_certificate.serial_number
                            != signer.tbs_certificate.serial_number
                }),
                "chain must not include the primary signer certificate"
            );
        }

        #[test]
        fn parse_pkcs7_signer_and_chain_certificates_accepts_certificate_bag_without_signer_info() {
            let pe_bytes =
                include_bytes!("../../../tests/fixtures/generated-signed/pe/tiny32-pe-alias.dll");
            let pkcs7 = crate::verify_pe::pe_nth_pkcs7_signed_data_der(pe_bytes, 0).expect("pkcs7");
            let mut sd = parse_pkcs7_signed_data_der(&pkcs7).expect("SignedData");
            let signer_info = sd.signer_infos.0.as_slice().first().expect("SignerInfo");
            let expected_signer =
                signed_data_certificate_for_signer_identifier(&sd, &signer_info.sid)
                    .expect("signer cert")
                    .clone();
            let ca = x509_cert::Certificate::from_der(include_bytes!(
                "../../../tests/fixtures/devolutions-authenticode/authenticode-test-ca.crt"
            ))
            .expect("CA cert");
            let signer_cert = sd
                .certificates
                .as_ref()
                .expect("certificates")
                .0
                .iter()
                .find_map(|choice| match choice {
                    CertificateChoices::Certificate(cert) => Some(cert.clone()),
                    _ => None,
                })
                .expect("signer certificate");
            let certs = vec![
                CertificateChoices::Certificate(ca),
                CertificateChoices::Certificate(signer_cert),
            ];
            sd.certificates = Some(super::CertificateSet(
                SetOfVec::try_from(certs).expect("CertificateSet"),
            ));
            sd.signer_infos = SignerInfos(SetOfVec::new());
            let bag_der =
                encode_pkcs7_content_info_signed_data_der(&sd).expect("encode certificate bag");

            let (signer, chain) =
                parse_pkcs7_signer_and_chain_certificates(&bag_der).expect("signer and chain");

            assert_eq!(
                signer.tbs_certificate.subject,
                expected_signer.tbs_certificate.subject
            );
            assert_eq!(
                signer.tbs_certificate.serial_number,
                expected_signer.tbs_certificate.serial_number
            );
            assert!(
                chain.iter().all(|cert| {
                    cert.tbs_certificate.issuer != signer.tbs_certificate.issuer
                        || cert.tbs_certificate.serial_number
                            != signer.tbs_certificate.serial_number
                }),
                "fallback chain must not repeat the selected signer certificate"
            );
        }
    }
}
