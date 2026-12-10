//! WebSign format: payload layout, key-domain canonicalization, RFC 7638 thumbprints, key-record
//! validation, the PE digest, payload extraction / embedding, and signature verification against a
//! supplied public key.

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Unauthenticated attribute OID carrying the payload inside an Authenticode `SignerInfo`
/// (Private Enterprise Number 66218, `.1` WebSign, `.1` format version 1).
pub const WEBSIGN_ATTRIBUTE_OID: &str = "1.3.6.1.4.1.66218.1.1";
/// DER encoding (tag + length + body) of [`WEBSIGN_ATTRIBUTE_OID`].
pub const WEBSIGN_ATTRIBUTE_OID_DER: [u8; 12] = [
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x84, 0x83, 0x2A, 0x01, 0x01,
];
/// Raw Ed25519 signature length.
pub const SIGNATURE_LEN: usize = 64;
/// Raw SHA-256 JWK thumbprint length.
pub const KID_LEN: usize = 32;
/// Fixed-width, NUL-padded key-domain field length.
pub const KEY_DOMAIN_FIELD_LEN: usize = 256;
/// Longest canonical hostname accepted in the key-domain field.
pub const KEY_DOMAIN_MAX_LEN: usize = 253;
/// Total payload length (`signature || kid || key_domain`).
pub const PAYLOAD_LEN: usize = SIGNATURE_LEN + KID_LEN + KEY_DOMAIN_FIELD_LEN;
/// Ed25519 public key length.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Length of the message signed by Ed25519 (`digest || key_domain field`).
pub const SIGNED_MESSAGE_LEN: usize = 32 + KEY_DOMAIN_FIELD_LEN;
/// `WIN_CERTIFICATE.wRevision` of the unsigned-PE carrier entry.
pub const UNSIGNED_ENTRY_REVISION: u16 = 0x0300;
/// `WIN_CERTIFICATE.wCertificateType` of the unsigned-PE carrier entry.
pub const UNSIGNED_ENTRY_CERTIFICATE_TYPE: u16 = 0x0010;
/// Envelope magic at the start of the unsigned-PE carrier entry body.
pub const UNSIGNED_ENTRY_MAGIC: [u8; 8] = *b"WEBSIGN\0";
/// Envelope header length (magic + version + payload length).
pub const UNSIGNED_ENTRY_HEADER_LEN: usize = 12;
/// The only payload format version defined so far.
pub const FORMAT_VERSION: u16 = 1;
/// Well-known path prefix for key records.
pub const WEBKEY_PATH_PREFIX: &str = "/.well-known/webkeys/v1/";

const WIN_CERT_REVISION_2_0: u16 = 0x0200;
const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
const SIGNED_DATA_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
];
const UNSIGNED_ENTRY_LEN: usize = 8 + UNSIGNED_ENTRY_HEADER_LEN + PAYLOAD_LEN;

// ---------------------------------------------------------------------------------------------
// Base64url and thumbprints
// ---------------------------------------------------------------------------------------------

/// Encodes bytes as unpadded base64url (RFC 4648 §5), the text form WebSign uses everywhere.
pub fn base64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes unpadded base64url, rejecting padding, whitespace and non-canonical trailing bits.
pub fn base64url_decode(text: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| anyhow!("invalid base64url data"))?;
    if URL_SAFE_NO_PAD.encode(&bytes) != text {
        bail!("invalid base64url data");
    }
    Ok(bytes)
}

/// RFC 7638 canonical JWK for an Ed25519 public key: `{"crv":"Ed25519","kty":"OKP","x":"…"}`.
pub fn jwk_thumbprint_input(public_key: &[u8; PUBLIC_KEY_LEN]) -> String {
    format!(
        "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
        base64url_encode(public_key)
    )
}

/// Raw SHA-256 RFC 7638 thumbprint bytes of an Ed25519 public key (the embedded `kid`).
pub fn jwk_thumbprint(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; KID_LEN] {
    Sha256::digest(jwk_thumbprint_input(public_key).as_bytes()).into()
}

/// Base64url RFC 7638 thumbprint of an Ed25519 public key (the JWK `kid` text).
pub fn jwk_thumbprint_b64(public_key: &[u8; PUBLIC_KEY_LEN]) -> String {
    base64url_encode(&jwk_thumbprint(public_key))
}

/// Decodes a textual `kid` into its 32 raw thumbprint bytes.
pub fn decode_kid(kid: &str) -> Result<[u8; KID_LEN]> {
    let bytes = base64url_decode(kid).map_err(|_| anyhow!("kid must be base64url"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow!("kid must decode to 32 bytes"))
}

// ---------------------------------------------------------------------------------------------
// Key domain
// ---------------------------------------------------------------------------------------------

/// Lowercases `input` and checks it is a canonical ASCII hostname, as signers must before
/// embedding it. Returns the canonical form.
pub fn canonicalize_key_domain(input: &str) -> Result<String> {
    let lowered = input.to_ascii_lowercase();
    validate_key_domain(&lowered)?;
    Ok(lowered)
}

/// Checks that `domain` is already a canonical ASCII hostname (validators must not normalize).
///
/// Labels are 1–63 characters of `a-z`, `0-9` and `-`, never starting or ending with `-`; the
/// whole name is 1–253 bytes. Dotted-quad IPv4 literals are rejected.
pub fn validate_key_domain(domain: &str) -> Result<()> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > KEY_DOMAIN_MAX_LEN {
        bail!("key domain must be a canonical ASCII hostname of 1 to 253 bytes");
    }
    if is_ipv4_literal(domain) {
        bail!("key domain must not be an IP literal");
    }
    for label in domain.split('.') {
        if label.is_empty() {
            bail!("key domain must be a canonical ASCII hostname (empty label)");
        }
        if label.len() > 63 {
            bail!("key domain labels must be at most 63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            bail!("key domain labels must not begin or end with '-'");
        }
        if !label
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            bail!("key domain must be a canonical ASCII hostname (only a-z, 0-9, '-' and '.')");
        }
    }
    Ok(())
}

fn is_ipv4_literal(domain: &str) -> bool {
    let parts: Vec<&str> = domain.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|v| v <= 255)
        })
}

/// Encodes a canonical key domain into the fixed 256-byte NUL-padded field.
pub fn key_domain_field(domain: &str) -> Result<[u8; KEY_DOMAIN_FIELD_LEN]> {
    validate_key_domain(domain)?;
    let mut field = [0u8; KEY_DOMAIN_FIELD_LEN];
    field[..domain.len()].copy_from_slice(domain.as_bytes());
    Ok(field)
}

fn parse_key_domain_field(field: &[u8; KEY_DOMAIN_FIELD_LEN]) -> Result<String> {
    let end = field
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| anyhow!("embedded key domain is not NUL-terminated"))?;
    if field[end..].iter().any(|&b| b != 0) {
        bail!("embedded key domain padding is not zero");
    }
    let domain = std::str::from_utf8(&field[..end])
        .map_err(|_| anyhow!("embedded key domain is not ASCII"))?;
    validate_key_domain(domain).context("embedded key domain is not canonical")?;
    Ok(domain.to_string())
}

/// Builds the key-record URL for `domain` and textual `kid`.
pub fn webkey_url(domain: &str, kid: &str) -> Result<String> {
    validate_key_domain(domain)?;
    decode_kid(kid)?;
    Ok(format!("https://{domain}{WEBKEY_PATH_PREFIX}{kid}"))
}

// ---------------------------------------------------------------------------------------------
// Payload
// ---------------------------------------------------------------------------------------------

/// The fixed 352-byte WebSign payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSignPayload {
    /// Raw Ed25519 signature over `digest || key_domain field`.
    pub signature: [u8; SIGNATURE_LEN],
    /// Raw RFC 7638 SHA-256 thumbprint of the signing key.
    pub kid: [u8; KID_LEN],
    /// Canonical key domain (without the NUL padding).
    pub key_domain: String,
}

impl WebSignPayload {
    /// Parses and validates a raw 352-byte payload.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAYLOAD_LEN {
            bail!(
                "WebSign payload must be exactly {PAYLOAD_LEN} bytes (got {})",
                bytes.len()
            );
        }
        let signature: [u8; SIGNATURE_LEN] = bytes[..SIGNATURE_LEN].try_into().expect("len");
        let kid: [u8; KID_LEN] = bytes[SIGNATURE_LEN..SIGNATURE_LEN + KID_LEN]
            .try_into()
            .expect("len");
        let field: [u8; KEY_DOMAIN_FIELD_LEN] =
            bytes[SIGNATURE_LEN + KID_LEN..].try_into().expect("len");
        let key_domain = parse_key_domain_field(&field)?;
        Ok(Self {
            signature,
            kid,
            key_domain,
        })
    }

    /// Serializes the payload to its fixed 352-byte layout.
    pub fn to_bytes(&self) -> Result<[u8; PAYLOAD_LEN]> {
        let mut out = [0u8; PAYLOAD_LEN];
        out[..SIGNATURE_LEN].copy_from_slice(&self.signature);
        out[SIGNATURE_LEN..SIGNATURE_LEN + KID_LEN].copy_from_slice(&self.kid);
        out[SIGNATURE_LEN + KID_LEN..].copy_from_slice(&key_domain_field(&self.key_domain)?);
        Ok(out)
    }

    /// Base64url text form of the embedded `kid`.
    pub fn kid_b64(&self) -> String {
        base64url_encode(&self.kid)
    }
}

/// The 288-byte message Ed25519 signs: `digest[32] || key_domain field[256]`.
pub fn signed_message(digest: &[u8; 32], key_domain: &str) -> Result<[u8; SIGNED_MESSAGE_LEN]> {
    let mut msg = [0u8; SIGNED_MESSAGE_LEN];
    msg[..32].copy_from_slice(digest);
    msg[32..].copy_from_slice(&key_domain_field(key_domain)?);
    Ok(msg)
}

// ---------------------------------------------------------------------------------------------
// PE layout and digest
// ---------------------------------------------------------------------------------------------

/// Offsets WebSign needs from a PE header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WebSignPeLayout {
    /// File offset of `OptionalHeader.CheckSum`.
    pub checksum_offset: usize,
    /// File offset of the `IMAGE_DIRECTORY_ENTRY_SECURITY` data directory entry.
    pub security_dir_offset: usize,
    /// Certificate table file offset (0 when absent).
    pub cert_offset: usize,
    /// Certificate table size (0 when absent).
    pub cert_size: usize,
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parses the PE header fields WebSign uses, validating the certificate table bounds.
pub fn pe_layout(pe: &[u8]) -> Result<WebSignPeLayout> {
    if pe.len() < 0x40 || read_u16(pe, 0) != Some(0x5A4D) {
        bail!("not a PE file (missing MZ header)");
    }
    // `e_lfanew` is untrusted: keep every offset derived from it checked (32-bit targets too).
    let pe_offset = read_u32(pe, 0x3C).expect("len checked") as usize;
    let optional = pe_offset
        .checked_add(24)
        .filter(|&end| end <= pe.len() && pe[pe_offset..pe_offset + 4] == *b"PE\0\0")
        .ok_or_else(|| anyhow!("not a PE file (missing PE signature)"))?;
    let size_of_optional_header = read_u16(pe, pe_offset + 20).expect("len checked") as usize;
    let data_dirs = match read_u16(pe, optional) {
        Some(0x10B) => optional + 96,
        Some(0x20B) => optional + 112,
        _ => bail!("not a PE file (unknown optional header magic)"),
    };
    let checksum_offset = optional + 64;
    let security_dir_offset = data_dirs + 4 * 8;
    if security_dir_offset + 8 > pe.len() || checksum_offset + 4 > pe.len() {
        bail!("PE file too small for its data directories");
    }
    // The security entry must lie inside the optional header the file declares; otherwise its
    // 8 bytes belong to the section table and must be neither excluded from the digest nor written.
    let number_of_rva_and_sizes = read_u32(pe, data_dirs - 4).expect("len checked");
    if number_of_rva_and_sizes <= 4 || security_dir_offset + 8 > optional + size_of_optional_header
    {
        bail!("PE optional header has no security data directory");
    }
    let mut cert_offset = read_u32(pe, security_dir_offset).expect("len") as usize;
    let cert_size = read_u32(pe, security_dir_offset + 4).expect("len") as usize;
    if cert_size == 0 {
        cert_offset = 0;
    } else {
        if cert_offset
            .checked_add(cert_size)
            .is_none_or(|end| end > pe.len())
        {
            bail!("certificate table extends past end of file");
        }
        if cert_offset < security_dir_offset + 8 {
            bail!("certificate table offset is invalid");
        }
    }
    Ok(WebSignPeLayout {
        checksum_offset,
        security_dir_offset,
        cert_offset,
        cert_size,
    })
}

/// SHA-256 image digest WebSign signs: the whole file minus `CheckSum`, the security directory
/// entry and the certificate table (same exclusions as Authenticode, hashed in file order).
pub fn websign_pe_digest(pe: &[u8]) -> Result<[u8; 32]> {
    let layout = pe_layout(pe)?;
    let mut h = Sha256::new();
    h.update(&pe[..layout.checksum_offset]);
    h.update(&pe[layout.checksum_offset + 4..layout.security_dir_offset]);
    let after_security = layout.security_dir_offset + 8;
    if layout.cert_size != 0 {
        if layout.cert_offset > after_security {
            h.update(&pe[after_security..layout.cert_offset]);
        }
        h.update(&pe[layout.cert_offset + layout.cert_size..]);
    } else {
        h.update(&pe[after_security..]);
    }
    Ok(h.finalize().into())
}

// ---------------------------------------------------------------------------------------------
// Certificate table
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct CertEntry {
    offset: usize,
    length: usize,
    padded_length: usize,
    revision: u16,
    cert_type: u16,
}

impl CertEntry {
    fn body<'a>(&self, pe: &'a [u8]) -> &'a [u8] {
        &pe[self.offset + 8..self.offset + self.length]
    }

    fn is_pkcs7(&self) -> bool {
        self.revision == WIN_CERT_REVISION_2_0 && self.cert_type == WIN_CERT_TYPE_PKCS_SIGNED_DATA
    }

    fn is_websign(&self) -> bool {
        self.revision == UNSIGNED_ENTRY_REVISION
            && self.cert_type == UNSIGNED_ENTRY_CERTIFICATE_TYPE
    }

    /// A WebSign carrier entry declaring format version 1 (well-formed or not).
    fn is_v1_websign(&self, pe: &[u8]) -> bool {
        let body = self.body(pe);
        self.is_websign()
            && body.len() >= UNSIGNED_ENTRY_HEADER_LEN
            && body[..8] == UNSIGNED_ENTRY_MAGIC
            && body[8..10] == FORMAT_VERSION.to_le_bytes()
    }
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Walks the certificate table; returns entries and the offset just past the last one.
fn cert_entries(pe: &[u8], layout: &WebSignPeLayout) -> Result<(Vec<CertEntry>, usize)> {
    if layout.cert_size == 0 {
        return Ok((Vec::new(), 0));
    }
    if layout.cert_offset & 7 != 0 || layout.cert_size & 7 != 0 {
        bail!("certificate table is not 8-byte aligned");
    }
    let end = layout.cert_offset + layout.cert_size;
    let mut cursor = layout.cert_offset;
    let mut entries = Vec::new();
    while cursor < end {
        let remaining = end - cursor;
        if remaining < 8 {
            bail!("certificate table contains a truncated WIN_CERTIFICATE header");
        }
        let length = read_u32(pe, cursor).expect("len") as usize;
        if length < 8 || length > remaining {
            bail!("invalid WIN_CERTIFICATE length");
        }
        let padded_length = align8(length);
        if padded_length > remaining {
            bail!("WIN_CERTIFICATE padding extends past the certificate table");
        }
        entries.push(CertEntry {
            offset: cursor,
            length,
            padded_length,
            revision: read_u16(pe, cursor + 4).expect("len"),
            cert_type: read_u16(pe, cursor + 6).expect("len"),
        });
        cursor += padded_length;
    }
    Ok((entries, cursor))
}

/// Builds the unsigned-PE carrier `WIN_CERTIFICATE` entry (header, envelope, payload, padding).
pub fn unsigned_entry_bytes(payload: &[u8; PAYLOAD_LEN]) -> Vec<u8> {
    let mut entry = Vec::with_capacity(align8(UNSIGNED_ENTRY_LEN));
    entry.extend_from_slice(&(UNSIGNED_ENTRY_LEN as u32).to_le_bytes());
    entry.extend_from_slice(&UNSIGNED_ENTRY_REVISION.to_le_bytes());
    entry.extend_from_slice(&UNSIGNED_ENTRY_CERTIFICATE_TYPE.to_le_bytes());
    entry.extend_from_slice(&UNSIGNED_ENTRY_MAGIC);
    entry.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    entry.extend_from_slice(&(PAYLOAD_LEN as u16).to_le_bytes());
    entry.extend_from_slice(payload);
    entry.resize(align8(UNSIGNED_ENTRY_LEN), 0);
    entry
}

/// Parses an unsigned carrier entry body. `Ok(None)` for unknown format versions (ignored).
fn parse_unsigned_entry_body(body: &[u8]) -> Result<Option<WebSignPayload>> {
    if body.len() < UNSIGNED_ENTRY_HEADER_LEN || body[..8] != UNSIGNED_ENTRY_MAGIC {
        return Ok(None);
    }
    let version = u16::from_le_bytes([body[8], body[9]]);
    if version != FORMAT_VERSION {
        return Ok(None);
    }
    let len = u16::from_le_bytes([body[10], body[11]]) as usize;
    if len != PAYLOAD_LEN || body.len() != UNSIGNED_ENTRY_HEADER_LEN + PAYLOAD_LEN {
        bail!("WebSign unsigned entry has an invalid payload length");
    }
    WebSignPayload::parse(&body[UNSIGNED_ENTRY_HEADER_LEN..]).map(Some)
}

// ---------------------------------------------------------------------------------------------
// Minimal DER walker (definite lengths only; Authenticode PKCS#7 is DER)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct Tlv<'a> {
    tag: u8,
    /// Whole element (header + content).
    raw: &'a [u8],
    content: &'a [u8],
}

fn parse_tlv(data: &[u8]) -> Result<Tlv<'_>> {
    if data.len() < 2 {
        bail!("truncated DER element");
    }
    let tag = data[0];
    if tag & 0x1F == 0x1F {
        bail!("multi-byte DER tags are not supported");
    }
    let first = data[1];
    let (header, len) = if first & 0x80 == 0 {
        (2usize, first as usize)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            bail!("unsupported DER length encoding");
        }
        let mut len = 0usize;
        for &b in &data[2..2 + n] {
            len = (len << 8) | b as usize;
        }
        (2 + n, len)
    };
    let end = header
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| anyhow!("DER element length exceeds its container"))?;
    Ok(Tlv {
        tag,
        raw: &data[..end],
        content: &data[header..end],
    })
}

fn tlv_children(content: &[u8]) -> Result<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        let t = parse_tlv(rest)?;
        rest = &rest[t.raw.len()..];
        out.push(t);
    }
    Ok(out)
}

fn der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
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

/// Encodes the `Attribute ::= SEQUENCE { OID, SET { OCTET STRING payload } }` WebSign embeds.
pub fn websign_attribute_der(payload: &[u8; PAYLOAD_LEN]) -> Vec<u8> {
    let octets = der_tlv(0x04, payload);
    let set = der_tlv(0x31, &octets);
    let mut body = WEBSIGN_ATTRIBUTE_OID_DER.to_vec();
    body.extend_from_slice(&set);
    der_tlv(0x30, &body)
}

/// Decodes one attribute value: an OCTET STRING of 352 bytes, or one constructed wrapper around it.
fn decode_attribute_value(value: &Tlv<'_>) -> Result<WebSignPayload> {
    if value.tag == 0x04 {
        return WebSignPayload::parse(value.content);
    }
    if value.tag & 0x20 != 0 {
        let inner = parse_tlv(value.content)?;
        if inner.tag == 0x04 && inner.raw.len() == value.content.len() {
            require_der_length(&inner)?;
            return WebSignPayload::parse(inner.content);
        }
    }
    bail!("WebSign attribute value is not an OCTET STRING")
}

/// Rejects a non-minimal length encoding (DER requires the shortest form).
fn require_der_length(tlv: &Tlv<'_>) -> Result<()> {
    if tlv.raw.len() - tlv.content.len() != 1 + der_length_octets(tlv.content.len()) {
        bail!("WebSign attribute is not DER encoded");
    }
    Ok(())
}

fn der_length_octets(len: usize) -> usize {
    let mut out = Vec::with_capacity(5);
    der_length(len, &mut out);
    out.len()
}

/// Structure of a parsed `ContentInfo { signedData }` kept as raw slices so it can be rebuilt.
struct SignedDataParts<'a> {
    content_type: &'a [u8],
    /// SignedData children before `signerInfos` (version, digestAlgorithms, contentInfo, certs, crls).
    prefix: Vec<&'a [u8]>,
    signer_infos: Vec<Tlv<'a>>,
}

fn parse_signed_data(pkcs7: &[u8]) -> Result<SignedDataParts<'_>> {
    let outer = parse_tlv(pkcs7)?;
    if outer.tag != 0x30 {
        bail!("PKCS#7 ContentInfo is not a SEQUENCE");
    }
    let ci = tlv_children(outer.content)?;
    if ci.len() != 2 || ci[0].raw != SIGNED_DATA_OID_DER || ci[1].tag != 0xA0 {
        bail!("PKCS#7 is not signedData");
    }
    let sd = parse_tlv(ci[1].content)?;
    if sd.tag != 0x30 || sd.raw.len() != ci[1].content.len() {
        bail!("failed to parse signedData");
    }
    let children = tlv_children(sd.content)?;
    let (signer_infos_set, prefix) = children
        .split_last()
        .ok_or_else(|| anyhow!("empty signedData"))?;
    if signer_infos_set.tag != 0x31 || prefix.len() < 3 {
        bail!("failed to parse signedData signerInfos");
    }
    let signer_infos = tlv_children(signer_infos_set.content)?;
    if signer_infos.is_empty() || signer_infos.iter().any(|s| s.tag != 0x30) {
        bail!("signedData has no SignerInfo");
    }
    Ok(SignedDataParts {
        content_type: ci[0].raw,
        prefix: prefix.iter().map(|t| t.raw).collect(),
        signer_infos,
    })
}

/// Splits a SignerInfo into (children before unsignedAttrs, unsignedAttrs attributes).
fn split_signer_info<'a>(signer: &Tlv<'a>) -> Result<(Vec<&'a [u8]>, Vec<Tlv<'a>>)> {
    let children = tlv_children(signer.content)?;
    if children.len() < 5 {
        bail!("failed to parse SignerInfo");
    }
    match children.last() {
        Some(last) if last.tag == 0xA1 => {
            let attrs = tlv_children(last.content)?;
            if attrs.iter().any(|a| a.tag != 0x30) {
                bail!("invalid unauthenticated attribute encoding");
            }
            Ok((
                children[..children.len() - 1]
                    .iter()
                    .map(|t| t.raw)
                    .collect(),
                attrs,
            ))
        }
        _ => Ok((children.iter().map(|t| t.raw).collect(), Vec::new())),
    }
}

fn attribute_is_websign(attr: &Tlv<'_>) -> bool {
    parse_tlv(attr.content).is_ok_and(|oid| oid.raw == WEBSIGN_ATTRIBUTE_OID_DER)
}

/// Extracts the WebSign payload from the first SignerInfo of an Authenticode PKCS#7, if present.
fn payload_from_pkcs7(pkcs7: &[u8]) -> Result<Option<WebSignPayload>> {
    let parts = parse_signed_data(pkcs7)?;
    let (_, attrs) = split_signer_info(&parts.signer_infos[0])?;
    let mut found = None;
    for attr in attrs.iter().filter(|a| attribute_is_websign(a)) {
        if found.is_some() {
            bail!("SignerInfo carries more than one WebSign attribute");
        }
        let fields = tlv_children(attr.content)?;
        if fields.len() != 2 || fields[1].tag != 0x31 {
            bail!("invalid WebSign attribute encoding");
        }
        let values = tlv_children(fields[1].content)?;
        if values.len() != 1 {
            bail!("WebSign attribute must carry exactly one value");
        }
        for tlv in [attr, &fields[1], &values[0]] {
            require_der_length(tlv)?;
        }
        found = Some(decode_attribute_value(&values[0])?);
    }
    Ok(found)
}

/// X.690 §11.6 `SET OF` order: encodings compared as octet strings, the shorter one padded
/// with trailing zero octets.
fn der_set_order(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    let len = a.len().max(b.len());
    (0..len)
        .map(|i| {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            x.cmp(&y)
        })
        .find(|o| o.is_ne())
        .unwrap_or(std::cmp::Ordering::Equal)
}

/// Rebuilds `ContentInfo { signedData }` with a new first SignerInfo whose unsigned attributes
/// are `unsigned_attrs` (the `[1]` field is omitted when empty). Everything else is kept verbatim.
fn rebuild_signed_data(
    parts: &SignedDataParts<'_>,
    head: &[&[u8]],
    unsigned_attrs: &[&[u8]],
) -> Vec<u8> {
    let mut signer = head.concat();
    if !unsigned_attrs.is_empty() {
        signer.extend_from_slice(&der_tlv(0xA1, &unsigned_attrs.concat()));
    }
    let mut signer_infos = der_tlv(0x30, &signer);
    for other in &parts.signer_infos[1..] {
        signer_infos.extend_from_slice(other.raw);
    }
    let mut sd = parts.prefix.concat();
    sd.extend_from_slice(&der_tlv(0x31, &signer_infos));
    let mut ci = parts.content_type.to_vec();
    ci.extend_from_slice(&der_tlv(0xA0, &der_tlv(0x30, &sd)));
    der_tlv(0x30, &ci)
}

/// Returns `pkcs7` with the WebSign attribute placed in the first SignerInfo, replacing any
/// existing one.
///
/// The attribute goes in its DER `SET OF` position: before the first existing attribute whose
/// encoding sorts after it. The other attributes keep their relative order, so the result is
/// canonical DER when the input was, and removing the attribute restores the input.
pub fn embed_payload_in_pkcs7(pkcs7: &[u8], payload: &[u8; PAYLOAD_LEN]) -> Result<Vec<u8>> {
    let parts = parse_signed_data(pkcs7)?;
    let attribute = websign_attribute_der(payload);
    let (head, attrs) = split_signer_info(&parts.signer_infos[0])?;
    let mut unauth: Vec<&[u8]> = attrs
        .iter()
        .filter(|a| !attribute_is_websign(a))
        .map(|a| a.raw)
        .collect();
    let position = unauth
        .iter()
        .position(|a| der_set_order(a, &attribute).is_gt())
        .unwrap_or(unauth.len());
    unauth.insert(position, attribute.as_slice());
    Ok(rebuild_signed_data(&parts, &head, &unauth))
}

/// Returns `pkcs7` without WebSign attributes in its first SignerInfo, or `None` when it carries
/// none (or is not a SignerInfo WebSign can use).
fn strip_websign_from_pkcs7(pkcs7: &[u8]) -> Result<Option<Vec<u8>>> {
    let Ok(parts) = parse_signed_data(pkcs7) else {
        return Ok(None);
    };
    let (head, attrs) = split_signer_info(&parts.signer_infos[0])?;
    if !attrs.iter().any(attribute_is_websign) {
        return Ok(None);
    }
    let kept: Vec<&[u8]> = attrs
        .iter()
        .filter(|a| !attribute_is_websign(a))
        .map(|a| a.raw)
        .collect();
    Ok(Some(rebuild_signed_data(&parts, &head, &kept)))
}

/// Whether `pkcs7` is usable signedData whose first SignerInfo has a WebSign attribute.
fn pkcs7_has_websign_attribute(pkcs7: &[u8]) -> bool {
    parse_signed_data(pkcs7)
        .and_then(|parts| split_signer_info(&parts.signer_infos[0]))
        .is_ok_and(|(_, attrs)| attrs.iter().any(attribute_is_websign))
}

/// Index of the entry that carries the WebSign attribute: the first PKCS#7 entry that parses as
/// `signedData`. WebSign attributes in any other PKCS#7 entry are not a valid carrier.
fn primary_pkcs7_index(pe: &[u8], entries: &[CertEntry]) -> Option<usize> {
    entries
        .iter()
        .position(|e| e.is_pkcs7() && parse_signed_data(e.body(pe)).is_ok())
}

// ---------------------------------------------------------------------------------------------
// Extraction / embedding in PE files
// ---------------------------------------------------------------------------------------------

/// Where a payload was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebSignCarrier {
    /// Dedicated `WIN_CERTIFICATE` entry (`wRevision` 0x0300, type 0x0010).
    UnsignedEntry,
    /// Unauthenticated attribute of the first Authenticode SignerInfo.
    Pkcs7Attribute,
}

impl WebSignCarrier {
    /// Stable lowercase name for CLI / JSON output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsignedEntry => "unsigned-entry",
            Self::Pkcs7Attribute => "pkcs7-attribute",
        }
    }
}

/// A payload found in a PE file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedWebSign {
    /// Payload format version (always [`FORMAT_VERSION`] today).
    pub format_version: u16,
    /// Which carrier held it.
    pub carrier: WebSignCarrier,
    /// The parsed payload.
    pub payload: WebSignPayload,
}

/// Finds the WebSign payload in a PE file. `Ok(None)` when the file carries none; an error for
/// malformed carriers or duplicate payloads for the selected version.
pub fn extract_pe_websign(pe: &[u8]) -> Result<Option<ExtractedWebSign>> {
    let layout = pe_layout(pe)?;
    let (entries, _) = cert_entries(pe, &layout)?;
    let primary_pkcs7 = primary_pkcs7_index(pe, &entries);
    let mut found: Option<ExtractedWebSign> = None;
    for (i, entry) in entries.iter().enumerate() {
        let payload = if entry.is_websign() {
            parse_unsigned_entry_body(entry.body(pe))?.map(|p| (p, WebSignCarrier::UnsignedEntry))
        } else if Some(i) == primary_pkcs7 {
            payload_from_pkcs7(entry.body(pe))?.map(|p| (p, WebSignCarrier::Pkcs7Attribute))
        } else if entry.is_pkcs7() {
            // Only the first signedData entry is a carrier (the one embedding writes to). A
            // PKCS#7 entry that is not usable signedData cannot carry WebSign; skip it.
            if pkcs7_has_websign_attribute(entry.body(pe)) {
                bail!("WebSign attribute found outside the first Authenticode signature");
            }
            None
        } else {
            None
        };
        if let Some((payload, carrier)) = payload {
            if found.is_some() {
                bail!("PE carries more than one WebSign payload for format version 1");
            }
            found = Some(ExtractedWebSign {
                format_version: FORMAT_VERSION,
                carrier,
                payload,
            });
        }
    }
    Ok(found)
}

/// Prepares a PE so its WebSign digest is final: an unsigned file is zero-padded to an 8-byte
/// boundary (where the certificate table will start). Signed files are returned unchanged.
pub fn prepare_pe_for_websign(mut pe: Vec<u8>) -> Result<Vec<u8>> {
    let layout = pe_layout(&pe)?;
    if layout.cert_size == 0 {
        let aligned = align8(pe.len());
        pe.resize(aligned, 0);
    }
    Ok(pe)
}

/// Embeds `payload` into a PE prepared with [`prepare_pe_for_websign`].
///
/// * No certificate table: appends a carrier entry.
/// * Authenticode PKCS#7 present: stores the attribute in the first SignerInfo of the first
///   signedData entry and drops any version-1 carrier entries and WebSign attributes in other
///   PKCS#7 entries, so the payload is not duplicated.
/// * Otherwise replaces an existing version-1 carrier entry, or appends one to the table.
///
/// The WebSign digest of the result equals the digest of the input.
pub fn embed_pe_websign(pe: &[u8], payload: &[u8; PAYLOAD_LEN]) -> Result<Vec<u8>> {
    let layout = pe_layout(pe)?;
    let new_entry = unsigned_entry_bytes(payload);
    if layout.cert_size == 0 {
        if !pe.len().is_multiple_of(8) {
            bail!("unsigned PE must be prepared (8-byte aligned) before embedding WebSign");
        }
        let mut out = pe.to_vec();
        let cert_offset =
            u32::try_from(out.len()).map_err(|_| anyhow!("certificate table offset too large"))?;
        out.extend_from_slice(&new_entry);
        write_security_dir(&mut out, &layout, cert_offset, new_entry.len())?;
        return Ok(out);
    }

    let (entries, entries_end) = cert_entries(pe, &layout)?;
    let pkcs7_index = primary_pkcs7_index(pe, &entries);

    let mut table = Vec::with_capacity(layout.cert_size + new_entry.len() + 64);
    let mut placed = false;
    for (i, entry) in entries.iter().enumerate() {
        if Some(i) == pkcs7_index {
            let body = embed_payload_in_pkcs7(entry.body(pe), payload)?;
            push_rewritten_entry(&mut table, entry, &body)?;
            placed = true;
        } else if entry.is_v1_websign(pe) {
            if pkcs7_index.is_none() && !placed {
                table.extend_from_slice(&new_entry);
                placed = true;
            }
            // Otherwise drop it: the payload now lives elsewhere.
        } else if entry.is_pkcs7()
            && let Some(body) = strip_websign_from_pkcs7(entry.body(pe))?
        {
            // A stray attribute in a later signature would duplicate the payload.
            push_rewritten_entry(&mut table, entry, &body)?;
        } else {
            table.extend_from_slice(&pe[entry.offset..entry.offset + entry.padded_length]);
        }
    }
    if !placed {
        table.extend_from_slice(&new_entry);
    }
    // Preserve any slack between the last entry and the declared end of the table.
    table.extend_from_slice(&pe[entries_end..layout.cert_offset + layout.cert_size]);

    let mut out = Vec::with_capacity(pe.len() - layout.cert_size + table.len());
    out.extend_from_slice(&pe[..layout.cert_offset]);
    out.extend_from_slice(&table);
    out.extend_from_slice(&pe[layout.cert_offset + layout.cert_size..]);
    let cert_offset = u32::try_from(layout.cert_offset).expect("came from a u32");
    write_security_dir(&mut out, &layout, cert_offset, table.len())?;
    Ok(out)
}

/// Appends `entry` to `table` with a new body, keeping the original `dwLength` convention:
/// SignTool (and psign) count the 8-byte alignment padding in `dwLength`, the WebSign reference
/// tools do not. Both are valid; preserving it lets removal restore the original bytes.
fn push_rewritten_entry(table: &mut Vec<u8>, entry: &CertEntry, body: &[u8]) -> Result<()> {
    let start = table.len();
    let exact = 8 + body.len();
    let length = if entry.length.is_multiple_of(8) {
        align8(exact)
    } else {
        exact
    };
    let length =
        u32::try_from(length).map_err(|_| anyhow!("PKCS#7 certificate entry is too large"))?;
    table.extend_from_slice(&length.to_le_bytes());
    table.extend_from_slice(&entry.revision.to_le_bytes());
    table.extend_from_slice(&entry.cert_type.to_le_bytes());
    table.extend_from_slice(body);
    table.resize(start + align8(exact), 0);
    Ok(())
}

fn write_security_dir(
    pe: &mut [u8],
    layout: &WebSignPeLayout,
    cert_offset: u32,
    cert_size: usize,
) -> Result<()> {
    let size = u32::try_from(cert_size).map_err(|_| anyhow!("certificate table is too large"))?;
    pe[layout.security_dir_offset..layout.security_dir_offset + 4]
        .copy_from_slice(&cert_offset.to_le_bytes());
    pe[layout.security_dir_offset + 4..layout.security_dir_offset + 8]
        .copy_from_slice(&size.to_le_bytes());
    Ok(())
}

/// Removes WebSign from a PE: drops version-1 carrier entries and WebSign attributes from the
/// first Authenticode SignerInfo. Returns the new image and whether anything was removed.
pub fn remove_pe_websign(pe: &[u8]) -> Result<(Vec<u8>, bool)> {
    let layout = pe_layout(pe)?;
    if layout.cert_size == 0 {
        return Ok((pe.to_vec(), false));
    }
    let (entries, entries_end) = cert_entries(pe, &layout)?;
    let mut table = Vec::with_capacity(layout.cert_size);
    let mut removed = false;
    for entry in &entries {
        if entry.is_v1_websign(pe) {
            removed = true;
            continue;
        }
        if entry.is_pkcs7()
            && let Some(body) = strip_websign_from_pkcs7(entry.body(pe))?
        {
            push_rewritten_entry(&mut table, entry, &body)?;
            removed = true;
            continue;
        }
        table.extend_from_slice(&pe[entry.offset..entry.offset + entry.padded_length]);
    }
    if !removed {
        return Ok((pe.to_vec(), false));
    }
    table.extend_from_slice(&pe[entries_end..layout.cert_offset + layout.cert_size]);
    let mut out = Vec::with_capacity(pe.len());
    out.extend_from_slice(&pe[..layout.cert_offset]);
    let tail = &pe[layout.cert_offset + layout.cert_size..];
    if table.is_empty() {
        // No certificates remain: drop the (now empty) table and clear the directory.
        out.extend_from_slice(tail);
        write_security_dir(&mut out, &layout, 0, 0)?;
    } else {
        out.extend_from_slice(&table);
        out.extend_from_slice(tail);
        let cert_offset = u32::try_from(layout.cert_offset).expect("came from a u32");
        write_security_dir(&mut out, &layout, cert_offset, table.len())?;
    }
    Ok((out, true))
}

// ---------------------------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------------------------

/// Why a WebSign verification failed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WebSignVerifyError {
    /// The PE carries no WebSign payload.
    NotSigned,
    /// The Ed25519 signature does not verify against the supplied key.
    BadSignature,
    /// The signature verifies but the supplied key's thumbprint differs from the embedded `kid`.
    KeyMismatch,
}

impl std::fmt::Display for WebSignVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotSigned => "file has no WebSign signature",
            Self::BadSignature => "signature verification failed",
            Self::KeyMismatch => "embedded key identifier does not match supplied public key",
        })
    }
}

impl std::error::Error for WebSignVerifyError {}

/// Successful verification details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSignVerification {
    /// What was verified.
    pub extracted: ExtractedWebSign,
    /// The recomputed image digest.
    pub digest: [u8; 32],
}

/// Whether `public_key` is a canonical RFC 8032 §5.1.3 encoding of an Ed25519 curve point:
/// `y < p`, not `x = 0` with the sign bit set, and on the curve. (`ed25519-dalek` decompression
/// alone accepts the 19 non-canonical `y` encodings, which would give one key several `kid`s.)
pub fn is_valid_ed25519_public_key(public_key: &[u8; PUBLIC_KEY_LEN]) -> bool {
    let sign = public_key[31] & 0x80 != 0;
    let top = public_key[31] & 0x7F;
    let middle_all_ff = public_key[1..31].iter().all(|&b| b == 0xFF);
    // p = 2^255 - 19: the 255-bit y is >= p only as ED..FF 7F through FF..FF 7F.
    let y_not_reduced = top == 0x7F && middle_all_ff && public_key[0] >= 0xED;
    // x = 0 exactly for y = 1 and y = p - 1; the sign bit must then be clear.
    let y_is_one = public_key[0] == 1 && public_key[1..31].iter().all(|&b| b == 0) && top == 0;
    let y_is_minus_one = public_key[0] == 0xEC && middle_all_ff && top == 0x7F;
    !y_not_reduced
        && !(sign && (y_is_one || y_is_minus_one))
        && VerifyingKey::from_bytes(public_key).is_ok()
}

/// Verifies an Ed25519 signature with the strict rules (canonical `S` and `A`, no small-order
/// `R`/`A`).
pub fn verify_ed25519(
    public_key: &[u8; PUBLIC_KEY_LEN],
    message: &[u8],
    signature: &[u8; SIGNATURE_LEN],
) -> bool {
    if !is_valid_ed25519_public_key(public_key) {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(signature))
        .is_ok()
}

/// Verifies the WebSign signature of `pe` against `public_key` (offline; the caller decides
/// whether the key is trusted for the embedded domain, e.g. via [`parse_webkey_record`]).
///
/// Errors downcast to [`WebSignVerifyError`] for the three semantic failures.
pub fn verify_pe_websign(
    pe: &[u8],
    public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<WebSignVerification> {
    let extracted = extract_pe_websign(pe)?.ok_or(WebSignVerifyError::NotSigned)?;
    let digest = websign_pe_digest(pe)?;
    let message = signed_message(&digest, &extracted.payload.key_domain)?;
    if !verify_ed25519(public_key, &message, &extracted.payload.signature) {
        return Err(WebSignVerifyError::BadSignature.into());
    }
    if jwk_thumbprint(public_key) != extracted.payload.kid {
        return Err(WebSignVerifyError::KeyMismatch.into());
    }
    Ok(WebSignVerification { extracted, digest })
}

// ---------------------------------------------------------------------------------------------
// JWKs and key records
// ---------------------------------------------------------------------------------------------

/// A validated Ed25519 public JWK (`kty`, `crv`, `x`, `kid`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebSignPublicJwk {
    /// Raw public key.
    pub public_key: [u8; PUBLIC_KEY_LEN],
    /// Base64url RFC 7638 thumbprint.
    pub kid: String,
}

impl WebSignPublicJwk {
    /// Builds the JWK for a public key (computing its `kid`).
    pub fn from_public_key(public_key: [u8; PUBLIC_KEY_LEN]) -> Self {
        Self {
            kid: jwk_thumbprint_b64(&public_key),
            public_key,
        }
    }

    /// Compact JSON in the reference member order: `{"kty","crv","x","kid"}`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\",\"kid\":\"{}\"}}",
            base64url_encode(&self.public_key),
            self.kid
        )
    }
}

fn require_only_members(obj: &Map<String, Value>, allowed: &[&str], what: &str) -> Result<()> {
    if let Some(extra) = obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        bail!("{what} contains unexpected member \"{extra}\"");
    }
    Ok(())
}

fn str_member<'a>(obj: &'a Map<String, Value>, name: &str, what: &str) -> Result<&'a str> {
    match obj.get(name) {
        Some(Value::String(s)) => Ok(s),
        Some(_) => bail!("{what} member \"{name}\" must be a string"),
        None => bail!("{what} is missing \"{name}\""),
    }
}

/// Validates the public members of an Ed25519 JWK object (`kty`, `crv`, `x`, `kid`), checking that
/// `kid` is the RFC 7638 thumbprint of `x`. `extra_allowed` lists additional permitted members.
pub fn parse_jwk_object(
    obj: &Map<String, Value>,
    extra_allowed: &[&str],
) -> Result<WebSignPublicJwk> {
    let mut allowed = vec!["kty", "crv", "x", "kid"];
    allowed.extend_from_slice(extra_allowed);
    require_only_members(obj, &allowed, "JWK")?;
    if str_member(obj, "kty", "JWK")? != "OKP" {
        bail!("JWK kty must be OKP");
    }
    if str_member(obj, "crv", "JWK")? != "Ed25519" {
        bail!("JWK crv must be Ed25519");
    }
    let x = base64url_decode(str_member(obj, "x", "JWK")?)
        .map_err(|_| anyhow!("JWK x must be base64url"))?;
    let public_key: [u8; PUBLIC_KEY_LEN] = x
        .try_into()
        .map_err(|_| anyhow!("JWK x must decode to 32 bytes"))?;
    if !is_valid_ed25519_public_key(&public_key) {
        bail!("JWK x is not a valid Ed25519 public key");
    }
    let kid = str_member(obj, "kid", "JWK")?;
    let expected = jwk_thumbprint_b64(&public_key);
    if kid != expected {
        bail!("JWK kid does not match computed thumbprint");
    }
    Ok(WebSignPublicJwk {
        public_key,
        kid: expected,
    })
}

fn parse_json_object(json: &str, what: &str) -> Result<Map<String, Value>> {
    match serde_json::from_str::<Value>(json) {
        Ok(Value::Object(obj)) => Ok(obj),
        Ok(_) => bail!("{what} must be a JSON object"),
        Err(_) => bail!("invalid {what} JSON"),
    }
}

/// Parses a public JWK document (exactly `kty`, `crv`, `x`, `kid`).
pub fn parse_public_jwk(json: &str) -> Result<WebSignPublicJwk> {
    parse_jwk_object(&parse_json_object(json, "JWK")?, &[])
}

/// Key state from a key record's `status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebKeyState {
    /// Usable for new trust decisions.
    Active,
    /// Must not be used for new trust decisions.
    Revoked {
        /// RFC 3339 UTC timestamp.
        revoked_at: String,
        /// `rotation`, `compromised` or `policy`.
        reason: String,
    },
}

/// Allowed `revocation_reason` values.
pub const REVOCATION_REASONS: [&str; 3] = ["rotation", "compromised", "policy"];

/// A validated key record served at `/.well-known/webkeys/v1/<kid>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebKeyRecord {
    /// The public key.
    pub jwk: WebSignPublicJwk,
    /// Key state.
    pub state: WebKeyState,
    /// Informational description (never affects trust).
    pub description: Option<String>,
}

impl WebKeyRecord {
    /// Compact JSON in the reference member order: `jwk`, `status`, optional `description`.
    pub fn to_json(&self) -> String {
        let mut out = format!("{{\"jwk\":{},\"status\":{{", self.jwk.to_json());
        match &self.state {
            WebKeyState::Active => out.push_str("\"state\":\"active\""),
            WebKeyState::Revoked { revoked_at, reason } => {
                out.push_str("\"state\":\"revoked\",\"revoked_at\":");
                out.push_str(&json_string(revoked_at));
                out.push_str(",\"revocation_reason\":");
                out.push_str(&json_string(reason));
            }
        }
        out.push('}');
        if let Some(description) = &self.description {
            out.push_str(",\"description\":");
            out.push_str(&json_string(description));
        }
        out.push('}');
        out
    }

    /// Fails unless the key may be used for new trust decisions.
    pub fn ensure_active(&self) -> Result<()> {
        match &self.state {
            WebKeyState::Active => Ok(()),
            WebKeyState::Revoked { revoked_at, reason } => {
                bail!(
                    "key {} was revoked at {revoked_at} ({reason})",
                    self.jwk.kid
                )
            }
        }
    }
}

/// JSON string literal escaping identical to the reference tools (and to the C# port): `"`, `\`
/// and control characters are escaped; everything else is emitted as UTF-8.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Validates an RFC 3339 UTC timestamp of the form `YYYY-MM-DDTHH:MM:SS[.fraction]Z`.
pub fn validate_rfc3339_utc(value: &str) -> Result<()> {
    let err = || anyhow!("revoked_at must be an RFC 3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)");
    let b = value.as_bytes();
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return Err(err());
    }
    let digits = |r: std::ops::Range<usize>| -> Option<u32> {
        let s = value.get(r)?;
        if s.bytes().all(|c| c.is_ascii_digit()) {
            s.parse().ok()
        } else {
            None
        }
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(err());
    }
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0..4),
        digits(5..7),
        digits(8..10),
        digits(11..13),
        digits(14..16),
        digits(17..19),
    ) else {
        return Err(err());
    };
    let rest = &value[19..value.len() - 1];
    if !rest.is_empty()
        && !(rest.len() >= 2
            && rest.starts_with('.')
            && rest[1..].bytes().all(|c| c.is_ascii_digit()))
    {
        return Err(err());
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(err()),
    };
    if year == 0 || day == 0 || day > days_in_month || hour > 23 || minute > 59 || second > 59 {
        return Err(err());
    }
    Ok(())
}

/// Parses and validates a key record. When `expected_kid` is given (the `<kid>` from the URL),
/// the record's `jwk.kid` must equal it.
pub fn parse_webkey_record(json: &str, expected_kid: Option<&str>) -> Result<WebKeyRecord> {
    let obj = parse_json_object(json, "key record")?;
    require_only_members(&obj, &["jwk", "status", "description"], "key record")?;
    let jwk = match obj.get("jwk") {
        Some(Value::Object(j)) => parse_jwk_object(j, &[])?,
        Some(_) => bail!("key record member \"jwk\" must be an object"),
        None => bail!("key record is missing \"jwk\""),
    };
    if let Some(kid) = expected_kid
        && jwk.kid != kid
    {
        bail!(
            "key record kid {} does not match requested kid {kid}",
            jwk.kid
        );
    }
    let status = match obj.get("status") {
        Some(Value::Object(s)) => s,
        Some(_) => bail!("key record member \"status\" must be an object"),
        None => bail!("key record is missing \"status\""),
    };
    require_only_members(
        status,
        &["state", "revoked_at", "revocation_reason"],
        "key record status",
    )?;
    let state = match str_member(status, "state", "key record status")? {
        "active" => {
            if status.contains_key("revoked_at") || status.contains_key("revocation_reason") {
                bail!("revoked_at and revocation_reason are only allowed when state is revoked");
            }
            WebKeyState::Active
        }
        "revoked" => {
            let revoked_at = str_member(status, "revoked_at", "key record status")?;
            validate_rfc3339_utc(revoked_at)?;
            let reason = str_member(status, "revocation_reason", "key record status")?;
            if !REVOCATION_REASONS.contains(&reason) {
                bail!("revocation_reason must be one of rotation, compromised, policy");
            }
            WebKeyState::Revoked {
                revoked_at: revoked_at.to_string(),
                reason: reason.to_string(),
            }
        }
        other => bail!("key record status.state \"{other}\" is not active or revoked"),
    };
    let description = match obj.get("description") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => bail!("key record member \"description\" must be a string"),
    };
    Ok(WebKeyRecord {
        jwk,
        state,
        description,
    })
}

/// Outcome classification of a key-record HTTP response.
///
/// Implements the status rules of the spec: only `200` with an `application/json` body that
/// passes [`parse_webkey_record`] (with the URL `kid`) yields a record.
pub fn interpret_webkey_response(
    status: u16,
    content_type: Option<&str>,
    body: &[u8],
    kid: &str,
) -> Result<WebKeyRecord> {
    match status {
        200 => {}
        404 => bail!("no key record exists for kid {kid} (HTTP 404)"),
        503 => bail!("key record for kid {kid} is temporarily unavailable (HTTP 503)"),
        other => bail!("key record request for kid {kid} failed with HTTP {other}"),
    }
    let media_type = content_type
        .and_then(|ct| ct.split(';').next())
        .map(|m| m.trim().to_ascii_lowercase());
    if media_type.as_deref() != Some("application/json") {
        bail!("key record Content-Type must be application/json");
    }
    let text = std::str::from_utf8(body).map_err(|_| anyhow!("key record is not UTF-8"))?;
    parse_webkey_record(text, Some(kid))
}

/// Loads verification key material from JSON: a public JWK, a private JWK (its `d` is ignored)
/// or a key record (which must be `active`). Returns the JWK and the record when there was one.
pub fn parse_verification_key_json(json: &str) -> Result<(WebSignPublicJwk, Option<WebKeyRecord>)> {
    let obj = parse_json_object(json, "key")?;
    if obj.contains_key("jwk") {
        let record = parse_webkey_record(json, None)?;
        record.ensure_active()?;
        return Ok((record.jwk.clone(), Some(record)));
    }
    Ok((parse_jwk_object(&obj, &["d"])?, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_der_matches_dotted_form() {
        // 66218 = 0x102AA -> base-128: 0x84 0x83 0x2A
        assert_eq!(WEBSIGN_ATTRIBUTE_OID_DER[7..10], [0x84, 0x83, 0x2A]);
        assert_eq!(WEBSIGN_ATTRIBUTE_OID, "1.3.6.1.4.1.66218.1.1");
    }

    #[test]
    fn key_domain_rules() {
        for ok in [
            "example.com",
            "a",
            "xn--bcher-kva.example",
            "a-b.c0",
            "localhost",
        ] {
            validate_key_domain(ok).unwrap();
        }
        assert_eq!(
            canonicalize_key_domain("WebSign-Test").unwrap(),
            "websign-test"
        );
        for bad in [
            "",
            ".example.com",
            "example.com.",
            "a..b",
            "-a.com",
            "a-.com",
            "exa mple.com",
            "example.com:443",
            "https://example.com",
            "example.com/path",
            "*.example.com",
            "bücher.example",
            "127.0.0.1",
            "a\0b",
            "Example.com",
        ] {
            assert!(
                validate_key_domain(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        assert!(validate_key_domain(&"a".repeat(64)).is_err());
        validate_key_domain(&"a".repeat(63)).unwrap();
        let long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long.len(), 253);
        validate_key_domain(&long).unwrap();
        assert!(validate_key_domain(&format!("{long}e")).is_err());
        // Four numeric labels only counts as an IP literal when each is <= 255.
        validate_key_domain("1.2.3.256").unwrap();
        assert!(
            canonicalize_key_domain("10.0.0.1")
                .unwrap_err()
                .to_string()
                .contains("IP literal")
        );
    }

    #[test]
    fn rfc7638_thumbprint_vector() {
        // RFC 8037 Appendix A.3: thumbprint of the Ed25519 example key.
        let x = base64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo").unwrap();
        let pk: [u8; 32] = x.try_into().unwrap();
        assert_eq!(
            jwk_thumbprint_b64(&pk),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    #[test]
    fn rfc3339_validation() {
        for ok in ["2026-06-06T00:00:00Z", "2024-02-29T23:59:59.123Z"] {
            validate_rfc3339_utc(ok).unwrap();
        }
        for bad in [
            "2026-06-06",
            "2026-06-06T00:00:00+00:00",
            "2025-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-06-06T24:00:00Z",
            "2026-06-06T00:00:00.Z",
            "2026-06-06t00:00:00Z",
        ] {
            assert!(validate_rfc3339_utc(bad).is_err(), "{bad}");
        }
    }

    fn sample_jwk() -> WebSignPublicJwk {
        WebSignPublicJwk::from_public_key(
            base64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn key_record_round_trip_and_rules() {
        let jwk = sample_jwk();
        let record = WebKeyRecord {
            jwk: jwk.clone(),
            state: WebKeyState::Revoked {
                revoked_at: "2026-06-06T00:00:00Z".into(),
                reason: "rotation".into(),
            },
            description: Some("Primary \"prod\" key\n".into()),
        };
        let json = record.to_json();
        assert_eq!(parse_webkey_record(&json, Some(&jwk.kid)).unwrap(), record);
        assert!(record.ensure_active().is_err());
        assert!(parse_webkey_record(&json, Some("AAAA")).is_err());

        let j = jwk.to_json();
        let bad = [
            format!(
                "{{\"jwk\":{j},\"status\":{{\"state\":\"active\",\"revoked_at\":\"2026-06-06T00:00:00Z\"}}}}"
            ),
            format!("{{\"jwk\":{j},\"status\":{{\"state\":\"suspended\"}}}}"),
            format!(
                "{{\"jwk\":{j},\"status\":{{\"state\":\"revoked\",\"revoked_at\":\"2026-06-06T00:00:00Z\"}}}}"
            ),
            format!(
                "{{\"jwk\":{j},\"status\":{{\"state\":\"revoked\",\"revoked_at\":\"2026-06-06T00:00:00Z\",\"revocation_reason\":\"other\"}}}}"
            ),
            format!("{{\"jwk\":{j},\"status\":{{\"state\":\"active\"}},\"extra\":1}}"),
            format!("{{\"jwk\":{j},\"status\":{{\"state\":\"active\",\"x\":1}}}}"),
            format!("{{\"jwk\":{j},\"status\":{{\"state\":\"active\"}},\"description\":5}}"),
            format!(
                "{{\"jwk\":{},\"status\":{{\"state\":\"active\"}}}}",
                j.replace("\"kid\"", "\"alg\":\"EdDSA\",\"kid\"")
            ),
            format!(
                "{{\"jwk\":{},\"status\":{{\"state\":\"active\"}}}}",
                j.replace(&jwk.kid, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4A")
            ),
            "{\"status\":{\"state\":\"active\"}}".to_string(),
            "[]".to_string(),
            "{".to_string(),
        ];
        for b in bad {
            assert!(parse_webkey_record(&b, None).is_err(), "{b}");
        }
    }

    #[test]
    fn http_response_rules() {
        let jwk = sample_jwk();
        let body = format!(
            "{{\"jwk\":{},\"status\":{{\"state\":\"active\"}}}}",
            jwk.to_json()
        );
        interpret_webkey_response(
            200,
            Some("application/json; charset=utf-8"),
            body.as_bytes(),
            &jwk.kid,
        )
        .unwrap();
        interpret_webkey_response(200, Some("Application/JSON"), body.as_bytes(), &jwk.kid)
            .unwrap();
        for (status, ct) in [
            (404, Some("application/json")),
            (503, Some("application/json")),
            (500, Some("application/json")),
            (301, Some("application/json")),
            (200, Some("text/plain")),
            (200, Some("application/jsonx")),
            (200, None),
        ] {
            assert!(interpret_webkey_response(status, ct, body.as_bytes(), &jwk.kid).is_err());
        }
        let e = interpret_webkey_response(404, None, b"", &jwk.kid).unwrap_err();
        assert!(e.to_string().contains("404"));
    }

    #[test]
    fn payload_round_trip() {
        let payload = WebSignPayload {
            signature: [7u8; 64],
            kid: [9u8; 32],
            key_domain: "example.com".into(),
        };
        let bytes = payload.to_bytes().unwrap();
        assert_eq!(&bytes[96..107], b"example.com");
        assert!(bytes[107..].iter().all(|&b| b == 0));
        assert_eq!(WebSignPayload::parse(&bytes).unwrap(), payload);
        let mut tampered = bytes;
        tampered[300] = 1;
        assert!(WebSignPayload::parse(&tampered).is_err());
        let mut upper = bytes;
        upper[96] = b'E';
        assert!(WebSignPayload::parse(&upper).is_err());
        assert!(WebSignPayload::parse(&bytes[..351]).is_err());
    }

    #[test]
    fn attribute_der_shape() {
        let payload = [0u8; PAYLOAD_LEN];
        let der = websign_attribute_der(&payload);
        let attr = parse_tlv(&der).unwrap();
        assert_eq!(attr.raw.len(), der.len());
        let fields = tlv_children(attr.content).unwrap();
        assert_eq!(fields[0].raw, WEBSIGN_ATTRIBUTE_OID_DER);
        let values = tlv_children(fields[1].content).unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].tag, 0x04);
        assert_eq!(values[0].content.len(), PAYLOAD_LEN);
    }

    #[test]
    fn json_string_escaping() {
        assert_eq!(json_string("a\"b\\c\u{1}é"), "\"a\\\"b\\\\c\\u0001é\"");
    }

    // --- Tests over the workspace PE fixtures (skipped in a packaged crate, which has none) ---

    fn workspace_fixture(rel: &str) -> Option<Vec<u8>> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../tests/fixtures")
                .join(rel),
        )
        .ok()
    }

    fn err_text<T: std::fmt::Debug>(result: Result<T>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    fn sample_payload() -> [u8; PAYLOAD_LEN] {
        let mut payload = [0u8; PAYLOAD_LEN];
        payload[SIGNATURE_LEN..SIGNATURE_LEN + KID_LEN].fill(1);
        payload[SIGNATURE_LEN + KID_LEN..]
            .copy_from_slice(&key_domain_field("example.com").unwrap());
        payload
    }

    fn first_entry_body(pe: &[u8]) -> Vec<u8> {
        let layout = pe_layout(pe).unwrap();
        let (entries, _) = cert_entries(pe, &layout).unwrap();
        entries[0].body(pe).to_vec()
    }

    fn entry_bodies(pe: &[u8]) -> Vec<Vec<u8>> {
        let layout = pe_layout(pe).unwrap();
        let (entries, _) = cert_entries(pe, &layout).unwrap();
        entries.iter().map(|e| e.body(pe).to_vec()).collect()
    }

    /// `pkcs7` with `extra` appended to its first SignerInfo's unsigned attributes, as given.
    fn with_unsigned_attrs(pkcs7: &[u8], extra: &[&[u8]]) -> Vec<u8> {
        let parts = parse_signed_data(pkcs7).unwrap();
        let (head, attrs) = split_signer_info(&parts.signer_infos[0]).unwrap();
        let mut all: Vec<&[u8]> = attrs.iter().map(|a| a.raw).collect();
        all.extend_from_slice(extra);
        rebuild_signed_data(&parts, &head, &all)
    }

    fn unsigned_attrs(pkcs7: &[u8]) -> Vec<Vec<u8>> {
        let parts = parse_signed_data(pkcs7).unwrap();
        let (_, attrs) = split_signer_info(&parts.signer_infos[0]).unwrap();
        attrs.iter().map(|a| a.raw.to_vec()).collect()
    }

    /// A placeholder attribute `{ 1.2.3.<last>, SET { OCTET STRING [value_len] } }`.
    fn test_attribute(last: u8, value_len: usize) -> Vec<u8> {
        let mut body = vec![0x06, 0x03, 0x2A, 0x03, last];
        body.extend(der_tlv(0x31, &der_tlv(0x04, &vec![0xAB; value_len])));
        der_tlv(0x30, &body)
    }

    /// `pe` (whose certificate table ends the file) with a second PKCS#7 entry holding `body`.
    fn with_second_entry(pe: &[u8], body: &[u8]) -> Vec<u8> {
        let layout = pe_layout(pe).unwrap();
        assert_eq!(layout.cert_offset + layout.cert_size, pe.len());
        let (entries, _) = cert_entries(pe, &layout).unwrap();
        let mut table = Vec::new();
        push_rewritten_entry(&mut table, &entries[0], body).unwrap();
        let mut out = pe.to_vec();
        out.extend_from_slice(&table);
        let cert_offset = u32::try_from(layout.cert_offset).unwrap();
        write_security_dir(
            &mut out,
            &layout,
            cert_offset,
            layout.cert_size + table.len(),
        )
        .unwrap();
        out
    }

    #[test]
    fn pe_layout_requires_a_security_directory_inside_the_optional_header() {
        let Some(pe) = workspace_fixture("generated-unsigned/pe/tiny64-pe-alias.exe") else {
            return;
        };
        pe_layout(&pe).unwrap();
        let pe_offset = read_u32(&pe, 0x3C).unwrap() as usize;
        let optional = pe_offset + 24;
        let data_dirs = optional
            + if read_u16(&pe, optional) == Some(0x20B) {
                112
            } else {
                96
            };

        // NumberOfRvaAndSizes = 4: the "security entry" would be section table bytes.
        let mut few_dirs = pe.clone();
        few_dirs[data_dirs - 4..data_dirs].copy_from_slice(&4u32.to_le_bytes());
        assert!(err_text(pe_layout(&few_dirs)).contains("no security data directory"));
        let key = crate::signing::WebSignSigningKey::from_seed(&[1; 32]);
        assert!(crate::signing::sign_pe_websign(few_dirs, &key, "example.com").is_err());

        // SizeOfOptionalHeader one byte short of the security entry, then exactly enough.
        let needed = u16::try_from(data_dirs + 5 * 8 - optional).unwrap();
        let mut short = pe.clone();
        short[pe_offset + 20..pe_offset + 22].copy_from_slice(&(needed - 1).to_le_bytes());
        assert!(err_text(pe_layout(&short)).contains("no security data directory"));
        short[pe_offset + 20..pe_offset + 22].copy_from_slice(&needed.to_le_bytes());
        pe_layout(&short).unwrap();

        // An e_lfanew near u32::MAX is an error, not an overflow.
        let mut far = pe.clone();
        far[0x3C..0x40].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        assert!(err_text(pe_layout(&far)).contains("missing PE signature"));
    }

    #[test]
    fn attribute_is_inserted_in_der_set_order_and_removal_restores_the_input() {
        let Some(pe) = workspace_fixture("generated-signed/pe/tiny64-pe-alias.exe") else {
            return;
        };
        let pkcs7 = first_entry_body(&pe);
        let small = test_attribute(1, 4); // 30 0c ... sorts before 30 82 01 74 (WebSign)
        let big = test_attribute(2, 2000); // 30 82 07 ... sorts after it
        let websign = websign_attribute_der(&sample_payload());
        assert!(der_set_order(&small, &websign).is_lt());
        assert!(der_set_order(&websign, &big).is_lt());

        let sorted = with_unsigned_attrs(&pkcs7, &[&small, &big]);
        let embedded = embed_payload_in_pkcs7(&sorted, &sample_payload()).unwrap();
        assert_eq!(
            unsigned_attrs(&embedded),
            [small.clone(), websign.clone(), big.clone()]
        );
        assert_eq!(
            payload_from_pkcs7(&embedded)
                .unwrap()
                .unwrap()
                .to_bytes()
                .unwrap(),
            sample_payload()
        );
        assert_eq!(
            strip_websign_from_pkcs7(&embedded).unwrap().unwrap(),
            sorted
        );

        // Re-embedding replaces the attribute and keeps the position.
        let mut other = sample_payload();
        other[0] = 9;
        let again = embed_payload_in_pkcs7(&embedded, &other).unwrap();
        assert_eq!(
            unsigned_attrs(&again),
            [small.clone(), websign_attribute_der(&other), big.clone()]
        );

        // Unsorted input: the others keep their order, so removal still restores it exactly.
        let unsorted = with_unsigned_attrs(&pkcs7, &[&big, &small]);
        let embedded = embed_payload_in_pkcs7(&unsorted, &sample_payload()).unwrap();
        assert_eq!(unsigned_attrs(&embedded), [websign, big, small]);
        assert_eq!(
            strip_websign_from_pkcs7(&embedded).unwrap().unwrap(),
            unsorted
        );
    }

    #[test]
    fn only_the_first_signed_data_entry_carries_the_attribute() {
        let Some(pe) = workspace_fixture("generated-signed/pe/tiny64-pe-alias.exe") else {
            return;
        };
        let pkcs7 = first_entry_body(&pe);
        let clean = with_second_entry(&pe, &pkcs7);
        assert!(extract_pe_websign(&clean).unwrap().is_none());

        // A WebSign attribute in a later signature is not a valid carrier.
        let stray = embed_payload_in_pkcs7(&pkcs7, &sample_payload()).unwrap();
        let tampered = with_second_entry(&pe, &stray);
        assert!(
            err_text(extract_pe_websign(&tampered))
                .contains("outside the first Authenticode signature")
        );

        // Removal strips it; signing replaces it with the payload in the first signature.
        assert_eq!(remove_pe_websign(&tampered).unwrap(), (clean.clone(), true));
        let key = crate::signing::WebSignSigningKey::from_seed(&[2; 32]);
        let signed = crate::signing::sign_pe_websign(tampered, &key, "example.com").unwrap();
        let bodies = entry_bodies(&signed.image);
        assert!(pkcs7_has_websign_attribute(&bodies[0]));
        assert_eq!(bodies[1], pkcs7);
        let extracted = extract_pe_websign(&signed.image).unwrap().unwrap();
        assert_eq!(extracted.carrier, WebSignCarrier::Pkcs7Attribute);
        assert_eq!(remove_pe_websign(&signed.image).unwrap(), (clean, true));
    }

    #[test]
    fn websign_attribute_must_be_der() {
        let Some(pe) = workspace_fixture("generated-signed/pe/tiny64-pe-alias.exe") else {
            return;
        };
        let pkcs7 = first_entry_body(&pe);
        let payload = sample_payload();
        let attribute = |value: &[u8]| {
            let mut body = WEBSIGN_ATTRIBUTE_OID_DER.to_vec();
            body.extend(der_tlv(0x31, value));
            der_tlv(0x30, &body)
        };
        let carried = |attr: &[u8]| payload_from_pkcs7(&with_unsigned_attrs(&pkcs7, &[attr]));
        let octets = der_tlv(0x04, &payload);

        assert_eq!(
            carried(&attribute(&octets))
                .unwrap()
                .unwrap()
                .to_bytes()
                .unwrap(),
            payload
        );
        // A constructed wrapper is accepted, but only around exactly one OCTET STRING.
        assert!(
            carried(&attribute(&der_tlv(0xA0, &octets)))
                .unwrap()
                .is_some()
        );
        let mut trailing = octets.clone();
        trailing.extend_from_slice(&[0x05, 0x00]);
        assert!(
            err_text(carried(&attribute(&der_tlv(0xA0, &trailing))))
                .contains("not an OCTET STRING")
        );
        // Non-minimal length (0x83 00 01 60 for 352).
        let mut long_form = vec![0x04, 0x83, 0x00, 0x01, 0x60];
        long_form.extend_from_slice(&payload);
        assert!(err_text(carried(&attribute(&long_form))).contains("not DER encoded"));
    }

    #[test]
    fn public_keys_must_be_canonical_curve_points() {
        let valid = crate::signing::WebSignSigningKey::from_seed(&[7; 32]).public_key();
        assert!(is_valid_ed25519_public_key(&valid));

        // y = p (non-canonical 0): dalek's decompression alone accepts it.
        let mut y_is_p = [0xFF; 32];
        y_is_p[0] = 0xED;
        y_is_p[31] = 0x7F;
        assert!(VerifyingKey::from_bytes(&y_is_p).is_ok());
        assert!(!is_valid_ed25519_public_key(&y_is_p));
        let mut zero = [0u8; 32];
        assert!(is_valid_ed25519_public_key(&zero));

        // x = 0 with the sign bit set (y = 1 and y = p - 1).
        zero[0] = 1;
        assert!(is_valid_ed25519_public_key(&zero));
        zero[31] = 0x80;
        assert!(VerifyingKey::from_bytes(&zero).is_ok());
        assert!(!is_valid_ed25519_public_key(&zero));
        let mut minus_one = [0xFF; 32];
        minus_one[0] = 0xEC;
        assert!(!is_valid_ed25519_public_key(&minus_one));
        minus_one[31] = 0x7F;
        assert!(is_valid_ed25519_public_key(&minus_one));

        // Off the curve: rejected by JWK parsing, with the RFC 7638 kid otherwise correct.
        let off_curve = (2u8..)
            .map(|y| {
                let mut key = [0u8; 32];
                key[0] = y;
                key
            })
            .find(|k| VerifyingKey::from_bytes(k).is_err())
            .unwrap();
        assert!(!is_valid_ed25519_public_key(&off_curve));
        let jwk = serde_json::json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64url_encode(&off_curve),
            "kid": jwk_thumbprint_b64(&off_curve),
        });
        let error = err_text(parse_jwk_object(jwk.as_object().unwrap(), &[]));
        assert_eq!(error, "JWK x is not a valid Ed25519 public key");
    }
}
