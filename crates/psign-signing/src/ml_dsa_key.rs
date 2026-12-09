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
            None => {
                let expanded = Zeroizing::new(self.expanded_key_bytes());
                Self::from_expanded_bytes(self.set, &expanded)
                    .expect("re-decode a previously validated ML-DSA expanded key")
            }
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
    Ok(Box::new(ExpandedSigningKey::<P>::from_expanded(&encoded)))
}

fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[allow(deprecated)] // `to_expanded` is the only encoder for the RFC 9881 `expandedKey` form.
fn expanded_to_bytes<P: MlDsaParams>(key: &ExpandedSigningKey<P>) -> Vec<u8> {
    key.to_expanded().to_vec()
}

fn sign_typed<P: MlDsaParams>(
    key: &ExpandedSigningKey<P>,
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>> {
    key.sign_deterministic(message, ctx)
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

    fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::MlDsa44(k) => sign_typed(k, message, ctx),
            Self::MlDsa65(k) => sign_typed(k, message, ctx),
            Self::MlDsa87(k) => sign_typed(k, message, ctx),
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

    /// Decode an expanded (`skEncode`) private key. Validates all secret coefficient bounds before
    /// decoding (avoiding panics in `ml_dsa::ExpandedSigningKey::from_expanded`), verifies that
    /// `t0` and `tr = H(pk)` match `t = A·s1 + s2`, and performs a probe sign/verify check.
    pub fn from_expanded_bytes(set: MlDsaParameterSet, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != set.expanded_private_key_len() {
            bail!(
                "{} expanded private key must be {} bytes (got {})",
                set.name(),
                set.expanded_private_key_len(),
                bytes.len()
            );
        }
        expanded_validation::validate_expanded_key(set, bytes)?;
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

    /// Whether DER `PrivateKeyInfo` bytes declare an `id-ml-dsa-*` algorithm OID (even if a later
    /// field is malformed, so callers route them to [`Self::from_pkcs8_der`] instead of falling
    /// back to RSA).
    pub fn is_ml_dsa_pkcs8_der(der_bytes: &[u8]) -> bool {
        fn peek_oid(der_bytes: &[u8]) -> der::Result<ObjectIdentifier> {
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
        peek_oid(der_bytes)
            .ok()
            .and_then(|oid| MlDsaParameterSet::from_oid(&oid))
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
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(octets);
            return Ok(Self::from_seed(set, &seed));
        }
        match octets.first().copied() {
            // seed [0] IMPLICIT OCTET STRING
            Some(0x80) if octets.len() == 34 && octets[1] == 32 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(&octets[2..]);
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
                let (seed_slice, expanded) = reader
                    .sequence(|seq| {
                        let seed = OctetStringRef::decode(seq)?;
                        let expanded = OctetStringRef::decode(seq)?;
                        Ok((seed.as_bytes(), expanded.as_bytes()))
                    })
                    .map_err(|e| anyhow!("{} private key SEQUENCE: {e}", set.name()))?;
                reader
                    .finish(())
                    .map_err(|e| anyhow!("{} private key trailing data: {e}", set.name()))?;
                if seed_slice.len() != 32 {
                    bail!("{} private key seed must be 32 bytes", set.name());
                }
                let mut seed = Zeroizing::new([0u8; 32]);
                seed.copy_from_slice(seed_slice);
                let key = Self::from_seed(set, &seed);
                let expected_expanded = Zeroizing::new(key.expanded_key_bytes());
                if !ct_bytes_eq(expected_expanded.as_slice(), expanded) {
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
        self.key.sign(message, &[])
    }

    /// Pure ML-DSA signature (deterministic variant) over `message` with the FIPS 204 context
    /// string `ctx` (at most 255 bytes). Composite ML-DSA signs with its `Label` as the context.
    pub fn sign_with_context(&self, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        if ctx.len() > 255 {
            bail!(
                "{} context must be at most 255 bytes (got {})",
                self.set.name(),
                ctx.len()
            );
        }
        self.key.sign(message, ctx)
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

pub(crate) fn pem_private_key_der(text: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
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
    let after = &body[end + END.len()..];
    if after.contains(BEGIN) {
        bail!("PRIVATE KEY PEM contains multiple PRIVATE KEY blocks");
    }
    let b64 = Zeroizing::new(
        body[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    if b64.is_empty() {
        bail!("PRIVATE KEY PEM block is empty");
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .map_err(|e| anyhow!("decode PRIVATE KEY PEM base64: {e}"))?;
    Ok(Some(Zeroizing::new(der)))
}

pub(crate) fn pem_encode(label: &str, der_bytes: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(der_bytes));
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

mod expanded_validation {
    use super::ct_bytes_eq;
    use anyhow::{Result, bail};
    use psign_core::ml_dsa::MlDsaParameterSet;
    use zeroize::Zeroize as _;

    const N: usize = 256;
    const Q: i32 = 8_380_417;
    const D: usize = 13;
    const INV_N: i32 = 8_347_681;

    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];

    fn keccak_f1600(a: &mut [u64; 25]) {
        const RHO: [u32; 25] = [
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61,
            56, 14,
        ];
        const PI: [usize; 25] = [
            0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19,
            4,
        ];
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
            }
            for x in 0..5 {
                let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[x + 5 * y] ^= d;
                }
            }
            let mut b = [0u64; 25];
            for i in 0..25 {
                b[PI[i]] = a[i].rotate_left(RHO[i]);
            }
            for y in 0..5 {
                let row = 5 * y;
                for x in 0..5 {
                    a[row + x] = b[row + x] ^ ((!b[row + (x + 1) % 5]) & b[row + (x + 2) % 5]);
                }
            }
            a[0] ^= rc;
        }
    }

    struct Shake {
        state: [u64; 25],
        buf: [u8; 168],
        rate: usize,
        pos: usize,
        squeezing: bool,
    }

    impl Drop for Shake {
        fn drop(&mut self) {
            self.state.zeroize();
            self.buf.zeroize();
        }
    }

    impl Shake {
        fn new(rate: usize) -> Self {
            Self {
                state: [0u64; 25],
                buf: [0u8; 168],
                rate,
                pos: 0,
                squeezing: false,
            }
        }

        fn absorb_block(&mut self) {
            for i in 0..(self.rate / 8) {
                let word = u64::from_le_bytes(self.buf[i * 8..i * 8 + 8].try_into().unwrap());
                self.state[i] ^= word;
            }
            keccak_f1600(&mut self.state);
        }

        fn extract_block(&mut self) {
            for i in 0..(self.rate / 8) {
                self.buf[i * 8..i * 8 + 8].copy_from_slice(&self.state[i].to_le_bytes());
            }
        }

        fn absorb(&mut self, mut data: &[u8]) {
            while !data.is_empty() {
                let take = (self.rate - self.pos).min(data.len());
                self.buf[self.pos..self.pos + take].copy_from_slice(&data[..take]);
                self.pos += take;
                data = &data[take..];
                if self.pos == self.rate {
                    self.absorb_block();
                    self.pos = 0;
                }
            }
        }

        fn squeeze(&mut self, mut out: &mut [u8]) {
            if !self.squeezing {
                self.buf[self.pos..self.rate].fill(0);
                self.buf[self.pos] ^= 0x1f;
                self.buf[self.rate - 1] ^= 0x80;
                self.absorb_block();
                self.extract_block();
                self.pos = 0;
                self.squeezing = true;
            }
            while !out.is_empty() {
                if self.pos == self.rate {
                    keccak_f1600(&mut self.state);
                    self.extract_block();
                    self.pos = 0;
                }
                let take = (self.rate - self.pos).min(out.len());
                out[..take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                out = &mut out[take..];
            }
        }
    }

    fn add_mod_q(a: i32, b: i32) -> i32 {
        let r = a + b;
        if r >= Q { r - Q } else { r }
    }

    fn sub_mod_q(a: i32, b: i32) -> i32 {
        let r = a - b;
        if r < 0 { r + Q } else { r }
    }

    fn mul_mod_q(a: i32, b: i32) -> i32 {
        ((i64::from(a) * i64::from(b)) % i64::from(Q)) as i32
    }

    fn to_mod_q(v: i32) -> i32 {
        let r = v % Q;
        if r < 0 { r + Q } else { r }
    }

    fn build_zetas() -> [i32; N] {
        let mut z = [0i32; N];
        for (k, slot) in z.iter_mut().enumerate() {
            let mut e = (k as u8).reverse_bits();
            let mut r = 1i64;
            let mut base = 1753i64;
            while e > 0 {
                if (e & 1) != 0 {
                    r = (r * base) % i64::from(Q);
                }
                base = (base * base) % i64::from(Q);
                e >>= 1;
            }
            *slot = r as i32;
        }
        z
    }

    fn ntt(w: &mut [i32; N], zetas: &[i32; N]) {
        let mut m = 0usize;
        let mut len = 128usize;
        while len >= 1 {
            let mut start = 0usize;
            while start < N {
                m += 1;
                let zeta = zetas[m];
                for j in start..start + len {
                    let t = mul_mod_q(zeta, w[j + len]);
                    w[j + len] = sub_mod_q(w[j], t);
                    w[j] = add_mod_q(w[j], t);
                }
                start += 2 * len;
            }
            len >>= 1;
        }
    }

    fn inv_ntt(w: &mut [i32; N], zetas: &[i32; N]) {
        let mut m = N;
        let mut len = 1usize;
        while len < N {
            let mut start = 0usize;
            while start < N {
                m -= 1;
                let zeta = Q - zetas[m];
                for j in start..start + len {
                    let t = w[j];
                    w[j] = add_mod_q(t, w[j + len]);
                    w[j + len] = mul_mod_q(zeta, sub_mod_q(t, w[j + len]));
                }
                start += 2 * len;
            }
            len <<= 1;
        }
        for coeff in w.iter_mut() {
            *coeff = mul_mod_q(INV_N, *coeff);
        }
    }

    fn unpack_bits(input: &[u8], bits: usize, out: &mut [i32; N]) {
        let mut acc = 0u64;
        let mut n = 0usize;
        let mut i = 0usize;
        let mask = (1u64 << bits) - 1;
        for slot in out.iter_mut() {
            while n < bits {
                acc |= u64::from(input[i]) << n;
                i += 1;
                n += 8;
            }
            *slot = (acc & mask) as i32;
            acc >>= bits;
            n -= bits;
        }
    }

    fn pack_bits(values: &[i32; N], bits: usize, out: &mut [u8]) {
        let mut acc = 0u64;
        let mut n = 0usize;
        let mut o = 0usize;
        for &v in values {
            acc |= u64::from(v as u32) << n;
            n += bits;
            while n >= 8 {
                out[o] = acc as u8;
                o += 1;
                acc >>= 8;
                n -= 8;
            }
        }
    }

    fn decode_eta(input: &[u8], eta: i32, eta_bits: usize) -> Result<[i32; N]> {
        let mut w = [0i32; N];
        unpack_bits(input, eta_bits, &mut w);
        for coeff in &mut w {
            let c = eta - *coeff;
            if c < -eta || c > eta {
                w.zeroize();
                bail!("ML-DSA expanded private key is malformed");
            }
            *coeff = to_mod_q(c);
        }
        Ok(w)
    }

    fn rej_ntt_poly(seed: &[u8; 34]) -> [i32; N] {
        let mut xof = Shake::new(168);
        xof.absorb(seed);
        let mut buf = [0u8; 168];
        let mut a = [0i32; N];
        let mut j = 0usize;
        while j < N {
            xof.squeeze(&mut buf);
            let mut o = 0usize;
            while o + 3 <= buf.len() && j < N {
                let v = i32::from(buf[o])
                    | (i32::from(buf[o + 1]) << 8)
                    | ((i32::from(buf[o + 2]) & 0x7f) << 16);
                if v < Q {
                    a[j] = v;
                    j += 1;
                }
                o += 3;
            }
        }
        a
    }

    /// Validate `s1`/`s2` bounds, `t0`, and `tr = SHAKE256(pk, 64)` for an expanded ML-DSA key.
    pub(super) fn validate_expanded_key(set: MlDsaParameterSet, sk: &[u8]) -> Result<()> {
        let (k, l, eta, eta_bits) = match set {
            MlDsaParameterSet::MlDsa44 => (4usize, 4usize, 2i32, 3usize),
            MlDsaParameterSet::MlDsa65 => (6usize, 5usize, 4i32, 4usize),
            MlDsaParameterSet::MlDsa87 => (8usize, 7usize, 2i32, 3usize),
        };
        let rho = &sk[..32];
        let tr = &sk[64..128];
        let eta_bytes = 32 * eta_bits;
        let mut off = 128usize;

        let zetas = build_zetas();
        let mut s1_hat = Vec::with_capacity(l);
        for _ in 0..l {
            let mut p = decode_eta(&sk[off..off + eta_bytes], eta, eta_bits)?;
            ntt(&mut p, &zetas);
            s1_hat.push(p);
            off += eta_bytes;
        }
        let mut s2: Vec<[i32; N]> = Vec::with_capacity(k);
        for _ in 0..k {
            let p = match decode_eta(&sk[off..off + eta_bytes], eta, eta_bits) {
                Ok(p) => p,
                Err(e) => {
                    for poly in &mut s1_hat {
                        poly.zeroize();
                    }
                    for poly in &mut s2 {
                        poly.zeroize();
                    }
                    return Err(e);
                }
            };
            s2.push(p);
            off += eta_bytes;
        }
        let t0_off = off;

        let mut pk = vec![0u8; 32 + 320 * k];
        pk[..32].copy_from_slice(rho);
        let mut seed = [0u8; 34];
        seed[..32].copy_from_slice(rho);
        let mut t0_matches = true;
        let mut t1 = [0i32; N];
        let mut t0_packed = [0i32; N];
        let mut t0_bytes = [0u8; 32 * D];

        for (r, s2_r) in s2.iter().enumerate() {
            let mut acc = [0i64; N];
            for (s, s1_s) in s1_hat.iter().enumerate() {
                seed[32] = s as u8;
                seed[33] = r as u8;
                let a_rs = rej_ntt_poly(&seed);
                for j in 0..N {
                    acc[j] += (i64::from(a_rs[j]) * i64::from(s1_s[j])) % i64::from(Q);
                }
            }
            let mut t = [0i32; N];
            for j in 0..N {
                t[j] = (acc[j] % i64::from(Q)) as i32;
            }
            inv_ntt(&mut t, &zetas);
            for j in 0..N {
                let v = add_mod_q(t[j], s2_r[j]);
                let mut r0 = v & ((1 << D) - 1);
                if r0 > (1 << (D - 1)) {
                    r0 -= 1 << D;
                }
                t1[j] = (v - r0) >> D;
                t0_packed[j] = (1 << (D - 1)) - r0;
            }
            t.zeroize();
            pack_bits(&t0_packed, D, &mut t0_bytes);
            t0_matches &= ct_bytes_eq(
                &t0_bytes,
                &sk[t0_off + r * 32 * D..t0_off + (r + 1) * 32 * D],
            );
            pack_bits(&t1, 10, &mut pk[32 + r * 320..32 + (r + 1) * 320]);
        }

        for poly in &mut s1_hat {
            poly.zeroize();
        }
        for poly in &mut s2 {
            poly.zeroize();
        }
        t0_packed.zeroize();
        t0_bytes.zeroize();

        let mut expected_tr = [0u8; 64];
        let mut shake = Shake::new(136);
        shake.absorb(&pk);
        shake.squeeze(&mut expected_tr);
        let tr_matches = ct_bytes_eq(&expected_tr, tr);
        if !t0_matches || !tr_matches {
            bail!("ML-DSA expanded private key is internally inconsistent");
        }
        Ok(())
    }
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
        // Corrupt a single bit of `t0` (near the end of the key): must be rejected deterministically.
        let mut bad_t0 = key.expanded_key_bytes().to_vec();
        let last = bad_t0.len() - 5;
        bad_t0[last] ^= 0x01;
        let err = MlDsaPrivateKey::from_expanded_bytes(set, &bad_t0)
            .expect_err("corrupted t0 must be rejected");
        assert!(
            err.to_string().contains("internally inconsistent"),
            "{err:#}"
        );
        // Corrupt `s1` with out-of-range coefficient (must return Err without panicking).
        let mut bad_s1 = key.expanded_key_bytes().to_vec();
        bad_s1[128] = 0xff;
        assert!(MlDsaPrivateKey::from_expanded_bytes(set, &bad_s1).is_err());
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
