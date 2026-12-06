//! Load trust anchors (Phase A: PEM/DER roots from a directory).

use anyhow::{Context, Result, anyhow};
use picky::x509::certificate::Cert;
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct AnchorStore {
    sha1_thumbs: HashSet<[u8; 20]>,
}

impl AnchorStore {
    pub fn empty() -> Self {
        Self {
            sha1_thumbs: HashSet::new(),
        }
    }

    pub fn merge_cert_thumbprints(&mut self, certs: &[Cert]) -> Result<()> {
        for c in certs {
            self.sha1_thumbs.insert(cert_sha1_thumbprint(c)?);
        }
        Ok(())
    }

    /// Merge raw SHA-1 subject identifiers (e.g. from AuthRoot CTL entries) without full certs.
    pub fn merge_thumbprints_only(&mut self, thumbs: &[[u8; 20]]) {
        for t in thumbs {
            self.sha1_thumbs.insert(*t);
        }
    }

    pub fn contains_thumbprint(&self, thumb: &[u8; 20]) -> bool {
        self.sha1_thumbs.contains(thumb)
    }

    pub fn thumbprint_count(&self) -> usize {
        self.sha1_thumbs.len()
    }

    /// Parse every `*.crt`, `*.cer`, and `*.pem` under `dir` (non-recursive).
    pub fn load_dir(dir: &Path) -> Result<(Self, Vec<Cert>)> {
        let mut certs = Vec::new();
        let rd = fs::read_dir(dir).with_context(|| format!("read anchor dir {}", dir.display()))?;
        let mut paths: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        paths.sort();

        for path in paths {
            let ext = path
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "crt" && ext != "cer" && ext != "pem" {
                continue;
            }
            let raw = fs::read(&path).with_context(|| format!("read anchor {}", path.display()))?;
            let parsed = parse_cert_bundle_bytes(&raw)
                .with_context(|| format!("parse anchor certificate {}", path.display()))?;
            certs.extend(parsed);
        }

        if certs.is_empty() {
            return Err(anyhow!(
                "no certificates loaded from anchor dir {} (expected .crt/.cer/.pem)",
                dir.display()
            ));
        }

        let mut store = Self::empty();
        store.merge_cert_thumbprints(&certs)?;
        Ok((store, certs))
    }

    /// Parse explicitly supplied certificate files and use them as trust anchors.
    pub fn load_files(paths: &[PathBuf]) -> Result<(Self, Vec<Cert>)> {
        let mut certs = Vec::new();
        for path in paths {
            let raw = fs::read(path).with_context(|| format!("read anchor {}", path.display()))?;
            let parsed = parse_cert_bundle_bytes(&raw)
                .with_context(|| format!("parse anchor certificate {}", path.display()))?;
            certs.extend(parsed);
        }

        if certs.is_empty() {
            return Err(anyhow!("no trusted CA files were supplied"));
        }

        let mut store = Self::empty();
        store.merge_cert_thumbprints(&certs)?;
        Ok((store, certs))
    }
}

pub fn cert_sha1_thumbprint(cert: &Cert) -> Result<[u8; 20]> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let digest = Sha1::digest(&der);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Compute the SHA-256 thumbprint of a parsed certificate's DER encoding.
///
/// # Errors
///
/// Returns an error if the certificate cannot be DER-encoded.
pub fn cert_sha256_thumbprint(cert: &Cert) -> Result<[u8; 32]> {
    let der = cert
        .to_der()
        .map_err(|e| anyhow!("certificate DER encode failed: {e}"))?;
    let digest = Sha256::digest(&der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Compute the lowercase hex SHA-256 thumbprint of raw DER certificate bytes.
#[must_use]
pub fn cert_der_sha256_hex(der: &[u8]) -> String {
    encode_hex_lower(Sha256::digest(der).as_slice())
}

/// Compute the lowercase hex SHA-1 thumbprint of raw DER certificate bytes.
#[must_use]
pub fn cert_der_sha1_hex(der: &[u8]) -> String {
    encode_hex_lower(Sha1::digest(der).as_slice())
}

fn strip_utf8_bom(raw: &[u8]) -> &[u8] {
    raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw)
}

pub fn parse_cert_bytes(raw: &[u8]) -> Result<Cert> {
    let trimmed = strip_utf8_bom(raw).trim_ascii_start();
    if trimmed.starts_with(b"-----BEGIN ") {
        let s =
            std::str::from_utf8(trimmed).map_err(|e| anyhow!("anchor PEM is not UTF-8: {e}"))?;
        Cert::from_pem_str(s).map_err(|e| anyhow!("PEM parse failed: {e}"))
    } else {
        Cert::from_der(trimmed).map_err(|e| anyhow!("DER parse failed: {e}"))
    }
}

/// Parse one DER certificate or one-or-more PEM certificate blocks (e.g. a hybrid RSA + ML-DSA CA bundle).
pub fn parse_cert_bundle_bytes(raw: &[u8]) -> Result<Vec<Cert>> {
    let trimmed = strip_utf8_bom(raw).trim_ascii_start();
    if !trimmed.starts_with(b"-----BEGIN ") {
        return Ok(vec![
            Cert::from_der(trimmed).map_err(|e| anyhow!("DER parse failed: {e}"))?,
        ]);
    }
    let text = std::str::from_utf8(trimmed).map_err(|e| anyhow!("anchor PEM is not UTF-8: {e}"))?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(begin_pos) = rest.find("-----BEGIN ") {
        rest = &rest[begin_pos..];
        let Some(header_end) = rest["-----BEGIN ".len()..].find("-----") else {
            return Err(anyhow!(
                "PEM parse failed: invalid PEM provided: pem header not found"
            ));
        };
        let label = &rest["-----BEGIN ".len().."-----BEGIN ".len() + header_end];
        let end_marker = format!("-----END {label}-----");
        let Some(end_pos) = rest.find(&end_marker) else {
            return Err(anyhow!(
                "PEM parse failed: invalid PEM provided: pem footer not found"
            ));
        };
        let block_end = end_pos + end_marker.len();
        certs.push(
            Cert::from_pem_str(&rest[..block_end]).map_err(|e| anyhow!("PEM parse failed: {e}"))?,
        );
        rest = &rest[block_end..];
    }
    if certs.is_empty() {
        return Err(anyhow!(
            "PEM parse failed: invalid PEM provided: pem header not found"
        ));
    }
    Ok(certs)
}
