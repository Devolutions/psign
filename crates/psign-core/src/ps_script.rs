//! PowerShell-class Authenticode (`pwrshsip.dll`) — digest parity vs PKCS#7 indirect data.
//!
//! Marker strings and extensions match **`pwrshsip.dll`** **`InitFormatInfo`** (PowerShell SIP). Hashing in Windows is line-oriented UTF-16 (`PsScriptFile::GetNextChunkToHash`); this module
//! uses a **UTF-16 range removal** heuristic then hashes remaining code units as little-endian bytes.

use crate::pe_digest::PeAuthenticodeHashKind;
use anyhow::{Result, anyhow};
use base64::Engine;
use digest::Digest;
use sha1::Sha1;
use sha2::{Sha256, Sha384, Sha512};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScriptAuthenticodeDigestReport {
    pub pkcs7_der: Vec<u8>,
    pub embedded_digest: Vec<u8>,
    pub computed_digest: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MarkerFamily {
    Hash,
    Xml,
    Mof,
}

fn marker_family(ext: &str) -> Result<MarkerFamily> {
    match ext.to_ascii_lowercase().as_str() {
        "ps1" | "psd1" | "psm1" => Ok(MarkerFamily::Hash),
        "ps1xml" | "psc1" | "cdxml" => Ok(MarkerFamily::Xml),
        "mof" => Ok(MarkerFamily::Mof),
        _ => Err(anyhow!(
            "extension .{ext} is not handled by pwrshsip-style markers"
        )),
    }
}

fn u16s_from_str(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn markers(family: MarkerFamily) -> (Vec<u16>, Vec<u16>, Vec<u16>, Vec<u16>) {
    match family {
        MarkerFamily::Hash => (
            u16s_from_str("\r\n# SIG # Begin signature block\r\n"),
            u16s_from_str("# SIG # Begin signature block"),
            u16s_from_str("# SIG # End signature block\r\n"),
            u16s_from_str("# SIG # End signature block"),
        ),
        MarkerFamily::Xml => (
            u16s_from_str("\r\n<!-- SIG # Begin signature block -->\r\n"),
            u16s_from_str("<!-- SIG # Begin signature block -->"),
            u16s_from_str("<!-- SIG # End signature block -->\r\n"),
            u16s_from_str("<!-- SIG # End signature block -->"),
        ),
        MarkerFamily::Mof => (
            u16s_from_str("\r\n/* SIG # Begin signature block */\r\n"),
            u16s_from_str("/* SIG # Begin signature block */"),
            u16s_from_str("/* SIG # End signature block */\r\n"),
            u16s_from_str("/* SIG # End signature block */"),
        ),
    }
}

/// Decode file bytes to UTF-16 code units (BOM-aware LE/BE; otherwise UTF-8 → UTF-16).
pub fn file_utf16_units(raw: &[u8]) -> Vec<u16> {
    if raw.len() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
        return raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
    }
    if raw.len() >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
        return raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
    }
    let lossy = String::from_utf8_lossy(raw);
    lossy.encode_utf16().collect()
}

pub(crate) fn utf16le_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len().saturating_mul(2));
    for u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// Code-unit range `[start, end)` of the signature block (leading CRLF and trailing CRLF
/// included when present), or `None` when no begin marker exists.
fn signature_region<T: Copy + PartialEq + From<u8>>(
    units: &[T],
    family: MarkerFamily,
) -> Result<Option<(usize, usize)>> {
    let widen = |v: Vec<u16>| -> Vec<T> {
        v.into_iter()
            .map(|u| T::from(u8::try_from(u).expect("ASCII signature marker")))
            .collect()
    };
    let (begin_cr, begin, end_cr, end) = markers(family);
    let (begin_cr, begin, end_cr, end) = (widen(begin_cr), widen(begin), widen(end_cr), widen(end));
    let find_last = |hay: &[T], needle: &[T]| -> Option<usize> {
        if needle.is_empty() || needle.len() > hay.len() {
            return None;
        }
        hay.windows(needle.len()).rposition(|w| w == needle)
    };
    let find = |hay: &[T], needle: &[T]| -> Option<usize> {
        if needle.is_empty() || needle.len() > hay.len() {
            return None;
        }
        hay.windows(needle.len()).position(|w| w == needle)
    };
    let Some(start) = find_last(units, &begin_cr).or_else(|| find_last(units, &begin)) else {
        return Ok(None);
    };
    let tail = &units[start..];
    let (end_rel, pat_len) = if let Some(i) = find(tail, &end_cr) {
        (i, end_cr.len())
    } else if let Some(i) = find(tail, &end) {
        (i, end.len())
    } else {
        return Err(anyhow!("signature end marker not found"));
    };
    Ok(Some((start, start + end_rel + pat_len)))
}

fn strip_signature_region_utf16(units: &[u16], family: MarkerFamily) -> Result<Vec<u16>> {
    let (start, end_exclusive) = signature_region(units, family)?.ok_or_else(|| {
        anyhow!("signature begin marker not found when interpreting file as UTF-16")
    })?;
    Ok(units[..start]
        .iter()
        .chain(units[end_exclusive..].iter())
        .copied()
        .collect())
}

/// Remove an existing PowerShell-class signature block (`# SIG # Begin signature block` and the
/// XML / MOF comment forms), keeping the file's encoding. Returns the input unchanged when it
/// has no signature block, so re-signing replaces the block instead of appending a second one.
pub fn strip_powershell_signature_block(raw: &[u8], ext: &str) -> Result<Vec<u8>> {
    let family = marker_family(ext)?;
    let utf16 = |big_endian: bool| -> Result<Vec<u8>> {
        if !(raw.len() - 2).is_multiple_of(2) {
            return Err(anyhow!(
                "UTF-16{} PowerShell script has an odd byte length",
                if big_endian { "BE" } else { "LE" }
            ));
        }
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| {
                if big_endian {
                    u16::from_be_bytes(*c)
                } else {
                    u16::from_le_bytes(*c)
                }
            })
            .collect();
        Ok(match signature_region(&units, family)? {
            Some((start, end)) => [&raw[..2 + 2 * start], &raw[2 + 2 * end..]].concat(),
            None => raw.to_vec(),
        })
    };
    if raw.starts_with(&[0xFF, 0xFE]) {
        return utf16(false);
    }
    if raw.starts_with(&[0xFE, 0xFF]) {
        return utf16(true);
    }
    Ok(match signature_region(raw, family)? {
        Some((start, end)) => [&raw[..start], &raw[end..]].concat(),
        None => raw.to_vec(),
    })
}

pub(crate) fn hash_payload(kind: PeAuthenticodeHashKind, payload: &[u8]) -> Result<Vec<u8>> {
    Ok(match kind {
        PeAuthenticodeHashKind::Sha1 => {
            let mut h = Sha1::new();
            h.update(payload);
            h.finalize().to_vec()
        }
        PeAuthenticodeHashKind::Sha256 => {
            let mut h = Sha256::new();
            h.update(payload);
            h.finalize().to_vec()
        }
        PeAuthenticodeHashKind::Sha384 => {
            let mut h = Sha384::new();
            h.update(payload);
            h.finalize().to_vec()
        }
        PeAuthenticodeHashKind::Sha512 => {
            let mut h = Sha512::new();
            h.update(payload);
            h.finalize().to_vec()
        }
    })
}

fn looks_like_b64_token(s: &str) -> bool {
    s.len() >= 4
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

/// Extract PKCS#7 DER from a BOM-aware UTF-16 view of the signature block.
fn extract_pkcs7_der_from_script(raw: &[u8], family: MarkerFamily) -> Result<Vec<u8>> {
    let mut units = file_utf16_units(raw);
    if raw.starts_with(&[0xff, 0xfe]) {
        units.insert(0, 0xfeff_u16);
    }
    let text = String::from_utf16_lossy(&units);
    let (begin_pat, end_pat) = match family {
        MarkerFamily::Hash => (
            "# SIG # Begin signature block",
            "# SIG # End signature block",
        ),
        MarkerFamily::Xml => (
            "<!-- SIG # Begin signature block -->",
            "<!-- SIG # End signature block -->",
        ),
        MarkerFamily::Mof => (
            "/* SIG # Begin signature block */",
            "/* SIG # End signature block */",
        ),
    };
    let start = text
        .rfind(begin_pat)
        .ok_or_else(|| anyhow!("signature begin not found (UTF-8 lossy view)"))?;
    let tail = &text[start..];
    let end_rel = tail
        .find(end_pat)
        .ok_or_else(|| anyhow!("signature end not found (UTF-8 lossy view)"))?;
    let block = &tail[..end_rel + end_pat.len()];
    let mut b64 = String::new();
    match family {
        MarkerFamily::Hash => {
            for line in block.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("# ") {
                    let token = rest.trim();
                    if looks_like_b64_token(token) {
                        b64.push_str(token);
                    }
                }
            }
        }
        MarkerFamily::Xml => {
            for line in block.lines() {
                let t = line.trim();
                if let Some(mid) = t.strip_prefix("<!--").and_then(|x| x.strip_suffix("-->")) {
                    let token = mid.trim();
                    if looks_like_b64_token(token) {
                        b64.push_str(token);
                    }
                }
            }
        }
        MarkerFamily::Mof => {
            for line in block.lines() {
                let t = line.trim();
                if let Some(mid) = t.strip_prefix("/*").and_then(|x| x.strip_suffix("*/")) {
                    let token = mid.trim();
                    if looks_like_b64_token(token) {
                        b64.push_str(token);
                    }
                }
            }
        }
    }
    if b64.is_empty() {
        return Err(anyhow!("no base64 tokens parsed inside signature block"));
    }
    base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| anyhow!("base64 decode: {e}"))
}

/// Extensions whose digest logic is implemented via `pwrshsip`-style markers.
pub fn extension_supported(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "ps1" | "psd1" | "psm1" | "ps1xml" | "psc1" | "cdxml" | "mof"
    )
}

pub fn is_wsh_extension(ext: &str) -> bool {
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "js" | "jse" | "vbs" | "vbe" | "wsf"
    )
}

/// Compare PKCS#7 indirect digest with a heuristic UTF-16 hash over the file excluding the sig block.
pub fn powershell_class_digest_report(
    raw: &[u8],
    ext: &str,
) -> Result<ScriptAuthenticodeDigestReport> {
    let ext_l = ext.to_ascii_lowercase();
    if !extension_supported(&ext_l) {
        return Err(anyhow!(
            "Rust SIP script digest does not support extension .{ext_l}"
        ));
    }
    let family = marker_family(&ext_l)?;
    let pkcs7 = extract_pkcs7_der_from_script(raw, family)?;
    let (kind, embedded) = crate::pkcs7::spc_indirect_digest_and_kind(&pkcs7)
        .map_err(|e| anyhow!("Authenticode PKCS#7 parse failed: {e}"))?;
    let mut units = file_utf16_units(raw);
    if raw.starts_with(&[0xff, 0xfe]) {
        units.insert(0, 0xfeff_u16);
    }
    let stripped = strip_signature_region_utf16(&units, family)?;
    let payload = utf16le_bytes(&stripped);
    let computed = hash_payload(kind, &payload)?;
    if computed.as_slice() != embedded.as_slice() {
        return Err(anyhow!(
            "script Authenticode digest mismatch (experimental UTF-16 strip heuristic vs PKCS#7)"
        ));
    }
    Ok(ScriptAuthenticodeDigestReport {
        pkcs7_der: pkcs7,
        embedded_digest: embedded,
        computed_digest: computed,
    })
}

/// Compare PKCS#7 indirect digest with a heuristic UTF-16 hash over the file excluding the sig block.
pub(crate) fn verify_powershell_class_digest(raw: &[u8], ext: &str) -> Result<()> {
    powershell_class_digest_report(raw, ext)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_powershell_signature_block_keeps_encoding_and_surrounding_text() {
        let unsigned = "Write-Output hi\r\n";
        let signed = format!(
            "{unsigned}\r\n# SIG # Begin signature block\r\n# YWJj\r\n# SIG # End signature block\r\n"
        );
        assert_eq!(
            strip_powershell_signature_block(signed.as_bytes(), "ps1").unwrap(),
            unsigned.as_bytes()
        );
        let bom = [&[0xEF, 0xBB, 0xBF][..], signed.as_bytes()].concat();
        assert_eq!(
            strip_powershell_signature_block(&bom, "psm1").unwrap(),
            [&[0xEF, 0xBB, 0xBF][..], unsigned.as_bytes()].concat()
        );
        for big_endian in [false, true] {
            let encode = |s: &str| -> Vec<u8> {
                let mut out = if big_endian {
                    vec![0xFE, 0xFF]
                } else {
                    vec![0xFF, 0xFE]
                };
                for u in s.encode_utf16() {
                    out.extend(if big_endian {
                        u.to_be_bytes()
                    } else {
                        u.to_le_bytes()
                    });
                }
                out
            };
            assert_eq!(
                strip_powershell_signature_block(&encode(&signed), "ps1").unwrap(),
                encode(unsigned)
            );
        }
        let xml = "<a/>\r\n\r\n<!-- SIG # Begin signature block -->\r\n<!-- YWJj -->\r\n<!-- SIG # End signature block -->\r\n";
        assert_eq!(
            strip_powershell_signature_block(xml.as_bytes(), "ps1xml").unwrap(),
            b"<a/>\r\n"
        );
        assert_eq!(
            strip_powershell_signature_block(unsigned.as_bytes(), "ps1").unwrap(),
            unsigned.as_bytes()
        );
        assert!(
            strip_powershell_signature_block(
                b"x\r\n# SIG # Begin signature block\r\n# YWJj\r\n",
                "ps1"
            )
            .is_err()
        );
    }

    #[test]
    fn strip_removes_hash_style_block_utf16() {
        let mut inner = u16s_from_str("\r\n# SIG # Begin signature block\r\n");
        inner.extend(u16s_from_str("# SIG # End signature block\r\n"));
        let mut units = u16s_from_str("before");
        units.extend(inner);
        units.extend(u16s_from_str("after"));
        let out = strip_signature_region_utf16(&units, MarkerFamily::Hash).unwrap();
        assert_eq!(String::from_utf16_lossy(&out), "beforeafter");
    }

    #[test]
    fn script_digest_unsigned_errors_missing_markers() {
        let raw = b"# no signature markers\nWrite-Output 1\n";
        let err = verify_powershell_class_digest(raw, "ps1").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("marker") || msg.contains("signature"),
            "unexpected: {msg}"
        );
    }
}
