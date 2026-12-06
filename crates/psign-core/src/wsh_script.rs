//! Windows Script Host Authenticode (`wshext.dll`) — PKCS#7 indirect digest vs recomputed hash.
//!
//! Markers and **`HashFile`** semantics match **`wshext.dll`** (WSH SIP):
//! - `BegSigBlock` / `EndSigBlock` / `Comment` wide strings
//! - `HashFile`: `CryptHashData` over `SysStringByteLen(wchars)` bytes of the stripped script BSTR, then
//!   hashes a trailing little-endian **u32** equal to the **wchar index** of the begin marker in the
//!   original wide subject string (`VerifyIndirectData` → `StripSignature` out-parameter).
//!
//! File bytes are decoded with [`super::ps_script::file_utf16_units`] (UTF-16 BOM or UTF-8 → UTF-16).
//! Native signing uses COM `IConvertXMLBytesToUnicode` (`ConvertTextToUnicode`); parity may diverge for
//! ANSI-only or exotic encodings.

use crate::ps_script::{
    ScriptAuthenticodeDigestReport, file_utf16_units, hash_payload, utf16le_bytes,
};
use anyhow::{Result, anyhow};
use base64::Engine;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WshKind {
    /// `.vbs` / `.vbe` — `OID_VBSSIP`
    Vbs,
    /// `.js` / `.jse` — `OID_JSSIP`
    Js,
    /// `.wsf`
    Wsf,
}

pub fn wsh_kind_from_ext(ext: &str) -> Option<WshKind> {
    match ext.to_ascii_lowercase().as_str() {
        "vbs" | "vbe" => Some(WshKind::Vbs),
        "js" | "jse" => Some(WshKind::Js),
        "wsf" => Some(WshKind::Wsf),
        _ => None,
    }
}

fn beg_marker(kind: WshKind) -> &'static str {
    match kind {
        WshKind::Vbs => "\r\n'' SIG '' Begin signature block",
        WshKind::Js => "\r\n// SIG // Begin signature block",
        WshKind::Wsf => "\r\n<signature>",
    }
}

fn end_marker(kind: WshKind) -> &'static str {
    match kind {
        WshKind::Vbs => "\r\n'' SIG '' End signature block\r\n",
        WshKind::Js => "\r\n// SIG // End signature block\r\n",
        WshKind::Wsf => "\r\n</signature>\r\n",
    }
}

/// Line-local prefix inside the signature block (`Comment` without the leading `\r\n`).
fn sig_line_prefix(kind: WshKind) -> &'static str {
    match kind {
        WshKind::Vbs => "'' SIG '' ",
        WshKind::Js => "// SIG // ",
        WshKind::Wsf => "** SIG ** ",
    }
}

fn u16s_from_str(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn find_subslice(haystack: &[u16], needle: &[u16]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn find_last_subslice(haystack: &[u16], needle: &[u16]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let mut last = None;
    for i in 0..=haystack.len() - needle.len() {
        if haystack[i..].starts_with(needle) {
            last = Some(i);
        }
    }
    last
}

fn strip_prefix_units<'a>(line: &'a [u16], prefix: &[u16]) -> Option<&'a [u16]> {
    if line.len() >= prefix.len() && line[..prefix.len()] == *prefix {
        Some(&line[prefix.len()..])
    } else {
        None
    }
}

fn trim_cr(mut line: &[u16]) -> &[u16] {
    while line.first() == Some(&('\r' as u16)) {
        line = &line[1..];
    }
    while line.last() == Some(&('\r' as u16)) {
        line = &line[..line.len() - 1];
    }
    line
}

fn split_lines_utf16(region: &[u16]) -> impl Iterator<Item = &[u16]> + '_ {
    let mut rest = region;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        if let Some(i) = rest.iter().position(|c| *c == '\n' as u16) {
            let line = &rest[..i];
            rest = &rest[(i + 1).min(rest.len())..];
            Some(line)
        } else {
            let line = rest;
            rest = &[];
            Some(line)
        }
    })
}

fn extract_base64_ascii(region: &[u16], kind: WshKind) -> Result<Vec<u8>> {
    let prefix = u16s_from_str(sig_line_prefix(kind));
    let mut ascii = String::new();
    for raw_line in split_lines_utf16(region) {
        let line = trim_cr(raw_line);
        if line.is_empty() {
            continue;
        }
        let Some(rest) = strip_prefix_units(line, &prefix) else {
            return Err(anyhow!(
                "WSH signature region line missing {:?} prefix",
                sig_line_prefix(kind)
            ));
        };
        for cu in rest {
            if *cu < 128 {
                ascii.push(char::from_u32(u32::from(*cu)).unwrap_or('\u{FFFD}'));
            } else {
                return Err(anyhow!("non-ASCII in WSH base64 payload"));
            }
        }
    }
    let trimmed = ascii
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    if trimmed.is_empty() {
        return Err(anyhow!("empty WSH base64 payload"));
    }
    Ok(trimmed.into_bytes())
}

pub(crate) fn strip_wsh_signature_units(units: &[u16], kind: WshKind) -> Result<(Vec<u16>, u32)> {
    let beg = u16s_from_str(beg_marker(kind));
    let last = find_last_subslice(units, &beg).ok_or_else(|| {
        anyhow!(
            "WSH begin signature marker not found ({:?})",
            beg_marker(kind)
        )
    })?;
    let tail = &units[last..];
    let end = u16s_from_str(end_marker(kind));
    let er =
        find_subslice(tail, &end).ok_or_else(|| anyhow!("WSH end signature marker not found"))?;
    let after = last + er + end.len();
    let mut out = Vec::with_capacity(last.saturating_add(units.len().saturating_sub(after)));
    out.extend_from_slice(&units[..last]);
    out.extend_from_slice(&units[after..]);
    Ok((out, last as u32))
}

fn extract_pkcs7_der(units: &[u16], kind: WshKind) -> Result<Vec<u8>> {
    let beg = u16s_from_str(beg_marker(kind));
    let last =
        find_last_subslice(units, &beg).ok_or_else(|| anyhow!("WSH begin marker not found"))?;
    let content_start = last + beg.len();
    let tail = &units[content_start..];
    let end = u16s_from_str(end_marker(kind));
    let er = find_subslice(tail, &end).ok_or_else(|| anyhow!("WSH end marker not found"))?;
    let region = &tail[..er];
    let ascii = extract_base64_ascii(region, kind)?;
    base64::engine::general_purpose::STANDARD
        .decode(&ascii)
        .map_err(|e| anyhow!("WSH base64 decode: {e}"))
}

impl WshKind {
    /// `SpcSigInfo.sipGuid` octets (little-endian GUID layout) written by `wshext.dll` signing.
    pub fn sip_guid(self) -> [u8; 16] {
        match self {
            // {1629F04E-2799-4DB5-8FE5-ACE10F17EBAB}
            Self::Vbs => [
                0x4e, 0xf0, 0x29, 0x16, 0x99, 0x27, 0xb5, 0x4d, 0x8f, 0xe5, 0xac, 0xe1, 0x0f, 0x17,
                0xeb, 0xab,
            ],
            // {06C9E010-38CE-11D4-A2A3-00104BD35090}
            Self::Js => [
                0x10, 0xe0, 0xc9, 0x06, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3,
                0x50, 0x90,
            ],
            // {1A610570-38CE-11D4-A2A3-00104BD35090}
            Self::Wsf => [
                0x70, 0x05, 0x61, 0x1a, 0xce, 0x38, 0xd4, 0x11, 0xa2, 0xa3, 0x00, 0x10, 0x4b, 0xd3,
                0x50, 0x90,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WshTextEncoding {
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
}

impl WshTextEncoding {
    fn encode(self, units: &[u16]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Utf8 | Self::Utf8Bom => {
                let text = String::from_utf16(units)
                    .map_err(|_| anyhow!("WSH script contains unpaired UTF-16 surrogates"))?;
                let mut out = Vec::with_capacity(text.len() + 3);
                if self == Self::Utf8Bom {
                    out.extend_from_slice(&[0xef, 0xbb, 0xbf]);
                }
                out.extend_from_slice(text.as_bytes());
                out
            }
            Self::Utf16Le => {
                let mut out = vec![0xff, 0xfe];
                out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
                out
            }
            Self::Utf16Be => {
                let mut out = vec![0xfe, 0xff];
                out.extend(units.iter().flat_map(|u| u.to_be_bytes()));
                out
            }
        })
    }
}

/// A WSH script decoded for signing: the text without any existing signature block and where
/// the new block goes.
#[derive(Clone, Debug)]
pub struct PreparedWshScript {
    kind: WshKind,
    encoding: WshTextEncoding,
    units: Vec<u16>,
    insert_at: usize,
}

impl PreparedWshScript {
    pub fn kind(&self) -> WshKind {
        self.kind
    }

    /// Bytes hashed into the WSH `SpcIndirectData` digest: the UTF-16LE script text followed by the
    /// little-endian `u32` code-unit offset of the signature block (`wshext.dll` `HashFile`).
    pub fn digest_payload(&self) -> Vec<u8> {
        let mut payload = utf16le_bytes(&self.units);
        payload.extend_from_slice(&(self.insert_at as u32).to_le_bytes());
        payload
    }

    /// The signed script: the text with the signature block inserted, in the original encoding.
    pub fn embed_pkcs7(&self, pkcs7_der: &[u8]) -> Result<Vec<u8>> {
        if pkcs7_der.is_empty() {
            return Err(anyhow!("WSH PKCS#7 signature must not be empty"));
        }
        let block = u16s_from_str(&format_wsh_signature_block(self.kind, pkcs7_der));
        let mut units = Vec::with_capacity(self.units.len() + block.len());
        units.extend_from_slice(&self.units[..self.insert_at]);
        units.extend_from_slice(&block);
        units.extend_from_slice(&self.units[self.insert_at..]);
        self.encoding.encode(&units)
    }
}

/// Decode a WSH script for signing, dropping an existing signature block and locating the insert
/// point used by `wshext.dll`: the end of `.vbs`/`.js` scripts, or before the last `</package>`
/// (else `</job>`) of `.wsf` files.
///
/// Scripts must be UTF-16 (with BOM), UTF-8 with BOM, or BOM-less text that Windows decodes the
/// same way as UTF-8: ASCII, or a `.wsf` whose XML declaration is absent or names UTF-8. BOM-less
/// non-ASCII `.vbs`/`.js` text is decoded by Windows with the system ANSI code page and is rejected.
pub fn prepare_wsh_for_signing(raw: &[u8], ext: &str) -> Result<PreparedWshScript> {
    let kind =
        wsh_kind_from_ext(ext).ok_or_else(|| anyhow!("not a WSH script extension .{ext}"))?;
    let (encoding, mut units) = if let Some(body) = raw.strip_prefix(&[0xff, 0xfe]) {
        if body.len() % 2 != 0 {
            return Err(anyhow!("UTF-16LE WSH script has an odd byte length"));
        }
        (WshTextEncoding::Utf16Le, file_utf16_units(raw))
    } else if let Some(body) = raw.strip_prefix(&[0xfe, 0xff]) {
        if body.len() % 2 != 0 {
            return Err(anyhow!("UTF-16BE WSH script has an odd byte length"));
        }
        (WshTextEncoding::Utf16Be, file_utf16_units(raw))
    } else {
        let (encoding, body) = match raw.strip_prefix(&[0xef, 0xbb, 0xbf]) {
            Some(body) => (WshTextEncoding::Utf8Bom, body),
            None => (WshTextEncoding::Utf8, raw),
        };
        let text = std::str::from_utf8(body).map_err(|_| {
            anyhow!(
                "WSH script is neither UTF-16 nor valid UTF-8; save it as UTF-8 with BOM or UTF-16"
            )
        })?;
        if encoding == WshTextEncoding::Utf8 && !text.is_ascii() && !wsf_declares_utf8(kind, text) {
            return Err(anyhow!(
                "WSH script has non-ASCII text without a byte order mark; Windows decodes it with the system ANSI code page, so save it as UTF-8 with BOM or UTF-16 before signing"
            ));
        }
        (encoding, text.encode_utf16().collect())
    };
    if find_last_subslice(&units, &u16s_from_str(beg_marker(kind))).is_some() {
        units = strip_wsh_signature_units(&units, kind)
            .map_err(|e| anyhow!("remove existing WSH signature block: {e}"))?
            .0;
    }
    let insert_at = match kind {
        WshKind::Vbs | WshKind::Js => units.len(),
        WshKind::Wsf => find_last_ascii_ci(&units, b"</package>")
            .or_else(|| find_last_ascii_ci(&units, b"</job>"))
            .ok_or_else(|| anyhow!("WSF script has no </package> or </job> element to sign"))?,
    };
    if u32::try_from(insert_at).is_err() {
        return Err(anyhow!("WSH script is too large to sign"));
    }
    Ok(PreparedWshScript {
        kind,
        encoding,
        units,
        insert_at,
    })
}

fn find_last_ascii_ci(haystack: &[u16], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    let mut last = None;
    for i in 0..=haystack.len() - needle_lower.len() {
        let matched = haystack[i..i + needle_lower.len()]
            .iter()
            .zip(needle_lower)
            .all(|(&cu, &b)| {
                u8::try_from(cu)
                    .ok()
                    .is_some_and(|c| c.to_ascii_lowercase() == b)
            });
        if matched {
            last = Some(i);
        }
    }
    last
}

fn wsf_declares_utf8(kind: WshKind, text: &str) -> bool {
    if kind != WshKind::Wsf {
        return false;
    }
    let trimmed = text.trim_start();
    let Some(after_xml) = trimmed.strip_prefix("<?xml") else {
        return true;
    };
    if !after_xml
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_whitespace())
    {
        return true;
    }
    let Some((decl, _)) = after_xml.split_once("?>") else {
        return false;
    };
    let bytes = decl.as_bytes();
    let lower = decl.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("encoding") {
        let at = search + rel;
        search = at + "encoding".len();
        if at > 0 && !bytes[at - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = lower[at + "encoding".len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(quote) = rest.bytes().next().filter(|&b| b == b'"' || b == b'\'') else {
            return false;
        };
        let Some((value, _)) = rest[1..].split_once(quote as char) else {
            return false;
        };
        return value == "utf-8" || value == "utf8";
    }
    true
}

/// Format a PKCS#7 blob as a `wshext.dll` signature block: begin marker, base64 lines of 33 bytes
/// (a final 1–2 byte remainder joins the previous line, as Windows does), end marker.
pub fn format_wsh_signature_block(kind: WshKind, pkcs7_der: &[u8]) -> String {
    let prefix = sig_line_prefix(kind);
    let mut block = String::from(beg_marker(kind));
    block.push_str("\r\n");
    let mut rest = pkcs7_der;
    while !rest.is_empty() {
        let take = if rest.len() >= 36 { 33 } else { rest.len() };
        block.push_str(prefix);
        block.push_str(&base64::engine::general_purpose::STANDARD.encode(&rest[..take]));
        block.push_str("\r\n");
        rest = &rest[take..];
    }
    block.push_str(&end_marker(kind)["\r\n".len()..]);
    block
}

pub fn verify_wsh_digest_consistency(raw: &[u8], ext: &str) -> Result<()> {
    wsh_digest_report(raw, ext).map(|_| ())
}

/// Verify the WSH digest binding and return the PKCS#7 with embedded and recomputed digests.
pub fn wsh_digest_report(raw: &[u8], ext: &str) -> Result<ScriptAuthenticodeDigestReport> {
    let kind =
        wsh_kind_from_ext(ext).ok_or_else(|| anyhow!("not a WSH script extension .{ext}"))?;
    let mut units = file_utf16_units(raw);
    if raw.starts_with(&[0xef, 0xbb, 0xbf]) && units.first() == Some(&(0xfeff_u16)) {
        units.remove(0);
    }
    let pkcs7 = extract_pkcs7_der(&units, kind)?;
    let (hkind, embedded) = crate::pkcs7::spc_indirect_digest_and_kind(&pkcs7)
        .map_err(|e| anyhow!("Authenticode PKCS#7 parse failed: {e}"))?;
    let (stripped, begin_off) = strip_wsh_signature_units(&units, kind)?;
    let mut payload = utf16le_bytes(&stripped);
    payload.extend_from_slice(&begin_off.to_le_bytes());
    let computed = hash_payload(hkind, &payload)?;
    if computed.as_slice() != embedded.as_slice() {
        return Err(anyhow!(
            "WSH Authenticode digest mismatch (wshext strip + offset dword vs PKCS#7)"
        ));
    }
    Ok(ScriptAuthenticodeDigestReport {
        embedded_digest: embedded,
        computed_digest: computed,
        pkcs7_der: pkcs7,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wsh_signature_block_splits_pkcs7_like_wshext() {
        // 33-byte chunks while at least 36 bytes remain, then the remainder on one line.
        let pkcs7: Vec<u8> = (0..70u8).collect();
        let block = format_wsh_signature_block(WshKind::Vbs, &pkcs7);
        let lines: Vec<&str> = block.split("\r\n").collect();
        assert_eq!(lines.len(), 7, "{block:?}");
        assert_eq!(lines[0], "", "block starts on a new line");
        assert_eq!(lines[1], "'' SIG '' Begin signature block");
        let b64 = base64::engine::general_purpose::STANDARD;
        assert_eq!(lines[2], format!("'' SIG '' {}", b64.encode(&pkcs7[..33])));
        assert_eq!(
            lines[3],
            format!("'' SIG '' {}", b64.encode(&pkcs7[33..66]))
        );
        assert_eq!(lines[4], format!("'' SIG '' {}", b64.encode(&pkcs7[66..])));
        assert_eq!(lines[5], "'' SIG '' End signature block");
        assert_eq!(lines[6], "");
    }

    #[test]
    fn prepared_wsh_re_sign_replaces_block_and_keeps_digest_payload() {
        for (ext, text) in [
            ("vbs", "WScript.Echo \"hi\"\r\n"),
            ("js", "WScript.Echo('hi');\n"),
            (
                "wsf",
                "<package>\r\n<job><script language=\"JScript\">WScript.Echo(1);</script></job>\r\n</package>\r\n",
            ),
        ] {
            let mut utf16 = vec![0xFF, 0xFE];
            utf16.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
            for raw in [text.as_bytes().to_vec(), utf16] {
                let first = prepare_wsh_for_signing(&raw, ext).expect("prepare unsigned");
                let signed = first.embed_pkcs7(&[0x30, 0x03, 1, 2, 3]).expect("embed");
                let again = prepare_wsh_for_signing(&signed, ext).expect("prepare signed");
                assert_eq!(again.digest_payload(), first.digest_payload(), "{ext}");
                let resigned = again.embed_pkcs7(&[0x30, 0x01, 9]).expect("re-embed");
                assert_eq!(
                    resigned.starts_with(&[0xFF, 0xFE]),
                    raw.starts_with(&[0xFF, 0xFE])
                );
                let units = file_utf16_units(&resigned);
                let begin = u16s_from_str(beg_marker(first.kind()));
                assert_eq!(
                    units.windows(begin.len()).filter(|w| *w == begin).count(),
                    1,
                    "{ext}: exactly one signature block after re-sign"
                );
            }
        }
        let wsf = prepare_wsh_for_signing(b"<package><job/></package>\r\n", "wsf").unwrap();
        let signed = String::from_utf8(wsf.embed_pkcs7(&[0x30, 0x00]).unwrap()).unwrap();
        assert!(signed.find("<signature>").unwrap() < signed.rfind("</package>").unwrap());
    }

    #[test]
    fn prepare_wsh_rejects_ambiguous_encodings() {
        assert!(prepare_wsh_for_signing("x = \"\u{e9}\"\r\n".as_bytes(), "vbs").is_err());
        assert!(prepare_wsh_for_signing(&[0xFF, 0xFE, b'x'], "js").is_err());
        assert!(prepare_wsh_for_signing(&[b'x', 0xC3, b'(', b'\n'], "vbs").is_err());
        assert!(prepare_wsh_for_signing(b"x = 1\r\n", "wsc").is_err());
    }

    #[test]
    fn strip_js_block_finds_last_marker() {
        let beg = u16s_from_str(beg_marker(WshKind::Js));
        let end = u16s_from_str(end_marker(WshKind::Js));
        let mut units = u16s_from_str("aaa");
        units.extend_from_slice(&beg);
        units.extend_from_slice(&u16s_from_str("ignored"));
        units.extend_from_slice(&end);
        units.extend_from_slice(&u16s_from_str("zzz"));
        let (out, off) = strip_wsh_signature_units(&units, WshKind::Js).unwrap();
        assert_eq!(String::from_utf16_lossy(&out), "aaazzz");
        assert_eq!(off, 3);
    }

    #[test]
    fn wsh_digest_unsigned_errors_missing_markers() {
        let raw = b"// no sig markers\nconsole.log(1);\n";
        let err = verify_wsh_digest_consistency(raw, "js").unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("marker") || msg.contains("Begin") || msg.contains("PKCS"),
            "unexpected: {msg}"
        );
    }

    #[test]
    fn strip_wsh_block_rejects_missing_end_marker() {
        let mut units = u16s_from_str("before");
        units.extend_from_slice(&u16s_from_str(beg_marker(WshKind::Vbs)));
        units.extend_from_slice(&u16s_from_str("'' SIG '' QUJD"));

        let err = strip_wsh_signature_units(&units, WshKind::Vbs).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("end signature marker"), "{msg}");
    }

    #[test]
    fn extract_wsh_base64_rejects_missing_prefix_non_ascii_and_empty_payload() {
        let err = extract_base64_ascii(&u16s_from_str("QUJD"), WshKind::Js).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("missing"), "{msg}");

        let non_ascii = u16s_from_str("// SIG // \u{0100}\r\n");
        let err = extract_base64_ascii(&non_ascii, WshKind::Js).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("non-ASCII"), "{msg}");

        let empty = u16s_from_str("// SIG // \r\n");
        let err = extract_base64_ascii(&empty, WshKind::Js).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("empty"), "{msg}");
    }

    #[test]
    fn wsh_extension_classification_is_case_insensitive_and_limited() {
        assert_eq!(wsh_kind_from_ext("VBE"), Some(WshKind::Vbs));
        assert_eq!(wsh_kind_from_ext("JSE"), Some(WshKind::Js));
        assert_eq!(wsh_kind_from_ext("WSF"), Some(WshKind::Wsf));
        assert_eq!(wsh_kind_from_ext("ps1"), None);
    }
}
